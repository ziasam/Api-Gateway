using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Ocelot.DependencyInjection;
using Ocelot.Middleware;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration
    .SetBasePath(builder.Environment.ContentRootPath)
    .AddOcelot();

builder.Services.AddOcelot(builder.Configuration);

// Server-side store for Synchronizer CSRF Tokens
// (Swap AddDistributedMemoryCache with AddStackExchangeRedisCache in multi-instance production)
builder.Services.AddDistributedMemoryCache();

const string AuthenticationProviderKey = "Bearer";

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = AuthenticationProviderKey;
        options.DefaultChallengeScheme = AuthenticationProviderKey;
    })
    .AddJwtBearer(AuthenticationProviderKey, options =>
    {
        var jwtSection = builder.Configuration.GetSection("Jwt");

        var metadataAddress = jwtSection["MetadataAddress"]
            ?? throw new InvalidOperationException("Jwt:MetadataAddress is not configured.");

        options.MetadataAddress = metadataAddress;

        var requireHttpsMetadata = bool.Parse(jwtSection["RequireHttpsMetadata"] ?? "false");
        options.RequireHttpsMetadata = requireHttpsMetadata;
        options.MapInboundClaims = false;

        var automaticRefreshInterval = TimeSpan.FromMinutes(
            jwtSection.GetValue<int>("AutomaticRefreshIntervalMinutes", 15));
        var refreshInterval = TimeSpan.FromMinutes(
            jwtSection.GetValue<int>("RefreshIntervalMinutes", 5));

        var configurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
            metadataAddress,
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever { RequireHttps = requireHttpsMetadata })
        {
            AutomaticRefreshInterval = automaticRefreshInterval,
            RefreshInterval = refreshInterval,
            LastKnownGoodLifetime = TimeSpan.Zero
        };

        options.ConfigurationManager = configurationManager;
        options.RefreshOnIssuerKeyNotFound = true;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtSection["Issuer"],

            ValidateAudience = true,
            ValidAudience = jwtSection["Audience"],

            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,

            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },

            ClockSkew = TimeSpan.FromMinutes(1),

            IssuerSigningKeyResolver = (token, securityToken, kid, parameters) =>
            {
                var config = configurationManager
                    .GetConfigurationAsync(CancellationToken.None)
                    .GetAwaiter()
                    .GetResult();

                return config.SigningKeys;
            }
        };

        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                var jti = context.Principal?
                    .FindFirst(JwtRegisteredClaimNames.Jti)?.Value;

                var userId = context.Principal?
                    .FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
                    ?? context.Principal?.FindFirst("sub")?.Value;
            },

            OnAuthenticationFailed = context =>
            {
                Console.WriteLine($"[Gateway] JWT Auth Failed: {context.Exception.Message}");
                return Task.CompletedTask;
            }
        };
    });

if (builder.Environment.IsDevelopment())
{
    builder.Logging.AddConsole();
}

var app = builder.Build();

const string CsrfSessionCookieName = "X-CSRF-SESSION";
const string CsrfHeaderName = "X-CSRF-TOKEN";
var tokenTtl = TimeSpan.FromHours(2);

app.UseAuthentication();

app.Use(async (context, next) =>
{
    if (HttpMethods.IsGet(context.Request.Method) &&
        context.Request.Path.Equals("/api/csrf-token", StringComparison.OrdinalIgnoreCase))
    {
        var cache = context.RequestServices.GetRequiredService<IDistributedCache>();

        if (!context.Request.Cookies.TryGetValue(CsrfSessionCookieName, out var sessionId) ||
            string.IsNullOrWhiteSpace(sessionId))
        {
            sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            context.Response.Cookies.Append(CsrfSessionCookieName, sessionId, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Lax,
                Secure = context.Request.IsHttps,
                Path = "/",
                MaxAge = tokenTtl
            });
        }

        var csrfToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var cacheKey = $"csrf:{sessionId}";

        await cache.SetStringAsync(
            cacheKey,
            csrfToken,
            new DistributedCacheEntryOptions { SlidingExpiration = tokenTtl });

        context.Response.StatusCode = StatusCodes.Status200OK;
        await context.Response.WriteAsJsonAsync(new
        {
            token = csrfToken,
            headerName = CsrfHeaderName
        });
        return;
    }

    await next();
});

app.Use(async (context, next) =>
{
    var method = context.Request.Method;
    var isStateChanging = HttpMethods.IsPost(method) ||
                          HttpMethods.IsPut(method) ||
                          HttpMethods.IsDelete(method) ||
                          HttpMethods.IsPatch(method);

    if (isStateChanging)
    {
        var cache = context.RequestServices.GetRequiredService<IDistributedCache>();

        var hasCookie = context.Request.Cookies.TryGetValue(CsrfSessionCookieName, out var sessionId);
        var hasHeader = context.Request.Headers.TryGetValue(CsrfHeaderName, out var headerValues);
        var providedToken = headerValues.ToString();

        if (!hasCookie || string.IsNullOrWhiteSpace(sessionId) || !hasHeader || string.IsNullOrWhiteSpace(providedToken))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new
            {
                error = "Missing CSRF session cookie or X-CSRF-TOKEN header."
            });
            return;
        }

        var expectedToken = await cache.GetStringAsync($"csrf:{sessionId}");

        // Constant-time comparison to prevent timing attacks
        var isValid = expectedToken is not null &&
                      CryptographicOperations.FixedTimeEquals(
                          Encoding.UTF8.GetBytes(expectedToken),
                          Encoding.UTF8.GetBytes(providedToken));

        if (!isValid)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new
            {
                error = "Invalid or expired synchronized CSRF token."
            });
            return;
        }

        context.Request.Headers.Remove(CsrfHeaderName);
    }

    await next();
});

await app.UseOcelot();
await app.RunAsync();