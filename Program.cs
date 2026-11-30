using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Ocelot.DependencyInjection;
using Ocelot.Middleware;
using System.IdentityModel.Tokens.Jwt;

var builder = WebApplication.CreateBuilder(args);

builder.Configuration
    .SetBasePath(builder.Environment.ContentRootPath)
    .AddOcelot();

builder.Services.AddOcelot(builder.Configuration);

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

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.Name = "X-CSRF-TOKEN";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});

var app = builder.Build();

app.Use(async (context, next) =>
{
    if (HttpMethods.IsGet(context.Request.Method) &&
        context.Request.Path.Equals("/api/csrf-token", StringComparison.OrdinalIgnoreCase))
    {
        var antiforgery = context.RequestServices.GetRequiredService<IAntiforgery>();
        var tokens = antiforgery.GetAndStoreTokens(context);

        context.Response.StatusCode = StatusCodes.Status200OK;
        await context.Response.WriteAsJsonAsync(new
        {
            token = tokens.RequestToken,
            headerName = "X-CSRF-TOKEN"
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
        var antiforgery = context.RequestServices.GetRequiredService<IAntiforgery>();
        try
        {
            await antiforgery.ValidateRequestAsync(context);
        }
        catch (AntiforgeryValidationException ex)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new
            {
                error = "Invalid or missing CSRF token."
            });
            return;
        }
    }

    await next();
});

app.UseAuthentication();
await app.UseOcelot();
await app.RunAsync();
