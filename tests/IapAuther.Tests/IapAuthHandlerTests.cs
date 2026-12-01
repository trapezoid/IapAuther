using System.Net;
using System.Text;
using IapAuther.Auth;
using IapAuther.Iap;

namespace IapAuther.Tests;

public sealed class IapAuthHandlerTests
{
    private sealed class StubTokenSource(Func<int, ValueTask<string>> mint) : ITokenSource
    {
        public int Calls { get; private set; }

        public ValueTask<string> GetTokenAsync(CancellationToken cancellationToken = default)
        {
            Calls++;
            return mint(Calls);
        }
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, int, Task<HttpResponseMessage>> handle) : HttpMessageHandler
    {
        public int Attempts { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Attempts++;
            return handle(request, Attempts);
        }
    }

    [Fact]
    public async Task AttachesProxyAuthorizationAndDownstreamAuthorization()
    {
        string? gotProxy = null;
        string? gotAuth = null;

        var inner = new StubHttpHandler((req, _) =>
        {
            gotProxy = req.Headers.ProxyAuthorization?.ToString();
            gotAuth = req.Headers.TryGetValues("Authorization", out var vals) ? vals.FirstOrDefault() : null;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1)))),
            TimeSpan.FromMinutes(5));

        using var client = new HttpClient(new IapAuthHandler(cached, "aud", "Bearer app-token", innerHandler: inner));
        using var resp = await client.PostAsync("https://example.invalid/mcp", new StringContent("{}", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.NotNull(gotProxy);
        Assert.StartsWith("Bearer ey", gotProxy);
        Assert.Equal("Bearer app-token", gotAuth);
    }

    [Fact]
    public async Task RetriesOnceOn401AndReplaysBody()
    {
        var bodies = new List<string>();
        var inner = new StubHttpHandler(async (req, attempt) =>
        {
            var body = req.Content is not null ? await req.Content.ReadAsStringAsync() : "";
            bodies.Add(body);
            if (attempt == 1)
            {
                var unauth = new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StringContent("Invalid IAP credentials"),
                };
                unauth.Headers.TryAddWithoutValidation(IapClassifier.GeneratedResponseHeader, "true");
                return unauth;
            }
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var stub = new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1))));
        var cached = new CachedTokenSource(stub, TimeSpan.FromMinutes(5));

        using var client = new HttpClient(new IapAuthHandler(cached, "aud", innerHandler: inner));
        using var resp = await client.PostAsync("https://example.invalid/mcp", new StringContent("""{"id":1}""", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(2, inner.Attempts);
        Assert.Equal(2, stub.Calls);
        Assert.Equal(["""{"id":1}""", """{"id":1}"""], bodies);
    }

    [Fact]
    public async Task GivesUpAfterSecond401()
    {
        var inner = new StubHttpHandler((_, _) =>
        {
            var unauth = new HttpResponseMessage(HttpStatusCode.Unauthorized)
            {
                Content = new StringContent("Invalid IAP credentials: audience mismatch"),
            };
            unauth.Headers.TryAddWithoutValidation(IapClassifier.GeneratedResponseHeader, "true");
            return Task.FromResult(unauth);
        });

        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1)))),
            TimeSpan.FromMinutes(5));

        using var client = new HttpClient(new IapAuthHandler(cached, "https://x.a.run.app", innerHandler: inner));
        using var resp = await client.PostAsync("https://example.invalid/mcp", new StringContent("{}"));

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        Assert.Equal(2, inner.Attempts);
    }

    [Fact]
    public async Task Treats302ToGoogleSignInAsAuthFailureAndRetriesOnce()
    {
        var inner = new StubHttpHandler((_, attempt) =>
        {
            if (attempt == 1)
            {
                var redir = new HttpResponseMessage(HttpStatusCode.Found);
                redir.Headers.Location = new Uri("https://accounts.google.com/o/oauth2/v2/auth?x=y");
                return Task.FromResult(redir);
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1)))),
            TimeSpan.FromMinutes(5));

        using var client = new HttpClient(new IapAuthHandler(cached, "aud", innerHandler: inner));
        using var resp = await client.PostAsync("https://example.invalid/mcp", new StringContent("{}"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(2, inner.Attempts);
    }

    [Fact]
    public async Task PropagatesTokenMintFailure()
    {
        var inner = new StubHttpHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromException<string>(new TimeoutException("mint timed out"))),
            TimeSpan.FromMinutes(1));

        using var client = new HttpClient(new IapAuthHandler(cached, "aud", innerHandler: inner));
        var ex = await Assert.ThrowsAsync<AuthException>(() => client.GetAsync("https://example.invalid/mcp"));
        Assert.Contains("Obtaining IAP token failed", ex.Message);
    }

    [Fact]
    public async Task AttachesExtraHeadersAndReplaysThemOn401Retry()
    {
        var seenTenants = new List<string?>();
        var seenApiKeys = new List<string?>();
        var seenAuths = new List<string?>();
        var seenProxies = new List<string?>();

        var inner = new StubHttpHandler((req, attempt) =>
        {
            seenTenants.Add(req.Headers.TryGetValues("X-Tenant-Id", out var t) ? string.Join(",", t) : null);
            seenApiKeys.Add(req.Headers.TryGetValues("X-Api-Key", out var k) ? string.Join(",", k) : null);
            seenAuths.Add(req.Headers.TryGetValues("Authorization", out var a) ? string.Join(",", a) : null);
            seenProxies.Add(req.Headers.ProxyAuthorization?.ToString());

            if (attempt == 1)
            {
                var unauth = new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StringContent("Invalid IAP credentials"),
                };
                unauth.Headers.TryAddWithoutValidation(IapClassifier.GeneratedResponseHeader, "true");
                return Task.FromResult(unauth);
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1)))),
            TimeSpan.FromMinutes(5));

        var extraHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Tenant-Id"] = "team-a",
            ["X-Api-Key"] = "secret-key",
            ["Proxy-Authorization"] = "Bearer should-be-ignored",
        };

        using var client = new HttpClient(new IapAuthHandler(
            cached,
            "aud",
            downstreamAuth: "Bearer downstream-token",
            innerHandler: inner,
            extraHeaders: extraHeaders));

        using var resp = await client.PostAsync(
            "https://example.invalid/mcp",
            new StringContent("""{"id":1}""", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal(2, inner.Attempts);
        Assert.Equal(["team-a", "team-a"], seenTenants);
        Assert.Equal(["secret-key", "secret-key"], seenApiKeys);
        Assert.Equal(["Bearer downstream-token", "Bearer downstream-token"], seenAuths);
        Assert.All(seenProxies, p =>
        {
            Assert.NotNull(p);
            Assert.StartsWith("Bearer ey", p);
            Assert.DoesNotContain("should-be-ignored", p);
        });
    }

    [Fact]
    public async Task ExtraHeadersReplaceExistingRequestHeadersAndSupportAuthorization()
    {
        string[]? gotCustomValues = null;
        string? gotAuth = null;
        string? gotContentLanguage = null;

        var inner = new StubHttpHandler((req, _) =>
        {
            gotCustomValues = req.Headers.TryGetValues("X-Custom", out var vals) ? vals.ToArray() : null;
            gotAuth = req.Headers.TryGetValues("Authorization", out var a) ? a.SingleOrDefault() : null;
            gotContentLanguage = req.Content?.Headers.TryGetValues("Content-Language", out var cl) == true
                ? cl.SingleOrDefault()
                : null;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        var cached = new CachedTokenSource(
            new StubTokenSource(_ => ValueTask.FromResult(CachedTokenSourceTests.MakeJwt(DateTimeOffset.UtcNow.AddHours(1)))),
            TimeSpan.FromMinutes(5));

        var extraHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Custom"] = "override-value",
            ["Authorization"] = "Bearer from-extra-header",
            ["Content-Language"] = "ja",
        };

        using var client = new HttpClient(new IapAuthHandler(cached, "aud", innerHandler: inner, extraHeaders: extraHeaders));
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://example.invalid/mcp")
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json"),
        };
        req.Headers.TryAddWithoutValidation("X-Custom", "original-value");
        req.Content.Headers.TryAddWithoutValidation("Content-Language", "en");

        using var resp = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.NotNull(gotCustomValues);
        Assert.Equal(["override-value"], gotCustomValues);
        Assert.Equal("Bearer from-extra-header", gotAuth);
        Assert.Equal("ja", gotContentLanguage);
    }
}
