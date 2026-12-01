using System.CommandLine;
using System.Text.Encodings.Web;
using System.Text.Json;
using IapAuther.Auth;

namespace IapAuther.Cli;

internal static class HeadersCommand
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static Command Create(TextWriter? output = null, TextWriter? error = null)
    {
        var command = new Command(
            "headers",
            "Mint an IAP authentication token and print a headersHelper-compatible JSON object to stdout.");

        var authOptions = new SharedAuthOptions();
        authOptions.AddTo(command);

        var headerOption = HeaderParser.CreateOption();
        command.Add(headerOption);

        var upstreamArg = new Argument<string?>("upstream-url")
        {
            Description = "Optional upstream URL used to derive --audience when --audience is omitted.",
            Arity = ArgumentArity.ZeroOrOne,
        };
        command.Add(upstreamArg);

        command.SetAction(async (parseResult, cancellationToken) =>
        {
            var stdout = output ?? Console.Out;
            var stderr = error ?? Console.Error;

            if (!authOptions.TryCreateLogger(parseResult, error, output, out var logger, out var logError))
            {
                stderr.WriteLine($"iap-auther: {logError}");
                return ExitCodes.ConfigOrFatalError;
            }

            if (!HeaderParser.TryParse(parseResult.GetValue(headerOption), out var extraHeaders, out var headerError))
            {
                logger!.WriteLine($"iap-auther: {headerError}");
                return ExitCodes.ConfigOrFatalError;
            }

            var upstreamRaw = parseResult.GetValue(upstreamArg);
            Uri? upstreamUri = null;
            if (!string.IsNullOrWhiteSpace(upstreamRaw) &&
                !SharedAuthOptions.TryParseHttpUrl(upstreamRaw, out upstreamUri))
            {
                logger!.WriteLine($"iap-auther: invalid upstream URL '{upstreamRaw}' (want e.g. https://my-svc-xxxx.a.run.app/mcp)");
                return ExitCodes.ConfigOrFatalError;
            }

            if (!authOptions.TryBuildConfig(
                    parseResult,
                    upstreamUri,
                    TimeSpan.FromMinutes(5),
                    out var config,
                    out _,
                    out var errorMessage,
                    existingLogger: logger,
                    errorWriter: error,
                    outWriter: output))
            {
                logger!.WriteLine($"iap-auther: {errorMessage}");
                return ExitCodes.ConfigOrFatalError;
            }

            string token;
            try
            {
                var source = await TokenSourceFactory.CreateAsync(config!, cancellationToken).ConfigureAwait(false);
                token = await source.GetTokenAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return ExitCodes.ConfigOrFatalError;
            }
            catch (Exception ex)
            {
                logger!.WriteLine($"iap-auther: auth failed: {ex.Message}");
                return ExitCodes.AuthError;
            }

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Proxy-Authorization"] = $"Bearer {token}",
            };
            foreach (var (name, value) in extraHeaders)
            {
                headers[name] = value;
            }

            stdout.WriteLine(JsonSerializer.Serialize(headers, JsonOptions));
            return ExitCodes.Ok;
        });

        return command;
    }
}
