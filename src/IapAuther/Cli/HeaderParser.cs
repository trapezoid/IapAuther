using System.CommandLine;

namespace IapAuther.Cli;

internal static class HeaderParser
{
    public static Option<string[]> CreateOption() => new("--header", "-H")
    {
        Description = "Additional HTTP header in 'Name: Value' format (repeatable; value supports env:VAR_NAME indirection).",
    };

    public static bool TryParse(
        IEnumerable<string>? rawHeaders,
        out Dictionary<string, string> headers,
        out string? error)
    {
        headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        error = null;

        if (rawHeaders is null)
        {
            return true;
        }

        foreach (var raw in rawHeaders)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                error = "invalid --header value (expected 'Name: Value')";
                return false;
            }

            var colonIndex = raw.IndexOf(':');
            if (colonIndex <= 0)
            {
                error = $"invalid --header '{raw}' (expected 'Name: Value')";
                return false;
            }

            var name = raw[..colonIndex].Trim();
            if (!IsValidHeaderName(name))
            {
                error = $"invalid header name '{name}' in --header";
                return false;
            }

            if (string.Equals(name, "Proxy-Authorization", StringComparison.OrdinalIgnoreCase))
            {
                error = "cannot override 'Proxy-Authorization' via --header (it is generated from the IAP token)";
                return false;
            }

            var rawValue = raw[(colonIndex + 1)..].Trim();
            string resolvedValue;
            if (rawValue.StartsWith("env:", StringComparison.Ordinal))
            {
                var envName = rawValue[4..];
                if (string.IsNullOrWhiteSpace(envName))
                {
                    error = $"--header '{name}' uses empty 'env:' reference";
                    return false;
                }

                var envValue = Environment.GetEnvironmentVariable(envName);
                if (string.IsNullOrEmpty(envValue))
                {
                    error = $"--header '{name}' points at env:{envName} but {envName} is empty or unset";
                    return false;
                }

                resolvedValue = envValue;
            }
            else
            {
                resolvedValue = rawValue;
            }

            if (ContainsInvalidHeaderValueChars(resolvedValue))
            {
                error = $"invalid control characters in value for header '{name}'";
                return false;
            }

            // Replace any existing case-insensitive key so the latest casing and value win.
            headers.Remove(name);
            headers[name] = resolvedValue;
        }

        return true;
    }

    private static bool IsValidHeaderName(string name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        foreach (var ch in name)
        {
            if (ch <= ' ' || ch >= 0x7f || "()<>@,;:\\\"/[]?={}".Contains(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsInvalidHeaderValueChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch == '\r' || ch == '\n' || ch == '\0')
            {
                return true;
            }
        }

        return false;
    }
}
