namespace ScepTester;

internal static class ConsoleOutput
{
    public static void Info(string message) => Console.WriteLine($"[*] {message}");

    public static void Detail(string message) => Console.WriteLine($"    {message}");

    public static void Success(string message) => WriteColored(ConsoleColor.Green, $"[+] {message}");

    public static void Warn(string message) => WriteColored(ConsoleColor.Yellow, $"[!] {message}");

    public static void Error(string message) => WriteColored(ConsoleColor.Red, $"[-] {message}");

    public static void Debug(bool verbose, string message)
    {
        if (verbose)
        {
            Console.WriteLine($"[debug] {message}");
        }
    }

    private static void WriteColored(ConsoleColor color, string message)
    {
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ResetColor();
    }

    /// <summary>Prints the RA/CA's reason for a FAILURE or PENDING response.</summary>
    public static void CertRepStatus(ScepResponseParser.Result result)
    {
        Error($"CA/RA returned {result.Status} (pkiStatus={result.PkiStatus})");

        if (!string.IsNullOrEmpty(result.FailInfo))
        {
            // RFC 8894 section 3.2.1.4.5 failInfo codes.
            var failInfoName = result.FailInfo switch
            {
                "0" => "badAlg (unrecognized/unsupported algorithm)",
                "1" => "badMessageCheck (integrity/signature check failed)",
                "2" => "badRequest (transaction not permitted or supported)",
                "3" => "badTime (message time not close enough to the CA's clock)",
                "4" => "badCertId (no matching certificate could be identified)",
                _ => $"unrecognized code ({result.FailInfo})"
            };
            Detail($"failInfo: {failInfoName}");
        }

        if (!string.IsNullOrEmpty(result.FailInfoText))
        {
            Detail($"Reason given by server: {result.FailInfoText}");
        }
    }

    /// <summary>
    /// Prints an HTTP-level failure (the server answered with a non-success
    /// status such as 500), including whatever body text it sent back.
    /// </summary>
    public static void HttpFailure(ScepHttpException ex)
    {
        Error($"HTTP request failed: {ex.Message}");

        if (string.IsNullOrWhiteSpace(ex.ResponseBody))
        {
            Detail("(server sent no readable response body)");
            return;
        }

        const int maxBodyChars = 2000;
        var body = ex.ResponseBody.Length > maxBodyChars
            ? ex.ResponseBody[..maxBodyChars] + "... (truncated)"
            : ex.ResponseBody;

        Detail("Server response body:");
        Console.WriteLine(body);
    }
}
