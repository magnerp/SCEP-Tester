namespace ScepTester;

/// <summary>
/// Console output. Progress goes to standard output; warnings, errors and the
/// details that belong to them go to standard error.
/// </summary>
internal static class ConsoleOutput
{
    public static void Info(string message) => Console.Out.WriteLine($"[*] {message}");

    public static void Detail(string message) => Console.Out.WriteLine($"    {message}");

    /// <summary>A detail line that belongs to a warning or error.</summary>
    public static void ErrorDetail(string message) => Console.Error.WriteLine($"    {message}");

    public static void Success(string message) => WriteColored(Console.Out, ConsoleColor.Green, $"[+] {message}");

    public static void Warn(string message) => WriteColored(Console.Error, ConsoleColor.Yellow, $"[!] {message}");

    public static void Error(string message) => WriteColored(Console.Error, ConsoleColor.Red, $"[-] {message}");

    public static void Debug(bool verbose, string message)
    {
        if (verbose)
        {
            Console.Out.WriteLine($"[debug] {message}");
        }
    }

    private static void WriteColored(TextWriter writer, ConsoleColor color, string message)
    {
        Console.ForegroundColor = color;
        writer.WriteLine(message);
        Console.ResetColor();
    }

    /// <summary>Prints the RA/CA's reason for a FAILURE or PENDING response.</summary>
    public static void CertRepStatus(ScepResponseParser.Result result)
    {
        Error($"CA/RA returned {result.Status.Label()} (pkiStatus={result.PkiStatus})");

        if (!string.IsNullOrEmpty(result.FailInfo))
        {
            ErrorDetail($"failInfo: {DescribeFailInfo(result.FailInfo)}");
        }

        if (!string.IsNullOrEmpty(result.FailInfoText))
        {
            ErrorDetail($"Reason given by server: {result.FailInfoText}");
        }
    }

    /// <summary>RFC 8894 section 3.2.1.4.5 failInfo codes.</summary>
    public static string DescribeFailInfo(string failInfo) => failInfo switch
    {
        "0" => "badAlg (unrecognized/unsupported algorithm)",
        "1" => "badMessageCheck (integrity/signature check failed)",
        "2" => "badRequest (transaction not permitted or supported)",
        "3" => "badTime (message time not close enough to the CA's clock)",
        "4" => "badCertId (no matching certificate could be identified)",
        _ => $"unrecognized code ({failInfo})"
    };

    /// <summary>
    /// Prints an HTTP-level failure (the server answered with a non-success
    /// status such as 500), including whatever body text it sent back.
    /// </summary>
    public static void HttpFailure(ScepHttpException ex)
    {
        Error($"HTTP request failed: {ex.Message}");

        if (string.IsNullOrWhiteSpace(ex.ResponseBody))
        {
            ErrorDetail("(server sent no readable response body)");
            return;
        }

        const int maxBodyChars = 2000;
        var body = ex.ResponseBody.Length > maxBodyChars
            ? ex.ResponseBody[..maxBodyChars] + "... (truncated)"
            : ex.ResponseBody;

        ErrorDetail("Server response body:");
        Console.Error.WriteLine(body);
    }
}
