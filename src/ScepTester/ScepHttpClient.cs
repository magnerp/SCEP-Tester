namespace ScepTester;

/// <summary>
/// Thrown when the SCEP server returns a non-success HTTP status (e.g. 500).
/// Carries the status code and whatever response body could be read, so the
/// caller can print a clear message instead of a stack trace.
/// </summary>
public sealed class ScepHttpException : Exception
{
    public int StatusCode { get; }
    public string? ResponseBody { get; }

    public ScepHttpException(int statusCode, string? responseBody, string message)
        : base(message)
    {
        StatusCode = statusCode;
        ResponseBody = responseBody;
    }
}

/// <summary>The three SCEP HTTP operations this tool uses.</summary>
public sealed class ScepHttpClient
{
    private readonly HttpClient _http;

    /// <param name="insecure">Skip TLS certificate validation (diagnostics only).</param>
    /// <param name="timeout">How long to wait for each response.</param>
    public ScepHttpClient(bool insecure, TimeSpan timeout)
    {
        if (insecure)
        {
            // DIAGNOSTIC ONLY - disables TLS certificate chain/hostname validation.
            // Exists to tell "TLS fails because of an untrusted internal CA"
            // apart from other connectivity problems.
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };

            _http = new HttpClient(handler);

            ConsoleOutput.Warn("--insecure is set: TLS certificate validation is DISABLED.");
            ConsoleOutput.ErrorDetail("Only use this for diagnosing connectivity, never for real enrollment.");
        }
        else
        {
            _http = new HttpClient();
        }

        _http.Timeout = timeout;
    }

    /// <summary>
    /// Returns the response body if the request succeeded; otherwise reads
    /// whatever text the server sent back (often an HTML/plain-text error
    /// page rather than a PKIMessage, especially on a 500) and throws a
    /// ScepHttpException carrying the status code and that body.
    /// </summary>
    private static async Task<byte[]> ReadSuccessfulContentOrThrow(HttpResponseMessage response, string operationName)
    {
        if (response.IsSuccessStatusCode)
        {
            return await response.Content.ReadAsByteArrayAsync();
        }

        string? body = null;
        try
        {
            body = await response.Content.ReadAsStringAsync();
        }
        catch (Exception)
        {
            // Body unreadable or not text - the status code alone is still useful.
        }

        throw new ScepHttpException(
            (int)response.StatusCode,
            body,
            $"Server returned HTTP {(int)response.StatusCode} {response.ReasonPhrase} for {operationName}");
    }

    public async Task<string> GetCaps(string baseUrl)
    {
        using var response = await _http.GetAsync(OperationUrl(baseUrl, "GetCACaps"));
        var bytes = await ReadSuccessfulContentOrThrow(response, "GetCACaps");
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    public async Task<byte[]> GetCaCert(string baseUrl)
    {
        using var response = await _http.GetAsync(OperationUrl(baseUrl, "GetCACert"));
        return await ReadSuccessfulContentOrThrow(response, "GetCACert");
    }

    public async Task<byte[]> PostPkiOperation(string baseUrl, byte[] data)
    {
        using var content = new ByteArrayContent(data);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-pki-message");

        using var response = await _http.PostAsync(OperationUrl(baseUrl, "PKIOperation"), content);
        return await ReadSuccessfulContentOrThrow(response, "PKIOperation");
    }

    /// <summary>Adds the operation parameter, keeping any query string the URL already has.</summary>
    public static string OperationUrl(string baseUrl, string operation) =>
        $"{baseUrl}{(baseUrl.Contains('?') ? '&' : '?')}operation={operation}";
}
