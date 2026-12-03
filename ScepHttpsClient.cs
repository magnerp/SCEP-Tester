using System.Net.Http;

namespace ScepTester;

/// <summary>
/// Thrown when the SCEP server returns a non-success HTTP status (e.g. 500).
/// Carries the status code and whatever response body could be read, so the
/// caller can print a clear message instead of letting an unhandled
/// HttpRequestException/stack trace reach the console.
/// </summary>
public class ScepHttpException : Exception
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

public class ScepHttpClient
{
    private readonly HttpClient _http;

    public ScepHttpClient(bool insecure = false)
    {
        if (insecure)
        {
            // DIAGNOSTIC ONLY - disables TLS certificate chain/hostname validation.
            // Never use against production endpoints or leave this on by default.
            // This exists to distinguish "SSL handshake failing because of an
            // untrusted/internal CA" from any other connectivity problem.
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
            };

            _http = new HttpClient(handler);

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[!] WARNING: --insecure is set - TLS certificate validation is DISABLED.");
            Console.WriteLine("[!] Only use this for diagnosing connectivity, never for real enrollment.");
            Console.ResetColor();
        }
        else
        {
            _http = new HttpClient();
        }
    }

    /// <summary>
    /// Returns the response body if the request succeeded; otherwise reads
    /// whatever text the server sent back (often an HTML/plain-text error
    /// page rather than a PKIMessage, especially on a 500) and throws a
    /// ScepHttpException carrying the status code and that body, instead of
    /// letting HttpClient's own exception discard the diagnostic info.
    /// </summary>
    private static async Task<byte[]> ReadSuccessfulContentOrThrow(HttpResponseMessage resp, string operationName)
    {
        if (resp.IsSuccessStatusCode)
        {
            return await resp.Content.ReadAsByteArrayAsync();
        }

        string? body = null;
        try
        {
            body = await resp.Content.ReadAsStringAsync();
        }
        catch
        {
            // Body unreadable or not text - leave it null, the status code
            // alone is still useful to report.
        }

        throw new ScepHttpException(
            (int)resp.StatusCode,
            body,
            $"Server returned HTTP {(int)resp.StatusCode} {resp.ReasonPhrase} for {operationName}");
    }

    public async Task<string> GetCaps(string baseUrl)
    {
        var resp = await _http.GetAsync($"{baseUrl}?operation=GetCACaps");
        var bytes = await ReadSuccessfulContentOrThrow(resp, "GetCACaps");
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    public async Task<byte[]> GetCaCert(string baseUrl)
    {
        var resp = await _http.GetAsync($"{baseUrl}?operation=GetCACert");
        return await ReadSuccessfulContentOrThrow(resp, "GetCACert");
    }

    public async Task<byte[]> PostPkiOperation(string baseUrl, byte[] data)
    {
        var content = new ByteArrayContent(data);
        content.Headers.ContentType =
            new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-pki-message");

        var resp = await _http.PostAsync($"{baseUrl}?operation=PKIOperation", content);

        return await ReadSuccessfulContentOrThrow(resp, "PKIOperation");
    }
}