namespace ScepTester;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        CliOptions options;
        try
        {
            options = CliOptions.Parse(args);
        }
        catch (CliException ex)
        {
            ConsoleOutput.Error(ex.Message);
            ConsoleOutput.ErrorDetail("Run with --help to see all options.");
            return ExitCodes.Error;
        }

        if (options.ShowHelp)
        {
            CliOptions.PrintHelp();
            return ExitCodes.Success;
        }

        if (options.ShowVersion)
        {
            Console.WriteLine($"SCEP Tester {CliOptions.Version}");
            return ExitCodes.Success;
        }

        var client = new ScepHttpClient(options.Insecure, TimeSpan.FromSeconds(options.HttpTimeoutSeconds));

        try
        {
            if (!options.Enroll)
            {
                Console.WriteLine(await client.GetCaps(options.Url!));
                return ExitCodes.Success;
            }

            return await new ScepEnrollment(options, client).RunAsync();
        }
        catch (ScepHttpException ex)
        {
            ConsoleOutput.HttpFailure(ex);
            return ExitCodes.Error;
        }
        catch (HttpRequestException ex)
        {
            // Connection-level failure: DNS, refused connection, TLS handshake...
            ConsoleOutput.Error($"Couldn't reach the server: {ex.Message}");
            if (ex.InnerException != null)
            {
                ConsoleOutput.ErrorDetail(ex.InnerException.Message);
            }

            if (!options.Insecure && ex.InnerException is System.Security.Authentication.AuthenticationException)
            {
                ConsoleOutput.ErrorDetail("The server's TLS certificate isn't trusted. Import its root CA, or use --insecure to confirm.");
            }

            return ExitCodes.Error;
        }
        catch (TaskCanceledException) when (!options.Verbose)
        {
            ConsoleOutput.Error($"The server didn't answer within {options.HttpTimeoutSeconds} seconds.");
            ConsoleOutput.ErrorDetail("Use --http-timeout to wait longer.");
            return ExitCodes.Error;
        }
        catch (Exception ex)
        {
            ConsoleOutput.Error(ex.Message);
            if (options.Verbose)
            {
                Console.Error.WriteLine(ex);
            }
            else
            {
                ConsoleOutput.ErrorDetail("Run with --verbose for the full error.");
            }

            return ExitCodes.Error;
        }
    }
}
