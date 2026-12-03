using System.Text;

namespace ScepTester;

/// <summary>Asks for a secret on the console without echoing it.</summary>
internal static class SecretPrompt
{
    public static string Read(string label)
    {
        // The prompt goes to standard error so standard output stays clean.
        Console.Error.Write($"{label}: ");

        if (Console.IsInputRedirected)
        {
            // Piped input (e.g. from a secrets manager): read one line.
            return Console.In.ReadLine()
                ?? throw new CliException($"No input was available for \"{label}\".");
        }

        var secret = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                return secret.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (secret.Length > 0)
                {
                    secret.Length--;
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                secret.Append(key.KeyChar);
            }
        }
    }
}
