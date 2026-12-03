namespace ScepTester;

public enum KeyType
{
    Rsa,
    Ec,
    MlDsa
}

public enum PollMethod
{
    /// <summary>RFC 8894 CertPoll (messageType 20).</summary>
    CertPoll,

    /// <summary>Re-send the original PKCSReq/RenewalReq with the same transaction ID.</summary>
    Resend
}

public sealed class CliException : Exception
{
    public CliException(string message) : base(message)
    {
    }
}

/// <summary>Command-line options, parsed and validated.</summary>
public sealed class CliOptions
{
    public string? Url { get; private set; }
    public bool Enroll { get; private set; }
    public string? Subject { get; private set; }
    public List<string> DnsNames { get; } = new();
    public string? Challenge { get; private set; }

    /// <summary>Also send the challenge password as an unencrypted signed attribute.</summary>
    public bool OuterChallenge { get; private set; }

    public bool Insecure { get; private set; }
    public string? PfxPassword { get; private set; }
    public int HttpTimeoutSeconds { get; private set; } = 100;
    public bool Verbose { get; private set; }
    public bool ShowHelp { get; private set; }
    public bool ShowVersion { get; private set; }

    /// <summary>
    /// The tool's version: set from the release tag when CI builds a release,
    /// "0.0.0-dev" for local builds.
    /// </summary>
    public static string Version { get; } =
        typeof(CliOptions).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion ?? "unknown";

    /// <summary>Parent folder for the per-request output folders.</summary>
    public string OutputParent { get; private set; } = ".";

    // Key options
    public KeyType KeyType { get; private set; } = KeyType.Rsa;
    public int RsaKeySize { get; private set; } = 2048;
    public string Curve { get; private set; } = "P-256";
    public int MlDsaLevel { get; private set; } = 65;
    public bool RsaTransport { get; private set; }

    // Renewal options
    public string? RenewCertPath { get; private set; }
    public string? RenewKeyPath { get; private set; }
    public string RenewPassword { get; private set; } = "";
    public bool ReuseKey { get; private set; }
    public bool IsRenewal => RenewCertPath != null;
    public bool RenewFromPfx =>
        RenewCertPath != null &&
        (RenewCertPath.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) ||
         RenewCertPath.EndsWith(".p12", StringComparison.OrdinalIgnoreCase));

    // Polling options
    public bool Poll { get; private set; } = true;
    public int PollIntervalSeconds { get; private set; } = 30;
    public int PollTimeoutSeconds { get; private set; } = 600;
    public PollMethod PollMethod { get; private set; } = PollMethod.CertPoll;

    /// <summary>Notes about choices made on the user's behalf, printed before the run.</summary>
    public List<string> Notices { get; } = new();

    public static CliOptions Parse(string[] args) =>
        Parse(args, Environment.GetEnvironmentVariable, SecretPrompt.Read);

    /// <param name="getEnvironmentVariable">Looks up env:NAME secret values.</param>
    /// <param name="promptForSecret">Asks for "prompt" secret values; gets the prompt label.</param>
    internal static CliOptions Parse(
        string[] args,
        Func<string, string?> getEnvironmentVariable,
        Func<string, string> promptForSecret)
    {
        var options = new CliOptions();

        // Secret values are kept as given (a literal, env:NAME or prompt) and
        // only resolved once every other option is valid, so a typo elsewhere
        // doesn't leave someone typing a password first.
        string? rawChallenge = null, rawPfxPassword = null, rawRenewPassword = null;
        bool keySizeGiven = false, curveGiven = false, mlDsaLevelGiven = false, keyTypeGiven = false;
        bool renewKeyGiven = false, renewPasswordGiven = false, rsaTransportGiven = false;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];

            string Value()
            {
                if (i + 1 >= args.Length)
                {
                    throw new CliException($"{arg} needs a value.");
                }

                return args[++i];
            }

            int IntValue()
            {
                var raw = Value();
                if (!int.TryParse(raw, out var number))
                {
                    throw new CliException($"{arg} expects a number, got '{raw}'.");
                }

                return number;
            }

            switch (arg.ToLowerInvariant())
            {
                case "--url": options.Url = Value(); break;
                case "--enroll": options.Enroll = true; break;
                case "--subject": options.Subject = Value(); break;
                case "--dns": options.DnsNames.Add(Value()); break;
                case "--challenge": rawChallenge = Value(); break;
                case "--outer-challenge": options.OuterChallenge = true; break;
                case "--insecure": options.Insecure = true; break;
                case "--pfx": rawPfxPassword = Value(); break;
                case "--http-timeout": options.HttpTimeoutSeconds = IntValue(); break;
                case "--verbose": options.Verbose = true; break;
                case "--out": options.OutputParent = Value(); break;

                case "--key-type":
                    options.KeyType = ParseKeyType(Value());
                    keyTypeGiven = true;
                    break;
                case "--key-size":
                    options.RsaKeySize = IntValue();
                    keySizeGiven = true;
                    break;
                case "--curve":
                    options.Curve = ParseCurve(Value());
                    curveGiven = true;
                    break;
                case "--ml-dsa-level":
                    options.MlDsaLevel = IntValue();
                    mlDsaLevelGiven = true;
                    break;
                case "--rsa-transport":
                    options.RsaTransport = true;
                    rsaTransportGiven = true;
                    break;

                case "--renew": options.RenewCertPath = Value(); break;
                case "--renew-key":
                    options.RenewKeyPath = Value();
                    renewKeyGiven = true;
                    break;
                case "--renew-password":
                    rawRenewPassword = Value();
                    renewPasswordGiven = true;
                    break;
                case "--reuse-key": options.ReuseKey = true; break;

                case "--no-poll": options.Poll = false; break;
                case "--poll-interval": options.PollIntervalSeconds = IntValue(); break;
                case "--poll-timeout": options.PollTimeoutSeconds = IntValue(); break;
                case "--poll-method": options.PollMethod = ParsePollMethod(Value()); break;

                case "--help":
                case "-h":
                case "-?":
                case "/?":
                    options.ShowHelp = true;
                    break;

                case "--version":
                    options.ShowVersion = true;
                    break;

                default:
                    throw new CliException($"Unknown option '{arg}'.");
            }
        }

        if (options.ShowHelp || options.ShowVersion)
        {
            return options;
        }

        if (string.IsNullOrWhiteSpace(options.Url))
        {
            throw new CliException("Missing --url.");
        }

        // Key options must match the key type.
        if (keySizeGiven && options.KeyType != KeyType.Rsa)
            throw new CliException("--key-size only applies to RSA keys (--key-type rsa).");
        if (curveGiven && options.KeyType != KeyType.Ec)
            throw new CliException("--curve only applies to EC keys (--key-type ec).");
        if (mlDsaLevelGiven && options.KeyType != KeyType.MlDsa)
            throw new CliException("--ml-dsa-level only applies to ML-DSA keys (--key-type ml-dsa).");

        if (options.KeyType == KeyType.Rsa)
        {
            if (options.RsaKeySize < 1024 || options.RsaKeySize > 16384 || options.RsaKeySize % 8 != 0)
                throw new CliException("--key-size must be a multiple of 8 between 1024 and 16384 (e.g. 2048, 3072, 4096).");
            if (options.RsaKeySize < 2048)
                options.Notices.Add($"RSA {options.RsaKeySize} is below the 2048-bit minimum most CAs enforce; expect it to be rejected.");
            if (options.RsaKeySize > 4096)
                options.Notices.Add($"Generating an RSA {options.RsaKeySize} key can take a while.");
        }

        if (options.KeyType == KeyType.MlDsa)
        {
            if (options.MlDsaLevel is not (44 or 65 or 87))
                throw new CliException("--ml-dsa-level must be 44, 65 or 87.");

            // ML-DSA keys can only sign, so they can't decrypt the CA's response.
            // (Renewal is different: the existing certificate signs and decrypts.)
            if (!options.RsaTransport && !options.IsRenewal)
            {
                options.RsaTransport = true;
                options.Notices.Add("ML-DSA keys can't decrypt the CA's response, so a separate RSA key will sign the request (--rsa-transport).");
            }
        }

        // Renewal options.
        if (options.IsRenewal)
        {
            options.Enroll = true;

            if (options.RenewFromPfx)
            {
                if (renewKeyGiven)
                    throw new CliException("--renew-key isn't needed when --renew points at a PFX; the key comes from the PFX.");
            }
            else
            {
                if (!renewKeyGiven)
                    throw new CliException("--renew needs --renew-key with the certificate's private key (or point --renew at a .pfx).");
                if (renewPasswordGiven)
                    throw new CliException("--renew-password is only used with a PFX; PEM keys must be unencrypted.");
            }

            if (rsaTransportGiven)
                throw new CliException("--rsa-transport can't be used with --renew: renewal requests are signed by the certificate being renewed.");

            if (options.ReuseKey && (keyTypeGiven || keySizeGiven || curveGiven || mlDsaLevelGiven))
                throw new CliException("--reuse-key keeps the existing key, so it can't be combined with --key-type, --key-size, --curve or --ml-dsa-level.");
        }
        else
        {
            if (renewKeyGiven || renewPasswordGiven || options.ReuseKey)
                throw new CliException("--renew-key, --renew-password and --reuse-key need --renew.");
        }

        if (options.Enroll && !options.IsRenewal && string.IsNullOrWhiteSpace(options.Subject))
        {
            throw new CliException("Missing --subject (e.g. --subject \"CN=myhost.example.com\").");
        }

        if (options.OuterChallenge && rawChallenge == null)
            throw new CliException("--outer-challenge needs --challenge.");
        if (options.HttpTimeoutSeconds < 1)
            throw new CliException("--http-timeout must be at least 1 second.");

        if (options.PollIntervalSeconds < 1)
            throw new CliException("--poll-interval must be at least 1 second.");
        if (options.PollTimeoutSeconds < 0)
            throw new CliException("--poll-timeout can't be negative.");

        if (options.KeyType == KeyType.Ec && !options.RsaTransport && !options.IsRenewal)
        {
            options.Notices.Add("With an EC key the request is signed with ECDSA, and the CA must encrypt its response with ECDH. " +
                                "If the server can't do that, retry with --rsa-transport.");
        }

        // Everything else is valid: now read the secrets.
        if (rawChallenge != null)
        {
            options.Challenge = ResolveSecret("--challenge", "Challenge password", rawChallenge, getEnvironmentVariable, promptForSecret);
            if (options.Challenge.Length == 0)
                throw new CliException("--challenge is empty.");
        }

        if (rawPfxPassword != null)
        {
            options.PfxPassword = ResolveSecret("--pfx", "Password for the new PFX", rawPfxPassword, getEnvironmentVariable, promptForSecret);
            if (options.PfxPassword.Length == 0)
                throw new CliException("--pfx needs a non-empty password.");
        }

        if (rawRenewPassword != null)
        {
            options.RenewPassword = ResolveSecret("--renew-password", "Password of the PFX to renew", rawRenewPassword, getEnvironmentVariable, promptForSecret);
        }

        return options;
    }

    /// <summary>
    /// Turns a secret option's value into the secret:
    ///   env:NAME       the value of environment variable NAME
    ///   prompt         asks for it (hidden input)
    ///   literal:TEXT   TEXT as given (for a value that starts with "env:" or is "prompt")
    ///   anything else  the value as given
    /// </summary>
    internal static string ResolveSecret(
        string option,
        string label,
        string raw,
        Func<string, string?> getEnvironmentVariable,
        Func<string, string> promptForSecret)
    {
        if (raw.StartsWith("env:", StringComparison.Ordinal))
        {
            var name = raw["env:".Length..];
            if (name.Length == 0)
                throw new CliException($"{option} env: needs a variable name, e.g. {option} env:SCEP_SECRET.");

            return getEnvironmentVariable(name)
                ?? throw new CliException($"{option}: environment variable {name} isn't set.");
        }

        if (raw == "prompt")
        {
            return promptForSecret(label);
        }

        if (raw.StartsWith("literal:", StringComparison.Ordinal))
        {
            return raw["literal:".Length..];
        }

        return raw;
    }

    private static KeyType ParseKeyType(string value) => value.ToLowerInvariant() switch
    {
        "rsa" => KeyType.Rsa,
        "ec" or "ecc" or "ecdsa" => KeyType.Ec,
        "ml-dsa" or "mldsa" => KeyType.MlDsa,
        _ => throw new CliException($"Unknown key type '{value}'. Use rsa, ec or ml-dsa.")
    };

    private static PollMethod ParsePollMethod(string value) => value.ToLowerInvariant() switch
    {
        "certpoll" => PollMethod.CertPoll,
        "resend" => PollMethod.Resend,
        _ => throw new CliException($"Unknown poll method '{value}'. Use certpoll or resend.")
    };

    private static string ParseCurve(string value) => value.ToLowerInvariant().Replace("-", "") switch
    {
        "p256" or "secp256r1" or "prime256v1" => "P-256",
        "p384" or "secp384r1" => "P-384",
        "p521" or "secp521r1" => "P-521",
        _ => throw new CliException($"Unknown curve '{value}'. Use P-256, P-384 or P-521.")
    };

    public static void PrintHelp()
    {
        Console.WriteLine($"SCEP Tester {Version}");
        Console.WriteLine("""
            SCEP enrollment tester (RFC 8894)

            Usage:
              ScepTester --url <url>                                Show the server's GetCACaps
              ScepTester --url <url> --enroll --subject <dn> [...]  Enroll for a new certificate
              ScepTester --url <url> --renew <cert> [...]           Renew an existing certificate

            General:
              --url <url>              SCEP endpoint (required)
              --enroll                 Request a new certificate
              --subject <dn>           Subject, e.g. "CN=host.example.com,O=Example,C=US"
              --dns <name>             DNS subject alternative name (repeatable)
              --challenge <secret>     Challenge password
              --outer-challenge        Also send the challenge password unencrypted in the
                                       request's signed attributes (some servers need it;
                                       anyone who can see the request can read it)
              --pfx <secret>           Save the result as a password-protected issued.pfx
                                       instead of issued.cer + an unencrypted issued.key
              --insecure               Skip TLS certificate validation (diagnostics only)
              --http-timeout <secs>    How long to wait for each server response (default 100)
              --out <folder>           Where to create the per-request output folder
                                       (default: current folder)
              --verbose                Extra debug output, including the challenge bytes
              --help                   Show this help
              --version                Show the version

            Keys (default: RSA 2048):
              --key-type <type>        rsa, ec or ml-dsa
              --key-size <bits>        RSA key size, e.g. 2048, 3072, 4096
              --curve <curve>          EC curve: P-256 (default), P-384 or P-521
              --ml-dsa-level <n>       ML-DSA parameter set: 44, 65 (default) or 87
              --rsa-transport          Sign the request with a separate throwaway RSA key,
                                       for servers that can't handle EC/ML-DSA signers
                                       (always on for new ML-DSA enrollments)

            Renewal (sends a RenewalReq signed by the existing certificate):
              --renew <file>           Certificate to renew: PEM/DER, or a .pfx/.p12
              --renew-key <file>       Its unencrypted PEM private key (not needed for a PFX)
              --renew-password <pw>    PFX password (a secret, see below)
              --reuse-key              Keep the existing key instead of generating a new one
              Subject and DNS names default to the existing certificate's.

            Polling (when the CA answers PENDING):
              --poll-interval <secs>   Time between CertPoll requests (default 30)
              --poll-timeout <secs>    Give up after this long (default 600)
              --poll-method <method>   certpoll (default): send RFC 8894 CertPoll messages
                                       resend: re-send the original request with the same
                                       transaction ID (for servers whose CertPoll is broken)
              --no-poll                Don't poll; report PENDING and exit

            Secrets (--challenge, --pfx, --renew-password) can be given as:
              env:NAME                 read from environment variable NAME (recommended)
              prompt                   ask for it, without echoing it
              <value>                  as given (visible in shell history and process lists)

            Output: each run creates a scep-<date>-<time>-<CN> folder holding issued.cer and
            issued.key (or issued.pfx), with every request, response and the CSR in its
            messages subfolder.

            Exit codes: 0 issued, 1 error, 2 rejected by the CA, 3 still pending.
            """);
    }
}
