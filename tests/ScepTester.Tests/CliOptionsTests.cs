namespace ScepTester.Tests;

public class CliOptionsTests
{
    private static readonly Dictionary<string, string> Env = new()
    {
        ["SCEP_CHALLENGE"] = "from-env",
        ["SCEP_PFX"] = "pfx-from-env"
    };

    private static CliOptions Parse(params string[] args) =>
        CliOptions.Parse(args, name => Env.GetValueOrDefault(name), label => $"typed:{label}");

    private static CliException ParseFails(params string[] args) =>
        Assert.Throws<CliException>(() => Parse(args));

    [Fact]
    public void Defaults()
    {
        var options = Parse("--url", "https://scep.test/scep", "--enroll", "--subject", "CN=a");

        Assert.Equal(KeyType.Rsa, options.KeyType);
        Assert.Equal(2048, options.RsaKeySize);
        Assert.Equal(PollMethod.CertPoll, options.PollMethod);
        Assert.Equal(100, options.HttpTimeoutSeconds);
        Assert.False(options.OuterChallenge);
        Assert.False(options.RsaTransport);
        Assert.Empty(options.Notices);
    }

    [Fact]
    public void HelpNeedsNoOtherOptions()
    {
        Assert.True(Parse("--help").ShowHelp);
    }

    [Fact]
    public void VersionNeedsNoOtherOptions()
    {
        Assert.True(Parse("--version").ShowVersion);
        Assert.False(string.IsNullOrEmpty(CliOptions.Version));
    }

    [Fact]
    public void CapsOnlyNeedsJustTheUrl()
    {
        Assert.False(Parse("--url", "https://scep.test/scep").Enroll);
    }

    [Theory]
    [InlineData("rsa", KeyType.Rsa)]
    [InlineData("ec", KeyType.Ec)]
    [InlineData("ECC", KeyType.Ec)]
    [InlineData("ml-dsa", KeyType.MlDsa)]
    [InlineData("mldsa", KeyType.MlDsa)]
    public void KeyTypes(string value, KeyType expected)
    {
        Assert.Equal(expected, Parse("--url", "u", "--enroll", "--subject", "CN=a", "--key-type", value).KeyType);
    }

    [Theory]
    [InlineData("P-256", "P-256")]
    [InlineData("p384", "P-384")]
    [InlineData("secp521r1", "P-521")]
    [InlineData("prime256v1", "P-256")]
    public void Curves(string value, string expected)
    {
        Assert.Equal(expected, Parse("--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ec", "--curve", value).Curve);
    }

    [Fact]
    public void MlDsaTurnsOnRsaTransportForNewEnrollments()
    {
        var options = Parse("--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ml-dsa", "--ml-dsa-level", "87");

        Assert.Equal(87, options.MlDsaLevel);
        Assert.True(options.RsaTransport);
        Assert.Contains(options.Notices, n => n.Contains("--rsa-transport"));
    }

    [Fact]
    public void MlDsaRenewalUsesTheExistingCertificateInstead()
    {
        var options = Parse("--url", "u", "--renew", "old.pfx", "--key-type", "ml-dsa");

        Assert.True(options.IsRenewal);
        Assert.True(options.Enroll);
        Assert.False(options.RsaTransport);
    }

    [Fact]
    public void EcWarnsAboutEcdhResponses()
    {
        var options = Parse("--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ec");
        Assert.Contains(options.Notices, n => n.Contains("ECDH"));
    }

    [Fact]
    public void RenewalFromPemNeedsTheKey()
    {
        var options = Parse("--url", "u", "--renew", "old.cer", "--renew-key", "old.key");

        Assert.False(options.RenewFromPfx);
        Assert.Equal("old.key", options.RenewKeyPath);
    }

    [Theory]
    [InlineData("missing --url", "Missing --url", "--enroll", "--subject", "CN=a")]
    [InlineData("missing subject", "Missing --subject", "--url", "u", "--enroll")]
    [InlineData("unknown option", "Unknown option", "--url", "u", "--bogus")]
    [InlineData("missing value", "needs a value", "--url", "u", "--enroll", "--subject", "CN=a", "--challenge")]
    [InlineData("not a number", "expects a number", "--url", "u", "--enroll", "--subject", "CN=a", "--key-size", "big")]
    [InlineData("RSA size on EC", "--key-size only applies", "--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ec", "--key-size", "4096")]
    [InlineData("curve on RSA", "--curve only applies", "--url", "u", "--enroll", "--subject", "CN=a", "--curve", "P-384")]
    [InlineData("bad RSA size", "multiple of 8", "--url", "u", "--enroll", "--subject", "CN=a", "--key-size", "1000")]
    [InlineData("bad ML-DSA level", "must be 44, 65 or 87", "--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ml-dsa", "--ml-dsa-level", "50")]
    [InlineData("unknown curve", "Unknown curve", "--url", "u", "--enroll", "--subject", "CN=a", "--key-type", "ec", "--curve", "P-999")]
    [InlineData("renew without key", "--renew needs --renew-key", "--url", "u", "--renew", "old.cer")]
    [InlineData("renew-key with pfx", "isn't needed", "--url", "u", "--renew", "old.pfx", "--renew-key", "k")]
    [InlineData("pfx password with pem", "only used with a PFX", "--url", "u", "--renew", "old.cer", "--renew-key", "k", "--renew-password", "x")]
    [InlineData("rsa transport on renew", "can't be used with --renew", "--url", "u", "--renew", "old.pfx", "--rsa-transport")]
    [InlineData("reuse key with key type", "--reuse-key keeps", "--url", "u", "--renew", "old.pfx", "--reuse-key", "--key-type", "ec")]
    [InlineData("reuse key without renew", "need --renew", "--url", "u", "--reuse-key")]
    [InlineData("bad poll interval", "--poll-interval", "--url", "u", "--enroll", "--subject", "CN=a", "--poll-interval", "0")]
    [InlineData("bad poll method", "Unknown poll method", "--url", "u", "--enroll", "--subject", "CN=a", "--poll-method", "fax")]
    [InlineData("bad http timeout", "--http-timeout", "--url", "u", "--enroll", "--subject", "CN=a", "--http-timeout", "0")]
    [InlineData("outer challenge alone", "--outer-challenge needs --challenge", "--url", "u", "--enroll", "--subject", "CN=a", "--outer-challenge")]
    public void InvalidOptionsAreRejected(string description, string expectedMessage, params string[] args)
    {
        var ex = ParseFails(args);
        Assert.True(ex.Message.Contains(expectedMessage, StringComparison.Ordinal), $"{description}: got '{ex.Message}'");
    }

    [Theory]
    [InlineData("plain-text", "plain-text")]
    [InlineData("env:SCEP_CHALLENGE", "from-env")]
    [InlineData("prompt", "typed:Challenge password")]
    [InlineData("literal:prompt", "prompt")]
    [InlineData("literal:env:X", "env:X")]
    public void SecretValues(string raw, string expected)
    {
        var options = Parse("--url", "u", "--enroll", "--subject", "CN=a", "--challenge", raw);
        Assert.Equal(expected, options.Challenge);
    }

    [Fact]
    public void AllThreeSecretOptionsAcceptEnvValues()
    {
        var options = Parse("--url", "u", "--renew", "old.pfx", "--renew-password", "env:SCEP_PFX",
            "--challenge", "env:SCEP_CHALLENGE", "--pfx", "env:SCEP_PFX");

        Assert.Equal("from-env", options.Challenge);
        Assert.Equal("pfx-from-env", options.PfxPassword);
        Assert.Equal("pfx-from-env", options.RenewPassword);
    }

    [Fact]
    public void MissingEnvironmentVariableIsAnError()
    {
        var ex = ParseFails("--url", "u", "--enroll", "--subject", "CN=a", "--challenge", "env:NOT_SET");
        Assert.Contains("NOT_SET", ex.Message);
    }

    [Fact]
    public void EmptyChallengeIsAnError()
    {
        ParseFails("--url", "u", "--enroll", "--subject", "CN=a", "--challenge", "literal:");
    }

    [Fact]
    public void NoPromptWhenOtherOptionsAreInvalid()
    {
        var prompted = false;
        Assert.Throws<CliException>(() => CliOptions.Parse(
            new[] { "--url", "u", "--enroll", "--challenge", "prompt" }, // no --subject
            _ => null,
            _ => { prompted = true; return "x"; }));

        Assert.False(prompted);
    }

    [Fact]
    public void OuterChallengeIsOptIn()
    {
        Assert.True(Parse("--url", "u", "--enroll", "--subject", "CN=a", "--challenge", "x", "--outer-challenge").OuterChallenge);
    }

    [Fact]
    public void RepeatedDnsNamesAreKept()
    {
        var options = Parse("--url", "u", "--enroll", "--subject", "CN=a", "--dns", "a.test", "--dns", "b.test");
        Assert.Equal(new[] { "a.test", "b.test" }, options.DnsNames);
    }
}
