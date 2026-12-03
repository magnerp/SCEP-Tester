using Org.BouncyCastle.Asn1.X509;

namespace ScepTester.Tests;

public class ScepCaCertificatesTests
{
    private static readonly TestPki Pki = new();

    [Fact]
    public void RaBundlePicksTheRaAndUsesTheCaAsIssuer()
    {
        var ca = ScepCaCertificates.FromGetCaCertResponse(TestPki.CertsOnly(Pki.CaCertificate, Pki.RaCertificate));

        Assert.Equal(Pki.RaCertificate.GetEncoded(), ca.Recipient.GetEncoded());
        Assert.Equal(Pki.CaCertificate.SubjectDN, ca.IssuerName);
        Assert.Equal(2, ca.All.Count);
    }

    [Fact]
    public void SingleCaCertificateIsUsedDirectly()
    {
        var ca = ScepCaCertificates.FromGetCaCertResponse(Pki.CaCertificate.GetEncoded());

        Assert.Equal(Pki.CaCertificate.GetEncoded(), ca.Recipient.GetEncoded());
        Assert.Equal(Pki.CaCertificate.SubjectDN, ca.IssuerName);
    }

    [Fact]
    public void EncryptionRaIsPreferredOverSigningOnlyRa()
    {
        // NDES-style setups have separate RA certificates for signing and encryption.
        var signingKey = KeyMaterial.GenerateRsa(2048, Pki.Random);
        var signingRa = Pki.Issue(new X509Name("CN=Signing RA"), signingKey.PublicKey, keyUsage: KeyUsage.DigitalSignature);
        var encryptionKey = KeyMaterial.GenerateRsa(2048, Pki.Random);
        var encryptionRa = Pki.Issue(new X509Name("CN=Encryption RA"), encryptionKey.PublicKey, keyUsage: KeyUsage.KeyEncipherment);

        var ca = ScepCaCertificates.FromGetCaCertResponse(TestPki.CertsOnly(Pki.CaCertificate, signingRa, encryptionRa));

        Assert.Equal(encryptionRa.GetEncoded(), ca.Recipient.GetEncoded());
    }
}

public class OutputFolderNameTests
{
    private static readonly DateTime When = new(2026, 12, 3, 14, 22, 0);

    [Theory]
    [InlineData("test.local", "scep-20261203-142200-test.local")]
    [InlineData("*.example.com", "scep-20261203-142200-_.example.com")]
    [InlineData("a:b/c\\d", "scep-20261203-142200-a_b_c_d")]
    [InlineData("two words", "scep-20261203-142200-two_words")]
    [InlineData(null, "scep-20261203-142200-request")]
    [InlineData("  ", "scep-20261203-142200-request")]
    public void UnsafeCharactersAreReplaced(string? commonName, string expected)
    {
        Assert.Equal(expected, ScepEnrollment.OutputFolderName(commonName, When));
    }

    [Fact]
    public void LongNamesAreShortened()
    {
        var name = ScepEnrollment.OutputFolderName(new string('x', 200), When);
        Assert.Equal("scep-20261203-142200-".Length + 60, name.Length);
    }
}

public class ScepHttpClientTests
{
    [Theory]
    [InlineData("https://scep.test/scep", "https://scep.test/scep?operation=GetCACaps")]
    [InlineData("https://scep.test/cgi-bin/pkiclient.exe?profile=a", "https://scep.test/cgi-bin/pkiclient.exe?profile=a&operation=GetCACaps")]
    public void OperationIsAddedToTheUrl(string baseUrl, string expected)
    {
        Assert.Equal(expected, ScepHttpClient.OperationUrl(baseUrl, "GetCACaps"));
    }
}
