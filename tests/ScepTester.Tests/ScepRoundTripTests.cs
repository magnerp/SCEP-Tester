using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.X509;

namespace ScepTester.Tests;

/// <summary>
/// Requests built by ScepMessageBuilder, opened by the test CA, answered with
/// CertReps, and parsed by ScepResponseParser - the whole exchange in memory.
/// </summary>
public class ScepRoundTripTests
{
    private static readonly TestPki Pki = new();

    private sealed record Requester(KeyPairInfo Key, ScepSigner Signer, byte[] PublicKeyInfo);

    private static Requester NewRequester(KeyPairInfo key)
    {
        var selfSigned = CsrBuilder.CreateSelfSigned(new X509Name(true, "CN=client.test"), key, Pki.Random);
        return new Requester(key, new ScepSigner(selfSigned, key.PrivateKey, key.SignatureAlgorithm), KeyMaterial.SubjectPublicKeyInfoBytes(key.PublicKey));
    }

    private static Requester RsaRequester() => NewRequester(KeyMaterial.GenerateRsa(2048, Pki.Random));

    private static byte[] BuildRequest(Requester requester, string? outerChallenge, string encryptionOid = "2.16.840.1.101.3.4.1.2")
    {
        var csr = CsrBuilder.CreateCsr(new X509Name(true, "CN=client.test"), requester.Key, new List<GeneralName>(), "secret", Pki.Random);
        return ScepMessageBuilder.Build(
            ScepMessageTypes.PkcsReq, csr.GetEncoded(), requester.Signer, Pki.RaCertificate, "TX1", outerChallenge, encryptionOid, Pki.Random);
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.1.2")] // AES-128-CBC
    [InlineData("1.2.840.113549.3.7")]     // DES-EDE3-CBC
    public void ServerCanOpenTheRequest(string encryptionOid)
    {
        var requester = RsaRequester();
        var csr = CsrBuilder.CreateCsr(new X509Name(true, "CN=client.test"), requester.Key, new List<GeneralName>(), "secret", Pki.Random);

        var request = ScepMessageBuilder.Build(
            ScepMessageTypes.PkcsReq, csr.GetEncoded(), requester.Signer, Pki.RaCertificate, "TX1", null, encryptionOid, Pki.Random);
        var opened = Pki.Open(request);

        Assert.Equal(ScepMessageTypes.PkcsReq, opened.MessageType);
        Assert.Equal("TX1", opened.TransactionId);
        Assert.Equal(csr.GetEncoded(), opened.MessageData);
        Assert.Equal(16, opened.SenderNonce.Length);
        Assert.Equal(requester.Signer.Certificate.GetEncoded(), opened.SignerCertificate.GetEncoded());
    }

    [Fact]
    public void ChallengeIsOnlyCopiedOutsideTheEnvelopeWhenAskedFor()
    {
        var requester = RsaRequester();

        Assert.Null(Pki.Open(BuildRequest(requester, outerChallenge: null)).OuterChallenge);
        Assert.Equal("secret", Pki.Open(BuildRequest(requester, outerChallenge: "secret")).OuterChallenge);
    }

    [Fact]
    public void CertPollCarriesIssuerAndSubject()
    {
        var requester = RsaRequester();
        var subject = new X509Name(true, "CN=client.test");
        var data = new DerSequence(Pki.CaCertificate.SubjectDN, subject).GetEncoded();

        var poll = ScepMessageBuilder.Build(
            ScepMessageTypes.CertPoll, data, requester.Signer, Pki.RaCertificate, "TX1", null, CmsEnvelopedGenerator.Aes128Cbc, Pki.Random);
        var opened = Pki.Open(poll);

        Assert.Equal(ScepMessageTypes.CertPoll, opened.MessageType);
        var issuerAndSubject = Asn1Sequence.GetInstance(opened.MessageData);
        Assert.Equal(Pki.CaCertificate.SubjectDN, X509Name.GetInstance(issuerAndSubject[0]));
        Assert.Equal(subject, X509Name.GetInstance(issuerAndSubject[1]));
    }

    [Theory]
    [InlineData("RSA")]
    [InlineData("EC P-256")]
    [InlineData("EC P-384")]
    public void SuccessResponseYieldsTheIssuedCertificate(string keyType)
    {
        // RSA requesters get a key-transport envelope, EC requesters an ECDH one.
        var key = keyType == "RSA"
            ? KeyMaterial.GenerateRsa(2048, Pki.Random)
            : KeyMaterial.GenerateEc(keyType["EC ".Length..], Pki.Random);
        var requester = NewRequester(key);

        var issued = Pki.Issue(new X509Name("CN=client.test"), key.PublicKey);
        var certRep = Pki.CertRep("0", requester.Signer.Certificate, "TX1", new byte[16], new[] { issued, Pki.CaCertificate });

        var result = ScepResponseParser.Parse(certRep, requester.Signer.PrivateKey, requester.PublicKeyInfo);

        Assert.Equal(ScepStatus.Success, result.Status);
        Assert.NotNull(result.Certificate);
        Assert.Equal(issued.SerialNumber, result.Certificate.SerialNumber);
        Assert.Equal(2, result.AllCertificates.Count);
    }

    [Fact]
    public void ResponseForAnotherKeyIsNotTreatedAsSuccess()
    {
        // Regression test: the parser used to fall back to "the first non-CA
        // certificate", which saved a certificate next to a key it didn't match.
        var requester = RsaRequester();
        var someoneElse = KeyMaterial.GenerateRsa(2048, Pki.Random);
        var wrong = Pki.Issue(new X509Name("CN=someone.else"), someoneElse.PublicKey);

        var certRep = Pki.CertRep("0", requester.Signer.Certificate, "TX1", new byte[16], new[] { wrong, Pki.CaCertificate });
        var result = ScepResponseParser.Parse(certRep, requester.Signer.PrivateKey, requester.PublicKeyInfo);

        Assert.Equal(ScepStatus.NoMatchingCertificate, result.Status);
        Assert.Null(result.Certificate);
        Assert.Equal(2, result.AllCertificates.Count);
    }

    [Fact]
    public void FailureResponseCarriesTheReason()
    {
        var requester = RsaRequester();
        var certRep = Pki.CertRep("2", requester.Signer.Certificate, "TX1", new byte[16],
            failInfo: "2", failInfoText: "Challenge Password Authentication Failed");

        var result = ScepResponseParser.Parse(certRep, requester.Signer.PrivateKey, requester.PublicKeyInfo);

        Assert.Equal(ScepStatus.Failure, result.Status);
        Assert.Equal("2", result.PkiStatus);
        Assert.Equal("2", result.FailInfo);
        Assert.Equal("Challenge Password Authentication Failed", result.FailInfoText);
    }

    [Fact]
    public void PendingResponse()
    {
        var requester = RsaRequester();
        var certRep = Pki.CertRep("3", requester.Signer.Certificate, "TX1", new byte[16]);

        Assert.Equal(ScepStatus.Pending, ScepResponseParser.Parse(certRep, requester.Signer.PrivateKey, requester.PublicKeyInfo).Status);
    }

    [Fact]
    public void ResponseEncryptedToAnotherKeyIsReportedAsDecryptFailure()
    {
        var requester = RsaRequester();
        var other = RsaRequester();
        var issued = Pki.Issue(new X509Name("CN=client.test"), requester.Key.PublicKey);
        var certRep = Pki.CertRep("0", other.Signer.Certificate, "TX1", new byte[16], new[] { issued });

        var result = ScepResponseParser.Parse(certRep, requester.Signer.PrivateKey, requester.PublicKeyInfo);

        Assert.Equal(ScepStatus.DecryptFailed, result.Status);
        Assert.False(string.IsNullOrEmpty(result.DecryptError));
    }

    [Fact]
    public void RequestToNonRsaRaIsRejectedClearly()
    {
        var requester = RsaRequester();
        var ecRaKey = KeyMaterial.GenerateEc("P-256", Pki.Random);
        var ecRa = Pki.Issue(new X509Name("CN=EC RA"), ecRaKey.PublicKey);

        var ex = Assert.Throws<NotSupportedException>(() => ScepMessageBuilder.Build(
            ScepMessageTypes.PkcsReq, new byte[] { 1 }, requester.Signer, ecRa, "TX1", null, CmsEnvelopedGenerator.Aes128Cbc, Pki.Random));
        Assert.Contains("RSA", ex.Message);
    }
}
