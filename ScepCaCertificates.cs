using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;

namespace ScepTester;

/// <summary>
/// The CA/RA certificates returned by GetCACert. The server sends either just
/// the CA certificate, or (with an RA, as here) a bundle containing the RA
/// certificate and the CA chain.
/// </summary>
public sealed class ScepCaCertificates
{
    /// <summary>The certificate requests are encrypted to (the RA if there is one).</summary>
    public X509Certificate Recipient { get; }

    /// <summary>Name of the issuing CA, used in CertPoll's IssuerAndSubject.</summary>
    public X509Name IssuerName { get; }

    public IReadOnlyList<X509Certificate> All { get; }

    private ScepCaCertificates(X509Certificate recipient, X509Name issuerName, IReadOnlyList<X509Certificate> all)
    {
        Recipient = recipient;
        IssuerName = issuerName;
        All = all;
    }

    public static ScepCaCertificates FromGetCaCertResponse(byte[] response)
    {
        // Handles both a single DER certificate and a PKCS#7 certs-only bundle.
        var certificates = new X509CertificateParser().ReadCertificates(response).ToList();
        if (certificates.Count == 0)
        {
            throw new InvalidDataException("GetCACert returned no certificates.");
        }

        // Prefer an RA: a non-CA certificate allowed to encrypt keys. Then any
        // non-CA certificate, then whatever came first (a CA acting alone).
        var recipient =
            certificates.FirstOrDefault(c => !IsCa(c) && AllowsKeyEncipherment(c)) ??
            certificates.FirstOrDefault(c => !IsCa(c)) ??
            certificates[0];

        // An RA certificate is issued by the CA that issues ours; a CA acting
        // alone issues certificates under its own name.
        var issuerName = IsCa(recipient) ? recipient.SubjectDN : recipient.IssuerDN;

        return new ScepCaCertificates(recipient, issuerName, certificates);
    }

    private static bool IsCa(X509Certificate certificate) => certificate.GetBasicConstraints() != -1;

    private static bool AllowsKeyEncipherment(X509Certificate certificate)
    {
        // KeyUsage bit 2 is keyEncipherment. No KeyUsage extension means any use.
        var keyUsage = certificate.GetKeyUsage();
        return keyUsage == null || (keyUsage.Length > 2 && keyUsage[2]);
    }
}
