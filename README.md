# Windows SCEP Tester

A small command-line client for testing certificate enrollment against a SCEP
server (RFC 8894). It generates a key and CSR, sends a proper SCEP `PKCSReq`,
and either saves the issued certificate or tells you why the server refused it.

Built with .NET 8 and BouncyCastle.

## What it does

1. Generates a 2048-bit RSA key and a PKCS#10 CSR (subject, optional DNS SAN,
   and the challenge password embedded as a CSR attribute).
2. Builds a temporary self-signed certificate over the same key to sign the
   request, as RFC 8894 requires for a first enrollment.
3. Fetches the CA/RA certificate with `GetCACert`.
4. Encrypts the CSR to the CA/RA certificate (AES-128-CBC), signs the result,
   and posts it with `PKIOperation`.
5. Parses the `CertRep`:
   - on success, decrypts it and saves the issued certificate and its key;
   - on failure or pending, prints `pkiStatus`, the decoded `failInfo` and any
     reason text the server included.

## Building

Requires the .NET 8 SDK.

Run from source:

```
dotnet run -- --url "https://scep.example.com/scep" --enroll --subject "CN=test" --challenge "secret"
```

Single self-contained `.exe` (no .NET install needed on the target machine):

```
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

The output is `bin\Release\net8.0\win-x64\publish\ScepTester.exe`. If you get a
small exe with many DLLs next to it, delete `bin` and `obj` and publish again.

## Usage

```
ScepTester.exe --url <scep-url> [--enroll --subject <dn> [options]]
```

| Option | Description |
|---|---|
| `--url <url>` | SCEP endpoint. Required. |
| `--enroll` | Perform an enrollment. Without it, the tool only prints the server's `GetCACaps` output. |
| `--subject <dn>` | Certificate subject, e.g. `"CN=test-scep.local"`. Required with `--enroll`. |
| `--dns <name>` | Adds a DNS Subject Alternative Name. |
| `--challenge <password>` | SCEP challenge password. |
| `--pfx <password>` | Save the issued certificate and key as a password-protected `issued.pfx` instead of a plain `issued.key`. |
| `--insecure` | Skip TLS certificate validation. For diagnosing connection problems only. |

Example:

```
ScepTester.exe --url "https://scep.example.com/scep" --enroll --subject "CN=test-scep.local" --dns test-scep.local --challenge "secret" --pfx "PfxPassword1"
```

## Output files

All files are written to the current directory.

| File | Contents |
|---|---|
| `csr.der` | The raw CSR, before encryption. |
| `pkcsreq.der` | The full SCEP request that was sent. |
| `certrep.der` | The server's raw response. |
| `issued.cer` | The issued certificate (PEM), on success. |
| `issued.key` | The private key, **unencrypted** PEM, on success without `--pfx`. |
| `issued.pfx` | Certificate and key, password-protected, on success with `--pfx`. |

`issued.key` is not encrypted. Delete it when you are done testing, or use
`--pfx`. The `.gitignore` keeps all of these files out of the repository.

The `.der` files can be inspected with OpenSSL:

```
openssl asn1parse -inform DER -in certrep.der
openssl req -inform DER -in csr.der -noout -text
```

## Troubleshooting

- **TLS/SSL error on connect**: the server certificate is probably issued by
  an internal CA your machine doesn't trust. Import that root CA into the
  Windows trusted root store. `--insecure` confirms the cause but is not a fix.
- **HTTP error (e.g. 500)**: the tool prints the status code and the body the
  server returned.
- **`CA/RA returned FAILURE`**: read the `Reason given by server` line; it
  usually names the problem directly (for example a challenge password
  mismatch).

## Notes

- The tool prints the challenge password's length and hex bytes as debug
  output, which helps catch hidden characters but means the password ends up
  in your console history and logs.
- Only RSA keys and the initial `PKCSReq` enrollment are supported; renewal
  and `CertPoll` for pending requests are not implemented.
