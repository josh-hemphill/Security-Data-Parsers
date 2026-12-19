# SecurityDataParsers.NtdsCaSecurityExtension

Read the object SID encoded in the Microsoft AD CS security extension
(`1.3.6.1.4.1.311.25.2`) on .NET 10 without a Windows dependency.

```csharp
using SecurityDataParsers.NtdsCaSecurityExtension;
using System.Security.Cryptography.X509Certificates;

using var cert = X509CertificateLoader.LoadCertificateFromFile("issued.cer");
string? sid = NtdsCaSecurityExtension.FromCertificate(cert)?.Sid;
```

A missing extension returns null. Duplicate or malformed entries throw FormatException.
For untrusted extension bytes use `TryParse(extension.RawData, out var parsed)`.
The decoder requires one DER OtherName with the object SID OID ending in
`.25.2.1` and an explicitly tagged OCTET STRING containing an ASCII SID.
Input is limited to 256 bytes. Extracting the SID establishes neither certificate
trust nor account ownership. Validate the chain and mapping policy separately.

[MS-WCCE §2.2.2.7.7.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/e563cff8-1af6-4e6f-a655-7571ca482e71)
