# SecurityDataParsers.CertificateMetadata

Inspect X.509 metadata on .NET 10 without importing keys or verifying signatures.

```csharp
using SecurityDataParsers.CertificateMetadata;

var info = CertificateAlgorithms.Parse(File.ReadAllBytes("issued.der"));
Console.WriteLine(info.SubjectKey.Family);
Console.WriteLine(info.Signature.Oid);
Console.WriteLine(info.SignaturesMatch);
```

The DER reader accepts at most 1 MiB and skips unrelated fields. It compares the
inner and outer signature identifiers including parameters. It recognizes ML-DSA,
SLH-DSA, HashSLH-DSA, ML-KEM subject keys and composite ML-DSA (RFC 10073).
Other algorithms retain their OID and encoded parameters with family `Unknown`.
This is a metadata parser. It does not validate a chain, key, signature or policy.

Use the following methods with an X509Extension. Keep both template results
when a certificate presents both versions.

| Method | OID | Result |
| --- | --- | --- |
| Extensions.TemplateName | 1.3.6.1.4.1.311.20.2 | Legacy name |
| Extensions.Template | 1.3.6.1.4.1.311.21.7 | Template OID and optional revisions |
| Extensions.Related | 1.3.6.1.5.5.7.1.36 | RFC 9763 hash OID and digest |

A related certificate digest alone does not establish a trusted relationship.
