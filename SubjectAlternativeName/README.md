# SubjectAlternativeName

[![NuGet](https://img.shields.io/nuget/dt/SecurityDataParsers.SubjectAlternativeName.svg)](https://www.nuget.org/packages/SecurityDataParsers.SubjectAlternativeName) [![NuGet](https://img.shields.io/nuget/vpre/SecurityDataParsers.SubjectAlternativeName.svg)](https://www.nuget.org/packages/SecurityDataParsers.SubjectAlternativeName)

A class for digging into all the possible extension data that can be on a certificate.

Some of the more obscure ones are:

  - Federal Agency Smart Credential Number (FASC-N)
  - X400 Address
  - Edi Party Name

See the [IETF Specification](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.6) for more information

<!-- cspell: disable bracketsstartstop -->

## Installation

Install the package with [NuGet](https://www.nuget.org/packages/SecurityDataParsers.SubjectAlternativeName/)

```powershell
    Install-Package SecurityDataParsers.SubjectAlternativeName
```

Or via the .NET Core command line interface:

```shell
    dotnet add package SecurityDataParsers.SubjectAlternativeName
```

Either commands, from Package Manager Console or .NET Core CLI, will download and install the package.

## Usage

Version 2 accepts raw GeneralNames or a single OCTET STRING wrapper. Utf8Mailboxes and PermanentIdentifiers expose RFC 8398 and RFC 4043 names. Unrecognized otherName entries are retained in otherNames.unknown in wire order.

```csharp
using System.Security.Cryptography.X509Certificates;
using SecurityDataParsers.SubjectAlternativeName;

using var cert = X509CertificateLoader.LoadCertificateFromFile("issued.cer");
var san = new SAN(cert);
Console.WriteLine(san.First.PrincipalName);
foreach (var dns in san.dnsNames) Console.WriteLine(dns.Host);
```

## API

> See the API docs: [docs/README.md](docs/README.md)

## Changelog

Take a look at the [CHANGELOG.md](https://github.com/josh-hemphill/Security-Data-Parsers/tree/latest/CHANGELOG.md).

## Contribution

You're free to contribute to this project by submitting [issues](https://github.com/josh-hemphill/Security-Data-Parsers/issues) and/or [pull requests](https://github.com/josh-hemphill/Security-Data-Parsers/pulls).

Please keep in mind that every change and feature should be covered by
tests.

## License

This project is licensed under [MIT](https://github.com/josh-hemphill/Security-Data-Parsers/blob/latest/LICENSE).

## Contributors

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- ALL-CONTRIBUTORS-LIST:END -->
