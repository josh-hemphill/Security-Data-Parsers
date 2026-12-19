# SecurityDataParsers

[![Codecov](https://img.shields.io/codecov/c/github/josh-hemphill/Security-Data-Parsers.svg?style=?style=plastic)](https://codecov.io/gh/josh-hemphill/Security-Data-Parsers)
[![Test](https://github.com/josh-hemphill/Security-Data-Parsers/actions/workflows/test.yml/badge.svg)](https://github.com/josh-hemphill/Security-Data-Parsers/actions/workflows/test.yml) [![GitHub Repo stars](https://img.shields.io/github/stars/josh-hemphill/Security-Data-Parsers?logo=github)](https://github.com/josh-hemphill/Security-Data-Parsers)

Four .NET 10 packages extract certificate metadata. Applications remain responsible for trust and authorization.

| Package | Purpose |
| --- | --- |
| [FederalAgencySmartCredentialNumber](FederalAgencySmartCredentialNumber/README.md) | FASC-N fields, parity and longitudinal check |
| [SubjectAlternativeName](SubjectAlternativeName/README.md) | GeneralNames, typed identities and preserved unknown names |
| [NtdsCaSecurityExtension](NtdsCaSecurityExtension/README.md) | AD CS certificate SID |
| [CertificateMetadata](CertificateMetadata/README.md) | Template and related certificate extensions, post-quantum algorithm identifiers |

Version 2 of the original libraries requires .NET 10 and keeps the existing array and BouncyCastle APIs. The two new packages use only the BCL. Package IDs start with SecurityDataParsers. Local builds do not publish packages.

## Build and verify

The root SecurityDataParsers.csproj uses Microsoft.Build.Traversal. Each package can also be built directly. Use SDK 10, Python 3 and, for the Linux x64 native checks, clang or GCC with zlib development headers.

```sh
dotnet build -c Release
dotnet test -c Release
dotnet pack -c Release --no-build -o artifacts/packages
dotnet run --project DocsGenerator -c Release -- --write
bash eng/verify.sh
```

Only the explicit --write command regenerates tracked API documentation. Verification checks it twice, inspects all four packages and runs a separate local package consumer under managed, trimmed and NativeAOT configurations. The default tests use embedded or generated public fixtures. See [fixture sources](fixtures/README.md).

## Allocation measurements

Run both commands on the same host. Both use BouncyCastle 2.7.0. The baseline pulls the two published 1.0.2 packages. The SAN input includes the OCTET STRING wrapper required by that release.

```sh
dotnet run --project benchmarks -c Release -p:Baseline=true
dotnet run --project benchmarks -c Release
```

## Contribution

You're free to contribute to this project by submitting [issues](https://github.com/josh-hemphill/Security-Data-Parsers/issues) and/or [pull requests](https://github.com/josh-hemphill/Security-Data-Parsers/pulls).

Please keep in mind that every change and feature should be covered by
tests.

## License

This project is licensed under [MIT](https://github.com/josh-hemphill/Security-Data-Parsers/blob/latest/LICENSE).

## Contributors

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- ALL-CONTRIBUTORS-LIST:END -->
