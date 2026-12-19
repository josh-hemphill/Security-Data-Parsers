# Independent test inputs

- [AhnLab Figure 18, page 20](https://www.ahnlab.com/en/contents/content-center/pdf/35313#page=20) supplies the complete 64-byte AD CS security extension in ad.hex. Transcribed without redaction. Expected SID S-1-5-21-784317891-393606576-2827998395-2106. Only the extension was published in the figure.
- fasc.hex packs the fixed 40 symbols from the original FASCN.Test.cs at 1c06ba1 in wire order. Agency 0032, system 0001, credential 092446. The field tests use the original independent digit expectations.
- ml.pem is the first certificate example in [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), with indentation removed. Subject and signature use ML-DSA-44. No private keys are included.
- RelatedCertificate tests use a synthetic SHA-256 identifier and zero digest for structure only.

SHA-256 of the fixture files (including final newline)

```text
05f683be8b5baf1b7d2439cea1948df57df1b3344521255b0e9581886bd6f979  fixtures/ad.hex
9e981a7c72e6a9ad1a1c1f00c4847ad5ea7f6a3956b79c4494f5833d81213e4e  fixtures/fasc.hex
180128fada000be2402a03464399807064acfd5a5b68bfd63104919b98ea641f  fixtures/ml.pem
```
