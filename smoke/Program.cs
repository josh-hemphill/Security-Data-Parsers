using SecurityDataParsers.FederalAgencySmartCredentialNumber;
using SecurityDataParsers.SubjectAlternativeName;
using SecurityDataParsers.NtdsCaSecurityExtension;
using SecurityDataParsers.CertificateMetadata;
using System.Security.Cryptography.X509Certificates;

static byte[] Read(string name) => Convert.FromHexString(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, name)).Trim());
static void Check(bool valid) {
	if (!valid) throw new InvalidDataException("Smoke assertion failed");
}
static void Reject(Action action) {
	try { action(); } catch (Exception ex) when (ex is InvalidDataException or System.Formats.Asn1.AsnContentException or ArgumentException or IOException) { return; }
	throw new Exception("Malformed input accepted");
}
var raw = Read("fasc.hex");
Check(new FASCN(raw).HasValidLrc == true);
var corrupt = raw.ToArray();
corrupt[^1] ^= 6;
Check(new FASCN(corrupt).HasValidLrc == false);
Check(new FASCN(raw).agencyCode.Digits.SequenceEqual(new byte[]{0,0,3,2}));
Reject(() => new FASCN(raw[..20]));
var san = new SAN(Convert.FromHexString("30068204612E636F"));
Check(san.First.DnsName?.Host == "a.co");
Check(new SAN(Convert.FromHexString("3004A3023000")).First.X400Address != null);
Check(new SAN(Convert.FromHexString("3011A00F06082B06010505070809A0030C0141")).Utf8Mailboxes.Single() == "A");
// Two unknown names with the same OID flank a typed permanent identifier.
var mixed = new SAN(Convert.FromHexString(
	"302E" +
	"A00906022A03A0030C0141" +
	"A01606082B06010505070803A00A30080C02696406022A04" +
	"A00906022A03A00304012A"));
Check(mixed.PermanentIdentifiers.Single() == ("id", "1.2.4"));
Check(mixed.otherNames.unknown.Count == 2);
Check(Convert.ToHexString(mixed.otherNames.unknown[0].Value.GetEncoded()) == "0C0141");
Check(Convert.ToHexString(mixed.otherNames.unknown[1].Value.GetEncoded()) == "04012A");
Reject(() => new SAN(new byte[]{0x30, 1}));
Check(NtdsCaSecurityExtension.TryParse(Read("ad.hex"), out var sid) && sid.Sid == "S-1-5-21-784317891-393606576-2827998395-2106");
Check(!NtdsCaSecurityExtension.TryParse(raw, out _));
var pem = File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"ml.pem"));
var bytes = Convert.FromBase64String(pem.Split("-----")[2]);
var algorithms = CertificateAlgorithms.Parse(bytes);
Check(algorithms.SignaturesMatch && algorithms.SubjectKey.Family == "ML-DSA");
Reject(() => CertificateAlgorithms.Parse(bytes[..^1]));
Check(Extensions.Template(new X509Extension("1.3.6.1.4.1.311.21.7", Convert.FromHexString("300406022A03"), false)).Oid == "1.2.3");
Check(Extensions.TemplateName(new X509Extension("1.3.6.1.4.1.311.20.2",Convert.FromHexString("1E020041"),false)) == "A");
Check(Extensions.Related(new X509Extension("1.3.6.1.5.5.7.1.36",Convert.FromHexString("302F300B06096086480165030402010420"+new string('0',64)),false)).Digest.Length == 32);
Console.WriteLine("PASS FASC-N, SAN (including X400, international mail, permanent ID and repeated unknown names), AD CS SID, templates, related certificate, RFC 9881 ML-DSA and malformed controls");
