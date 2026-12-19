using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Parser = SecurityDataParsers.NtdsCaSecurityExtension.NtdsCaSecurityExtension;

public class SidTests {
	static byte[] Encode(string text) {
		var w = new AsnWriter(AsnEncodingRules.DER);
		var tag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
		using (w.PushSequence())
		using (w.PushSequence(tag)) {
			w.WriteObjectIdentifier(Parser.Oid + ".1");
			using (w.PushSequence(tag)) w.WriteOctetString(System.Text.Encoding.UTF8.GetBytes(text));
		}
		return w.Encode();
	}

	[Fact]
	public void IndependentVectors() {
		byte[] ad = Convert.FromHexString(File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"ad.hex")).Trim());
		Assert.True(Parser.TryParse(ad, out var sid));
		Assert.Equal("S-1-5-21-784317891-393606576-2827998395-2106", sid.Sid);
		var raw = Convert.FromHexString("301AA018060A2B060104018237190201A00A0408532D312D352D3138");
		Assert.Equal(raw, Encode("S-1-5-18"));
		for (int i = 0; i < raw.Length; i++) Assert.False(Parser.TryParse(raw.AsSpan(0,i),out _));
		foreach (int index in new[]{0,1,2,3,4,15,16,17,18,19,20}) {
			var bad = raw.ToArray();
			bad[index] ^= 1;
			Assert.False(Parser.TryParse(bad, out _));
		}
		Assert.False(Parser.TryParse([..raw,0],out _));
		Assert.False(Parser.TryParse([48,128,..raw[2..],0,0],out _));
		Assert.False(Parser.TryParse([48,129,26,..raw[2..]],out _));
		Assert.False(Parser.TryParse([48,52,..raw[2..],..raw[2..]],out _));
		Assert.False(Parser.TryParse(new byte[257],out _));
		Assert.Throws<FormatException>(() => Parser.FromExtension(new("1.2.3",raw,false)));
	}

	[Fact]
	public void Certificate() {
		using var key = ECDsa.Create();
		var req = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
		X509Certificate2 Issue() => req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
		using var empty = Issue();
		Assert.Null(Parser.FromCertificate(empty));
		const string domain = "S-1-5-21-1-2-3-1001";
		req.CertificateExtensions.Add(new X509Extension(Parser.Oid, Encode(domain), false));
		using var cert = Issue();
		Assert.Equal(domain, Parser.FromCertificate(cert)?.Sid);
		// CertificateRequest rejects repeated OIDs. Re-encode the extensions and sign the new TBS.
		var source = new AsnReader(cert.RawData, AsnEncodingRules.DER).ReadSequence();
		var tbs = source.ReadSequence();
		var tag = new Asn1Tag(TagClass.ContextSpecific, 3, true);
		var body = new AsnWriter(AsnEncodingRules.DER);
		using (body.PushSequence()) {
			while (!tbs.PeekTag().HasSameClassAndValue(tag))
				body.WriteEncodedValue(tbs.ReadEncodedValue().Span);
			var extension = tbs.ReadSequence(tag).ReadSequence().ReadEncodedValue();
			using (body.PushSequence(tag))
			using (body.PushSequence()) {
				body.WriteEncodedValue(extension.Span);
				body.WriteEncodedValue(extension.Span);
			}
		}
		var signed = new AsnWriter(AsnEncodingRules.DER);
		using (signed.PushSequence()) {
			var data = body.Encode();
			signed.WriteEncodedValue(data);
			signed.WriteEncodedValue(source.ReadEncodedValue().Span);
			signed.WriteBitString(key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
		}
		using var duplicate = X509CertificateLoader.LoadCertificate(signed.Encode());
		Assert.Equal(2, duplicate.Extensions.Count);
		Assert.Throws<FormatException>(() => Parser.FromCertificate(duplicate));
	}

	[Fact]
	public void Bounds() {
		string max = "S-1-0xFFFFFFFFFFFF" + string.Concat(Enumerable.Repeat("-4294967295",15));
		Assert.True(Parser.TryParse(Encode(max),out _));
		Assert.True(Parser.TryParse(Encode("S-1-0-0"),out _));
		Assert.True(Parser.TryParse(Encode("S-1-5-0-123"),out _));
		Assert.False(Parser.TryParse(Encode("S-1-05-18"),out _));
		Assert.False(Parser.TryParse(Encode("S-1-5-018"),out _));
		Assert.False(Parser.TryParse(Encode("S-1-5-0-00"),out _));
		foreach (var bad in new[]{max+"-1","S-1-0x000000000005-1","S-1-5-4294967296","S-1-5-1\0","S-1-5-１","S-1-5--1","S-1-5","S-2-5-1","\0\u0001"}) {
			Assert.False(Parser.TryParse(Encode(bad),out var result));
			Assert.Null(result);
		}
	}
}
