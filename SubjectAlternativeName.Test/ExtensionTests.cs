using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using SecurityDataParsers.FederalAgencySmartCredentialNumber;
using TestUtils;

namespace SecurityDataParsers.SubjectAlternativeName.Test;

public class ExtensionTests {
	[Fact]
	public void MixedOtherNames() {
		static GeneralName Name(string oid, Asn1Encodable value) =>
			new(GeneralName.OtherName,new OtherName(new DerObjectIdentifier(oid),value));
		foreach (string suffix in new[] { "3", "9" }) {
			var invalid = Name("1.3.6.1.5.5.7.8." + suffix, DerNull.Instance);
			Assert.ThrowsAny<ArgumentException>(() => new SAN(new GeneralNames(invalid).GetEncoded()));
		}
		var names = new GeneralNames([
			Name("1.2.3",new DerUtf8String("first")),
			Name("1.3.6.1.5.5.7.8.9",new DerUtf8String("élise@example.org")),
			Name("1.3.6.1.5.5.7.8.3",new DerSequence(new DerUtf8String("id"),new DerObjectIdentifier("1.2.4"))),
			Name("1.2.3",new DerOctetString(new byte[]{42}))
		]);
		var san = new SAN(names.GetEncoded());
		Assert.Equal("élise@example.org",Assert.Single(san.Utf8Mailboxes));
		Assert.Equal(("id","1.2.4"),Assert.Single(san.PermanentIdentifiers));
		Assert.Equal(2,san.otherNames.unknown.Count);
		Assert.All(san.otherNames.unknown, n => Assert.Equal("1.2.3",n.TypeID.Id));
		Assert.Equal("first",DerUtf8String.GetInstance(san.otherNames.unknown[0].Value).GetString());
		Assert.Equal(new byte[]{42},Asn1OctetString.GetInstance(san.otherNames.unknown[1].Value).GetOctets());
	}

	[Fact]
	public void RawAndWrapped() {
		var cert = LaunchSettings.GetCert();
		var raw = cert.Extensions["2.5.29.17"]!.RawData;
		var ext = new X509SubjectAlternativeNameExtension(raw);
		Assert.Equal(FASCN.FromCertificate(cert).agencyCode.Digits,FASCN.FromSAN(ext).agencyCode.Digits);
		Assert.Equal(new SAN(cert).First.PrincipalName,new SAN(new DerOctetString(raw).GetEncoded()).First.PrincipalName);
		Assert.NotNull(new SAN(Convert.FromHexString("3004A3023000")).First.X400Address);
		Assert.ThrowsAny<IOException>(()=>new SAN(new byte[]{48,1}));
	}

	[Fact]
	public void PemPathsAndMissingSan() {
		using var key = ECDsa.Create();
		var request = new CertificateRequest("CN=test",key,HashAlgorithmName.SHA256);
		using var cert = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
		var dir = Directory.CreateTempSubdirectory();
		try {
			var path = Path.Combine(dir.FullName,"cert.pem");
			File.WriteAllText(path, cert.ExportCertificatePem());
			File.WriteAllText(path+".key",key.ExportPkcs8PrivateKeyPem());
			using var loaded = LaunchSettings.LoadFile(path,path+".key",null);
			Assert.True(loaded.HasPrivateKey);
			Assert.Throws<InvalidOperationException>(()=>new SAN(loaded));
			Assert.Throws<InvalidOperationException>(()=>FASCN.FromCertificate(loaded));
		} finally { dir.Delete(true); }
	}
}
