using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using SecurityDataParsers.CertificateMetadata;
using Ext = SecurityDataParsers.CertificateMetadata.Extensions;

public class MetadataTests {
	[Fact]
	public void TemplatesAndRelated() {
		X509Extension Template(string hex) => new("1.3.6.1.4.1.311.21.7",Convert.FromHexString(hex),false);
		Assert.Equal(new TemplateInfo("1.2.3",null,null),Ext.Template(Template("300406022A03")));
		Assert.Equal(new TemplateInfo("1.2.3",1,2),Ext.Template(Template("300A06022A03020101020102")));
		Assert.Throws<AsnContentException>(()=>Ext.Template(Template("300706022A030201FF")));
		Assert.Throws<AsnContentException>(()=>Ext.Template(Template("310406022A03")));
		Assert.Throws<AsnContentException>(() => Ext.Template(Template("30810406022A03")));
		Assert.Throws<ArgumentException>(()=>Ext.TemplateName(Template("3000")));
		foreach (string name in new[]{"0C0141","1E020041"})
			Assert.Equal("A",Ext.TemplateName(new("1.3.6.1.4.1.311.20.2",Convert.FromHexString(name),false)));
		var related = Ext.Related(new("1.3.6.1.5.5.7.1.36",Convert.FromHexString("302F300B06096086480165030402010420"+new string('0',64)),false));
		Assert.Equal("2.16.840.1.101.3.4.2.1",related.HashOid);
		Assert.Equal(32, related.Digest.Length);
		Assert.Throws<AsnContentException>(() => Ext.Related(new("1.3.6.1.5.5.7.1.36", Convert.FromHexString("3000"),false)));
		Assert.Throws<AsnContentException>(() => Ext.TemplateName(new("1.3.6.1.4.1.311.20.2", Convert.FromHexString("0500"),false)));
	}

	[Fact]
	public void Rfc9881() {
		var pem = File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"ml.pem"));
		var der = Convert.FromBase64String(pem.Split("-----")[2]);
		var parsed = CertificateAlgorithms.Parse(der);
		Assert.True(parsed.SignaturesMatch);
		Assert.Equal("44",parsed.SubjectKey.ParameterSet);
		Assert.Equal("ML-DSA",parsed.Signature.Family);
		Assert.Throws<AsnContentException>(()=>CertificateAlgorithms.Parse(der[..^1]));
		Assert.Throws<ArgumentOutOfRangeException>(()=>CertificateAlgorithms.Parse(new byte[1048577]));
	}

	[Theory]
	[InlineData("2.16.840.1.101.3.4.4.1","ML-KEM")]
	[InlineData("2.16.840.1.101.3.4.3.20","SLH-DSA")]
    // RFC 9909 section 5 explicitly defines HashSLH-DSA public key identifiers.
	[InlineData("2.16.840.1.101.3.4.3.35","HashSLH-DSA")]
	[InlineData("1.3.6.1.5.5.7.6.54","Composite ML-DSA")]
	[InlineData("1.2.3","Unknown")]
	public void MixedRoles(string oid,string family) {
		byte[] Make(bool parameters, string signature = "2.16.840.1.101.3.4.3.17") {
			var w = new AsnWriter(AsnEncodingRules.DER);
			void Algorithm(string id,bool param=false) {
				using (w.PushSequence()) { w.WriteObjectIdentifier(id); if(param) w.WriteNull(); }
			}
			using (w.PushSequence()) {
				using (w.PushSequence()) {
					w.WriteInteger(1);
					Algorithm("1.2.840.113549.1.1.11",true);
					for(int i=0;i<3;i++) using(w.PushSequence()) {}
					using(w.PushSequence()) { Algorithm(oid,parameters); w.WriteBitString([1]); }
				}
				Algorithm(signature);
				w.WriteBitString([1]);
			}
			return w.Encode();
		}
		var result = CertificateAlgorithms.Parse(Make(false));
		Assert.False(result.SignaturesMatch);
		Assert.Throws<AsnContentException>(()=>CertificateAlgorithms.Parse(Make(false,"2.16.840.1.101.3.4.4.1")));
		Assert.Equal(family,result.SubjectKey.Family);
		if(family=="Unknown") Assert.Equal(2,CertificateAlgorithms.Parse(Make(true)).SubjectKey.Parameters.Length);
		else Assert.Throws<AsnContentException>(()=>CertificateAlgorithms.Parse(Make(true)));
	}

	[Fact]
	public void ConflictingTemplatesStayIndependent() {
		var extensions = new X509ExtensionCollection {
			new X509Extension("1.3.6.1.4.1.311.20.2", Convert.FromHexString("0C05312E322E39"), false),
			new X509Extension("1.3.6.1.4.1.311.21.7", Convert.FromHexString("300706022A03020101"), false)
		};
		Assert.Equal("1.2.9", Ext.TemplateName(extensions["1.3.6.1.4.1.311.20.2"]!));
		Assert.Equal(new TemplateInfo("1.2.3", 1, null), Ext.Template(extensions["1.3.6.1.4.1.311.21.7"]!));
	}
}
