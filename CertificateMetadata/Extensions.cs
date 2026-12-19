using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace SecurityDataParsers.CertificateMetadata;

/// <summary>AD CS template identifiers and optional revisions.</summary>
public sealed record TemplateInfo(string Oid, uint? Major, uint? Minor);
/// <summary>RFC 9763 digest metadata. No certificate relationship is verified.</summary>
public sealed record RelatedCertificate(string HashOid, ReadOnlyMemory<byte> Digest);

/// <summary>Independent extension decoders for AD CS and related certificate metadata.</summary>
public static class Extensions {
	private static AsnReader Reader(X509Extension extension, string oid) {
		if (extension.Oid?.Value != oid) throw new ArgumentException("Unexpected extension OID");
		return new(extension.RawData, AsnEncodingRules.DER);
	}

	/// <summary>Reads the legacy template name.</summary>
	public static string TemplateName(X509Extension extension) {
		var reader = Reader(extension, "1.3.6.1.4.1.311.20.2");
		var name = reader.ReadCharacterString(reader.PeekTag().TagValue == (int)UniversalTagNumber.BMPString
			? UniversalTagNumber.BMPString : UniversalTagNumber.UTF8String);
		reader.ThrowIfNotEmpty();
		return name;
	}

	/// <summary>Reads a template OID and optional version numbers.</summary>
	public static TemplateInfo Template(X509Extension extension) {
		var reader = Reader(extension, "1.3.6.1.4.1.311.21.7");
		var seq = reader.ReadSequence();
		reader.ThrowIfNotEmpty();
		uint? Version() {
			if (!seq.HasData) return null;
			return seq.TryReadUInt32(out var version) ? version : throw new AsnContentException();
		}
		var result = new TemplateInfo(seq.ReadObjectIdentifier(), Version(), Version());
		seq.ThrowIfNotEmpty();
		return result;
	}

	/// <summary>Reads the digest algorithm and octets of a RelatedCertificate.</summary>
	public static RelatedCertificate Related(X509Extension extension) {
		var reader = Reader(extension, "1.3.6.1.5.5.7.1.36");
		var seq = reader.ReadSequence();
		reader.ThrowIfNotEmpty();
		var algorithm = seq.ReadSequence();
		string oid = algorithm.ReadObjectIdentifier();
		if (algorithm.HasData) algorithm.ReadEncodedValue();
		algorithm.ThrowIfNotEmpty();
		var digest = seq.ReadOctetString();
		seq.ThrowIfNotEmpty();
		return new(oid, digest);
	}
}
