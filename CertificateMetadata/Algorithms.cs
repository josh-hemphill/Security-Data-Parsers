using System.Formats.Asn1;

namespace SecurityDataParsers.CertificateMetadata;

/// <summary>Algorithm metadata. Unknown identifiers retain their DER parameters.</summary>
public sealed record Algorithm(string Oid, string Family, string? ParameterSet, ReadOnlyMemory<byte> Parameters) {
	internal static Algorithm Read(AsnReader parent, bool signature) {
		var seq = parent.ReadSequence();
		string oid = seq.ReadObjectIdentifier();
		var parameters = seq.HasData ? seq.ReadEncodedValue().ToArray() : Array.Empty<byte>();
		seq.ThrowIfNotEmpty();
		if (!Known.TryGetValue(oid, out var description)) return new(oid, "Unknown", null, parameters);
		if (parameters.Length != 0 || (signature && description.Family == "ML-KEM"))
			throw new AsnContentException("Invalid algorithm parameters or role");
		return new(oid, description.Family, description.Set, parameters);
	}

	private static readonly Dictionary<string, (string Family, string Set)> Known = new() {
		["2.16.840.1.101.3.4.3.17"] = ("ML-DSA", "44"),
		["2.16.840.1.101.3.4.3.18"] = ("ML-DSA", "65"),
		["2.16.840.1.101.3.4.3.19"] = ("ML-DSA", "87"),
		["2.16.840.1.101.3.4.4.1"] = ("ML-KEM", "512"),
		["2.16.840.1.101.3.4.4.2"] = ("ML-KEM", "768"),
		["2.16.840.1.101.3.4.4.3"] = ("ML-KEM", "1024"),
		["2.16.840.1.101.3.4.3.20"] = ("SLH-DSA", "SHA2-128s"),
		["2.16.840.1.101.3.4.3.35"] = ("HashSLH-DSA", "SHA2-128s"),
		["2.16.840.1.101.3.4.3.21"] = ("SLH-DSA", "SHA2-128f"),
		["2.16.840.1.101.3.4.3.36"] = ("HashSLH-DSA", "SHA2-128f"),
		["2.16.840.1.101.3.4.3.22"] = ("SLH-DSA", "SHA2-192s"),
		["2.16.840.1.101.3.4.3.37"] = ("HashSLH-DSA", "SHA2-192s"),
		["2.16.840.1.101.3.4.3.23"] = ("SLH-DSA", "SHA2-192f"),
		["2.16.840.1.101.3.4.3.38"] = ("HashSLH-DSA", "SHA2-192f"),
		["2.16.840.1.101.3.4.3.24"] = ("SLH-DSA", "SHA2-256s"),
		["2.16.840.1.101.3.4.3.39"] = ("HashSLH-DSA", "SHA2-256s"),
		["2.16.840.1.101.3.4.3.25"] = ("SLH-DSA", "SHA2-256f"),
		["2.16.840.1.101.3.4.3.40"] = ("HashSLH-DSA", "SHA2-256f"),
		["2.16.840.1.101.3.4.3.26"] = ("SLH-DSA", "SHAKE-128s"),
		["2.16.840.1.101.3.4.3.41"] = ("HashSLH-DSA", "SHAKE-128s"),
		["2.16.840.1.101.3.4.3.27"] = ("SLH-DSA", "SHAKE-128f"),
		["2.16.840.1.101.3.4.3.42"] = ("HashSLH-DSA", "SHAKE-128f"),
		["2.16.840.1.101.3.4.3.28"] = ("SLH-DSA", "SHAKE-192s"),
		["2.16.840.1.101.3.4.3.43"] = ("HashSLH-DSA", "SHAKE-192s"),
		["2.16.840.1.101.3.4.3.29"] = ("SLH-DSA", "SHAKE-192f"),
		["2.16.840.1.101.3.4.3.44"] = ("HashSLH-DSA", "SHAKE-192f"),
		["2.16.840.1.101.3.4.3.30"] = ("SLH-DSA", "SHAKE-256s"),
		["2.16.840.1.101.3.4.3.45"] = ("HashSLH-DSA", "SHAKE-256s"),
		["2.16.840.1.101.3.4.3.31"] = ("SLH-DSA", "SHAKE-256f"),
		["2.16.840.1.101.3.4.3.46"] = ("HashSLH-DSA", "SHAKE-256f"),
		["1.3.6.1.5.5.7.6.37"] = ("Composite ML-DSA", "MLDSA44-RSA2048-PSS-SHA256"),
		["1.3.6.1.5.5.7.6.38"] = ("Composite ML-DSA", "MLDSA44-RSA2048-PKCS15-SHA256"),
		["1.3.6.1.5.5.7.6.39"] = ("Composite ML-DSA", "MLDSA44-Ed25519-SHA512"),
		["1.3.6.1.5.5.7.6.40"] = ("Composite ML-DSA", "MLDSA44-ECDSA-P256-SHA256"),
		["1.3.6.1.5.5.7.6.41"] = ("Composite ML-DSA", "MLDSA65-RSA3072-PSS-SHA512"),
		["1.3.6.1.5.5.7.6.42"] = ("Composite ML-DSA", "MLDSA65-RSA3072-PKCS15-SHA512"),
		["1.3.6.1.5.5.7.6.43"] = ("Composite ML-DSA", "MLDSA65-RSA4096-PSS-SHA512"),
		["1.3.6.1.5.5.7.6.44"] = ("Composite ML-DSA", "MLDSA65-RSA4096-PKCS15-SHA512"),
		["1.3.6.1.5.5.7.6.45"] = ("Composite ML-DSA", "MLDSA65-ECDSA-P256-SHA512"),
		["1.3.6.1.5.5.7.6.46"] = ("Composite ML-DSA", "MLDSA65-ECDSA-P384-SHA512"),
		["1.3.6.1.5.5.7.6.47"] = ("Composite ML-DSA", "MLDSA65-ECDSA-brainpoolP256r1-SHA512"),
		["1.3.6.1.5.5.7.6.48"] = ("Composite ML-DSA", "MLDSA65-Ed25519-SHA512"),
		["1.3.6.1.5.5.7.6.49"] = ("Composite ML-DSA", "MLDSA87-ECDSA-P384-SHA512"),
		["1.3.6.1.5.5.7.6.50"] = ("Composite ML-DSA", "MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
		["1.3.6.1.5.5.7.6.51"] = ("Composite ML-DSA", "MLDSA87-Ed448-SHAKE256"),
		["1.3.6.1.5.5.7.6.52"] = ("Composite ML-DSA", "MLDSA87-RSA3072-PSS-SHA512"),
		["1.3.6.1.5.5.7.6.53"] = ("Composite ML-DSA", "MLDSA87-RSA4096-PSS-SHA512"),
		["1.3.6.1.5.5.7.6.54"] = ("Composite ML-DSA", "MLDSA87-ECDSA-P521-SHA512"),
	};
}

/// <summary>Provider-independent certificate algorithm inspection, without signature verification.</summary>
public sealed record CertificateAlgorithms(Algorithm SubjectKey, Algorithm TbsSignature, Algorithm Signature) {
	/// <summary>Compares both the OID and encoded parameters.</summary>
	public bool SignaturesMatch => TbsSignature.Oid == Signature.Oid &&
		TbsSignature.Parameters.Span.SequenceEqual(Signature.Parameters.Span);

	/// <summary>Reads DER certificates up to 1 MiB. Unrelated certificate fields are skipped.</summary>
	public static CertificateAlgorithms Parse(ReadOnlyMemory<byte> der) {
		if (der.Length > 1 << 20) throw new ArgumentOutOfRangeException(nameof(der));
		var reader = new AsnReader(der, AsnEncodingRules.DER);
		var cert = reader.ReadSequence();
		reader.ThrowIfNotEmpty();
		var tbs = cert.ReadSequence();
		if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
			tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
		tbs.ReadIntegerBytes();
		var inner = Algorithm.Read(tbs, true);
		tbs.ReadSequence(); // issuer
		tbs.ReadSequence(); // validity
		tbs.ReadSequence(); // subject
		var spki = tbs.ReadSequence();
		var key = Algorithm.Read(spki, false);
		spki.ReadBitString(out _);
		spki.ThrowIfNotEmpty();
		var outer = Algorithm.Read(cert, true);
		cert.ReadBitString(out _);
		cert.ThrowIfNotEmpty();
		return new(key, inner, outer);
	}
}
