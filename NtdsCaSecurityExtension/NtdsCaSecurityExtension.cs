using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SecurityDataParsers.NtdsCaSecurityExtension;

/// <summary>MS-WCCE object SID metadata. No chain or identity validation is performed.</summary>
public sealed class NtdsCaSecurityExtension {
	/// <summary>AD CS security extension identifier.</summary>
	public const string Oid = "1.3.6.1.4.1.311.25.2";
	/// <summary>SID as encoded by the issuer.</summary>
	public string Sid { get; }
	private NtdsCaSecurityExtension(string sid) => Sid = sid;

	/// <summary>Returns null if absent. Rejects malformed or duplicate extensions.</summary>
	public static NtdsCaSecurityExtension? FromCertificate(X509Certificate2 certificate) {
		NtdsCaSecurityExtension? result = null;
		foreach (var extension in certificate.Extensions) {
			if (extension.Oid?.Value != Oid) continue;
			if (result != null) throw new FormatException("Duplicate NTDS extension");
			result = FromExtension(extension);
		}
		return result;
	}

	/// <summary>Checks the extension OID and parses its DER value.</summary>
	public static NtdsCaSecurityExtension FromExtension(X509Extension extension) =>
		extension.Oid?.Value == Oid && TryParse(extension.RawData, out var result)
			? result : throw new FormatException("Invalid NTDS extension");

	private static ReadOnlySpan<byte> Contents(ReadOnlySpan<byte> input, Asn1Tag tag) {
		AsnDecoder.ReadSequence(input, AsnEncodingRules.DER, out int offset, out int length, out int used, tag);
		if (used != input.Length) throw new AsnContentException();
		return input.Slice(offset, length);
	}

	/// <summary>Parses exactly one tagged OtherName from extension RawData.</summary>
	public static bool TryParse(ReadOnlySpan<byte> rawData,
		[System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out NtdsCaSecurityExtension? result) {
		result = null;
		if (rawData.Length > 256) return false;
		try {
			var tag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
			var name = Contents(Contents(rawData, Asn1Tag.Sequence), tag);
			// Complete DER OBJECT IDENTIFIER 1.3.6.1.4.1.311.25.2.1
			ReadOnlySpan<byte> oid = [6,10,43,6,1,4,1,130,55,25,2,1];
			if (!name.StartsWith(oid)) return false;
			var value = Contents(name[oid.Length..], tag);
			if (!AsnDecoder.TryReadPrimitiveOctetString(value, AsnEncodingRules.DER, out var sid, out int used)
				|| used != value.Length || !ValidSid(sid)) return false;
			result = new(Encoding.ASCII.GetString(sid));
			return true;
		} catch (AsnContentException) { return false; }
	}

	private static bool Decimal(ReadOnlySpan<byte> s) =>
		// MS-DTYP 2.4.2.1 allows zero itself but forbids decimal zero padding.
		s.Length is >= 1 and <= 10 && (s.Length == 1 || s[0] != (byte)'0')
		&& !s.ContainsAnyExceptInRange((byte)'0', (byte)'9')
		&& uint.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out _);

	private static bool ValidSid(ReadOnlySpan<byte> sid) {
		if (!sid.StartsWith("S-1-"u8)) return false;
		var fields = sid[4..];
		int count = 0;
		foreach (var range in fields.Split((byte)'-')) {
			var part = fields[range];
			if (++count > 16) return false;
			if (count == 1 && part.StartsWith("0x"u8)) {
				if (part.Length != 14 || part.Contains((byte)0) ||
					!ulong.TryParse(part[2..], NumberStyles.AllowHexSpecifier,
						CultureInfo.InvariantCulture, out var authority) || authority <= uint.MaxValue) return false;
			} else if (!Decimal(part)) return false;
		}
		return count >= 2;
	}
}
