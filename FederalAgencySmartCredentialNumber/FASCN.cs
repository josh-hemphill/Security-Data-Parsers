using System.Collections.ObjectModel;
using AsnUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using static SecurityDataParsers.FederalAgencySmartCredentialNumber.Segments;

/*
	For info on the spec,
	See: https://www.cac.mil/Portals/53/Documents/CAC_NG_Implementation_Guide_v2.6.pdf
	See: https://www.cac.mil/Portals/53/Documents/ref1.c.i-CAC_End-Point_Implementation_Guide_v1-22.pdf
*/

namespace SecurityDataParsers.FederalAgencySmartCredentialNumber;
/// <summary>
/// Represents a Federal Agency Smart Credential Number (FASC-N) and provides methods to initialize it from various sources.
/// For info on the spec, see <see href="https://www.cac.mil/Portals/53/Documents/CAC_NG_Implementation_Guide_v2.6.pdf">CAC NG Implementation Guide v2.6</see> or
/// <see href="https://www.cac.mil/Portals/53/Documents/ref1.c.i-CAC_End-Point_Implementation_Guide_v1-22.pdf">CAC End-Point Implementation Guide v1-22</see>.
/// </summary>
public class FASCN {
	/// <summary>
	/// Initializes a new instance of the <see cref="FASCN"/> class from a string of joined series integers.
	/// </summary>
	/// <param name="joinedSeriesIntegers">The string of joined series integers.</param>
	public FASCN( string joinedSeriesIntegers ) {
		InitFromString( joinedSeriesIntegers );
	}

	/// <summary>
	/// Initializes a new instance of the <see cref="FASCN"/> class from a byte array of raw FASCN digits.
	/// </summary>
	/// <param name="raw">The byte array of raw FASCN digits.</param>
	public FASCN( byte[] raw ) {
		ArgumentNullException.ThrowIfNull(raw);
		Init( raw );
	}

	/// <summary>
	/// Initializes a new instance of the <see cref="FASCN"/> class from a GeneralNames object.
	/// </summary>
	/// <param name="SANExt">The GeneralNames object.</param>
	public FASCN( GeneralNames SANExt ) {
		InitFromExt( SANExt );
	}

	/// <summary>
	/// Initializes a new instance of the <see cref="FASCN"/> class from an X.509 certificate.
	/// </summary>
	/// <param name="cert">The X.509 certificate.</param>
	/// <returns>A new instance of the <see cref="FASCN"/> class.</returns>
	public static FASCN FromCertificate( System.Security.Cryptography.X509Certificates.X509Certificate2 cert ) {
		return FromBytes(CommonOids.SanBytes(cert));
	}
	/// <summary>
	/// Initializes a new instance of the <see cref="FASCN"/> class from an X.509 subject alternative name extension.
	/// </summary>
	/// <param name="SANExt">The X.509 subject alternative name extension.</param>
	/// <returns>A new instance of the <see cref="FASCN"/> class.</returns>
	public static FASCN FromSAN( System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension SANExt ) {
		return FromBytes(SANExt.RawData);
	}

	private static FASCN FromBytes(byte[] raw) =>
		new(GeneralNames.GetInstance(Asn1Object.FromByteArray(raw)));

	private void InitFromExt( GeneralNames SANExtNames ) {
		byte[] bits = Asn1OctetString.GetInstance( SANExtNames
			.GetNames()
			.Where( v => v.TagNo == GeneralName.OtherName )
			.Select( v => OtherName.GetInstance( v.Name ) )
			.Single( v => v.TypeID.Id == CommonOids.FASCN.Id )
			.Value )
				.GetOctets();

		Init( bits );
	}
	private void InitFromString( string joinedSeriesIntegers ) {

		byte[] canBeHex = Convert.FromHexString( joinedSeriesIntegers );
		if (joinedSeriesIntegers.Any( char.IsLetter )) {
			if (IsSegmentedHexValues( joinedSeriesIntegers ))
				SetFromDigits( joinedSeriesIntegers, true );
			else
				Init( canBeHex );
		} else {
			if (joinedSeriesIntegers.Length == 32) {
				SetFromDigits( joinedSeriesIntegers, false );
			} else
				throw new ArgumentException( "Invalid FASCN String: must be contiguous integers, contiguous hex integers, or hex encoded raw bytes" );
		}
	}

	/// <summary>
	/// The length of each BCD byte in bits.
	/// </summary>
	public const byte BCD_BYTE_LENGTH = 40;

	/// <summary>
	/// The length of each BCD digit in bits.
	/// </summary>
	public const byte BCD_BIT_LENGTH = 5;

	/// <summary>
	/// The total length of the FASCN in bits.
	/// </summary>
	public const int BITS_LENGTH = BCD_BIT_LENGTH * BCD_BYTE_LENGTH;

	/// <summary>
	/// The agency code segment of the FASCN.
	/// </summary>
	public readonly AgencyCode agencyCode = new();

	/// <summary>
	/// The system code segment of the FASCN.
	/// </summary>
	public readonly SystemCode systemCode = new();

	/// <summary>
	/// The credential number segment of the FASCN.
	/// </summary>
	public readonly CredentialNumber credentialNumber = new();

	/// <summary>
	/// The credential series segment of the FASCN.
	/// </summary>
	public readonly CredentialSeries credentialSeries = new();

	/// <summary>
	/// The individual credential issue segment of the FASCN.
	/// </summary>
	public readonly IndividualCredentialIssue individualCredentialIssue = new();

	/// <summary>
	/// The person identifier segment of the FASCN.
	/// </summary>
	public readonly PersonIdentifier personIdentifier = new();

	/// <summary>
	/// The organizational category segment of the FASCN.
	/// </summary>
	public readonly OrganizationalCategory organizationalCategory = new();

	/// <summary>
	/// The organization identifier segment of the FASCN.
	/// </summary>
	public readonly OrganizationIdentifier organizationIdentifier = new();

	/// <summary>
	/// The person or organization association category segment of the FASCN.
	/// </summary>
	public readonly PersonOrOrganizationAssociationCategory personOrOrganizationAssociationCategory = new();


	/// <summary>
	/// Returns the name of the organization identifier type based on the organizational category segment of the FASCN.
	/// </summary>
	/// <returns>The name of the organization identifier type.</returns>
	public string GetOrgIdTypeName() {
		return organizationalCategory?.Digits != null ?
		 OrgIdTypeNameMap.GetValueOrDefault( organizationalCategory.Digits[0], "Unknown" ) : "";
	}

	/// <summary>
	/// A dictionary that maps the first digit of the organizational category segment of the FASCN to the name of the organization identifier type.
	/// </summary>
	public static readonly ReadOnlyDictionary<byte, string> OrgIdTypeNameMap = new( new Dictionary<byte, string>() {
			{  1, "NIST SP800-87 Agency Code" },
			{  2, "State Code" },
			{  3, "Company Code" },
			{  4, "Numeric Country Code" },
		} );

	/// <summary>
	/// The series of properties that make up the FASCN.
	/// </summary>
	public ISegment[] PropertySeries => Fields.Where(f => f.Select != null).Select(f => f.Select!(this)).ToArray();

	private bool IsSegmentedHexValues( string b ) {
		int i = -1;
		return PropertySeries.All( v => {
			i++;
			return v is FlagSegment f ? b[i] == f.MustEqual.ToString( "X" )[0] : char.IsDigit( b[i] );
		} );
	}
	private void SetFromDigits( string digits, bool hasSeparators ) {
		int i = 0;
		foreach (ISegment v in PropertySeries.Where( k => !(k is FlagSegment && hasSeparators) )) {
			if (v is IValueSegment f) {
				for (int d = 0; d < v.Length; d++) {
					f.Digits[d] = byte.Parse( digits[i].ToString(), System.Globalization.NumberStyles.HexNumber );
					i++;
				}
			}
			i++;
		}
	}

	/// <summary>
	/// Exception thrown when there is a bit length mismatch in a FASCN segment.
	/// </summary>
	public class FASCNSegmentBitsMismatch : Exception {
		/// <summary>
		/// Initializes a new instance of the <see cref="FASCNSegmentBitsMismatch"/> class.
		/// </summary>
		public FASCNSegmentBitsMismatch() {
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="FASCNSegmentBitsMismatch"/> class with a specified error message.
		/// </summary>
		/// <param name="message">The message that describes the error.</param>
		public FASCNSegmentBitsMismatch( string message )
			: base( message ) {
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="FASCNSegmentBitsMismatch"/> class with a specified error message and a reference to the inner exception that is the cause of this exception.
		/// </summary>
		/// <param name="message">The message that describes the error.</param>
		/// <param name="inner">The exception that is the cause of the current exception.</param>
		public FASCNSegmentBitsMismatch( string message, Exception inner )
			: base( message, inner ) {
		}
	}

	internal readonly record struct Field(string Name, int Offset, int Width, Func<FASCN, ISegment>? Select);

	// Bit offsets relative to the start sentinel. Each symbol includes odd parity.
	private static readonly Field[] Fields = [
		new("StartSentinel", 0, 5, static _ => StartSentinel),
		new("AgencyCode", 5, 20, static f => f.agencyCode),
		new("SeparatorAfterAgencyCode", 25, 5, static _ => FieldSeparator),
		new("SystemCode", 30, 20, static f => f.systemCode),
		new("SeparatorAfterSystemCode", 50, 5, static _ => FieldSeparator),
		new("CredentialNumber", 55, 30, static f => f.credentialNumber),
		new("SeparatorAfterCredentialNumber", 85, 5, static _ => FieldSeparator),
		new("CredentialSeries", 90, 5, static f => f.credentialSeries),
		new("SeparatorAfterCredentialSeries", 95, 5, static _ => FieldSeparator),
		new("IndividualCredentialIssue", 100, 5, static f => f.individualCredentialIssue),
		new("SeparatorAfterIndividualCredentialIssue", 105, 5, static _ => FieldSeparator),
		new("PersonIdentifier", 110, 50, static f => f.personIdentifier),
		new("OrganizationalCategory", 160, 5, static f => f.organizationalCategory),
		new("OrganizationIdentifier", 165, 20, static f => f.organizationIdentifier),
		new("PersonOrOrganizationAssociationCategory", 185, 5, static f => f.personOrOrganizationAssociationCategory),
		new("EndSentinel", 190, 5, static _ => EndSentinel),
		new("LongitudinalRedundancyCheck", 195, 5, null)
	];
	internal static ReadOnlySpan<Field> Layout => Fields;

	internal static int Symbol(ReadOnlySpan<byte> raw, int offset) {
		int value = 0;
		for (int bit = 0; bit < 5; bit++) {
			int pos = offset + bit;
			value |= ((raw[pos / 8] >> (7 - pos % 8)) & 1) << bit;
		}
		return (System.Numerics.BitOperations.PopCount((uint)value) & 1) == 1 ? value & 15 : -1;
	}

	/// <summary>Whether the final check symbol has odd parity and matches longitudinal column parity.</summary>
	public bool? HasValidLrc { get; private set; }

	private void Init(ReadOnlySpan<byte> bits) {
		if (bits.Length > 256) throw new InvalidDataException("FASC-N exceeds input limit");
		int start = 0;
		int last = bits.Length * 8 - Layout[^1].Offset; // Legacy padded inputs can omit part of the LRC.
		while (start <= last && Symbol(bits, start) != StartSentinel.MustEqual) start++;
		if (start > last) throw new InvalidDataException("Missing or truncated FASC-N");

		int check = 0;
		foreach (var field in Layout) {
			var segment = field.Select?.Invoke(this);
			if (segment == null) {
				HasValidLrc = bits.Length * 8 - start < BITS_LENGTH ? null : Symbol(bits, start + field.Offset) == check;
				continue;
			}
			byte[]? digits = segment is IValueSegment ? new byte[field.Width / 5] : null;
			for (int bit = 0; bit < field.Width; bit += 5) {
				int value = Symbol(bits, start + field.Offset + bit);
				if (segment is FlagSegment flag) {
					if (value != flag.MustEqual) throw new InvalidDataException("Invalid " + field.Name);
				} else {
					if ((uint)value > 9) throw new FASCNSegmentBitsMismatch("Invalid " + field.Name);
					digits![bit / 5] = (byte)value;
				}
				check ^= value;
			}
			if (segment is IValueSegment data) data.Digits = digits!;
		}
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
	}
	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	/// <param name="individualCredentialIssue">The individual credential issue segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries,
		out IndividualCredentialIssue individualCredentialIssue
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
		individualCredentialIssue = this.individualCredentialIssue;
	}
	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	/// <param name="individualCredentialIssue">The individual credential issue segment.</param>
	/// <param name="personIdentifier">The person identifier segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries,
		out IndividualCredentialIssue individualCredentialIssue,
		out PersonIdentifier personIdentifier

	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
		individualCredentialIssue = this.individualCredentialIssue;
		personIdentifier = this.personIdentifier;
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	/// <param name="individualCredentialIssue">The individual credential issue segment.</param>
	/// <param name="personIdentifier">The person identifier segment.</param>
	/// <param name="organizationalCategory">The organizational category segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries,
		out IndividualCredentialIssue individualCredentialIssue,
		out PersonIdentifier personIdentifier,
		out OrganizationalCategory organizationalCategory
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
		individualCredentialIssue = this.individualCredentialIssue;
		personIdentifier = this.personIdentifier;
		organizationalCategory = this.organizationalCategory;
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	/// <param name="individualCredentialIssue">The individual credential issue segment.</param>
	/// <param name="personIdentifier">The person identifier segment.</param>
	/// <param name="organizationalCategory">The organizational category segment.</param>
	/// <param name="organizationIdentifier">The organization identifier segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries,
		out IndividualCredentialIssue individualCredentialIssue,
		out PersonIdentifier personIdentifier,
		out OrganizationalCategory organizationalCategory,
		out OrganizationIdentifier organizationIdentifier
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
		individualCredentialIssue = this.individualCredentialIssue;
		personIdentifier = this.personIdentifier;
		organizationalCategory = this.organizationalCategory;
		organizationIdentifier = this.organizationIdentifier;
	}

	/// <summary>
	/// Deconstructs the FASCN into its individual segments.
	/// </summary>
	/// <param name="agencyCode">The agency code segment.</param>
	/// <param name="systemCode">The system code segment.</param>
	/// <param name="credentialNumber">The credential number segment.</param>
	/// <param name="credentialSeries">The credential series segment.</param>
	/// <param name="individualCredentialIssue">The individual credential issue segment.</param>
	/// <param name="personIdentifier">The person identifier segment.</param>
	/// <param name="organizationalCategory">The organizational category segment.</param>
	/// <param name="organizationIdentifier">The organization identifier segment.</param>
	/// <param name="personOrOrganizationAssociationCategory">The person or organization association category segment.</param>
	public void Deconstruct(
		out AgencyCode agencyCode,
		out SystemCode systemCode,
		out CredentialNumber credentialNumber,
		out CredentialSeries credentialSeries,
		out IndividualCredentialIssue individualCredentialIssue,
		out PersonIdentifier personIdentifier,
		out OrganizationalCategory organizationalCategory,
		out OrganizationIdentifier organizationIdentifier,
		out PersonOrOrganizationAssociationCategory personOrOrganizationAssociationCategory
	) {
		agencyCode = this.agencyCode;
		systemCode = this.systemCode;
		credentialNumber = this.credentialNumber;
		credentialSeries = this.credentialSeries;
		individualCredentialIssue = this.individualCredentialIssue;
		personIdentifier = this.personIdentifier;
		organizationalCategory = this.organizationalCategory;
		organizationIdentifier = this.organizationIdentifier;
		personOrOrganizationAssociationCategory = this.personOrOrganizationAssociationCategory;
	}
}
