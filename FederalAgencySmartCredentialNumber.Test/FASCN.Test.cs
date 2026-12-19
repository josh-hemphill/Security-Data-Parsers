
using BinaryUtils;

namespace SecurityDataParsers.FederalAgencySmartCredentialNumber.Test;

public class FederalAgencySmartCredentialNumberTest {
	private static class SampleData {
		public static readonly string exampleFascnAsBitString = new( """
		11010 00001 00001 11001 01000 10110 00001 00001
		00001 10000 10110 00001 10011 01000 00100 00100
		01101 10110 00001 10110 10000 10110 10000 10000
		10000 01000 01000 01000 11001 11001 11001 11001
		10000 10000 01000 01000 11001 01000 11111 11100
		""".Where( ch => !char.IsWhiteSpace( ch ) ).ToArray() );

		public static class ExampleVariationData {
			public static readonly byte[] bareFASCN = Binary.BitStrToByteArr( exampleFascnAsBitString );
			public static readonly byte[] paddedFASCN = Binary.BitStrToByteArr( $"111111111{exampleFascnAsBitString}11" );
			public static readonly byte[] paddedOnlyStartFASCN = Binary.BitStrToByteArr( $"11111111111{exampleFascnAsBitString}" );
			public static readonly byte[] paddedOnlyEndFASCN = Binary.BitStrToByteArr( $"{exampleFascnAsBitString}11111111111" );
		}

		public static class FieldValues {
			public static readonly byte[] AgencyCode = Binary.IntStrToByteArr( "0032" );
			public static readonly byte[] SystemCode = Binary.IntStrToByteArr( "0001" );
			public static readonly byte[] CredentialNumber = Binary.IntStrToByteArr( "092446" );
			public static readonly byte[] CredentialSeries = Binary.IntStrToByteArr( "0" );
			public static readonly byte[] IndividualCredentialIssue = Binary.IntStrToByteArr( "1" );
			public static readonly byte[] PersonIdentifier = Binary.IntStrToByteArr( "1112223333" );
			public static readonly byte[] OrganizationalCategory = Binary.IntStrToByteArr( "1" );
			public static readonly byte[] OrganizationIdentifier = Binary.IntStrToByteArr( "1223" );
			public static readonly byte[] PersonOrOrganizationAssociationCategory = Binary.IntStrToByteArr( "2" );
		}
	}
	[Theory]
	[InlineData("bare")]
	[InlineData("padded")]
	[InlineData("prefix")]
	[InlineData("suffix")]
	public void FASCN_BitOffsets(string variant) {
		AssertFields(variant switch {
			"bare" => SampleData.ExampleVariationData.bareFASCN,
			"padded" => SampleData.ExampleVariationData.paddedFASCN,
			"prefix" => SampleData.ExampleVariationData.paddedOnlyStartFASCN,
			"suffix" => SampleData.ExampleVariationData.paddedOnlyEndFASCN,
			_ => throw new ArgumentOutOfRangeException(nameof(variant))
		});
	}

	private static void AssertFields(byte[] src) {
		FASCN fascn = new( src );

		Assert.Equal( fascn.agencyCode.Digits, SampleData.FieldValues.AgencyCode );
		Assert.Equal( fascn.systemCode.Digits, SampleData.FieldValues.SystemCode );
		Assert.Equal( fascn.credentialNumber.Digits, SampleData.FieldValues.CredentialNumber );
		Assert.Equal( fascn.credentialSeries.Digits, SampleData.FieldValues.CredentialSeries );
		Assert.Equal( fascn.individualCredentialIssue.Digits, SampleData.FieldValues.IndividualCredentialIssue );
		Assert.Equal( fascn.personIdentifier.Digits, SampleData.FieldValues.PersonIdentifier );
		Assert.Equal( fascn.organizationalCategory.Digits, SampleData.FieldValues.OrganizationalCategory );
		Assert.Equal( fascn.organizationIdentifier.Digits, SampleData.FieldValues.OrganizationIdentifier );
		Assert.Equal( fascn.personOrOrganizationAssociationCategory.Digits, SampleData.FieldValues.PersonOrOrganizationAssociationCategory );
	}

	[Fact]
	public void LayoutAndAlignment() {
		int next = 0;
		foreach(var field in FASCN.Layout) {
			Assert.Equal(next,field.Offset);
			next += field.Width;
		}
		Assert.Equal(200,next);
		foreach(int pad in new[]{0,1,2,3,4,5,6,7,9,11,257}) {
			string bits = new string('1',pad) + SampleData.exampleFascnAsBitString + "0000000";
			var bytes = Binary.BitStrToByteArr(bits);
			AssertFields(bytes);
			var parsed = new FASCN(bytes);
			Assert.Equal(16,parsed.PropertySeries.Length);
			Assert.True(parsed.HasValidLrc);
			Assert.Equal("NIST SP800-87 Agency Code", parsed.GetOrgIdTypeName());
		}
		Assert.Null(new FASCN(SampleData.ExampleVariationData.paddedOnlyStartFASCN).HasValidLrc);
	}

	[Fact]
	public void MalformedRecords() {
		var raw = SampleData.ExampleVariationData.bareFASCN;
		Assert.Throws<InvalidDataException>(() => new FASCN(new byte[257]));
		for(int i=0;i<raw.Length;i++) Assert.Throws<InvalidDataException>(()=>new FASCN(raw[..i]));
		byte[] Flip(int index,byte mask) {
			var bad = raw.ToArray();
			bad[index] ^= mask;
			return bad;
		}
		Assert.False(new FASCN(Flip(24,1)).HasValidLrc);
		// Change two data bits so odd parity still holds but the longitudinal check fails.
		var badCheck = Flip(24,6);
		Assert.True(FASCN.Symbol(badCheck,195) >= 0);
		Assert.False(new FASCN(badCheck).HasValidLrc);
		Assert.Throws<FASCN.FASCNSegmentBitsMismatch>(()=>new FASCN(Flip(1,64)));
		Assert.Throws<InvalidDataException>(()=>new FASCN(Flip(3,64)));
		var nonDecimal = Flip(0,2);
		nonDecimal[1] ^= 128;
		Assert.Throws<FASCN.FASCNSegmentBitsMismatch>(()=>new FASCN(nonDecimal));
	}

	[Fact]
	public void NamedLayoutMatchesWireSymbols() {
		// Independent expected values from the original 40-symbol wire fixture.
		(string Name, int Bit, string Symbols)[] expected = [
			("StartSentinel", 0, "B"),
			("AgencyCode", 5, "0032"),
			("SeparatorAfterAgencyCode", 25, "D"),
			("SystemCode", 30, "0001"),
			("SeparatorAfterSystemCode", 50, "D"),
			("CredentialNumber", 55, "092446"),
			("SeparatorAfterCredentialNumber", 85, "D"),
			("CredentialSeries", 90, "0"),
			("SeparatorAfterCredentialSeries", 95, "D"),
			("IndividualCredentialIssue", 100, "1"),
			("SeparatorAfterIndividualCredentialIssue", 105, "D"),
			("PersonIdentifier", 110, "1112223333"),
			("OrganizationalCategory", 160, "1"),
			("OrganizationIdentifier", 165, "1223"),
			("PersonOrOrganizationAssociationCategory", 185, "2"),
			("EndSentinel", 190, "F"),
			("LongitudinalRedundancyCheck", 195, "7")
		];
		Assert.Equal(expected.Length, FASCN.Layout.Length);
		for (int i = 0; i < expected.Length; i++) {
			var (name, bit, symbols) = expected[i];
			var field = FASCN.Layout[i];
			Assert.Equal((name, bit, symbols.Length * 5), (field.Name, field.Offset, field.Width));
			for (int j = 0; j < symbols.Length; j++) {
				int value = FASCN.Symbol(SampleData.ExampleVariationData.bareFASCN, bit + j * 5);
				Assert.Equal(symbols[j], "0123456789ABCDEF"[value]);
			}
		}
	}

	[Fact]
	public void HexRecordPreservesFieldOrderAndLeadingZeroes() {
		var card = new FASCN(Convert.ToHexString(SampleData.ExampleVariationData.bareFASCN));
		TestUtils.Deconstruction.AssertPrefixes(card, 2, card.agencyCode, card.systemCode,
			card.credentialNumber, card.credentialSeries, card.individualCredentialIssue,
			card.personIdentifier, card.organizationalCategory, card.organizationIdentifier,
			card.personOrOrganizationAssociationCategory);

		Assert.Equal((0, 0, 0, 1), card.systemCode.AsTuple());
		Assert.Equal((0, 9, 2, 4, 4, 6), card.credentialNumber.AsTuple());
		Assert.Equal(0, card.credentialSeries.AsTuple().Item1);
		Assert.Equal(1, card.individualCredentialIssue.AsTuple().Item1);
		Assert.Equal((1, 1, 1, 2, 2, 2, 3, 3, 3, 3), card.personIdentifier.AsTuple());
		Assert.Equal((1, 2, 2, 3), card.organizationIdentifier.AsTuple());
		Assert.Equal("Federal Government Agency", card.organizationalCategory.GetFriendlyName());
		Assert.Equal("Civil", card.personOrOrganizationAssociationCategory.GetFriendlyName());
		Assert.Equal("Unknown", card.agencyCode.GetFriendlyName());
		Assert.Throws<FormatException>(() => new FASCN("not hex"));
		Assert.Throws<ArgumentException>(() => new FASCN("1234"));
	}
}
