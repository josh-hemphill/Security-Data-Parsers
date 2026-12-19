using Org.BouncyCastle.Asn1;
using SecurityDataParsers.SubjectAlternativeName.X400Address;
using SecurityDataParsers.SubjectAlternativeName.X400Address.Standard;

namespace SecurityDataParsers.SubjectAlternativeName.Test;

public class X400Tests {
	// Decode the wire representation so a factory cannot simply return the original instance.
	static Asn1TaggedObject Tagged(Asn1Encodable value) =>
		Asn1TaggedObject.GetInstance(new DerTaggedObject(true, 0, value).GetEncoded());

	[Fact]
	public void CountryAndDomainChoicesPreserveTheirStringType() {
		var alpha = CountryName.GetInstance(Tagged(new CountryName("US")), true);
		var numeric = CountryName.GetInstance(Tagged(new CountryName("840".ToCharArray())), true);
		Assert.Equal("US", alpha.CountryCode?.GetString());
		Assert.Null(alpha.X121Code);
		Assert.Equal("840", numeric.X121Code?.GetString());
		Assert.Null(numeric.ISO3166Code);
		Assert.Throws<ArgumentException>(() => new CountryName("U"));
		Assert.Throws<ArgumentException>(() => CountryName.GetInstance(Tagged(alpha), false));

		var admin = new AdministrationDomainName(AdministrationDomainName.ContentTypeNumericString, "001");
		var domain = new PrivateDomainName(PrivateDomainName.ContentTypePrintableString, "Acme");
		Assert.Equal("001", AdministrationDomainName.GetInstance(Tagged(admin), true).X121Code?.GetString());
		Assert.Equal("Acme", PrivateDomainName.GetInstance(Tagged(domain), true).GetString());
		Assert.Equal("Acme", AdministrationDomainName.GetInstance(Tagged(new AdministrationDomainName("Acme")), true).GetString());
		Assert.Equal("001", PrivateDomainName.GetInstance(Tagged(new PrivateDomainName(0, "001")), true).X121Code?.GetString());
		Assert.Throws<ArgumentException>(() => new PrivateDomainName(2, "invalid"));
		Assert.Throws<ArgumentException>(() => new AdministrationDomainName(2, "invalid"));
	}

	[Fact]
	public void AddressAndOrganizationLengthBoundariesSurviveDerEncoding() {
		foreach (int length in new[] { 0, 1, 15, 16, 17, 22, 23 }) {
			string digits = new('1', length);
			string name = new('A', length);
			var network = NetworkAddress.GetInstance(Tagged(new NetworkAddress(digits)), true);
			var organization = OrganizationName.GetInstance(Tagged(new OrganizationName(name)), true);
			Assert.Equal(digits, network.GetString());
			Assert.Equal(name, organization.GetString());
			Assert.Equal(length is >= 1 and <= 16, network.CanBeBaseAddress);
			Assert.Equal(length is >= 16 and <= 22, network.CanBeExtendedAddress);
			Assert.Equal(length is >= 1 and <= 16, organization.CanBeOrgName);
			Assert.Equal(length is >= 1 and <= 22, organization.CanBeTeletex);
		}
		Assert.Throws<ArgumentException>(() => NetworkAddress.GetInstance(new DerPrintableString("123")));
		Assert.Throws<ArgumentException>(() => OrganizationName.GetInstance(new DerNumericString("123")));
	}

	[Fact]
	public void AttributeSequencesPreserveOrderAndRejectInvalidElements() {
		var units = OrganizationalUnitNames.GetInstance(Tagged(new OrganizationalUnitNames(new[] { "HQ", "IT" })), true);
		Assert.Equal(2, units.Count);
		Assert.Equal("HQ", units[0].GetString());
		Assert.Equal("IT", units[1].GetString());
		Assert.Throws<ArgumentException>(() => OrganizationalUnitNames.GetInstance(new DerSequence(DerNull.Instance)));

		var domains = new DomainDefinedAttributes(new[] { new[] { "Dept", "Sales" }, new[] { "Site", "East" } });
		Assert.Equal(2, domains.Count);
		var site = DomainDefinedAttribute.GetInstance(Tagged(domains[1]), true);
		Assert.Equal("Site", site.Type.GetString());
		Assert.Equal("East", site.Value.GetString());
		Assert.Throws<ArgumentException>(() => DomainDefinedAttribute.GetInstance(new DerSequence(new DerPrintableString("Dept"))));
		Assert.Throws<ArgumentException>(() => DomainDefinedAttribute.GetInstance(new DerSequence(DerNull.Instance, DerNull.Instance)));

		var extensions = new ExtensionAttributes(new[] { (1, new DerPrintableString("Acme").GetEncoded()) });
		Assert.Equal(1, extensions.Count);
		var attribute = ExtensionAttribute.GetInstance(Tagged(extensions[0]), true);
		Assert.Equal(1, attribute.Type.IntValueExact);
		Assert.Equal("Acme", DerPrintableString.GetInstance(attribute.Value).GetString());
		Assert.Throws<ArgumentException>(() => ExtensionAttribute.GetInstance(new DerSequence(DerNull.Instance, DerNull.Instance)));
	}
}
