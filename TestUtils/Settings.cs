using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace TestUtils;
public static class LaunchSettings {
	private static readonly Lazy<X509Certificate2> Fixture = new(Load);
	public static X509Certificate2 GetCert() => Fixture.Value;

	private static X509Certificate2 Load() {
		var settings = new Dictionary<string, string>();
		if (Environment.GetEnvironmentVariable("SAN_PARSER_TEST_CERT_KIND") == null && File.Exists("local.envSettings.json")) {
			using var json = JsonDocument.Parse(File.ReadAllText("local.envSettings.json"),
				new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
			foreach (var item in json.RootElement.GetProperty("environmentVariables").EnumerateObject())
				settings[item.Name] = item.Value.ToString();
		}
		string? Read(string name) => Environment.GetEnvironmentVariable(name) ?? settings.GetValueOrDefault(name);
		switch (Read("SAN_PARSER_TEST_CERT_KIND")) {
			case null or "DEFAULT_TEST":
				return X509CertificateLoader.LoadCertificate(TestFiles.Cert.TestCert.GetEncoded());
			case "STORE" when Read("SAN_PARSER_TEST_CERT_STARTS") is { Length: > 0 } prefix:
				using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser, OpenFlags.ReadOnly))
					return store.Certificates.Single(c => c.Thumbprint.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
			case "FILE" when Read("SAN_PARSER_TEST_CERT_PATH") is { Length: > 0 } path:
				return LoadFile(path, Read("SAN_PARSER_TEST_KEY_PATH"), Read("SAN_PARSER_TEST_CERT_PASS"));
			default: throw new InvalidOperationException("Invalid certificate fixture settings");
		}
	}

	public static X509Certificate2 LoadFile(string path, string? key, string? password) =>
		!string.IsNullOrEmpty(key)
			? string.IsNullOrEmpty(password) ? X509Certificate2.CreateFromPemFile(path, key)
				: X509Certificate2.CreateFromEncryptedPemFile(path, password, key)
			: string.IsNullOrEmpty(password) ? X509CertificateLoader.LoadCertificateFromFile(path)
				: X509CertificateLoader.LoadPkcs12FromFile(path, password);
}
