using SecurityDataParsers.FederalAgencySmartCredentialNumber;
using SecurityDataParsers.SubjectAlternativeName;
using System.Security.Cryptography;

var raw = Convert.FromHexString(File.ReadAllText("fixtures/fasc.hex").Trim());
byte[] padded = [255, ..raw];
byte[] san = Convert.FromHexString("040830068204612E636F");
Console.WriteLine(typeof(FASCN).Assembly.FullName);
foreach (var input in new[]{raw,padded,san}) Console.WriteLine(Convert.ToHexString(SHA256.HashData(input)));
Measure("bare", () => new FASCN(raw).agencyCode.Digits[3]);
Measure("padded", () => new FASCN(padded).agencyCode.Digits[3]);
Measure("SAN", () => new SAN(san).dnsNames.Count);
#if !BASELINE
Measure("loop", () => {
	int sum = 0;
	foreach (var field in FASCN.Layout)
		for (int i=0; i<field.Width; i+=5) sum += FASCN.Symbol(raw,field.Offset+i);
	return sum;
});
#endif

static void Measure(string name, Func<int> read) {
	for (int i=0; i<1000; i++) read();
	var runs = new double[5];
	int sum = 0;
	for (int run=0; run<runs.Length; run++) {
		long start = GC.GetAllocatedBytesForCurrentThread();
		for (int i=0; i<10000; i++) sum += read();
		runs[run] = (GC.GetAllocatedBytesForCurrentThread()-start)/10000d;
	}
	Console.WriteLine($"{name} {string.Join(',', runs)} median={runs.Order().ElementAt(2)} B/op checksum={sum}");
	if (name == "loop" && runs.Any(x => x != 0)) throw new InvalidOperationException();
}
