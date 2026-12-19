"""Verify test discovery, merged Coverlet line hits and local package contents."""
from collections import Counter
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

results = Path(sys.argv[1])
# Same-tool line counts from 1c06ba1, retargeted to net10.0.
limits = {
    'SubjectAlternativeName': (7, 75/578, '2.0.0'),
    'FederalAgencySmartCredentialNumber': (8, 148/359, '2.0.0'),
    'CertificateMetadata': (8, .8, '1.0.0'),
    'NtdsCaSecurityExtension': (3, .8, '1.0.0'),
}
tests = {}
missing = Counter(Path("eng/baseline-tests.txt").read_text().splitlines())
lines = {name: {} for name in limits}
for report in results.glob('*.trx'):
    root = ET.parse(report)
    methods = root.findall('.//{*}TestMethod')
    name = Path(methods[0].get('codeBase')).name.removesuffix('.Test.dll')
    cases = root.findall('.//{*}UnitTestResult')
    if name in tests or any(t.get('outcome') != 'Passed' for t in cases):
        sys.exit(f'Duplicate suite or unsuccessful cases in {report}')
    tests[name] = len(cases)
    missing.subtract(t.get("testName") for t in cases)
if +missing:
    sys.exit(f"Missing baseline tests: {+missing}")
for report in results.rglob('coverage.cobertura.xml'):
    for package in ET.parse(report).findall('.//package'):
        hits = lines[package.get('name')]
        for cls in package.findall('.//class'):
            for line in cls.findall('./lines/line'):
                key = cls.get('filename'), line.get('number')
                hits[key] = hits.get(key, False) or int(line.get('hits')) > 0

for name, (count, minimum, version) in limits.items():
    hits = lines[name]
    print(name, tests.get(name), 'tests,', sum(hits.values()), '/', len(hits), 'lines')
    if tests.get(name, 0) < count or not hits or sum(hits.values()) / len(hits) < minimum:
        sys.exit('Missing tests or insufficient coverage for ' + name)
    with ZipFile(f'artifacts/packages/SecurityDataParsers.{name}.{version}.nupkg') as archive:
        paths = set(archive.namelist())
        required = {'README.md', 'icon.png', f'lib/net10.0/{name}.dll', f'lib/net10.0/{name}.xml'}
        if not required <= paths or any(p.endswith('.dll') and p not in required for p in paths):
            sys.exit('Unexpected package contents for ' + name)
        spec = ET.fromstring(archive.read(f'SecurityDataParsers.{name}.nuspec'))
        deps = {d.get('id'): d.get('version') for d in spec.findall('.//{*}dependency')}
        expected = {'BouncyCastle.Cryptography': '2.7.0'} if version == '2.0.0' else {}
        if name == 'SubjectAlternativeName':
            expected['SecurityDataParsers.FederalAgencySmartCredentialNumber'] = '2.0.0'
        if deps != expected:
            sys.exit(f'Unexpected dependencies for {name}: {deps}')
