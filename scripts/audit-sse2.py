"""Static PE export and instruction-feature inventory; not a runtime proof."""
import collections
import re
import sys
from pathlib import Path
import pefile
from iced_x86 import Decoder, CpuidFeature, Formatter, FormatterSyntax

pe = pefile.PE(sys.argv[1])
assert pe.FILE_HEADER.Machine == 0x8664
assert pe.OPTIONAL_HEADER.Magic == 0x20B
expected = set()
for line in Path(sys.argv[2]).read_text(encoding='latin-1').splitlines():
    line = line.split(';', 1)[0].strip()
    if line and not line.startswith(('LIBRARY', 'EXPORTS')):
        expected.add(re.split(r'[\s=]+', line)[0])
expected.update(['g_zoltMailbox', 'g_zoltManagedResults'])
actual = {x.name.decode('ascii') for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
print(f'PE x64; {len(actual)} named exports; {len(expected)} required')
print('Missing:', sorted(expected - actual))
assert expected <= actual
features = {v: k for k, v in vars(CpuidFeature).items() if k.isupper() and isinstance(v, int)}
counts = collections.Counter()
examples = collections.defaultdict(list)
fmt = Formatter(FormatterSyntax.INTEL)
for section in pe.sections:
    if not section.Characteristics & 0x20000000:
        continue
    data = section.get_data()[:section.Misc_VirtualSize]
    for ins in Decoder(64, data, ip=section.VirtualAddress):
        if ins.is_invalid:
            continue
        for feature in ins.cpuid_features():
            name = features.get(feature, str(feature))
            counts[name] += 1
            if len(examples[name]) < 8:
                examples[name].append(f'{ins.ip:08x}: {fmt.format(ins)}')
print('Linear executable-section instruction inventory (may include data/padding and CRT dispatch paths):')
for name, count in sorted(counts.items()):
    print(name, count)
    if re.search(r'AVX|BMI|FMA|F16C|LZCNT|ADX|SHA|MOVBE', name):
        print('\n'.join(examples[name]))
print('Export check passed. Instruction inventory requires interpretation; no Sandy Bridge runtime test.')
