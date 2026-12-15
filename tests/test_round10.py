"""Round 10: indexed E008 lookup, with the existing suffix contract preserved."""
import importlib
import math
import posixpath

import pytest

from ifsdoctor.analyze import analyze
from ifsdoctor.parser import parse_buildfile


@pytest.mark.parametrize('directory', range(16))
@pytest.mark.parametrize('name', range(16))
@pytest.mark.parametrize('shape', ['exact', 'suffix', 'bare', 'relative', 'normalized', 'unicode'])
@pytest.mark.parametrize('present', [False, True])
def test_script_presence_matches_existing_contract(directory, name, shape, present):
    leaf = f'tool{name}' + ('é中' if shape == 'unicode' else '')
    target = f'/image{directory}/bin/{leaf}'
    program = {
        'exact': target,
        'suffix': f'/bin/{leaf}',
        'bare': leaf,
        'relative': f'image{directory}/bin/{leaf}',
        'normalized': f'/image{directory}/bin/../bin/{leaf}',
        'unicode': f'/bin/{leaf}',
    }[shape]
    if not present:
        program += '-absent'
    # Include shared basenames and prefixes without accidentally satisfying
    # relative/exact lookup. The expected answer is the documented oracle.
    targets = [target, target + '-extra', '/other' + target, '/noise/bin/other']
    source = '\n'.join(t + '={\nx\n}' for t in targets)
    source += f'\n[+script] /script={{\n{program}\n}}'
    result = analyze(parse_buildfile(source))
    norm = posixpath.normpath(program)
    expected = ((norm in targets or (program.startswith('/') and any(t.endswith(norm) for t in targets)))
                if '/' in program else program in {posixpath.basename(t) for t in targets})
    findings = [f for f in result.findings if f.code == 'E008']
    assert bool(findings) == (not expected)
    if findings:
        assert program in findings[0].message


class CountedSequence:
    def __init__(self, values):
        self.values = values
        self.lookups = 0

    def __len__(self):
        return len(self.values)

    def __getitem__(self, index):
        self.lookups += 1
        return self.values[index]


@pytest.mark.parametrize('power', range(1, 16))
@pytest.mark.parametrize('program', ['/missing', '/tool-00000', '/tool-16383', '/'])
def test_absolute_lookup_uses_logarithmic_probes(power, program):
    module = importlib.import_module('ifsdoctor.rules')
    targets = [f'/image/bin/tool-{i:05d}' for i in range(2 ** power)]
    index = CountedSequence(sorted(t[::-1] for t in targets))
    assert module._absolute_program_present(index, program) == any(t.endswith(posixpath.normpath(program)) for t in targets)
    assert index.lookups <= math.ceil(math.log2(len(targets))) + 2
