"""Regenerate the pinned grammar code and compressed tables with ts2cs 1.0.0."""
import argparse
import array
import gzip
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
NATIVE = HERE.parents[1] / 'native'


def write_grammar(name, source):
    # Leave the generated lexer as compiled C#. The large numeric LR tables are read
    # once, in initializer order, from a compressed little-endian embedded resource.
    source = re.sub(r'namespace [\w.]+;', 'namespace TreeSitter.Grammars.Mehscan;', source, count=1)
    source = source.replace('public static class', 'internal static class', 1)
    start = source.index('    /// <summary>\n    /// A query file')
    stop = source.index('    public static LanguageTables CreateTables()', start)
    source = source[:start] + source[stop:]
    start = source.index('    public static LanguageTables CreateTables() => new()')
    end = source.index('    };', start) + len('    };')
    data = {}
    def extract(m):
        typ, prop, values = m.groups()
        a = array.array({'byte':'B', 'ushort':'H', 'uint':'I'}[typ],
                        (int(v.strip(), 0) for v in values.split(',') if v.strip()))
        if sys.byteorder != 'little':
            a.byteswap()
        data[prop] = (typ, struct.pack('<I', len(a)) + a.tobytes())
        return ''
    body = re.sub(r'    private static ReadOnlySpan<(byte|ushort|uint)> (\w+Data) =>\s*\[([^\]]*)\];\n', extract, source[end:])
    initializer = source[start:end].split('=> new()\n', 1)[1]
    resource = bytearray()
    def read(m):
        prop = m[1]
        typ, chunk = data.pop(prop)
        resource.extend(chunk)
        return 'tables.Read' + {'byte':'Bytes','ushort':'UInt16s','uint':'UInt32s'}[typ] + '()'
    initializer = re.sub(r'\b(' + '|'.join(data) + r')\b(?:\.ToArray\(\))?', read, initializer)
    if data:
        raise ValueError(f'Unused table in {name}: {list(data)}')
    code = (source[:start] + '    private static LanguageTables CreateTables()\n    {\n'
            + f'        using var tables = new GrammarTableReader("{name}");\n'
            + '        return new()\n' + '\n'.join('    '+line for line in initializer.splitlines()) + '\n    }\n' + body)
    target = HERE / 'Generated'
    target.mkdir(exist_ok=True)
    (target / (name + '.g.cs')).write_text(re.sub(r'\n{3,}', '\n\n', code), encoding='utf-8')
    (target / (name + '.tables.gz')).write_bytes(gzip.compress(resource, compresslevel=9, mtime=0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generator', default='ts2cs')
    args = parser.parse_args()
    hashes = {name: digest for digest, name in (line.split() for line in (NATIVE/'vendor/sources.sha256').read_text().splitlines())}
    name = 'CSharp'
    package = 'c-sharp'
    archive = NATIVE / 'vendor' / 'tree-sitter-c-sharp.tar.xz'
    if hashlib.sha256(archive.read_bytes()).hexdigest() != hashes['tree-sitter-c-sharp']:
        raise ValueError(f'Checksum mismatch: {archive.name}')
    with tarfile.open(archive) as tar:
        source = tar.extractfile('src/parser.c').read().decode()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root/'parser.c').write_text(source)
        subprocess.run([args.generator, 'generate', root/'parser.c', '--name', name,
                        '--namespace', 'TreeSitter.Grammars.Mehscan', '--out', root,
                        '--source', 'mehscan '+package+' grammar'], check=True)
        write_grammar(name, (root/(name+'Language.g.cs')).read_text())


if __name__ == '__main__':
    main()
