"""Regenerate the pinned grammar code and compressed tables with ts2cs 1.0.0."""
import argparse
import array
import gzip
import hashlib
import itertools
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
NATIVE = HERE.parents[1] / 'native'


def pack_parse_table(data, symbols, small_table, small_map):
    # Pad each state's last block so that the hot lookup is two indexed loads.
    blocks = {}
    indices = array.array('H')
    row_bytes = symbols * 2
    def sparse_rows():
        entries = [value for value, in struct.iter_unpack('<H', small_table)]
        for offset, in struct.iter_unpack('<I', small_map):
            row = bytearray(row_bytes)
            groups = entries[offset]
            offset += 1
            for _ in range(groups):
                value, count = entries[offset:offset + 2]
                offset += 2
                for symbol in entries[offset:offset + count]:
                    struct.pack_into('<H', row, 2 * symbol, value)
                offset += count
            yield bytes(row)

    dense_rows = (data[i:i + row_bytes] for i in range(0, len(data), row_bytes))
    for row in itertools.chain(dense_rows, sparse_rows()):
        for offset in range(0, row_bytes, 32):
            block = row[offset:offset + 32].ljust(32, b'\0')
            indices.append(blocks.setdefault(block, len(blocks)))
    if sys.byteorder != 'little':
        indices.byteswap()
    return (struct.pack('<I', len(indices)) + indices.tobytes()
            + struct.pack('<I', len(blocks) * 16) + b''.join(blocks))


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
    symbols = int(re.search(r'\bSymbolCount = (\d+)', initializer)[1])
    initializer = initializer.replace('ParseTable = ParseTableData', 'PackedParseTable = ParseTableData', 1)
    # The packed blocks cover all states. Keep the original sparse tables only
    # during generation. Query-only metadata is unused by the document parser.
    small = data.pop('SmallParseTableData')[1][4:]
    small_map = data.pop('SmallParseTableMapData')[1][4:]
    unused = ('SmallParseTable', 'SmallParseTableMap', 'Name', 'Metadata', 'AliasMap',
              'PrimaryStateIds', 'SupertypeCount', 'SupertypeSymbols', 'SupertypeMapSlices',
              'SupertypeMapEntries', 'LargeStateCount', 'AliasCount', 'ProductionIdCount',
              'ExternalScannerCreateIsSet', 'ExternalScannerDestroyIsSet', 'ExternalScannerScanIsSet',
              'ExternalScannerSerializeIsSet', 'ExternalScannerDeserializeIsSet')
    for prop in unused:
        data.pop(prop + 'Data', None)
        initializer = re.sub(r'^[ \t]*' + prop + r' = [^\n]+,\n', '', initializer, flags=re.M)
    resource = bytearray()
    def read(m):
        prop = m[1]
        typ, chunk = data.pop(prop)
        if prop == 'ParseTableData':
            resource.extend(pack_parse_table(chunk[4:], symbols, small, small_map))
            return f'new ParseTableBlocks({(symbols + 15) // 16}, tables.ReadUInt16s(), tables.ReadUInt16s())'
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
    parser.add_argument('--grammar', action='append', help='Only regenerate the named grammar')
    args = parser.parse_args()
    hashes = {name: digest for digest, name in (line.split() for line in (NATIVE/'vendor/sources.sha256').read_text().splitlines())}
    for name, package, entry in (
        ('C', 'c', 'src/parser.c'),
        ('Cpp', 'cpp', 'src/parser.c'),
        ('CSharp', 'c-sharp', 'src/parser.c'),
        ('Go', 'go', 'src/parser.c'),
        ('Html', 'html', 'src/parser.c'),
        ('Java', 'java', 'src/parser.c'),
        ('JavaScript', 'javascript', 'src/parser.c'),
        ('Kotlin', 'kotlin-sg', 'src/parser.c'),
        ('Php', 'php', 'php/src/parser.c'),
        ('Python', 'python', 'src/parser.c'),
        ('Ruby', 'ruby', 'src/parser.c'),
        ('Rust', 'rust', 'src/parser.c'),
        ('TypeScript', 'typescript', 'typescript/src/parser.c'),
        ('Tsx', 'typescript', 'tsx/src/parser.c'),
    ):
        if not args.grammar or name in args.grammar:
            generate(args.generator, hashes, name, package, entry)


def generate(generator, hashes, name, package, entry):
    if package == 'go':
        source = (NATIVE / 'tree-sitter-go' / entry).read_text()
    else:
        archive = NATIVE / 'vendor' / f'tree-sitter-{package}.tar.xz'
        if hashlib.sha256(archive.read_bytes()).hexdigest() != hashes[f'tree-sitter-{package}']:
            raise ValueError(f'Checksum mismatch: {archive.name}')
        with tarfile.open(archive) as tar:
            source = tar.extractfile(entry).read().decode()
    if package in ('typescript', 'html', 'java', 'cpp', 'kotlin-sg', 'ruby'):
        # The ABI 14 tables use older C type names. ts2cs expects ABI 15 spellings.
        source = (source.replace('static TSCharacterRange ', 'static const TSCharacterRange ')
                  .replace('.version = LANGUAGE_VERSION', '.abi_version = LANGUAGE_VERSION')
                  .replace('TSFieldMapSlice', 'TSMapSlice').replace('TSLexMode', 'TSLexerMode'))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root/'parser.c').write_text(source)
        subprocess.run([generator, 'generate', root/'parser.c', '--name', name,
                        '--namespace', 'TreeSitter.Grammars.Mehscan', '--out', root,
                        '--source', 'mehscan '+package+' grammar'], check=True)
        code = (root/(name+'Language.g.cs')).read_text()
        if name in ('JavaScript', 'TypeScript', 'Tsx'):
            typed = 'false' if name == 'JavaScript' else 'true'
            code = code.replace(f'new {name}Scanner()', f'new JavaScriptScanner(typed: {typed})')
        write_grammar(name, code)


if __name__ == '__main__':
    main()
