"""Prepare fixed input trees for the scan benchmark from two source checkouts."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream', type=Path, required=True)
    parser.add_argument('--port', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--include-javascript', action='store_true',
                        help='Also collect JS, TS and embedded script sources from the upstream fixtures')
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    fixtures = args.upstream / 'tests' / 'fixtures'
    extensions = {'.cs', '.cshtml', '.razor', '.aspx', '.ascx'}
    projects = {f.relative_to(fixtures).parts[0] for f in fixtures.rglob('*') if f.is_file() and f.suffix.lower() in extensions}

    def copy(source, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)

    for name in sorted(projects):
        for f in (fixtures / name).rglob('*'):
            if f.is_file() and (f.suffix.lower() in extensions | {'.csproj', '.props', '.targets'} or f.name.lower() == 'web.config'):
                copy(f, output / 'corpus' / f.relative_to(fixtures))
    if args.include_javascript:
        script_extensions = {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.ejs'}
        for f in fixtures.rglob('*'):
            if f.is_file() and f.suffix.lower() in script_extensions:
                copy(f, output / 'js-family' / f.relative_to(fixtures))
    tracked = subprocess.check_output(['git', '-C', args.port, 'ls-files', '-z', 'AstGrep', 'Mehscan'])
    for entry in tracked.decode('utf-8').split('\0'):
        path = Path(entry)
        if path.suffix.lower() in {'.cs', '.csproj'}:
            copy(args.port / path, output / 'scanner' / path)
    shutil.copytree(fixtures / 'razor-frontend', output / 'razor')

    for workload in sorted(output.iterdir()):
        digest = hashlib.sha256()
        files = sorted(f for f in workload.rglob('*') if f.is_file())
        for f in files:
            digest.update(f.relative_to(workload).as_posix().encode() + b'\0')
            digest.update(hashlib.sha256(f.read_bytes()).digest())
        print(workload.name, len(files), sum(f.stat().st_size for f in files), digest.hexdigest())

if __name__ == '__main__':
    main()
