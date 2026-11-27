"""Rebuild the C-only source archives from checksum-pinned upstream packages."""
import hashlib
import io
from pathlib import Path, PurePosixPath
import tarfile
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent


def source_paths(name):
    if name == "tree-sitter":
        return ("include/", "src/")
    if name == "tree-sitter-php":
        return ("php/src/", "common/")
    if name == "tree-sitter-typescript":
        return ("typescript/src/", "tsx/src/", "common/")
    return ("src/",)


def pack(name, entries):
    output = HERE / f"{name}.tar.xz"
    with tarfile.open(output, "w:xz", format=tarfile.USTAR_FORMAT, preset=4) as archive:
        for path, data in sorted(entries):
            member = tarfile.TarInfo(path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return hashlib.sha256(output.read_bytes()).hexdigest()


def refresh():
    checksums = []
    for line in (HERE / "packages.lock").read_text().splitlines():
        name, version, expected = line.split()
        release = f"{name}-{version}"
        with urlopen(f"https://static.crates.io/crates/{name}/{release}.crate") as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Upstream checksum mismatch for {release}")
        entries = []
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source:
            for member in source:
                path = PurePosixPath(member.name).relative_to(release)
                if member.isfile() and str(path).startswith(source_paths(name)) and path.suffix in {".c", ".h"}:
                    entries.append((str(path), source.extractfile(member).read()))
        checksums.append(f"{pack(name, entries)} {name}\n")
    (HERE / "sources.sha256").write_bytes("".join(checksums).encode())


if __name__ == "__main__":
    refresh()
