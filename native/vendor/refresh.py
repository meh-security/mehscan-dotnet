"""Rebuild the bundled C parser sources from pinned upstream files."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent


def fetch(base, path, expected):
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts or relative.suffix not in {".c", ".h"}:
        raise ValueError(f"Expected a relative C source or header path: {path}")
    with urlopen(f"{base}/{path}", timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Upstream checksum mismatch for {base}/{path}")
    return path, data


def refresh():
    pins = json.loads((HERE / "packages.lock").read_text())
    with TemporaryDirectory(dir=HERE) as temp, ThreadPoolExecutor(max_workers=4) as pool:
        staging = Path(temp)
        checksums = []
        for package in pins:
            name = package["name"]
            base = f"https://raw.githubusercontent.com/{package['repository']}/{package['commit']}"
            if directory := package.get("directory"):
                base += "/" + directory
            files = [pool.submit(fetch, base, path, digest) for path, digest in sorted(package["files"].items())]
            output = staging / f"{name}.tar.xz"
            with tarfile.open(output, "w:xz", format=tarfile.USTAR_FORMAT, preset=4) as archive:
                for future in files:
                    path, data = future.result()
                    member = tarfile.TarInfo(path)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            checksums.append(f"{hashlib.sha256(output.read_bytes()).hexdigest()} {name}\n")
        for archive in staging.glob("*.tar.xz"):
            archive.replace(HERE / archive.name)
        checksum_file = staging / "sources.sha256"
        checksum_file.write_bytes("".join(checksums).encode())
        checksum_file.replace(HERE / checksum_file.name)


if __name__ == "__main__":
    refresh()
