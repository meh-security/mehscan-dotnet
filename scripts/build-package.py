"""Build and exercise a Mehscan .NET Native AOT preview archive."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


TARGETS = {
    "linux-x64": ("linux", "x86_64", "mehscan", "libmehscan_syntax.so", "libe_sqlite3.so"),
    "win-x64": ("windows", "x86_64", "mehscan.exe", "mehscan_syntax.dll", "e_sqlite3.dll"),
    "osx-x64": ("macos", "x86_64", "mehscan", "libmehscan_syntax.dylib", "libe_sqlite3.dylib"),
    "osx-arm64": ("macos", "aarch64", "mehscan", "libmehscan_syntax.dylib", "libe_sqlite3.dylib"),
}
ROOT = Path(__file__).resolve().parents[1]


def checked_files(names):
    seen = set()
    for name in names:
        path = PurePosixPath(name)
        if path.as_posix() != name or not path.parts or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
            raise ValueError(f"Invalid package path {name!r}")
        if name.casefold() in seen:
            raise ValueError(f"Duplicate package path {name!r}")
        seen.add(name.casefold())
    return sorted(names)


def copy_payload(source, destination, names):
    for name in names:
        path = (source / name).resolve(strict=True)
        if not path.is_relative_to(source) or not path.is_file():
            raise ValueError(f"Package input is outside its source tree or is not a file: {name}")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def invoke(binary, *arguments, env=None):
    return subprocess.run([str(binary), *map(str, arguments)], check=True, capture_output=True,
                          text=True, encoding="utf-8", timeout=120, env=env).stdout.strip()


def smoke(extracted, binary, reviewer, version, catalog, env):
    executable = extracted / binary
    executable.chmod(0o755)
    if invoke(executable, "--version", env=env) != version:
        raise ValueError("Extracted executable reports a different version")
    if catalog is not None:
        bundled = json.loads(invoke(executable, "catalog", "info", env=env))
        external = json.loads(invoke(executable, "--catalog", catalog, "catalog", "verify", env=env))
        if bundled["source"] != "embedded" or external["source"] != "external" or not external["verified"] or bundled["revision"] != external["revision"]:
            raise ValueError("Standalone catalog must match the extracted package's embedded revision")
        env = dict(env, MEHSCAN_CATALOG=str(catalog))
    invoke(executable, "catalog", "explain", "php-http-request-data", env=env)
    invoke(executable, "catalog", "explain", "kotlin-jdbc-prepare-query", env=env)
    with tempfile.TemporaryDirectory(prefix="mehscan-package-fixtures-") as temporary:
        fixtures = Path(temporary)
        for name, language, text, pattern in [
            ("Example.kt", "kotlin", 'fun main() { println("café") }', "println($VALUE)"),
            ("example.rb", "ruby", 'puts %Q{café #{name}}', "puts $VALUE"),
        ]:
            path = fixtures / name
            path.write_text(text, encoding="utf-8")
            matches = json.loads(invoke(executable, "investigate", "structural", fixtures,
                                        "--language", language, "--path", name, "--pattern", pattern, env=env))
            if len(matches["results"]) != 1:
                raise ValueError(f"Expected a structural match in {path.name}")
    subprocess.run([sys.executable, "-B", str(reviewer / "scripts/test-installed-review.py"),
                    "--package", str(extracted)], check=True, timeout=300, env=env)


def create_package(publish, reviewer, output, rid, catalog=None):
    system, architecture, binary, filesystem, sqlite = TARGETS[rid]
    host = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    cpu = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
    if (system, architecture) != (host, cpu):
        raise ValueError(f"{rid} must be packaged and tested on its target host")
    env = None
    if catalog is not None:
        env = os.environ.copy()
        env.pop("MEHSCAN_CATALOG", None)
    full_version = invoke(publish / binary, "--version", env=env)
    match = re.fullmatch(r"mehscan (\d+\.\d+\.\d+) \(C# port\)", full_version)
    if match is None:
        raise ValueError(f"Unexpected .NET scanner version {full_version!r}")
    version = match[1]
    name = f"mehscan-dotnet-v{version}-{system}-{architecture}.zip"
    runtime = [binary, filesystem, sqlite, "THIRD-PARTY-NOTICES.txt"]
    reviewer_files = [path for path in json.loads((reviewer / "scripts/release-files.json").read_text(encoding="utf-8-sig"))
                      if path != "README.md"]
    local_docs = ["docs/dotnet-preview.md"]
    contracts = ["threat-model.schema.json", "model-decision.schema.json"]
    manifest = "release-manifest.json"
    files = checked_files([manifest, "README.md", *runtime, *reviewer_files, *local_docs, *(f"schemas/{name}" for name in contracts)])

    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mehscan-package-") as temporary:
        root = Path(temporary)
        stage = root / "stage"
        copy_payload(publish, stage, runtime)
        copy_payload(reviewer, stage, reviewer_files)
        copy_payload(ROOT, stage, local_docs)
        copy_payload(ROOT / "Mehscan" / "Contracts", stage / "schemas", contracts)
        (stage / "README.md").write_text(
            "# Mehscan .NET preview\n\n"
            "[Install this archive](docs/dotnet-preview.md) · [Language coverage](docs/coverage.md) · "
            "[Security review skill](skills/mehscan-security/SKILL.md)\n", encoding="utf-8")
        (stage / manifest).write_text(json.dumps({"schema_version": "1.0", "product": "mehscan",
            "version": version, "platform": system, "architecture": architecture, "files": files}, indent=2) + "\n", encoding="utf-8")
        archive_path = root / name
        with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
            for member in files:
                archive.write(stage / member, arcname=member)
        extracted = root / "extracted"
        with ZipFile(archive_path) as archive:
            if checked_files(archive.namelist()) != files:
                raise ValueError("Archive members differ from the package manifest")
            archive.extractall(extracted)
        smoke(extracted, binary, reviewer, full_version, catalog, env)
        with archive_path.open("rb") as archive:
            digest = hashlib.file_digest(archive, "sha256").hexdigest()
        (output / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="ascii")
        shutil.copyfile(archive_path, output / name)
    return output / name


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", type=Path, required=True)
    parser.add_argument("--reviewer", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rid", choices=TARGETS, required=True)
    parser.add_argument("--catalog", type=Path, help="Standalone ZIP to use for the extracted review smoke test")
    args = parser.parse_args()
    try:
        catalog = args.catalog.resolve() if args.catalog is not None else None
        print(create_package(args.publish.resolve(), args.reviewer.resolve(), args.output.resolve(), args.rid, catalog))
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr or str(error))
