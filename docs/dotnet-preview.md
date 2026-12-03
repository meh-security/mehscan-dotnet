# Install the .NET preview

## Download and run

1. Open a successful **Build and test** run and download the artifact for Linux x64, Windows x64, Intel macOS, or Apple Silicon. [Build and test](https://github.com/meh-security/mehscan-dotnet/actions/workflows/build-and-test.yml)
2. Extract the archive. If the artifact contains a second ZIP, extract that ZIP as well. Keep the filesystem and SQLite libraries beside the executable.
3. Run `./mehscan --version` on Linux or macOS, or `.\mehscan.exe --version` in PowerShell. On Linux or macOS, use `chmod +x mehscan` if your extractor cleared the executable bit. Call the executable by its full path or add its directory to PATH.

Install Git for Git-based scans. Python 3.11 or later is needed for the optional standalone review worker.

For agent-assisted reviews, load `skills/mehscan-security/SKILL.md` from this archive with the scanner from the same directory. The skill ships with its reference guides alongside it. [Run an agent-assisted review](review.md)

## Check the archive

Compare the ZIP with its companion SHA-256 file before extracting it. On Linux run `sha256sum --check FILE.zip.sha256`. On macOS run `shasum -a 256 -c FILE.zip.sha256`. On Windows run `Get-FileHash -Algorithm SHA256 -LiteralPath FILE.zip` and compare the result with the published digest.

For a tagged ZIP with an attestation, verify the tag and signing workflow with GitHub CLI. Substitute the archive name and release version.

```sh
gh attestation verify FILE.zip --repo meh-security/mehscan-dotnet \
  --signer-workflow meh-security/mehscan-dotnet/.github/workflows/build-and-test.yml \
  --source-ref refs/tags/vVERSION --deny-self-hosted-runners
```

## Use a separate rule catalog

Mehscan ships with a built-in catalog. To use a standalone update, download `rule-catalog.zip` and its checksum from the **mehscan-rule-catalog** artifact. Check the digest and run `mehscan --catalog PATH catalog verify`. Set `MEHSCAN_CATALOG` to the absolute ZIP path before launching the review skill or worker so its scanner calls use that revision. Rebuild saved inventories after switching catalog revisions. [Catalog authoring and compatibility](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/rule-catalog.md)

The public installers in the standalone Mehscan repository follow that repository's release and provenance policy. Use the ZIP from **Build and test** for the .NET build.
