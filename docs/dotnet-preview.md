# Install the .NET preview

Choose the complete ZIP for your platform from the **Build and test** workflow's artifacts. It contains the Native AOT scanner, the native filesystem and SQLite libraries, and the matching review skill and Python tooling. The scanner requires Git for Git-based comparisons. The optional worker uses Python 3.11 or later.

Check the ZIP against its companion SHA-256 file. On Linux, run `sha256sum --check mehscan-dotnet-vVERSION-linux-x86_64.zip.sha256`. On macOS, use `shasum -a 256 -c FILE.sha256`. On Windows, compare the output of `Get-FileHash -Algorithm SHA256 -LiteralPath FILE.zip` with the published digest. For a tagged archive with an attestation, also run `gh attestation verify FILE.zip --repo meh-security/mehscan-dotnet --signer-workflow meh-security/mehscan-dotnet/.github/workflows/build-and-test.yml --source-ref refs/tags/vVERSION --deny-self-hosted-runners`.

Extract the whole ZIP to a directory you control. On Linux and macOS, run `chmod +x mehscan` if your extractor leaves the executable bit unset, then run `./mehscan --version`. On Windows, run `.\mehscan.exe --version` in PowerShell. Use the scanner's full path or add the containing directory to PATH. Keep both native libraries beside the executable.

The scanner has an embedded rule catalog. To use a standalone update, download `rule-catalog.zip` and its SHA-256 file from **mehscan-rule-catalog**. Check the digest and run `mehscan --catalog PATH catalog verify`. Set `MEHSCAN_CATALOG` to the absolute ZIP path before launching the review skill or worker so its scanner calls use that revision. Rebuild saved inventories after switching semantic revisions.

Use `skills/mehscan-security/SKILL.md` from the extracted archive with the scanner from that directory. For explicit automation, point the worker or advisory Action at the same executable. [Worker guide](https://github.com/meh-security/mehscan/blob/v0.20.0/docs/review-worker.md) · [GitHub Action](https://github.com/meh-security/mehscan/blob/v0.20.0/docs/github-action.md)

The public installers use the public Mehscan repository's release and provenance policy. Use this preview archive's extraction procedure for .NET builds.
