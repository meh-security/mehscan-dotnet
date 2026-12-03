# Scan and investigate source

## Pick the scan scope

```sh
# Get leads across a checkout
mehscan scan . --format candidates

# Scan files with staged, unstaged, or unignored untracked changes
mehscan scan . --changed-from HEAD --diff-mode files --format candidates

# Scan a committed PR from its merge base
mehscan scan . --changed-from origin/main --merge-base --target HEAD --diff-mode impact --format candidates

# Scan only paths listed in a file
mehscan scan . --files-from changed-paths.txt --format candidates
```

Run the PR command from a clean checkout at the PR head. Fetch `origin/main` and enough history to resolve the merge base. Substitute the PR's actual target branch for `origin/main`. Without an explicit target, a Git scan compares the base with the working tree. An explicit target must resolve to the clean checkout's HEAD.

A file list takes one path per line. Paths can be relative to the scan root or absolute within it. Blank lines and lines starting with `#` are skipped.

| Diff mode | Files analyzed | Raw rule matches returned |
| --- | --- | --- |
| `full` (default) | All selected source files | Matches on changed lines, or anywhere in a changed file without line ranges. Deletions, renames, project configuration changes, and central entrypoint changes return all matches. |
| `impact` | Changed files, siblings in directories with at most 20 analyzable files, and direct importers | All matches in scope. Large scopes, deletions, renames, and project-wide changes fall back to the full scan. |
| `files` | Existing analyzable changed files | All matches in those files. |

Check `impact_scope` in JSON for the chosen strategy, result policy, changed paths, and fingerprint. The file count reflects the source languages Mehscan can analyze. Template passes run with semantic analysis. Git fingerprints bind changed symlinks to their target text. An untracked symlink has one changed line.

A changed-line scan retains the source and protection evidence needed to read the returned paths, including evidence outside the changed lines. Review an entire change with the skill when you also need to account for deleted files, unreviewed paths, or changes with zero candidates. [Review a change](review.md)

## Read or export results

| Format | What you get |
| --- | --- |
| Default | Observations and file coverage. |
| `json` | The v2.1 scan artifact with evidence, bounded security paths, file and CWE coverage, and diagnostics. |
| `candidates` | Leads joining each bounded path to its input, sensitive operation, and recognized protections. |
| `sarif-candidates` or `sarif` | Those leads in SARIF. For confirmed findings, export a reviewed report. [Report formats](review.md#export-a-report) |
| `evidence` | Language-specific observations and paths, including procedural Ruby evidence. |
| `matches` or `matches-text` | Raw rule matches. JSON `matches` emits an entry per selected file and records each rule ID, source range, and capture. |

Read the coverage rows to see which files were analyzed, skipped, unreadable, or failed to parse. Ruby emits `no_declarative_rules` in raw match output because its evidence detectors are procedural. A syntax match can include ordinary application calls with the same spelling. Use the evidence and source to decide whether an operation is relevant.

For a reproducible handoff, save the JSON report, source revision or snapshot, and exact scan command. Record the scanner version with `mehscan --version` and the catalog revision and digest with `mehscan catalog info`. Change and file-list reports also record their scope and changed-content fingerprint.

## Look up specific evidence

```sh
mehscan investigate --help
mehscan investigate structural . --language csharp --pattern 'app.MapGet($ROUTE, $HANDLER)'
mehscan investigate outline . --path Controllers/OrdersController.cs
```

| Command | When to use it |
| --- | --- |
| `investigate evidence` | Filter observations by kind, capability, language, or exact path. |
| `investigate enclosing --evidence-id ID` | Find the enclosing C# symbol. |
| `investigate units` | Pack nearby evidence, source, and imports. Template reads use bounded source windows. |
| `investigate funnel` | Compare sources and operations in the same symbol with actual linked paths. |
| `investigate provenance ROOT` | Inspect package entry points and scripts, source-map relationships, and generated headers. The result cites files and hashes. Accepts `--path-prefix`, `--inventory DIR`, `--limit`, and `--journal`. |
| `investigate rust-advisories ROOT --database DIR` | Compare stable crates.io versions in `Cargo.lock` with a local RustSec snapshot. The result includes version ranges, affected functions and targets, input hashes, and incomplete version checks. Accepts `--include-informational false` and `--output FILE`. |
| `investigate native-call-sites ROOT --callee NAME` | List C or C++ calls with a given terminal spelling, arguments, enclosing symbol, and expression context. The result identifies recovered files. Accepts `--path`, `--limit`, and `--journal`. |

Provenance scans read up to 8 KiB of a source header and 2 MiB per package manifest or source map. They resolve references against discovered files and read package scripts as text. Rust advisories use the supplied database snapshot. A reviewer decides runtime applicability.

## Understand exclusions

Mehscan uses repository-local `.ignore`, `.gitignore`, and `.git/info/exclude` files, including nested repository rules. It skips global Git ignore rules. Built-in exclusions prune dependency and generated directories such as `vendor/`, `third_party/`, `node_modules/`, and `dist/`, including during file-list scans.

The default scan excludes test-only source and recognized minified or bundled JavaScript. In served asset directories, some recognized library names also require an upstream distribution banner. Coverage marks those assets as ignored. You can still open them with targeted source lookup or use `--include-tests` to admit them for analysis. Built-in directory exclusions apply in every mode.

[Language coverage](dotnet-coverage.md) · [Time a scan](development.md#measure-performance-and-check-compatibility)
