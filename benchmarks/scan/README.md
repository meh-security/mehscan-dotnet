# .NET 11 and Rust scan performance

The Linux x64 tests compare Rust v0.19.0 and .NET 11 builds. The historical parity benchmarks verified equality of parsed JSON, including coverage, evidence and security paths.

## Java startup and repeat scans

The Java workload contains the 114 `.java` files from the v0.19.0 fixture tree, copied with their relative paths into one Java-only directory. The comparison used `--format json --include-tests --jobs 2`, .NET 11 Release, and a warm filesystem cache. Cold medians use 11 fresh processes per build, with the order rotated between rounds. The .NET baseline is `958e03a`. The runs include different evidence counts following the Java coverage changes.

| Build or mode | Median elapsed time | Sample range |
| --- | ---: | ---: |
| Rust v0.19.0, fresh process | 220 ms | 156–367 ms |
| .NET baseline, fresh process | 922 ms | 708–1,572 ms |
| .NET with Java evidence follow-up, fresh process | 1,043 ms | 765–1,465 ms |
| .NET with Java evidence follow-up, same-process repeat | 105 ms | 92–131 ms |

The repeat loop ran the scan and JSON serialization nine times after three initial runs in the same process. Serialization used a null stream. The grammar and catalog were already initialized in the repeat runs.

In seven additional profiled cold runs, median rule compilation took 277 ms, including 180 ms loading YAML catalogs, 62 ms compiling patterns and 7 ms initializing Java grammar tables. Report materialization took 111 ms and writing the JSON took 7 ms. File parsing accumulated 78 ms across both workers. Pattern precompilation addresses a smaller share of startup than catalog loading or report materialization. Some first-use parser work measured during pattern compilation may move to the first source parse with precompiled patterns.

```sh
DOTNET_PROCESSOR_COUNT=2 dotnet /path/to/mehscan.dll scan "$JAVA_FIXTURE_ROOT" --format json --include-tests --jobs 2 --timings > scan.json
```

## Language-pass refactor

Both executables used .NET 11.0.100, Linux x64 Native AOT and Release settings. The baseline is commit `8db831b` and the refactored scanner is `95567bc`. The Python harness ran ten alternating pairs of fresh processes per configuration with a warm filesystem cache and CPU affinity 0–3. Before timing each configuration it compared the complete parsed scan reports. Positive wall-time changes mean the refactored build took longer. RSS values are medians of per-process peaks. [Raw samples](language-pass-refactor.csv)

The historical column reproduces the Native AOT measurements at `779548d` for the same four fixed input trees. Subsequent commits added language features before the refactor. The paired baseline and refactored measurements isolate this change. [Historical samples](release-jit-vs-aot.csv)

| Workload | Workers | Historical AOT, ms | Baseline, ms | Refactored, ms | Change | Baseline RSS, MiB | Refactored RSS, MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Small Razor project | 1 | 101.9 | 81.4 | 78.7 | -3.3% | 47.5 | 47.5 |
| Small Razor project | 4 | 80.4 | 81.0 | 78.4 | -3.2% | 47.6 | 47.7 |
| eShop storefront | 1 | 107.3 | 107.1 | 110.5 | +3.2% | 53.4 | 53.3 |
| eShop storefront | 4 | 98.9 | 99.8 | 96.1 | -3.7% | 54.0 | 54.1 |
| Combined .NET fixtures | 1 | 231.3 | 251.7 | 259.2 | +3.0% | 71.6 | 71.6 |
| Combined .NET fixtures | 4 | 190.7 | 173.4 | 202.1 | +16.5% | 73.7 | 73.4 |
| Scanner and matcher source | 1 | 779.0 | 846.5 | 810.0 | -4.3% | 102.4 | 102.3 |
| Scanner and matcher source | 4 | 376.6 | 376.8 | 396.1 | +5.1% | 102.3 | 102.1 |
| JS/TS and embedded scripts | 1 | — | 413.1 | 412.0 | -0.3% | 124.3 | 124.2 |
| JS/TS and embedded scripts | 4 | — | 284.9 | 285.8 | +0.3% | 125.3 | 125.4 |

The four-worker .NET fixture and scanner-source runs had the largest initial slowdowns. A separate 30-pair repeat used the same executables, inputs, affinity and harness. The initial gaps did not recur at the same magnitude. [Repeat samples](language-pass-four-worker-repeat.csv)

| Four-worker repeat | Baseline, ms | Refactored, ms | Change | Baseline RSS, MiB | Refactored RSS, MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Combined .NET fixtures | 160.5 | 161.2 | +0.4% | 73.7 | 73.6 |
| Scanner and matcher source | 369.7 | 375.6 | +1.6% | 102.3 | 101.9 |

The JS-family workload contains 455 files (145,813 bytes) from upstream revision `380a7de`, including JS, JSX, TypeScript, TSX, Vue and EJS. Its input manifest SHA-256 is `5564ff799d69a7b9feb1baaff31aae82d3320febf91d45a030015c15a3cd14f3`. To recreate the archived scanner workload, pass the port at `6d43166` to `prepare.py`. Use `--include-javascript` for the fifth workload and add the eShop snapshot described below.

With the two published executables and prepared inputs, run the comparison from this directory.

```sh
taskset -c 0-3 python3 compare.py --baseline /path/to/before/mehscan --candidate /path/to/after/mehscan --inputs /tmp/meh-inputs --output /tmp/meh-results
```

## Release JIT versus Native AOT

The two executables scanned the same four input snapshots used for the integrated ast-grep benchmark on Linux x64 with a four-CPU quota. Both were published from commit `779548d` with `-c Release -r linux-x64` using SDK 11.0.100. The framework-dependent JIT build ran on .NET 11.0.0 with default tiering and application ReadyToRun disabled. The Native AOT build used `PublishAot=true`.

Each cell is the median of ten fresh processes. JIT and AOT ran in alternating order with a warm filesystem cache. Time includes process startup, parsing, matching and JSON output. The speedup is the JIT median divided by the AOT median. The harness checked complete report equality for every workload at each worker count. [Raw samples](release-jit-vs-aot.csv)

| Input | Workers | JIT | Native AOT | AOT speedup | JIT peak RSS | AOT peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Small Razor project | 1 | 663.3 ms | 101.9 ms | 6.51× | 77.9 MiB | 45.6 MiB |
| Small Razor project | 4 | 674.2 ms | 80.4 ms | 8.39× | 77.9 MiB | 45.5 MiB |
| eShop Blazor storefront | 1 | 829.1 ms | 107.3 ms | 7.73× | 84.6 MiB | 51.4 MiB |
| eShop Blazor storefront | 4 | 769.0 ms | 98.9 ms | 7.78× | 85.7 MiB | 51.8 MiB |
| Combined .NET fixtures | 1 | 1,544.1 ms | 231.3 ms | 6.68× | 104.3 MiB | 69.3 MiB |
| Combined .NET fixtures | 4 | 1,043.3 ms | 190.7 ms | 5.47× | 110.7 MiB | 71.2 MiB |
| Scanner and matcher source | 1 | 3,297.2 ms | 779.0 ms | 4.23× | 139.1 MiB | 100.0 MiB |
| Scanner and matcher source | 4 | 1,919.6 ms | 376.6 ms | 5.10× | 142.9 MiB | 99.7 MiB |

## Integrated ast-grep parser and matcher

The managed parser in commit `219b721` was the baseline. The integrated build reads complete UTF-8 documents directly into ast-grep's index. The matcher searches that index for both individual patterns and rule catalogs. Both Linux x64 binaries used .NET 11 Native AOT. Each result is the median of sixteen paired fresh-process scans with a warm file cache and alternating run order. Every pair of configurations produced equal JSON reports. [Raw samples](astgrep-integration.csv)

| Scan | Input | Workers | Before | Integrated | Peak RSS before | Peak RSS integrated |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Evidence | Combined .NET fixtures | 1 | 240.2 ms | 228.1 ms | 70.3 MiB | 69.6 MiB |
| Evidence | Combined .NET fixtures | 4 | 166.7 ms | 166.3 ms | 72.2 MiB | 71.3 MiB |
| Evidence | eShop storefront | 1 | 103.6 ms | 99.2 ms | 52.0 MiB | 51.3 MiB |
| Evidence | eShop storefront | 4 | 93.9 ms | 90.5 ms | 52.8 MiB | 51.9 MiB |
| Evidence | Small Razor project | 1 | 76.5 ms | 75.5 ms | 46.2 MiB | 45.5 MiB |
| Evidence | Small Razor project | 4 | 75.9 ms | 72.4 ms | 46.2 MiB | 45.5 MiB |
| Evidence | Scanner and matcher source | 1 | 878.6 ms | 757.1 ms | 103.7 MiB | 100.1 MiB |
| Evidence | Scanner and matcher source | 4 | 479.8 ms | 398.4 ms | 104.1 MiB | 100.1 MiB |
| Matches | Combined .NET fixtures | 4 | 108.8 ms | 109.8 ms | 46.5 MiB | 45.8 MiB |
| Matches | Scanner and matcher source | 4 | 327.3 ms | 301.4 ms | 58.7 MiB | 55.7 MiB |

## Managed parser optimizations

The comparison used the managed parser at `31aded9` and the optimized managed parser. Both executables were .NET 11.0.100 Native AOT builds for Linux x64. Each cell reports the median of eight alternating, paired runs with fresh processes and a warm file cache. All eight workload and worker combinations produced identical JSON reports. [Raw samples](managed-parser-optimization.csv)

| Workload | Workers | Before | Optimized | Peak RSS before | Peak RSS optimized |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small Razor project | 1 | 82.4 ms | 76.6 ms | 50.7 MiB | 46.4 MiB |
| Small Razor project | 4 | 80.2 ms | 79.8 ms | 50.9 MiB | 46.4 MiB |
| eShop Blazor storefront | 1 | 142.5 ms | 113.0 ms | 56.8 MiB | 52.2 MiB |
| eShop Blazor storefront | 4 | 107.0 ms | 96.3 ms | 57.6 MiB | 52.9 MiB |
| Combined .NET fixtures | 1 | 276.3 ms | 266.8 ms | 92.5 MiB | 70.5 MiB |
| Combined .NET fixtures | 4 | 197.2 ms | 181.7 ms | 93.8 MiB | 72.4 MiB |
| Scanner and matcher source | 1 | 1,201.5 ms | 945.6 ms | 129.1 MiB | 103.8 MiB |
| Scanner and matcher source | 4 | 490.2 ms | 413.2 ms | 132.2 MiB | 104.8 MiB |

A separate single-threaded Release benchmark preloaded the 183 C# files under `Mehscan/` and repeatedly constructed an ast-grep `SyntaxTree` for each byte buffer. With tiered compilation disabled, two processes per build each ran one warmup and five measured passes. Median time fell from 869 ms to 589 ms. Per-pass allocations on the parsing thread, measured with `GC.GetAllocatedBytesForCurrentThread()`, fell from 38.2 MiB to 14.0 MiB. These measurements include construction of the scanner’s syntax index and exclude file I/O and rule matching.

## Managed tree-sitter for C#

The three executables scanned identical inputs with four workers on Linux x64. Each cell gives median wall time and peak RSS across six fresh processes with a warm filesystem cache. Run order rotated across the three engines. Both .NET 11 builds used Native AOT. The native-parser baseline is commit `63e5e99`, the parent of the managed parser change. All three engines produced equal JSON reports on each input. [Raw samples](managed-tree-sitter-samples.csv)

| Input | Rust v0.19.0 | .NET with native parser | .NET with managed parser |
| --- | ---: | ---: | ---: |
| Small Razor project | 36.1 ms / 28.2 MiB | 76.0 ms / 46.7 MiB | 81.6 ms / 51.2 MiB |
| eShop Blazor storefront | 105.2 ms / 30.7 MiB | 89.7 ms / 53.8 MiB | 101.2 ms / 58.1 MiB |
| Combined .NET fixtures | 470.4 ms / 50.3 MiB | 159.5 ms / 69.7 MiB | 185.6 ms / 94.2 MiB |

## Native AOT results

Each cell reports the median of ten fresh CLI processes with warm filesystem caches. Times include process startup, source discovery, analysis and JSON serialization. Peak RSS is per process.

| Input | Workers | Rust time | .NET time | Faster implementation | Rust peak RSS | .NET peak RSS |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| Small Razor project | 1 | 39.4 ms | 98.2 ms | Rust 2.49× | 28.7 MiB | 43.9 MiB |
| Small Razor project | 4 | 38.1 ms | 72.5 ms | Rust 1.90× | 28.9 MiB | 43.9 MiB |
| Combined .NET fixtures | 1 | 1,068.1 ms | 255.0 ms | .NET 4.19× | 48.4 MiB | 64.9 MiB |
| Combined .NET fixtures | 4 | 471.2 ms | 157.7 ms | .NET 2.99× | 50.8 MiB | 66.4 MiB |
| Scanner and matcher source | 1 | 8,573.3 ms | 904.3 ms | .NET 9.48× | 34.7 MiB | 93.5 MiB |
| Scanner and matcher source | 4 | 3,356.7 ms | 404.9 ms | .NET 8.29× | 40.2 MiB | 94.9 MiB |

## Framework-dependent Release build

The ordinary .NET 11 Release build ran against the same Rust release and the same three input trees. Each time below is the median of ten paired fresh-process runs. The benchmark verified parsed report equality for every workload and worker count. Rust timings here come from the JIT comparison run. [JIT samples](jit-samples.csv)

| Input | Workers | Rust time | .NET JIT time | Faster implementation | Rust peak RSS | .NET JIT peak RSS |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| Small Razor project | 1 | 41.3 ms | 666.6 ms | Rust 16.15× | 28.8 MiB | 73.6 MiB |
| Small Razor project | 4 | 44.7 ms | 684.3 ms | Rust 15.32× | 28.8 MiB | 73.8 MiB |
| Combined .NET fixtures | 1 | 1,138.6 ms | 1,358.1 ms | Rust 1.19× | 48.6 MiB | 99.5 MiB |
| Combined .NET fixtures | 4 | 492.2 ms | 883.2 ms | Rust 1.79× | 51.0 MiB | 104.9 MiB |
| Scanner and matcher source | 1 | 8,963.0 ms | 2,288.5 ms | .NET 3.92× | 34.6 MiB | 130.3 MiB |
| Scanner and matcher source | 4 | 3,432.4 ms | 1,033.6 ms | .NET 3.32× | 40.3 MiB | 140.4 MiB |

The framework-dependent executable used .NET runtime 11.0.0 and the Release apphost from the same scanner commit as the Native AOT build. The scanner assembly SHA-256 was `76384323653b80e8a89073c5b44efae911c4bef2900b7b53ba465168c737cd9f`. Both comparisons include process startup and their usual runtime initialization. Each process exits after one scan.

To repeat the JIT comparison, build the pinned checkout with `dotnet build Mehscan -c Release`. Pass `Mehscan/bin/Release/net11.0/mehscan` as the harness’s `--dotnet` argument and use a separate output directory.

## eShop Blazor storefront

This follow-up used the .NET sources and JSON configuration from Microsoft’s eShop WebApp. Its 26 C# files, 18 Razor files, one project file and three JSON files total 88,900 bytes. Rust v0.19.0 and the .NET port returned identical full scan reports with 14 evidence records at both worker counts. A separate check on the entire WebApp directory returned the same evidence. Coverage differed for nine JavaScript files, which the port marks as ignored. [eShop source](https://github.com/dotnet/eShop/tree/3c6e531a6063676ece317644f72172fb42a935b3/src/WebApp)

| .NET build | Workers | Rust median | .NET median | Rust peak RSS | .NET peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native AOT | 1 | 213.8 ms | 111.6 ms | 31.1 MiB | 53.0 MiB |
| Native AOT | 4 | 110.9 ms | 97.4 ms | 31.9 MiB | 53.6 MiB |
| Framework-dependent Release | 1 | 200.1 ms | 698.5 ms | 31.0 MiB | 83.7 MiB |
| Framework-dependent Release | 4 | 104.7 ms | 586.1 ms | 31.7 MiB | 84.2 MiB |

Each .NET build was timed against Rust in its own set of ten alternating pairs on CPUs 0–3 with warm filesystem caches. Peak RSS is the median of the process peaks. Both .NET executables came from commit `830ba24709fb4595716dae391445d40bd9c018e5`. The Native AOT executable SHA-256 was `65d8ce7beddd344582816bd2b8ad5275d40b900cf46289a323018553c7b1a0ef`. The framework-dependent scanner assembly SHA-256 was `b206d93ae3dbe71c3e0bc495e165f7e1a1a8df62772455ba75880405650929de`. [Raw measurements](eshop-samples.csv)

To reproduce the workload, run the following from the benchmark directory, then pass the new `eshop-inputs` directory to `compare.py --inputs`.

```sh
git clone https://github.com/dotnet/eShop.git eshop-source
mkdir -p eshop-inputs/eShop-WebApp
git -C eshop-source archive 3c6e531a6063676ece317644f72172fb42a935b3:src/WebApp \
  -- '*.cs' '*.razor' '*.csproj' '*.json' | tar -x -C eshop-inputs/eShop-WebApp
```

## Original workloads

| Input | Contents | Total input bytes | Evidence | Paths |
| --- | --- | ---: | ---: | ---: |
| Small Razor project | The eight files from the upstream razor-frontend fixture | 1,832 | 1 | 0 |
| Combined .NET fixtures | 170 C#, Razor, Blazor and Web Forms source files plus nine project or configuration files from 71 fixture directories, scanned together | 144,421 | 1,019 | 180 |
| Scanner and matcher source | 150 tracked C# files and both project files from the port itself | 1,294,831 | 71 | 0 |

The combined corpus measures one scan across many small files. The self-scan measures larger source files in a real CLI and library. Neither measures a deployed application or a cold filesystem.

## Method

Measurements used Linux x86-64 on an Intel Xeon Platinum 8573C. Both executables had CPU affinity 0–3 and a four-CPU container quota. Each timed invocation used the same input tree, working directory, explicit worker count and output format. Full JSON was written to the null device during timing. The harness checked report equality in a separate process, warmed each executable again, then alternated run order for ten pairs. Wall time comes from a monotonic clock, CPU time and peak RSS from Linux wait4. The raw readings include run order and CPU time. [Samples](samples.csv)

The Rust binary was the v0.19.0 Linux x64 release (SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`). The .NET binary was a clean Native AOT Release publish of commit `6d4316675224d0c10ae67e032aea6aee61be66b9` using SDK 11.0.100 (SHA-256 `bf07561c85934bfe5637d83369021ce0a36564f2e58c6a2c412686cc130eadfe`). [Rust release](https://github.com/meh-security/mehscan/releases/tag/v0.19.0) · [.NET source](https://github.com/meh-security/mehscan-dotnet/tree/6d4316675224d0c10ae67e032aea6aee61be66b9)

## Reproduction

Use a v0.19.0 upstream checkout, the specified port checkout and the two release executables. The preparation command creates a new input directory and prints its file counts, byte totals and content hashes. Each executable needs its usual native libraries beside it.

```sh
python3 prepare.py --upstream /path/to/mehscan --port /path/to/mehscan-dotnet --output /tmp/meh-inputs
taskset -c 0-3 python3 compare.py --rust /path/to/rust/mehscan --dotnet /path/to/aot/mehscan --inputs /tmp/meh-inputs --output /tmp/meh-results
```
