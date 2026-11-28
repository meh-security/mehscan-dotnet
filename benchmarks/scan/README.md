# .NET 11 Native AOT and Rust scan performance

Both Linux x64 executables ran the built-in semantic scan with JSON output. All six workload and worker-count combinations produced equal parsed JSON, including coverage, evidence and security paths.

## Results

Each cell reports the median of ten fresh CLI processes with warm filesystem caches. Times include process startup, source discovery, analysis and JSON serialization. Peak RSS is per process.

| Input | Workers | Rust time | .NET time | Faster implementation | Rust peak RSS | .NET peak RSS |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| Small Razor project | 1 | 39.4 ms | 98.2 ms | Rust 2.49× | 28.7 MiB | 43.9 MiB |
| Small Razor project | 4 | 38.1 ms | 72.5 ms | Rust 1.90× | 28.9 MiB | 43.9 MiB |
| Combined .NET fixtures | 1 | 1,068.1 ms | 255.0 ms | .NET 4.19× | 48.4 MiB | 64.9 MiB |
| Combined .NET fixtures | 4 | 471.2 ms | 157.7 ms | .NET 2.99× | 50.8 MiB | 66.4 MiB |
| Scanner and matcher source | 1 | 8,573.3 ms | 904.3 ms | .NET 9.48× | 34.7 MiB | 93.5 MiB |
| Scanner and matcher source | 4 | 3,356.7 ms | 404.9 ms | .NET 8.29× | 40.2 MiB | 94.9 MiB |

## Workloads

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
