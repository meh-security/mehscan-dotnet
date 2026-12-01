using AstGrep;
using System.Collections.Frozen;
using System.Buffers;

namespace Mehscan;

internal sealed record SourceFile(string FullPath, string Relative, Language? Language, bool IsLink = false,
    IReadOnlyDictionary<string, BuildSymbol>? BuildSymbols = null);
internal sealed class Repository
{
    private sealed record IgnoreFile(int Priority, string Directory, IgnorePattern[] Rules);
    private readonly Lazy<NativeBuildProfiles> nativeProfiles;
    private readonly Dictionary<string, List<IgnoreFile>> buildIgnores = new(StringComparer.Ordinal);
    public string Root { get; }
    public Repository(string root)
    {
        Root = Path.GetFullPath(root);
        nativeProfiles = new(() => new NativeBuildProfiles(Root, IsIgnoredBuildFile));
        if (!Path.Exists(Root)) throw new DirectoryNotFoundException($"Cannot access scan root {Root}");
    }

    public List<SourceFile> Discover(string? selected = null, bool includeTests = false, string? prefix = null, bool listLinks = false, List<string>? ignoredSubtrees = null)
    {
        if (prefix != null) selected = prefix;
        if (selected != null)
        {
            selected = selected.Replace('\\', '/');
            if (Path.IsPathRooted(selected) || selected.Contains(':') || selected.Split('/').Contains(".."))
                throw new ArgumentException("Query path must stay inside the scan root");
            while (selected.StartsWith("./", StringComparison.Ordinal)) selected = selected[2..];
        }
        if (prefix != null)
        {
            if (string.IsNullOrWhiteSpace(selected) || !Directory.Exists(Path.Combine(Root, selected)))
                throw new ArgumentException("--path-prefix must name a directory inside the scan root");
            selected = selected.TrimEnd('/');
            if (selected is "" or ".") selected = null;
        }
        var files = new List<SourceFile>();
        if (Directory.Exists(Root)) Walk(Root, "", [], files, selected, includeTests, listLinks, ignoredSubtrees: ignoredSubtrees);
        else if (selected == null || Path.GetFileName(Root) == selected)
            Admit(Root, Path.GetFileName(Root), includeTests, files);
        if (prefix == null && selected != null && files.Count == 0) throw new IOException($"File '{selected}' was not found under the scan root");
        files.Sort((a, b) => StringComparer.Ordinal.Compare(a.Relative, b.Relative));
        return files;
    }

    internal List<SourceFile> DiscoverTextScope(string? selection, List<string> excluded)
    {
        if (!Directory.Exists(Root)) throw new ArgumentException("provenance requires a repository directory");
        selection = selection?.Replace('\\', '/');
        if (selection != null)
        {
            if (Path.IsPathRooted(selection) || selection.Contains(':') || selection.Split('/').Contains(".."))
                throw new ArgumentException("Query path must stay inside the scan root");
            selection = string.Join('/', selection.Split('/').Where(part => part is not ("" or ".")));
        }
        var files = new List<SourceFile>();
        Walk(Root, "", [], files, string.IsNullOrEmpty(selection) ? null : selection, true, false, excluded);
        files.Sort((a, b) => ChangedSnapshot.PathOrder.Compare(a.Relative, b.Relative));
        excluded.Sort(ChangedSnapshot.PathOrder);
        return files;
    }

    private void Walk(string dir, string prefix, List<IgnoreFile> inherited, List<SourceFile> files, string? selected, bool includeTests, bool listLinks, List<string>? excluded = null, List<string>? ignoredSubtrees = null)
    {
        var ignores = new List<IgnoreFile>(inherited);
        AddIgnoreFiles(ignores, dir, prefix);

        foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos())
        {
            string relative = prefix + entry.Name;
            bool directory = entry.Attributes.HasFlag(FileAttributes.Directory);
            if (entry.Name.Equals(".git", StringComparison.OrdinalIgnoreCase)) continue;
            bool Selected() => selected == null || selected == relative ||
                directory && selected.StartsWith(relative + "/", StringComparison.Ordinal);
            if (excluded == null && !Selected()) continue;
            if (Ignored(ignores, relative, directory)) continue;
            if (excluded == null && directory && !entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && IsExcludedDirectory(relative, entry.Name))
            {
                ignoredSubtrees?.Add(relative + "/");
                continue;
            }
            if (excluded != null)
            {
                if (directory && !entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && IsExcludedDirectory(relative, entry.Name))
                {
                    excluded.Add(relative + "/");
                    continue;
                }
                if (!Selected()) continue;
            }
            if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                if (listLinks) files.Add(new(entry.FullName, relative, null, true));
                continue;
            }
            if (directory) Walk(entry.FullName, relative + "/", ignores, files, selected == relative ? null : selected, includeTests, listLinks, excluded, ignoredSubtrees);
            else if (excluded == null) Admit(entry.FullName, relative, includeTests, files);
            else if (ChangedPaths.Kind(entry.FullName) == PathKind.File) files.Add(new(entry.FullName, relative, null));
        }
    }

    private static void AddIgnoreFiles(List<IgnoreFile> ignores, string directory, string prefix)
    {
        if (IsPlainDirectory(Path.Combine(directory, ".git")) && IsPlainDirectory(Path.Combine(directory, ".git/info")))
            Add(".git/info/exclude", 0);
        Add(".gitignore", 1);
        Add(".ignore", 2);

        void Add(string name, int priority)
        {
            var path = Path.Combine(directory, name);
            if (ChangedPaths.Kind(path) == PathKind.File)
                ignores.Add(new(priority, prefix, File.ReadLines(path).Select(s => new IgnorePattern(s)).ToArray()));
        }
    }

    private static bool Ignored(List<IgnoreFile> ignores, string relative, bool directory)
    {
        int priority = -1;
        bool ignored = false;
        foreach (var ignore in ignores)
        {
            if (ignore.Priority < priority) continue;
            var local = relative.AsSpan(ignore.Directory.Length);
            foreach (var rule in ignore.Rules)
                if (rule.Matches(local, directory)) { ignored = !rule.Negate; priority = ignore.Priority; }
        }
        return ignored;
    }

    private bool IsIgnoredBuildFile(string path)
    {
        string relative = Path.GetRelativePath(Root, path).Replace('\\', '/');
        return Ignored(DirectoryIgnores(Path.GetDirectoryName(path)!), relative, false);

        List<IgnoreFile> DirectoryIgnores(string directory)
        {
            if (buildIgnores.TryGetValue(directory, out var cached)) return cached;
            string parent = Path.GetRelativePath(Root, directory).Replace('\\', '/');
            var ignores = parent == "." ? new List<IgnoreFile>() : new(DirectoryIgnores(Path.GetDirectoryName(directory)!));
            AddIgnoreFiles(ignores, directory, parent == "." ? "" : parent + "/");
            return buildIgnores[directory] = ignores;
        }
    }

    internal string? NativeBuildDiagnostic => nativeProfiles.IsValueCreated ? nativeProfiles.Value.Diagnostic : null;

    private static bool IsPlainDirectory(string path) =>
        Directory.Exists(path) && !File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint);

    private static readonly FrozenSet<string> ExcludedDirectories =
        (".git .hg .svn target node_modules bower_components jspm_packages vendor deps third_party third-party thirdparty " +
        "3rdparty 3rd-party singleheader single-header pods .pnpm-store .cache .next .nuxt _nuxt .output .nitro .vinxi " +
        ".vite .vite-temp .quasar .docusaurus .react-router .astro _astro .svelte-kit .angular .parcel-cache .turbo " +
        ".venv venv .tox .nox site-packages __pycache__ .gradle .nuget coverage storybook-static playwright-report " +
        "blob-report dist build out obj").Split(' ').ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static bool IsExcludedDirectory(string relative, string name) =>
        ExcludedDirectories.Contains(name) || relative is "crates/ast-grep" or "ast-grep-main" ||
        (Path.GetFileName(Path.GetDirectoryName(relative))?.ToLowerInvariant(), name.ToLowerInvariant()) is
        ("_next", "static") or (".vitepress", "cache") or (".vuepress", ".temp") or
        (".yarn", "cache" or "unplugged" or "sdks" or "releases") or (".nx", "cache" or "workspace-data");

    private void Admit(string path, string relative, bool includeTests, List<SourceFile> files)
    {
        if (ChangedPaths.Kind(path) != PathKind.File) return;
        var language = LanguageFor(path);
        IReadOnlyDictionary<string, BuildSymbol>? symbols = null;
        if (language is Language.C or Language.Cpp)
            (language, symbols) = nativeProfiles.Value.Resolve(path, language.Value);
        if (!includeTests && language != null && IsNonproduction(relative)) language = null;
        files.Add(new(path, relative, language, BuildSymbols: symbols));
    }

    private static readonly FrozenSet<string> TestDirectories =
        ("test tests libtest libtests unit_test unit_tests unit-test unit-tests unittest unittests integration_test " +
        "integration_tests integration-test integration-tests test_utils test_crates __tests__ __specs__ spec specs " +
        "e2e e2e-tests e2e_tests end-to-end end_to_end fixture fixtures testdata example examples sample samples " +
        "benches benchmark benchmarks fuzz oss-fuzz __mocks__ migrations").Split(' ').ToFrozenSet();

    internal static bool IsNonproduction(string relative)
    {
        string name = Path.GetFileName(relative);
        var lower = name.ToLowerInvariant();
        var parts = relative.ToLowerInvariant().Split('/');
        bool nextRoute = relative.StartsWith("src/app/", StringComparison.OrdinalIgnoreCase) &&
            lower is "route.js" or "route.jsx" or "route.ts" or "route.tsx";
        bool kotlin = Path.GetExtension(lower) is ".kt" or ".kts";
        bool jvmMain = false;
        for (int i = 0; i < parts.Length && !nextRoute; i++)
        {
            string part = parts[i];
            if (i >= 2 && parts[i - 2] == "src")
            {
                string set = parts[i - 1];
                if (kotlin && part == "kotlin" && (KotlinSet(set, "test") || set is "androidunittest" or "androidinstrumentedtest")) return true;
                if (part is "kotlin" or "java" && (set == "main" || kotlin && KotlinSet(set, "main"))) jvmMain = true;
            }
            if (jvmMain && part is "sample" or "samples" or "example" or "examples") continue;
            if (TestDirectories.Contains(part) || TestPrefixes.Any(p => part.StartsWith(p, StringComparison.Ordinal)) ||
                TestSuffixes.Any(p => part.EndsWith(p, StringComparison.Ordinal))) return true;
        }
        return lower.AsSpan().ContainsAny(FileMarkers) || FileSuffixes.Any(p => lower.EndsWith(p, StringComparison.Ordinal)) ||
            lower is "test.rs" or "tests.rs" or "tests.py" or "conftest.py" or "spec.rb" or "test.rb" or "spec.rbw" or "test.rbw" ||
            (lower.StartsWith("test", StringComparison.Ordinal) && lower.EndsWith(".java", StringComparison.Ordinal)) ||
            (Path.GetExtension(name) is ".java" or ".kt" or ".cs" or ".php" &&
                Path.GetFileNameWithoutExtension(name) is var stem && (stem.EndsWith("Test", StringComparison.Ordinal) || stem.EndsWith("Tests", StringComparison.Ordinal)));
    }

    private static bool KotlinSet(string name, string suffix) => name.EndsWith(suffix, StringComparison.Ordinal) &&
        name[..^suffix.Length] is "common" or "jvm" or "android" or "ios" or "iosarm64" or "iosx64" or
            "iossimulatorarm64" or "js" or "wasmjs" or "wasmwasi" or "native" or "apple" or "linux" or
            "linuxx64" or "linuxarm64" or "macos" or "macosx64" or "macosarm64" or "mingwx64" or "watchos" or "tvos";

    private static readonly string[] TestPrefixes = ["test_", "test-", "test."];
    private static readonly string[] TestSuffixes = ["_test", "_tests", "-test", "-tests", ".test", ".tests"];
    private static readonly SearchValues<string> FileMarkers = SearchValues.Create([".spec.", ".test.", ".specs.", ".tests.", ".e2e.", ".e2e-spec.", ".e2e-test.", ".integration-spec.", ".unit-spec.", ".min.js", ".min.mjs", ".min.cjs", ".bundle.js", ".bundle.mjs", ".bundle.cjs"], StringComparison.Ordinal);
    private static readonly string[] FileSuffixes = ["_test.go", "_test.py", "_test.pyw", "_test.rs", "_tests.rs", "_spec.rb", "_test.rb", "_spec.rbw", "_test.rbw", ".generated.php", ".generated.kt", ".d.ts", ".d.mts", ".d.cts", ".pb.go", ".generated.cs", ".designer.cs", ".g.cs"];

    internal static bool IsReviewText(SourceFile file)
    {
        string name = Path.GetFileName(file.Relative).ToLowerInvariant();
        return LanguageFor(file.Relative) != null || name is "dockerfile" or "containerfile" or ".env" ||
            name.StartsWith(".env.", StringComparison.Ordinal) || ReviewExtensions.Contains(Path.GetExtension(name));
    }

    private static readonly FrozenSet<string> ReviewExtensions =
        (".json .json5 .yaml .yml .toml .ini .cfg .conf .config .properties .xml .env .tf .tfvars .hcl .md " +
         ".markdown .txt .sql .graphql .sh .bash .zsh .ps1 .pug .hbs .html .htm .vue .svelte .twig .liquid " +
         ".jinja .jinja2 .j2 .mustache .erb .haml .slim .ejs .cshtml .razor .aspx .ascx").Split(' ').ToFrozenSet();

    internal static Language? LanguageFor(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".c" => Language.C, ".h" or ".hh" or ".hpp" or ".hxx" or ".cc" or ".cpp" or ".cxx" or ".c++" => Language.Cpp,
        ".cs" => Language.Csharp, ".java" => Language.Java, ".kt" or ".kts" => Language.Kotlin,
        ".js" or ".jsx" or ".mjs" or ".cjs" => Language.Javascript, ".ts" or ".mts" or ".cts" => Language.Typescript,
        ".tsx" => Language.Tsx, ".py" or ".pyi" or ".py3" or ".pyw" => Language.Python, ".go" => Language.Go,
        ".rs" => Language.Rust, ".php" or ".phtml" or ".php5" or ".php7" or ".php8" => Language.Php,
        ".rb" or ".rbw" or ".gemspec" or ".rake" or ".ru" => Language.Ruby,
        _ when Path.GetFileName(path).ToLowerInvariant() is "gemfile" or "rakefile" => Language.Ruby,
        _ => null
    };
    internal static string? JavascriptAssetReason(string path, byte[] raw, string? text = null, string[]? lines = null)
    {
        if (Path.GetExtension(path).ToLowerInvariant() is not (".js" or ".jsx" or ".mjs" or ".cjs")) return null;
        string name = Path.GetFileName(path).ToLowerInvariant();
        if (new[] { ".min.js", ".min.mjs", ".min.cjs", ".bundle.js", ".bundle.mjs", ".bundle.cjs" }.Any(name.Contains)) return "JavaScript distribution filename";
        if (raw.Length != 0 && VendoredScriptReason(path, name, raw) is {} vendor) return vendor;
        if (raw.Length < 65536) return null;
        if (IsServedAsset(path) && EmscriptenDistribution(raw))
            return "served JavaScript with generated Emscripten runtime and asm.js";
        text ??= System.Text.Encoding.UTF8.GetString(raw);
        lines ??= text.Split('\n');
        var lengths = lines.Select(System.Text.Encoding.UTF8.GetByteCount).ToArray();
        if (!lengths.Any(l => l >= 32768)) return null;
        if (lines.TakeLast(8).Select(l => l.TrimStart()).Where(l => l.StartsWith("//#", StringComparison.Ordinal) || l.StartsWith("//@", StringComparison.Ordinal))
            .Select(l => l[3..].TrimStart()).Any(l => l.StartsWith("sourceMappingURL=", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(l[16..])))
            return "JavaScript distribution with a source-map directive";
        if (new[] { ".prod.js", ".prod.mjs", ".prod.cjs" }.Any(name.Contains)) return "production JavaScript distribution filename";
        if (lengths.Where(l => l >= 2048).Sum() < raw.Length / 2 || !IsServedAsset(path) ||
            !(text.Contains("document.createElement", StringComparison.Ordinal) || text.Contains("window.", StringComparison.Ordinal))) return null;
        string prefix = System.Text.Encoding.UTF8.GetString(raw, 0, 8192);
        if (new[] { "webpackUniversalModuleDefinition", "define.amd", "module.exports" }.All(prefix.Contains) && text.Contains("__webpack_require__", StringComparison.Ordinal))
            return "compact served JavaScript bundle with a Webpack runtime";
        if (new[] { "Object.defineProperty", "Cannot add the same private member more than once", "access private method", "instanceof WeakSet", "(function(" }.All(prefix.Contains) &&
            text.Split("@license", StringSplitOptions.None).Skip(1).Select(l => l.Split(['\n', '\r', '*'], 2)[0].Trim()).Where(l => l.Length > 0).Distinct().Take(2).Count() == 2)
            return "compact served JavaScript bundle with an esbuild runtime";
        return null;
    }

    internal static string? JavascriptScanExclusion(string path, byte[] bytes) =>
        JavascriptAssetReason(path, bytes) is {} reason ?
            $"generated or bundled frontend source excluded from SAST ({reason}); available by targeted lookup; secret scanning disabled" : null;

    private static bool IsServedAsset(string path) =>
        path.ToLowerInvariant().Split('/').SkipLast(1).Any(p => p is "wwwroot" or "public" or "static" or "assets");

    private static bool EmscriptenDistribution(ReadOnlySpan<byte> source)
    {
        var preamble = source[..Math.Min(source.Length, 16384)];
        if (preamble.IndexOf("ENVIRONMENT_IS_WEB"u8) < 0 || preamble.IndexOf("ENVIRONMENT_IS_WORKER"u8) < 0 ||
            preamble.IndexOf("ENVIRONMENT_IS_NODE"u8) < 0 || source.IndexOf("HEAPU8"u8) < 0 || source.IndexOf("HEAP32"u8) < 0 ||
            source.IndexOf("\"use asm\""u8) < 0 || source.IndexOf("Module[\"asm\"]"u8) < 0) return false;
        while (!source.IsEmpty)
        {
            int end = source.IndexOf((byte)'\n');
            if (end < 0) return source.Length >= 32768;
            if (end >= 32768) return true;
            source = source[(end + 1)..];
        }
        return false;
    }

    private static string? VendoredScriptReason(string path, string name, ReadOnlySpan<byte> source)
    {
        bool dataTables = ScriptName(name, "datatables");
        bool jQuery = ScriptName(name, "jquery", slim: true);
        bool jdenticon = ScriptName(name, "jdenticon");
        if (!(dataTables || jQuery || jdenticon) || !IsServedAsset(path)) return null;

        // Only use the opening distribution banner. A later reference to the
        // library in application code does not establish the file's provenance.
        var header = source[..Math.Min(source.Length, 4096)];
        if (header.StartsWith(System.Text.Encoding.UTF8.Preamble)) header = header[3..];
        while (!header.IsEmpty && header[0] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') header = header[1..];
        if (!header.StartsWith("/*"u8) || header.IndexOf("*/"u8) is not (>= 0 and var end)) return null;
        header = header[..end];
        if (dataTables &&
            (header.IndexOf("DataTables downloader builder"u8) >= 0 && header.IndexOf("datatables.net/download"u8) >= 0 ||
             header.StartsWith("/*! DataTables "u8) && header.IndexOf("datatables.net/license"u8) >= 0))
            return "vendored DataTables distribution";
        if (jQuery && header.IndexOf("jQuery JavaScript Library v"u8) >= 0 && header.IndexOf("jquery.com/"u8) >= 0)
            return "vendored jQuery distribution";
        if (jdenticon && header.IndexOf("Jdenticon "u8) >= 0 && header.IndexOf("jdenticon.com"u8) >= 0)
            return "vendored Jdenticon distribution";
        return null;
    }

    private static bool ScriptName(string name, string library, bool slim = false)
    {
        if (!name.StartsWith(library, StringComparison.Ordinal) || !name.EndsWith(".js", StringComparison.Ordinal)) return false;
        var suffix = name.AsSpan(library.Length, name.Length - library.Length - 3);
        if (slim && suffix.EndsWith(".slim", StringComparison.Ordinal)) suffix = suffix[..^5];
        return suffix.IsEmpty || suffix[0] == '-' && Version.TryParse(suffix[1..], out _);
    }
}
