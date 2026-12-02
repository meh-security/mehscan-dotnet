using AstGrep;
using System.Collections.Frozen;

namespace Mehscan;

internal static class LanguageScan
{
    private sealed record Pass(string Name, string Source, Language[] Languages, string[] Extensions,
        Func<SourceFile[], ScanContext, LanguageEvidence> Run, string[]? LegacyNativeRules = null);

    // Registration order is the public evidence format's implemented-rule order.
    private static readonly Pass[] Passes = [
        new(nameof(NativeEvidence), "Cpp/NativeEvidence.cs", [Language.C, Language.Cpp], [], NativeEvidence.Scan, NativeEvidence.RuleIds),
        new(nameof(JavaScriptAnalysis), "JavaScript/JavaScriptAnalysis.cs", [Language.Javascript, Language.Typescript, Language.Tsx],
            [EjsScripts.Extension, VueSfc.Extension], JavaScriptAnalysis.Scan),
        new(nameof(JavaScanner), "Java/JavaScanner.cs", [Language.Java], [], JavaScanner.Scan),
        new(nameof(KotlinScanner), "Kotlin/KotlinScanner.cs", [Language.Kotlin], [], KotlinScanner.Scan),
        new(nameof(GoScanner), "Go/GoScanner.cs", [Language.Go], [], GoScanner.Scan),
        new(nameof(CsharpScanner), "Dotnet/CsharpScanner.cs", [Language.Csharp], [], CsharpScanner.Scan),
        new(nameof(RustSourceScanner), "Rust/RustSourceScanner.cs", [Language.Rust], [], RustSourceScanner.Scan),
        new(nameof(RubyScanner), "Ruby/RubyScanner.cs", [Language.Ruby], [], RubyScanner.Scan),
        new(nameof(PythonScanner), "Python/PythonScanner.cs", [Language.Python], [], PythonScanner.Scan),
        new(nameof(PhpScanner), "Php/PhpScanner.cs", [Language.Php], [], PhpScanner.Scan),
        new(nameof(TemplateScanner), "Dotnet/Templates/TemplateScanner.cs", [], TemplateScanner.Extensions, TemplateScanner.Scan),
    ];

    private static readonly FrozenDictionary<Language, int> ByLanguage = Passes
        .SelectMany((pass, i) => pass.Languages.Select(language => (language, i))).ToFrozenDictionary(p => p.language, p => p.i);
    private static readonly FrozenDictionary<string, int> ByExtension = Passes
        .SelectMany((pass, i) => pass.Extensions.Select(extension => (extension, i))).ToFrozenDictionary(p => p.extension, p => p.i, StringComparer.OrdinalIgnoreCase);

    internal static string? RegisteredPass(Language language) =>
        ByLanguage.TryGetValue(language, out int index) ? Passes[index].Name : null;

    internal static (string Consumer, string Source)? CatalogOwner(string language)
    {
        if (Enum.TryParse<Language>(language, true, out var syntax) && ByLanguage.TryGetValue(syntax, out int index))
            return Owner(Passes[index]);

        string? extension = language switch { "razor" => ".razor", "webforms" => ".aspx", "vue" => VueSfc.Extension, _ => null };
        return extension != null && ByExtension.TryGetValue(extension, out index) ? Owner(Passes[index]) : null;

        static (string, string) Owner(Pass pass) => (pass.Name, "Mehscan/Languages/" + pass.Source);
    }

    internal static bool SupportsEmbedded(string path) => ByExtension.GetAlternateLookup<ReadOnlySpan<char>>().ContainsKey(Path.GetExtension(path.AsSpan()));

    internal static EvidenceReport Run(SourceFile[] files, ScanContext context, ImpactScope? reportScope)
    {
        List<SourceFile>?[] batches = new List<SourceFile>?[Passes.Length];
        List<FileEvidence> reports = new(files.Length);
        foreach (var file in files)
        {
            int index;
            if (file.Language is {} language)
            {
                if (!ByLanguage.TryGetValue(language, out index))
                {
                    reports.Add(new FileEvidence<EvidenceItem>(new(file.Relative, language.ToString().ToLowerInvariant(), "no_evidence_pass", 0), [], []));
                    continue;
                }
            }
            else if (!ByExtension.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(Path.GetExtension(file.Relative.AsSpan()), out index)) continue;
            (batches[index] ??= []).Add(file);
        }

        List<string> rules = [];
        bool sourceEvidence = false;
        List<DirectPath> paths = [];
        List<string> diagnostics = [];
        Dictionary<string, SourceConfiguration>? configurations = null;
        for (int i = 0; i < batches.Length; i++)
        {
            var pass = Passes[i];
            if (batches[i] is not {} batch)
            {
                // The native-only wire format advertises this catalog even for an empty repository.
                if (pass.LegacyNativeRules != null) rules.AddRange(pass.LegacyNativeRules);
                continue;
            }
            var result = pass.Run([.. batch], context);
            sourceEvidence |= pass.LegacyNativeRules == null && result.Files.Length > 0 || result.Files.Any(file => file.Paths.Count > 0);
            reports.AddRange(result.Files);
            rules.AddRange(result.Rules);
            foreach (var file in result.Files) paths.AddRange(file.Paths);
            if (result.Diagnostics != null) diagnostics.AddRange(result.Diagnostics);
            if (result.Configurations != null)
            {
                configurations ??= new(StringComparer.Ordinal);
                foreach (var (path, configuration) in result.Configurations) configurations.Add(path, configuration);
            }
        }

        reports.Sort((a, b) => ChangedSnapshot.PathOrder.Compare(a.Coverage.Path, b.Coverage.Path));
        var coverage = reports.Select(f => f.Coverage).ToArray();
        context.Profile?.Count("files", coverage.Count(c => c.Status != "unreadable"));
        return new(sourceEvidence ? "mehscan.source-evidence/v1" : "mehscan.native-call-evidence/v1", ".", [.. rules],
            coverage, reports.SelectMany(f => f.Items).ToArray(), reportScope, sourceEvidence ? paths.OrderBy(p => p.Id, StringComparer.Ordinal).ToArray() : null) { Diagnostics = [.. diagnostics], Configurations = configurations };
    }
}
