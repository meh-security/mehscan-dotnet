using AstGrep;

namespace Mehscan;

internal static class ProceduralCatalog
{
    internal sealed record Owner(string Id, string Language, string Consumer, string Source);

    internal static readonly Lazy<ILookup<string, Owner>> ById =
        new(() => DeclaredOwners().ToLookup(owner => owner.Id, StringComparer.Ordinal));

    private static IEnumerable<Owner> DeclaredOwners()
    {
        foreach (var (id, source) in CsharpScanner.DetectorSources)
            yield return new(id, "csharp", nameof(CsharpScanner), source);

        foreach (var language in new[] { Language.Javascript, Language.Typescript, Language.Tsx })
        foreach (var owner in In(language.ToString().ToLowerInvariant(), "JavaScript/JavaScriptRules.cs", JavaScriptAnalysis.ProceduralRules(language)))
            yield return owner;

        foreach (var language in new[] { "c", "cpp" })
        foreach (var owner in In(language, "Cpp/LocalBufferCapacity.cs", [LocalBufferCapacity.CapacityRule, LocalBufferCapacity.TerminationRule]))
            yield return owner;

        foreach (var owner in In("kotlin", "Kotlin/KotlinFilesystem.cs", KotlinDocument.FilesystemOpenRules)
            .Concat(In("kotlin", "Kotlin/KotlinEvidence.cs", [KotlinDocument.SpringSource]))
            .Concat(In("kotlin", "Kotlin/KotlinStoredContent.cs", [KotlinDocument.StoredSource]))
            .Concat(In("php", "Php/PhpRoutes.cs", [PhpDocument.FrameworkEntry.Id]))
            .Concat(In("php", "Php/PhpModels.cs", [PhpDocument.ModelSelector.Id, PhpDocument.ModelFill.Id]))
            .Concat(In("php", "Php/PhpSymfonyWrites.cs", [PhpDocument.SymfonyWrite.Id]))
            .Concat(In("python", "Python/PythonPrimitiveBoundaries.cs", PythonDocument.PrimitiveRules.Select(rule => rule.Id)))
            .Concat(In("ruby", "Ruby/RubyOperations.cs", RubyOperations.RuleIds))
            .Concat(In("vue", "JavaScript/Templates/VueSfc.cs", VueSfc.RuleIds))
            .Concat(In("razor", "Dotnet/Templates/Razor.cs", Razor.RuleIds))
            .Concat(In("webforms", "Dotnet/Templates/WebForms.cs", WebForms.RuleIds)))
            yield return owner;
    }

    private static IEnumerable<Owner> In(string language, string file, IEnumerable<string> ids)
    {
        var pass = LanguageScan.CatalogOwner(language)!.Value;
        return ids.Select(id => new Owner(id, language, pass.Consumer, "Mehscan/Languages/" + file));
    }
}
