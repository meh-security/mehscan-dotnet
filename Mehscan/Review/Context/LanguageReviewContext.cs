using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly record struct ObservationFacts(bool Truncated, bool FrontendTruncated);

        private ObservationFacts AddObservationLanguageFacts(List<JsonObject> facts, JsonObject anchor, JsonObject[] items)
        {
            var file = input.Files[EvidencePath(anchor)];
            if (JavaScriptAnalysis.Supports(file.Language) || VueSfc.Supports(file.Relative) || EjsScripts.Supports(file.Relative))
                return JavaScriptObservationFacts(facts, anchor, items);
            if (file.Language == AstGrep.Language.Csharp || TemplateScanner.Supports(file.Relative))
                return DotnetObservationFacts(facts, anchor, items);
            if (file.Language == AstGrep.Language.Java) return new(JavaRelatedFacts(facts, anchor), false);
            if (file.Language == AstGrep.Language.Kotlin) return new(KotlinReviewFacts(facts, anchor), false);
            if (file.Language == AstGrep.Language.Ruby) return new(RubyRelatedFacts(facts, anchor), false);
            if (file.Language == AstGrep.Language.Go) return new(QueryProducerFacts(facts, anchor), false);
            if (file.Language == AstGrep.Language.Python) return new(PythonObservationFacts(facts, anchor), false);
            if (file.Language == AstGrep.Language.Rust) return new(RustObservationFacts(facts, anchor), false);
            return default;
        }

        private bool AddPathLanguageFacts(List<JsonObject> facts, JsonObject source, JsonObject sink, JsonNode candidateSink, JsonObject[] steps)
        {
            var language = input.Files[EvidencePath(sink)].Language;
            if (JavaScriptAnalysis.Supports(language)) return JavaScriptPathFacts(facts, source, sink, steps);
            if (language == AstGrep.Language.Java) return JavaPathFacts(facts, source, sink);
            if (language == AstGrep.Language.Ruby) return RubyRelatedFacts(facts, sink);
            if (language == AstGrep.Language.Kotlin)
            {
                bool cut = KotlinReviewFacts(facts, sink);
                if (!Objects(sink["context"]?["operand_facts"]).Any(f => V(f, "role").StartsWith("kotlin_ktor_", StringComparison.Ordinal)))
                    cut |= KotlinReviewFacts(facts, source, ktorOnly: true);
                return cut;
            }
            if (language == AstGrep.Language.Python)
            {
                bool sourceTruncated = PythonObservationFacts(facts, source);
                return PythonObservationFacts(facts, sink) || sourceTruncated;
            }
            if (language is AstGrep.Language.C or AstGrep.Language.Cpp) return NativePathFacts(facts, sink, steps);
            return language == AstGrep.Language.Csharp && DotnetPathFacts(facts, source, sink, candidateSink, steps);
        }
        private bool KotlinReviewFacts(List<JsonObject> facts, JsonObject anchor, bool ktorOnly = false)
        {
            bool cut = false;
            foreach (var fact in Objects(anchor["context"]?["operand_facts"]).Where(f =>
                         V(f, "role").StartsWith(ktorOnly ? "kotlin_ktor_" : "kotlin_", StringComparison.Ordinal)))
            {
                string role = V(fact, "role");
                var rendered = SourceFact(role, GroupSymbol(anchor), fact["location"]!, Start(fact), End(fact),
                    V(anchor, "id"), "mehscan bounded Kotlin review context 2", ref cut, margin: 0);
                if (role is not ("kotlin_callable" or "kotlin_prepared_use"))
                    rendered["excerpt"] = V(fact, "value") + ". " + string.Join(" ", Words(fact, "remaining_checks")) + "\n" + V(rendered, "excerpt");
                facts.Add(rendered);
            }
            if (!ktorOnly && anchor["location"]?.Deserialize(OutputContext.Default.Location) is {} location)
                foreach (var fact in input.Kotlin.Value.Facts(location).Distinct())
                    facts.Add(SourceFact(fact.Role, fact.Symbol, JsonSerializer.SerializeToNode(fact.Location, OutputContext.Default.Location)!,
                        fact.Location.Start.Line, fact.Location.End.Line, V(anchor, "id"), "mehscan Kotlin source declaration context 1",
                        ref cut, exact: true, note: fact.Note));
            return cut;
        }

    }
}
