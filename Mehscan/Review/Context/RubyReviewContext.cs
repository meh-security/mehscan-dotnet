using AstGrep;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly Dictionary<string, RubyReviewHelpers?> rubyHelpers = new(StringComparer.Ordinal);

        private bool RubyRelatedFacts(List<JsonObject> facts, JsonObject anchor)
        {
            if (anchor["location"]?.Deserialize(OutputContext.Default.Location) is not {} site ||
                anchor["captures"] is not JsonObject captures) return false;
            if (!rubyHelpers.TryGetValue(site.Path, out var helpers))
            {
                if (!sources.TryGetValue(site.Path, out var source)) sources.Add(site.Path, source = new(input.Files[site.Path]));
                if (source.Bytes.Length <= 512 * 1024)
                {
                    var tree = new SyntaxTree(Language.Ruby, source.Bytes);
                    if (!ParseErrors.HasUnsupported(tree)) helpers = new(new RubySyntax(source, tree));
                }
                rubyHelpers.Add(site.Path, helpers);
            }
            if (helpers == null) return false;

            bool cut = false;
            const int limit = 4;
            var operands = captures.Where(c => c.Key is "destination" or "path" or "content" or "query" or "command" or "template" or "input" or "url")
                .Select(c => c.Value?["location"]?.Deserialize(OutputContext.Default.Location)).OfType<Location>();
            var definitions = helpers.Definitions(site, operands, limit + 1).ToArray();
            foreach (var (name, location) in definitions.Take(limit))
                facts.Add(SourceFact("helper_definition_context", name, JsonSerializer.SerializeToNode(location, OutputContext.Default.Location)!,
                    location.Start.Line, location.End.Line, null, "mehscan Ruby local helper declaration context 1",
                    ref cut, exact: true, note: "This same-owner helper is referenced by the operand or its direct helper. Runtime dispatch remains unresolved."));
            return cut || definitions.Length > limit;
        }
    }
}
