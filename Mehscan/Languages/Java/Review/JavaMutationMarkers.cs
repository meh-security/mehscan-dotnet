using AstGrep;
using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static List<JsonObject> JavaMutationMarkers(SourceFile file, SourceText source, IEnumerable<JsonObject> known)
    {
        var routes = known.Where(e => Str(e["rule_id"]) == "java-http-entrypoint")
            .Select(e => (int)Num(e["location"]!["start"]!["byte_offset"])!.Value).ToHashSet();
        if (routes.Count == 0) return [];
        var document = new JavaDocument(file.Relative, new SyntaxTree(Language.Java, source.Bytes), source);
        List<JsonObject> markers = [];
        foreach (var (start, end, symbol, calls) in document.SpringMutationHandlers(routes))
        {
            if (symbol.Length == 0 || Bootstrap(symbol)) continue;
            if (MutationEffect(symbol + " " + string.Join(' ', calls)) is not {} effect) continue;
            string excerpt = Encoding.UTF8.GetString(source.Bytes.AsSpan(start, end - start));
            var handlers = calls.Where(name => name != symbol && MutationVerbs.Any(verb => name.Contains(verb, StringComparison.OrdinalIgnoreCase)) &&
                !GenericMutation(name.ToLowerInvariant())).Order(StringComparer.Ordinal).Take(6).ToArray();
            if (MutationEvidence(file, source, known, start, end, excerpt, symbol, effect, handlers) is {} marker) markers.Add(marker);
        }
        return markers;
    }
}
