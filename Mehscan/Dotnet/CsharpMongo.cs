using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string MongoBuilder = "csharp-extended-nosql-json", MongoQuery = "csharp-extended-nosql-query";
    public static readonly string[] MongoRuleIds = [MongoBuilder, MongoQuery];
    private static readonly Lazy<PatternSet<RulePattern>> MongoPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/extended-database.yml", id => id is MongoBuilder or MongoQuery)[Language.Csharp]);

    public void CollectMongoQueries()
    {
        if (tree.Source.IndexOf("MongoDB"u8) < 0) return;
        List<(int Node, int Value, string Id)> builders = [];
        List<(int Site, int Receiver, int Value)> queries = [];
        foreach (var hit in Scanner.Matches(tree, source, MongoPatterns.Value, true, null))
        {
            if (hit.Matcher.CaptureFirstNode("QUERY") is not int value) continue;
            int site = hit.Node;
            if (hit.Rule.Definition.Id == MongoBuilder)
            {
                if (hit.Matcher.CaptureFirstNode("TYPE") is not int owner || !(MongoType(site, Text(owner), "MongoDB.Bson.BsonDocument") ||
                    MongoType(site, Text(owner), "MongoDB.Driver.JsonFilterDefinition"))) continue;
                builders.Add((site, value, EvidenceId.For(file.Relative, MongoBuilder, tree[site].Start, tree[site].End)));
            }
            else if (hit.Matcher.CaptureFirstNode("DATABASE") is int receiver)
            {
                string name = Compact(Text(receiver));
                if (!Identifier(name)) continue;
                int binding = ReceiverDeclarations(name).LastOrDefault(n => MongoVisible(n, site), -1);
                if (binding < 0) continue;
                int type = tree.Field(Kind(binding) == "variable_declarator" ? tree[binding].Parent : binding, "type");
                if (MongoType(site, Text(type), "MongoDB.Driver.IMongoCollection")) queries.Add((site, receiver, value));
            }
        }

        HashSet<int> used = [];
        foreach (var (site, receiver, query) in queries)
        {
            List<OperandFact> facts = [];
            List<string> related = [];
            foreach (var builder in builders)
            {
                string? check;
                if (ContainsNode(query, builder.Node))
                    check = tree[query].Start == tree[builder.Node].Start && tree[query].End == tree[builder.Node].End ? "consumer_contract" : "construction_stability";
                else check = LocalCheck(builder.Node, query);
                if (check == null) continue;
                used.Add(builder.Node);
                related.Add(builder.Id);
                facts.Add(new("nosql_query", "query_structure", source.Locate(tree[builder.Node].Start, tree[builder.Node].End),
                    "raw_document_construction:" + Text(builder.Value), ["operator_shape", "input_types", "record_authority", check]));
            }
            bool dynamic = ReviewLanguageOperand(Text(query).Trim(), Literal(query));
            List<string> tags = ["database", "extended-rules", "nosql", "query-filter"];
            if (dynamic) tags.AddRange(["dynamic-nosql-structure", "nosql-structure:unknown-document-structure", "review-origin:decision-critical", "review-language:csharp"]);
            var item = AddObservation(site, query, MongoQuery, "sink", "database_query", "nosql_query", ["CWE-943"], [.. tags], "ast-grep 0.45.1", "medium",
                related.Count == 0 ? null : [.. related], facts: facts.Count == 0 ? null : [.. facts]);
            AddLiteralCapture(item, "database", receiver);
            if (dynamic) item.Captures!.Add("dynamic_operand", item.Captures["nosql_query"]);
        }
        foreach (var builder in builders.Where(b => used.Contains(b.Node)))
            AddObservation(builder.Node, builder.Value, MongoBuilder, "resource", "database_query", "nosql_query", ["CWE-943"],
                ["database", "extended-rules", "nosql", "query-filter", "query-construction:consumed"], "ast-grep 0.45.1", "medium", version: 2);

        string? LocalCheck(int builder, int query)
        {
            int binding = tree[builder].Parent;
            if (Kind(binding) == "equals_value_clause") binding = tree[binding].Parent;
            if (Kind(binding) is not ("variable_declarator" or "property_declaration" or "assignment_expression") ||
                tree[binding].End > tree[query].Start) return null;
            string name = Kind(binding) == "assignment_expression" ? Text(tree.Field(binding, "left")).Trim() : Name(binding);
            if (name != Text(query).Trim() || FlowScope(binding) != FlowScope(query) || FindAncestor(binding, "method_declaration") < 0 ||
                !DatabaseLocalVisible(binding, query)) return null;
            for (int n = tree[binding].Next; n < query; n++)
                if (Kind(n) == "identifier" && Text(n) == name) return "construction_stability";
            return "consumer_contract";
        }
    }

    private bool MongoType(int site, string actual, string canonical)
    {
        string observed = Compact(actual).Split('<', 2)[0];
        string head = observed.Split('.', 2)[0];
        if (head.Length == 0 || ReceiverDeclarations(head).Any(n => MongoVisible(n, site))) return false;
        for (int n = 0; n < site; n++)
            if (Kind(n) == "class_declaration" && Name(n) == head && MongoVisible(n, site)) return false;
        if (observed == canonical) return true;
        foreach (int n in mongoImports ??= Enumerable.Range(0, tree.Count).Where(i => Kind(i) == "using_directive").ToArray())
        {
            if (!MongoVisible(n, site)) continue;
            var directive = Text(n).Trim().TrimEnd(';');
            if (directive.StartsWith("global ", StringComparison.Ordinal)) directive = directive[7..];
            if (!directive.StartsWith("using ", StringComparison.Ordinal)) continue;
            directive = directive[6..];
            int eq = directive.IndexOf('=');
            if (eq >= 0 ? Compact(directive[..eq]) == observed && Compact(directive[(eq + 1)..]) == canonical :
                directive == canonical[..canonical.LastIndexOf('.')] && Terminal(canonical) == observed) return true;
        }
        return false;
    }
    private int[]? mongoImports;
    private bool MongoVisible(int binding, int site)
    {
        if (binding > site) return false;
        int scope = tree.Ancestors(binding).FirstOrDefault(n => Kind(n) is "method_declaration" or "constructor_declaration" or "lambda_expression" or "block", -1);
        return scope < 0 || ContainsNode(scope, site);
    }
}
