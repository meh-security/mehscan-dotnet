using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    // An observed property write plus a repository call is a navigation lead.
    // The job still requires the reviewer to establish runtime storage and retrieval.
    private sealed partial class RazorStoredModel
    {
        private const string Engine = "mehscan csharp-review-neighborhood 1";
        private sealed record Site(Location Location, string Excerpt);
        private sealed record Property(string Owner, string Name, string Type, Site Site);
        private sealed record Parameter(string Name, string Type);
        private sealed record Call(string Name, string[] Arguments, string Caller, Site Site);
        private sealed record Method(string Name, Parameter[] Parameters, List<Call> Calls)
        {
            internal Call? Persist(string carrier) => Calls.FirstOrDefault(c => c.Name is "Add" or "AddAsync" or "Update" or "UpdateRange" && c.Arguments.Contains(carrier));
        }
        private sealed record Assignment(string Owner, string Property, string Value, string? Carrier, Method Method, Site Site);

        private readonly List<Property> properties = [];
        private readonly List<Assignment> assignments = [];
        private readonly List<Method> methods = [];
        private readonly List<Call> calls = [];
        private readonly ILookup<(string Path, string Method, string Parameter), JsonObject> remoteInputs;

        internal RazorStoredModel(ReviewJobInputs input)
        {
            this.input = input;
            remoteInputs = input.Evidence.Values.Where(e => Str(e["kind"]) == "source" && Str(e["rule_id"]) != "csharp-controller-service-parameter-source"
                && Str(e["capability"]) is "http_request_data" or "rpc_request_data" && e["captures"]?["parameter"] != null)
                .ToLookup(e => (EvidencePath(e), Str(e["enclosing_symbol"]) ?? "", CaptureText(e, "parameter")!.Trim()));
            foreach (var file in input.Files.Values.Where(f => f.Language == Language.Csharp).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                SourceText source;
                try { source = new(file); }
                catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException) { continue; }
                Index(source);
            }
        }

        private static string Compact(string text) => string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        private static string Excerpt(string text)
        {
            string collapsed = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (collapsed.Length <= 240) return collapsed;
            int chars = 0, count = 0;
            foreach (var rune in collapsed.EnumerateRunes()) { if (count++ == 240) break; chars += rune.Utf16SequenceLength; }
            return collapsed[..chars];
        }
        private static string? Identifier(string text)
        {
            string name = text.Trim().TrimStart('@');
            bool first = true;
            foreach (Rune rune in name.EnumerateRunes())
            {
                if (!(rune.Value == '_' || Rune.IsLetter(rune) || !first && rune.IsAscii && char.IsAsciiDigit((char)rune.Value))) return null;
                first = false;
            }
            return first ? null : name;
        }
        private static string? Terminal(string text) => Identifier(text[(text.LastIndexOf('.') + 1)..]);
        private static string? Element(string text)
        {
            string value = Compact(text).TrimEnd('?');
            int bracket = value.LastIndexOf('<');
            if (bracket >= 0) value = value[(bracket + 1)..].TrimEnd('>').Split(',')[0];
            while (value.EndsWith("[]", StringComparison.Ordinal)) value = value[..^2];
            return Terminal(value);
        }
        private void Index(SourceText source)
        {
            var tree = new SyntaxTree(Language.Csharp, source.Bytes);
            if (tree[0].HasError) return;
            string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
            string Field(int n, string field) => Text(tree.Field(n, field));
            Site SiteAt(int n) => new(source.Locate(tree[n].Start, tree[n].End), Excerpt(Text(n)));
            int Ancestor(int n, string kind) => tree.Ancestors(n).FirstOrDefault(i => tree.KindName(i) == kind, -1);
            var byMethod = new Dictionary<int, Method>();
            for (int i = 0; i < tree.Count; i++)
            {
                switch (tree.KindName(i))
                {
                    case "class_declaration" or "struct_declaration" or "interface_declaration" or "record_declaration":
                        AddDefinition(source, tree, i, Field(i, "name"), true);
                        break;
                    case "property_declaration":
                        if (Identifier(Field(Ancestor(i, "class_declaration"), "name")) is {} owner && Identifier(Field(i, "name")) is {} prop)
                            properties.Add(new(owner, prop, Compact(Field(i, "type")), SiteAt(i)));
                        break;
                    case "method_declaration":
                        if (Identifier(Field(i, "name")) is not {} methodName) break;
                        AddDefinition(source, tree, i, methodName, false);
                        int list = tree.Field(i, "parameters");
                        var parameters = new List<Parameter>();
                        if (list >= 0)
                            for (int j = list + 1; j < tree[list].Next; j++)
                                if (tree.KindName(j) == "parameter" && Identifier(Field(j, "name")) is {} name && tree.Field(j, "type") >= 0)
                                    parameters.Add(new(name, Compact(Field(j, "type"))));
                        var method = new Method(methodName, parameters.ToArray(), []);
                        byMethod.Add(i, method); methods.Add(method);
                        break;
                    case "assignment_expression":
                    {
                        int enclosing = Ancestor(i, "method_declaration");
                        if (!byMethod.TryGetValue(enclosing, out var parent)) break;
                        string left = Field(i, "left");
                        if (Terminal(left) is not {} property || Identifier(Field(i, "right")) is not {} value) break;
                        string? type, carrier;
                        int creation = Ancestor(i, "object_creation_expression");
                        if (creation > enclosing)
                        {
                            type = Element(Field(creation, "type"));
                            carrier = Identifier(Field(Ancestor(creation, "variable_declarator"), "name"));
                        }
                        else
                        {
                            int dot = left.LastIndexOf('.');
                            carrier = dot < 0 ? null : Identifier(left[..dot]);
                            var parameter = parent.Parameters.FirstOrDefault(p => p.Name == carrier);
                            type = parameter == null ? null : Element(parameter.Type);
                        }
                        if (type != null) assignments.Add(new(type, property, value, carrier, parent, SiteAt(i)));
                        break;
                    }
                    case "invocation_expression":
                    {
                        if (Terminal(Field(i, "function")) is not {} name || !byMethod.TryGetValue(Ancestor(i, "method_declaration"), out var parent)) break;
                        var args = tree.Children(tree.Field(i, "arguments")).Where(n => tree[n].Named).Select(n => Compact(Text(n))).ToArray();
                        var call = new Call(name, args, parent.Name, SiteAt(i));
                        calls.Add(call); parent.Calls.Add(call);
                        break;
                    }
                }
            }
        }

        private IEnumerable<string> Owners(string expression, string property, string view)
        {
            var declared = properties.Where(p => p.Name == property).Select(p => p.Owner).Distinct().ToArray();
            string[] lines = view.Split('\n');
            string? model = lines.Select(l => l.Trim().TrimStart('\uFEFF')).FirstOrDefault(l => l.StartsWith("@model ", StringComparison.Ordinal));
            string? type = model == null ? null : Element(model[7..]);
            int dot = expression.LastIndexOf('.');
            string receiver = dot < 0 ? "" : expression[..dot].Trim();
            var owners = new HashSet<string>(StringComparer.Ordinal);
            if (type != null && receiver == "Model") owners.Add(type);
            else if (type != null)
                foreach (string line in lines.Select(l => l.Trim()))
                {
                    if (!line.StartsWith("@foreach (", StringComparison.Ordinal) || !line.EndsWith(')')) continue;
                    string[] tokens = line[10..^1].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (tokens.Length != 4 || tokens[0] != "var" || tokens[1] != receiver || tokens[2] != "in") continue;
                    string? relation = Terminal(tokens[3]);
                    foreach (var p in properties.Where(p => p.Owner == type && p.Name == relation))
                        if (Element(p.Type) is {} related) owners.Add(related);
                    break;
                }
            owners.IntersectWith(declared);
            return owners.Count > 0 ? owners.Order(StringComparer.Ordinal) : declared.Length == 1 ? declared : [];
        }

        internal bool AddFacts(JsonObject anchor, string view, List<JsonObject> result)
        {
            string expression = CaptureText(anchor, "html")!.Trim();
            if (Terminal(expression) is not {} property) return false;
            bool truncated = false;
            foreach (string owner in Owners(expression, property, view))
            {
                var facts = new List<JsonObject> { EvidenceFact("raw_output_sink", $"{owner}.{property}", anchor) };
                foreach (var p in properties.Where(p => p.Owner == owner && p.Name == property))
                    facts.Add(SyntaxFact("model_property", $"{owner}.{property}: {p.Type}", p.Site));
                foreach (var a in assignments.Where(a => a.Owner == owner && a.Property == property))
                {
                    facts.Add(SyntaxFact("property_assignment", $"{owner}.{property} <- {a.Value}", a.Site));
                    if (Source(a.Site.Location.Path, a.Method.Name, a.Value) is {} source)
                        facts.Add(EvidenceFact("bound_remote_input", a.Value, source));
                    else AddCallerSource(a, facts);
                    if (a.Carrier == null) continue;
                    if (a.Method.Persist(a.Carrier) is {} local)
                        facts.Add(SyntaxFact("persistence_call_observed", $"{owner} persisted in {a.Method.Name}", local.Site));
                    else AddHandoff(a, facts);
                }
                if (facts.Any(f => Str(f["role"]) == "bound_remote_input") && facts.Any(f => Str(f["role"]) == "persistence_call_observed"))
                {
                    result.AddRange(facts);
                    truncated |= Retrieval(EvidencePath(anchor), view, result);
                }
            }
            return truncated;
        }

        private JsonObject? Source(string path, string method, string value)
        {
            var matches = remoteInputs[(path, method, value)].Take(2).ToArray();
            return matches.Length == 1 ? matches[0] : null;
        }
        private void AddCallerSource(Assignment assignment, List<JsonObject> facts)
        {
            var method = assignment.Method;
            int arg = System.Array.FindIndex(method.Parameters, p => p.Name == assignment.Value);
            if (arg < 0 || methods.Count(m => m.Name == method.Name && m.Parameters.Length == method.Parameters.Length) != 1) return;
            var matches = calls.Where(c => c.Name == method.Name && c.Arguments.Length == method.Parameters.Length)
                .Select(c => (Call: c, Source: Source(c.Site.Location.Path, c.Caller, c.Arguments[arg]))).Where(p => p.Source != null).Take(2).ToArray();
            if (matches.Length != 1) return;
            var (call, source) = matches[0];
            facts.Add(EvidenceFact("bound_remote_input", call.Arguments[arg], source!));
            facts.Add(SyntaxFact("controller_repository_call", $"{call.Name} argument {arg + 1}", call.Site));
        }
        private void AddHandoff(Assignment assignment, List<JsonObject> facts)
        {
            var matches = new List<(Call Call, int Arg, Method Target)>();
            foreach (var call in assignment.Method.Calls)
                for (int i = 0; i < call.Arguments.Length; i++)
                {
                    if (call.Arguments[i] != assignment.Carrier) continue;
                    var targets = methods.Where(m => m.Name == call.Name && m.Parameters.Length == call.Arguments.Length &&
                        Element(m.Parameters[i].Type) == assignment.Owner && m.Persist(m.Parameters[i].Name) != null).Take(2).ToArray();
                    if (targets.Length == 1) matches.Add((call, i, targets[0]));
                }
            if (matches.Count != 1) return;
            var (edge, arg, target) = matches[0];
            string name = target.Parameters[arg].Name;
            facts.Add(SyntaxFact("controller_repository_call", $"{edge.Name} argument {arg + 1}", edge.Site));
            facts.Add(SyntaxFact("persistence_call_observed", $"{target.Name} persists {name}", target.Persist(name)!.Site,
                Engine + "; unique method signature and exact parameter identity"));
        }
        private static JsonObject SyntaxFact(string role, string symbol, Site site, string engine = Engine)
        {
            var loc = JsonSerializer.SerializeToNode(site.Location, OutputContext.Default.Location)!;
            return NeighborhoodFact(role, symbol, loc, site.Excerpt, "ast", engine);
        }
        private static JsonObject EvidenceFact(string role, string symbol, JsonObject evidence)
        {
            var first = evidence["captures"]?.AsObject().FirstOrDefault().Value;
            return new() { ["role"] = role, ["symbol"] = symbol, ["location"] = Copy(evidence["location"]), ["excerpt"] = Excerpt(Str(first?["text"]) ?? ""),
                ["evidence_id"] = Copy(evidence["id"]), ["provenance"] = Pick(evidence["provenance"], "resolution", "engine") };
        }
    }
}
