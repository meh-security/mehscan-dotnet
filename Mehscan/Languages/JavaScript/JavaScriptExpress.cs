using AstGrep;

namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ExpressEngine = "ast-grep 0.45.1 + bounded-express-type-boundary";
    private static bool ExpressField(string field) => field is "body" or "query" or "params" or "headers" or "cookies" or "session" or
        "file" or "files" or "path" or "url" or "originalUrl" or "hostname";

    private bool IsExpressType(string text, string kind) => !text.Contains('|') && Compact(text).TrimStart(':').Split('&')
        .Select(t => ImportedType(t.Split('<')[0])).Any(t => t == "express." + kind || t == "express-serve-static-core." + kind);

    private bool IsDestructuredExpressRequestField(string name, int use)
    {
        if (Lookup(name, use) is not {} binding || !Function(Kind(binding.Declaration)) ||
            writes.GetValueOrDefault(name, []).Any(w => w < use && Lookup(name, w) == binding)) return false;
        foreach (int parameter in Children(Field(binding.Declaration, "parameters")))
        {
            int pattern = Field(parameter, "pattern");
            if (Kind(pattern) != "object_pattern" || !IsExpressType(Text(Field(parameter, "type")), "Request")) continue;
            foreach (int part in Children(pattern))
            {
                int key = Kind(part) == "pair_pattern" ? Field(part, "key") : part;
                int local = Kind(part) == "pair_pattern" ? Field(part, "value") : part;
                if (Text(key) is ("body" or "params" or "query") &&
                    Kind(local) is ("identifier" or "shorthand_property_identifier_pattern") && Text(local) == name) return true;
            }
        }
        return false;
    }

    private void CollectExpress()
    {
        if (tree.Language == Language.Javascript || !importedTypes.Values.Any(t => t == "express" || t.StartsWith("express.") ||
            t == "express-serve-static-core" || t.StartsWith("express-serve-static-core."))) return;
        for (int pass = 0; pass < 2; pass++)
            for (int i = 1; i < tree.Count; i++)
            {
                if (Kind(i) is not ("type_alias_declaration" or "interface_declaration")) continue;
                int value = Field(i, "value");
                if (value < 0) value = Children(i).Where(k => Kind(k) == "extends_type_clause").SelectMany(Children).FirstOrDefault(-1);
                if (IsExpressType(Text(value), "Request")) importedTypes[Text(Field(i, "name"))] = "express.Request";
            }
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn))) continue;
            var requests = new HashSet<string>(StringComparer.Ordinal);
            var locals = new Dictionary<string, (int Node, string Field, string Type)>(StringComparer.Ordinal);
            void Destructure(int pat, string? inherited, string type)
            {
                foreach (int part in Children(pat))
                {
                    int key = Kind(part) == "pair_pattern" ? Field(part, "key") : part;
                    int local = Kind(part) == "pair_pattern" ? Field(part, "value") : part;
                    string field = inherited ?? Text(key);
                    if (!ExpressField(field)) continue;
                    if (Kind(local) == "object_pattern") Destructure(local, field, type);
                    else if (Kind(local) is "identifier" or "shorthand_property_identifier_pattern") locals[Text(local)] = (local, field, type);
                }
            }
            int index = 0;
            foreach (int param in Children(Field(fn, "parameters")))
            {
                string type = Text(Field(param, "type"));
                bool contextual = index++ == 0 && Kind(tree[fn].Parent) == "variable_declarator" &&
                    IsExpressType(Text(Field(tree[fn].Parent, "type")), "RequestHandler");
                if (!contextual && !IsExpressType(type, "Request")) continue;
                int pattern = Field(param, "pattern");
                if (Kind(pattern) == "object_pattern") Destructure(pattern, null, type);
                else if (Kind(pattern) == "identifier") requests.Add(Text(pattern));
            }
            if (requests.Count == 0 && locals.Count == 0) continue;
            List<(int Position, string Target)> mutations = [];
            foreach (int n in BodyNodes(fn))
            {
                if (Kind(n) is "assignment_expression" or "augmented_assignment_expression" or "update_expression" ||
                    Kind(n) == "unary_expression" && Text(Field(n, "operator")) == "delete")
                {
                    int target = Field(n, "left");
                    mutations.Add((n, Normalize(Text(target < 0 ? Field(n, "argument") : target))));
                }
                if (Kind(n) != "variable_declarator" || Kind(Field(n, "name")) != "object_pattern") continue;
                string[] parts = Member(Field(n, "value")).Split('.');
                if (requests.Contains(parts[0])) Destructure(Field(n, "name"), parts.Length > 1 ? parts[1] : null, "local-destructuring");
            }
            var projected = new HashSet<string>(StringComparer.Ordinal);
            foreach (int n in BodyNodes(fn))
            {
                string kind = Kind(n);
                if (kind is not ("member_expression" or "subscript_expression" or "call_expression")) continue;
                int operand = kind == "call_expression" ? Callee(n) : n;
                string expression = Normalize(Text(operand));
                int end = expression.IndexOfAny(['.', '[']);
                if (end < 1) continue;
                string name = expression[..end];
                string field = expression[(end + 1)..].Split('.', '[', ']')[0];
                bool local = locals.TryGetValue(name, out var binding);
                if (!local && !requests.Contains(name)) continue;
                if (kind == "call_expression")
                {
                    if (name == "req" || local || field is not ("get" or "header")) continue;
                    field = "headers";
                }
                else
                {
                    if (local) field = binding.Field;
                    if (!ExpressField(field) || Kind(tree[n].Parent) is "member_expression" or "subscript_expression" &&
                        Field(tree[n].Parent, "object") == n) continue;
                }
                bool url = field is "url" or "path" or "hostname" or "originalUrl";
                bool collection = !local && expression == name + "." + field && field is "query" or "params" or "headers" or "cookies" or "body";
                if (name == "req" && !url && !collection && field != "session" ||
                    url && expression != name + "." + field ||
                    local && field is "file" or "files" && !expression.Contains(".buffer") && !expression.Contains(".path")) continue;
                if (collection && mutations.Any(m => m.Position < n && (m.Target == expression || m.Target.StartsWith(expression + ".") ||
                    expression.StartsWith(m.Target + ".")))) continue;
                projected.Add(name);
                AddExpressSource(n, field, name, null, url || collection || local && field is ("body" or "query" or "params" or "headers" or "cookies") && (Member(n).Split('.').Length == 2 || kind == "subscript_expression" && Kind(Field(n, "object")) == "identifier" && QuotedRoute(Field(n, "index")) != null));
            }
            foreach (var (name, value) in locals)
                if (!projected.Contains(name)) AddExpressSource(value.Node, value.Field, name, value.Type, false);
        }
    }

    private void AddExpressSource(int n, string field, string request, string? boundType, bool exact)
    {
        if (!ValidSite(n)) return;
        string capability = field is "file" or "files" ? Text(n) switch { var t when t.Contains(".buffer") => "uploaded_file_content",
            var t when t.Contains(".path") => "uploaded_file_path", _ => "file_upload" } : "http_request_data";
        string family = boundType != null ? "express-request-binding-source" : capability switch
        {
            "uploaded_file_content" => "express-uploaded-file-content", "uploaded_file_path" => "express-uploaded-file-path",
            "file_upload" => "express-file-upload", _ => "express-typed-request-data"
        };
        if (observations.Any(p => p.Key.Node == n && p.Value.Capability == capability)) return;
        List<string> tags = ["http", "request", "attacker-controlled", "express", "typescript-type",
            boundType == null ? "renamed-request" : "destructured-alias", "typed-request"];
        if (exact) tags.Add("flow-contract:exact-node-operand");
        Procedural(n, family, "source", capability, boundType == null ? new() { ["name"] = n, ["request"] = n } : new() { ["parameter"] = n, ["value"] = n },
            [capability == "http_request_data" ? "CWE-20" : "CWE-434"], [.. tags], "medium", ExpressEngine,
            new("express.Request", boundType ?? "express.Request", "alias", "high"));
        if (boundType != null) return;
        var item = observations[(Label + "-" + family, n)];
        item.Captures!["name"] = new(field, item.Location);
        item.Captures["request"] = new(request, item.Location);
    }
}
