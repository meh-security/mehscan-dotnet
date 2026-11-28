using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed class JavaScriptReviewOperands(IReadOnlyDictionary<string, SourceFile> files, Func<string, SourceText> source)
{
    private readonly JavaScriptImports imports = new(files.Values);
    private readonly ILookup<string, string> modules = files.Values.Where(f => JavaScriptAnalysis.Supports(f.Language))
        .ToLookup(f => JavaScriptDocument.ModuleKey(f.Relative), f => f.Relative);
    private readonly Dictionary<string, JavaScriptDocument?> documents = [];
    private readonly Dictionary<string, bool> writes = [];

    internal JavaScriptDocument? Document(string path)
    {
        if (documents.TryGetValue(path, out var document)) return document;
        var file = files[path];
        if (JavaScriptAnalysis.Supports(file.Language) && new FileInfo(file.FullPath).Length <= 512 * 1024)
        {
            try { document = JavaScriptDocument.ForReview(file, source(path)); }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { }
        }
        return documents[path] = document;
    }

    internal JavaScriptDocument? Imported(string path, string module)
    {
        if (!module.StartsWith('.')) return null;
        var matches = imports.Candidates(path, module).Select(JavaScriptDocument.ModuleKey)
            .SelectMany(p => modules[p].Concat(modules[p + "/index"])).Distinct().Take(2).ToArray();
        return matches is [string target] ? Document(target) : null;
    }

    internal bool MightWrite(string property)
    {
        if (writes.TryGetValue(property, out bool changed)) return changed;
        byte[] needle = Encoding.UTF8.GetBytes(property);
        foreach (var file in files.Values.Where(f => JavaScriptAnalysis.Supports(f.Language)))
        {
            try
            {
                if (source(file.Relative).Bytes.AsSpan().IndexOf(needle) < 0) continue;
                if (Document(file.Relative)?.WritesProperty(property) != false) return writes[property] = true;
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { return writes[property] = true; }
        }
        return writes[property] = false;
    }
}

internal sealed partial class JavaScriptDocument
{
    internal static JavaScriptDocument? ForReview(SourceFile file, SourceText source)
    {
        var tree = new SyntaxTree(file.Language!.Value, source.Bytes);
        if (tree[0].HasError) return null;
        var document = new JavaScriptDocument(file.Relative, tree, source);
        document.Index();
        return document;
    }

    internal bool WritesProperty(string property)
    {
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression")) continue;
            int target = Field(n, Kind(n) == "update_expression" ? "argument" : "left");
            if (Text(Field(target, "property")) == property || ReviewString(Field(target, "index")) == property) return true;
        }
        return false;
    }

    internal bool FixedReviewOperand(string role, int start, int end, JavaScriptReviewOperands project)
    {
        int value = -1;
        for (int n = 1; n < tree.Count && tree[n].Start <= start; n++)
            if (tree[n].Named && tree[n].Start == start && tree[n].End == end) { value = n; break; }
        if (value < 0) return false;
        if (role == "content")
        {
            int call = tree.Ancestors(value).FirstOrDefault(n => Kind(n) == "call_expression", -1);
            if (Text(Field(Callee(call), "property")) != "send") return false;
            if (Kind(value) is "object" or "array") return true;
            if (Kind(value) != "call_expression" || ImportedValue(Callee(value), project) is not {} helper) return false;
            return helper.Document.ReturnsObject(helper.Export);
        }
        if (role == "destination")
        {
            if (Kind(value) == "identifier" && ValueBinding(value) is {} assignment)
                return FixedServiceDestination(assignment.Value, project);
            if (!IsPlus(value) || ReviewString(Field(value, "right")) is not {} suffix ||
                !suffix.StartsWith('/') || suffix.StartsWith("//") || suffix.StartsWith("/\\")) return false;
            return ImportedProperty(Field(value, "left"), project, 0) != null;
        }
        if (role != "endpoint" || runtime != "browser") return false;
        string? placeholder = null;
        if (Kind(value) == "call_expression" && Text(Field(Callee(value), "property")) == "replace")
        {
            var args = Children(Field(value, "arguments")).ToArray();
            if (args.Length != 2 || ReviewString(args[0]) is not { Length: > 0 } key) return false;
            placeholder = key;
            value = Field(Callee(value), "object");
        }
        if (Kind(value) != "identifier" || ValueBinding(value) is not {} local || Scope(local.Declaration) != Scope(value)) return false;
        string? resolved = ResolveEndpoint(local.Value, project, "", 0);
        return resolved != null && RelativeUrl(resolved) && (placeholder == null ||
            resolved.Contains(placeholder, StringComparison.Ordinal) && LocksOrigin(resolved[..resolved.IndexOf(placeholder, StringComparison.Ordinal)]));
    }

    private string? ReviewString(int n) => Kind(n) == "string" && Literal(n).Value is StringLiteral s ? s.Value : null;
    private bool IsPlus(int n) => Kind(n) == "binary_expression" && Text(Field(n, "operator")) == "+";
    private static bool RelativeUrl(string value) => value.Length > 0 && value == value.Trim() && !value.StartsWith("//") &&
        !value.StartsWith("/\\") && !value.StartsWith('\\') && !value.Split('/', '?', '#')[0].Contains(':');
    private static bool LocksOrigin(string value) => RelativeUrl(value) && (value.StartsWith('.') || value.Contains('/'));

    private (JavaScriptDocument Document, string Export)? ImportedValue(int n, JavaScriptReviewOperands project)
    {
        string member = Member(n);
        if (member.Length == 0 || Lookup(member.Split('.')[0], n) is not { Scope: 0, Target: not null } binding ||
            Kind(binding.Declaration) != "import_statement") return null;
        string module = Module(Field(binding.Declaration, "source"));
        string full = binding.Target + member[member.Split('.')[0].Length..];
        return full.StartsWith(module + ".", StringComparison.Ordinal) && project.Imported(path, module) is {} doc ?
            (doc, full[(module.Length + 1)..]) : null;
    }

    private bool IsConst(int declaration) => tree.Text(tree[declaration].Parent).StartsWith("const "u8);

    private int Export(string name)
    {
        if (!bindings.TryGetValue(name, out var entries)) return -1;
        var declarations = entries.Where(b => b.Scope == 0 && tree.Ancestors(b.Declaration).Take(2).Any(n => Kind(n) == "export_statement")).ToArray();
        return declarations is [var entry] ? entry.Declaration : -1;
    }

    private bool ReturnsObject(string name)
    {
        int fn = Field(Export(name), "value");
        if (Kind(fn) != "arrow_function" || !Children(Field(fn, "return_type")).Any(n => Kind(n) == "object_type")) return false;
        var returns = BodyNodes(fn).Where(n => Kind(n) == "return_statement").ToArray();
        return returns is [int ret] && Kind(Children(ret).FirstOrDefault(-1)) == "object";
    }

    private string? ImportedProperty(int n, JavaScriptReviewOperands project, int depth)
    {
        if (depth >= 4 || Kind(n) != "member_expression" || Kind(Field(n, "object")) != "identifier" ||
            ImportedValue(Field(n, "object"), project) is not {} owner) return null;
        string property = Text(Field(n, "property"));
        int declaration = owner.Document.Export(owner.Export);
        if (declaration < 0 || !owner.Document.IsConst(declaration) || project.MightWrite(property)) return null;
        int obj = owner.Document.Field(declaration, "value");
        if (owner.Document.Kind(obj) != "object" || owner.Document.Children(obj).Any(p => owner.Document.Kind(p) != "pair")) return null;
        var fields = owner.Document.Children(obj).Where(p => owner.Document.Text(owner.Document.Field(p, "key")).Trim('\'', '"') == property).ToArray();
        if (fields is not [int field]) return null;
        int value = owner.Document.Field(field, "value");
        return owner.Document.ReviewString(value) ?? owner.Document.ImportedProperty(value, project, depth + 1);
    }

    private string? ResolveEndpoint(int n, JavaScriptReviewOperands project, string prefix, int depth)
    {
        if (depth > 12) return null;
        if (IsPlus(n))
        {
            string? left = ResolveEndpoint(Field(n, "left"), project, prefix, depth + 1);
            return left == null ? null : ResolveEndpoint(Field(n, "right"), project, left, depth + 1);
        }
        if (ReviewString(n) is {} literal) return prefix + literal;
        if (Kind(n) == "identifier" && LocksOrigin(prefix)) return prefix + "<dynamic>";
        if (Kind(n) == "call_expression" && Text(Field(Callee(n), "property")) == "replace")
        {
            int first = Children(Field(n, "arguments")).FirstOrDefault(-1);
            string? value = ImportedProperty(Field(Callee(n), "object"), project, 0);
            if (value == null || ReviewString(first) is not { Length: > 0 } key) return null;
            int offset = value.IndexOf(key, StringComparison.Ordinal);
            return offset >= 0 && LocksOrigin(prefix + value[..offset]) ? prefix + value : null;
        }
        return ImportedProperty(n, project, 0) is {} part ? prefix + part : null;
    }

    private int ExportedClass(string name)
    {
        int match = -1;
        foreach (int statement in Children(0))
        {
            if (Kind(statement) != "export_statement") continue;
            int declaration = Field(statement, "declaration");
            if (Kind(declaration) != "class_declaration" || Text(Field(declaration, "name")) != name) continue;
            if (match >= 0) return -1;
            match = declaration;
        }
        return match;
    }

    private bool FixedServiceDestination(int n, JavaScriptReviewOperands project)
    {
        if (Kind(n) != "template_string") return false;
        var parts = Children(n).ToArray();
        if (parts.Length < 2 || Kind(parts[0]) != "template_substitution" || Kind(parts[1]) != "string_fragment") return false;
        string suffix = Text(parts[1]);
        if (!suffix.StartsWith('/') || suffix.StartsWith("//") || suffix.StartsWith("/\\")) return false;
        int member = Children(parts[0]).FirstOrDefault(-1);
        if (Member(member).Split('.') is not ["this", string receiver, string property] || project.MightWrite(property)) return false;
        int owner = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "class_body", -1);
        int[] services = Children(owner).Where(i => Text(Field(i, "name")) == receiver).ToArray();
        if (services is not [int service]) return false;
        int init = Field(service, "value");
        if (Kind(init) != "call_expression" || Text(Callee(init)) != "inject" ||
            ImportedValue(Children(Field(init, "arguments")).FirstOrDefault(-1), project) is not {} imported) return false;
        var doc = imported.Document;
        int cls = doc.ExportedClass(imported.Export);
        if (doc.Kind(cls) != "class_declaration") return false;
        int[] fields = doc.Children(doc.Field(cls, "body")).Where(i => doc.Text(doc.Field(i, "name")) == property).ToArray();
        return fields is [int field] && doc.ImportedProperty(doc.Field(field, "value"), project, 0) != null;
    }
}
