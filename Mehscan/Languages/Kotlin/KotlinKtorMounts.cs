namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private readonly Dictionary<int, OperandFact[]> ktorMounts = [];
    private const string Application = "io.ktor.server.application.Application";
    private const string Route = "io.ktor.server.routing.Route";
    private sealed record KtorExtension(KotlinDocument Document, int Node, string Name, string Project, string Receiver, string JvmName);

    internal static void BindKtorModules(KotlinDocument[] documents, IEnumerable<SourceFile> files)
    {
        var modules = KotlinKtorConfiguration.Read(files.ToArray()).ToArray();
        if (modules.Length == 0) return;
        var extensions = documents.SelectMany(d => d.KtorExtensions()).ToArray();
        var byName = extensions.ToLookup(d => (d.Project, d.Name));
        var roots = extensions.Where(d => d.Receiver == Application).ToLookup(d => (d.Project, d.JvmName));
        foreach (var module in modules)
        {
            if (roots[(module.Project, module.Name)].Take(2).ToArray() is not [var root]) continue;
            Follow(root, [new("kotlin_ktor_module_configuration", "query_structure", module.Declaration, module.Name,
                    ["This checked-in configuration names the exact JVM entry point. Confirm the running service selects this file and profile."]),
                .. module.Dependencies.Select(dependency => new OperandFact("kotlin_ktor_configuration_dependency", "query_structure",
                    dependency, "Local Ktor configuration include or substitution", [])),
                new("kotlin_ktor_module_entrypoint", "query_structure", root.Document.Locate(root.Node), "Declared application extension", [])], 0);
        }

        void Follow(KtorExtension method, OperandFact[] path, int depth)
        {
            if (depth >= MaxDepth || !method.Document.ktorMounts.TryAdd(method.Node, path)) return;
            foreach (var (call, name, receiver) in method.Document.KtorExtensionCalls(method.Node, method.Receiver))
            {
                if (byName[(method.Project, name)].Take(2).ToArray() is not [var child] || child.Receiver != receiver) continue;
                Follow(child, [.. path, new("kotlin_ktor_route_mount", "query_structure", method.Document.Locate(call),
                    "Source invocation of the exact route extension", ["Computed route prefixes and runtime conditions can affect the mounted route."])], depth + 1);
            }
        }
    }

    private IEnumerable<KtorExtension> KtorExtensions()
    {
        if (KotlinKtorConfiguration.Project(Path, "kotlin") is not {} project || !Path.EndsWith(".kt", StringComparison.Ordinal) ||
            Named(0).Any(n => Kind(n) is "file_annotation" or "file_annotations")) yield break;
        string stem = System.IO.Path.GetFileNameWithoutExtension(Path);
        if (stem.Length == 0 || stem.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '_')) yield break;
        foreach (int node in Named(0).Where(n => Kind(n) == "function_declaration" && Valid(n)))
        {
            int type = ExtensionReceiver(node);
            string receiver = Exact(Text(type), Application, node, type: true) ? Application :
                Exact(Text(type), Route, node, type: true) ? Route : "";
            if (receiver.Length == 0 || Named(Child(node, "function_value_parameters")).Any() ||
                Named(Child(node, "modifiers")).Any(n => Kind(n) is "annotation" or "visibility_modifier" && Text(n) != "public")) continue;
            string name = Text(Child(node, "simple_identifier"));
            string canonical = Qualified(Package, name);
            if (name.Length == 0 || !functions.TryGetValue(canonical, out var definitions) || definitions.Length != 1) continue;
            yield return new(this, node, canonical, project, receiver,
                Qualified(Package, char.ToUpperInvariant(stem[0]) + stem[1..] + "Kt." + name));
        }
    }

    private IEnumerable<(int Call, string Name, string Receiver)> KtorExtensionCalls(int function, string receiver)
    {
        if (tree[function].End - tree[function].Start > 32768) yield break;
        for (int n = function + 1; n < tree[function].Next; n++)
        {
            if (ReadCall(n) is not { Receiver: < 0, Arguments: [], NamedArguments: false } call || !Valid(n) || TrailingLambda(n) >= 0) continue;
            if (Lookup(Named(n).FirstOrDefault(-1)) is {} binding && binding.Scope != 0) continue;
            bool valid = true;
            string target = receiver;
            foreach (int parent in tree.Ancestors(n).TakeWhile(p => p != function))
            {
                if (!IsCallable(parent)) continue;
                if (Kind(parent) != "lambda_literal") { valid = false; break; }
                int owningCall = tree.Ancestors(parent).TakeWhile(p => !IsCallable(p)).FirstOrDefault(p => Kind(p) == "call_expression", -1);
                if (ReadCall(owningCall) is not { Receiver: < 0 } enclosing ||
                    CanonicalShort(enclosing.Method) is not ("routing" or "route") ||
                    !Exact(enclosing.Method, "io.ktor.server.routing." + CanonicalShort(enclosing.Method), owningCall))
                {
                    valid = false;
                    break;
                }
                target = Route;
            }
            string? canonical = imports.TryGetValue(call.Method, out var imported) ? imported : Qualified(Package, call.Method);
            if (valid && canonical != null) yield return (n, canonical, target);
        }
    }
}
