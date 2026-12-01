namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private readonly Dictionary<int, OperandFact[]> ktorMounts = [];
    private const string Application = "io.ktor.server.application.Application";
    private const string Route = "io.ktor.server.routing.Route";
    private const string KtorRouting = "io.ktor.server.routing.";
    private const string KtorResources = "io.ktor.server.resources.";
    private sealed record KtorExtension(KotlinDocument Document, int Node, string Name, string Project, string Receiver,
        bool FilePrivate, string? JvmName);

    internal static void BindKtorModules(KotlinDocument[] documents, IEnumerable<SourceFile> files)
    {
        var modules = KotlinKtorConfiguration.Read(files.ToArray()).ToArray();
        if (modules.Length == 0) return;
        var extensions = documents.SelectMany(d => d.KtorExtensions()).ToArray();
        var byName = extensions.ToLookup(d => (d.Project, d.Name));
        var roots = extensions.Where(d => d.Receiver == Application && d.JvmName != null).ToLookup(d => (d.Project, d.JvmName));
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
                if (byName[(method.Project, name)].Where(d => !d.FilePrivate || d.Document == method.Document)
                        .Take(2).ToArray() is not [var child] || child.Receiver != receiver ||
                    !method.Document.functions.TryGetValue(name, out var definitions) ||
                    definitions.Count(d => (!d.FilePrivate || d.Document == method.Document) &&
                        KotlinKtorConfiguration.Project(d.Document.Path, "kotlin") == method.Project) != 1) continue;
                Follow(child, [.. path, new("kotlin_ktor_route_mount", "query_structure", method.Document.Locate(call),
                    "Source invocation of the exact route extension", ["Computed route prefixes and runtime conditions can affect the mounted route."])], depth + 1);
            }
        }
    }

    private IEnumerable<KtorExtension> KtorExtensions()
    {
        if (KotlinKtorConfiguration.Project(Path, "kotlin") is not {} project || !Path.EndsWith(".kt", StringComparison.Ordinal)) yield break;
        string stem = System.IO.Path.GetFileNameWithoutExtension(Path);
        bool conventionalFacade = stem.Length != 0 && stem.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') &&
            !Named(0).Any(n => Kind(n) is "file_annotation" or "file_annotations");
        foreach (int node in Named(0).Where(n => Kind(n) == "function_declaration" && Valid(n)))
        {
            string receiver = KtorExtensionReceiver(node);
            var modifiers = Named(Child(node, "modifiers")).ToArray();
            if (receiver.Length == 0 || Named(Child(node, "function_value_parameters")).Any() ||
                Child(node, "type_parameters") >= 0 || modifiers.Any(n => Kind(n) == "annotation" || Text(n) is "expect" or "external")) continue;
            string visibility = Text(modifiers.FirstOrDefault(n => Kind(n) == "visibility_modifier", -1));
            if (visibility is not ("" or "public" or "internal" or "private")) continue;
            string name = Text(Child(node, "simple_identifier"));
            if (name.Length == 0) continue;
            string? jvmName = conventionalFacade && visibility is ("" or "public")
                ? Qualified(Package, char.ToUpperInvariant(stem[0]) + stem[1..] + "Kt." + name) : null;
            yield return new(this, node, Qualified(Package, name), project, receiver, visibility == "private", jvmName);
        }
    }

    private IEnumerable<(int Call, string Name, string Receiver)> KtorExtensionCalls(int function, string receiver)
    {
        if (tree[function].End - tree[function].Start > 32768) yield break;
        for (int n = function + 1; n < tree[function].Next; n++)
        {
            if (ReadCall(n) is not { Receiver: < 0, Arguments: [], NamedArguments: false } call || !Valid(n) || TrailingLambda(n) >= 0) continue;
            if (Lookup(Named(n).FirstOrDefault(-1)) is {} binding && binding.Scope != 0) continue;
            string target = KtorRoutingReceiver(n, function, receiver);
            string? canonical = imports.TryGetValue(call.Method, out var imported) ? imported : Qualified(Package, call.Method);
            if (target.Length != 0 && canonical != null) yield return (n, canonical, target);
        }
    }

    private string KtorExtensionReceiver(int function)
    {
        string type = Text(ExtensionReceiver(function));
        if (type.Length == 0) return "";
        return Exact(type, Application, function, type: true, frameworkStars: true) ? Application :
            Exact(type, Route, function, type: true, frameworkStars: true) ? Route : "";
    }

    private int LambdaCall(int lambda) => tree.Ancestors(lambda).TakeWhile(n => !IsCallable(n))
        .FirstOrDefault(n => Kind(n) == "call_expression", -1);

    private string KtorRoutingReceiver(int site, int function, string receiver)
    {
        if (receiver.Length == 0) return "";
        foreach (int lambda in tree.Ancestors(site).TakeWhile(n => n != function).Where(IsCallable).Reverse())
        {
            if (Kind(lambda) != "lambda_literal") return "";
            int owner = LambdaCall(lambda);
            if (ReadCall(owner) is not { Receiver: < 0 } call || TrailingLambda(owner) != lambda) return "";
            string name = CanonicalShort(call.Method);
            if (receiver == Application && name == "routing" &&
                Exact(call.Method, KtorRouting + name, owner, frameworkStars: true)) receiver = Route;
            else if (receiver != Route ||
                !(name == "route" && Exact(call.Method, KtorRouting + name, owner, frameworkStars: true) ||
                  name == "authenticate" && Exact(call.Method, "io.ktor.server.auth.authenticate", owner, frameworkStars: true))) return "";
        }
        return receiver;
    }
}
