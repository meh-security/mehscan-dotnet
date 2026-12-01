using AstGrep;

namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private sealed record Declaration(KotlinDocument Document, int Node);
    private sealed record ReviewCall(KotlinDocument Document, int Node, int Function, Call Call);
    internal sealed record ReviewFact(string Role, string Symbol, Location Location, string? Note = null);

    internal sealed class ReviewProject
    {
        private readonly Dictionary<string, KotlinDocument> documents = new(StringComparer.Ordinal);
        private readonly ILookup<string, Declaration> types;
        private readonly ILookup<(string Type, string Name), Declaration> methods;
        private readonly Lazy<ILookup<string, string>> implementations;
        private readonly Lazy<ILookup<(string Type, string Name), ReviewCall>> callers;

        internal ReviewProject(IEnumerable<SourceFile> files)
        {
            foreach (var file in files.Where(f => f.Language == Language.Kotlin).OrderBy(f => f.Relative, StringComparer.Ordinal))
            {
                if (file.IsLink) continue;
                try
                {
                    if (new FileInfo(file.FullPath).Length > 512 * 1024) continue;
                    var source = new SourceText(file);
                    documents.Add(file.Relative, new(source, new SyntaxTree(Language.Kotlin, source.Bytes)));
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException) { }
            }
            var projectTypes = documents.Values.SelectMany(d => d.TopLevelTypes).ToHashSet();
            foreach (var doc in documents.Values) doc.projectTypes = projectTypes;
            types = documents.Values.Where(doc => doc.Path.EndsWith(".kt", StringComparison.OrdinalIgnoreCase))
                .SelectMany(doc => doc.Named(0).Where(node => doc.IsClass(node) || doc.Kind(node) == "type_alias")
                    .Select(node => new Declaration(doc, node))).ToLookup(d => d.Document.ReviewTypeName(d.Node), StringComparer.Ordinal);
            methods = types.Where(group => group.Take(2).Count() == 1 && group.First() is { Document: var doc, Node: var node } && doc.Valid(node))
                .SelectMany(group => group.SelectMany(type => type.Document.DeclaredMembers(type.Node)
                    .Select(method => (Type: group.Key, Member: new Declaration(type.Document, method)))))
                .ToLookup(row => (row.Type, row.Member.Document.DeclaredName(row.Member.Node)), row => row.Member);
            callers = new(() => documents.Values.SelectMany(d => d.ReviewCalls(methods)).ToLookup(c => c.Key, c => c.Value));
            implementations = new(() => types.SelectMany(group => group.Where(d => d.Document.IsConcreteReviewClass(d.Node))
                .SelectMany(d => d.Document.DirectReviewBases(d.Node).Select(parent => (Parent: parent, Child: group.Key))))
                .ToLookup(row => row.Parent, row => row.Child, StringComparer.Ordinal));
        }

        internal KotlinDocument? Find(string path) => documents.GetValueOrDefault(path);

        private Declaration? Member(string type, string name) =>
            methods[(type, name)].Take(2).ToArray() is [var member] &&
            member.Document.Valid(member.Node) && member.Document.ExtensionReceiver(member.Node) < 0 &&
            member.Document.Child(member.Node, "type_parameters") < 0 ? member : null;

        internal (KotlinDocument Document, int Node)? MutationTarget(KotlinDocument doc, int site)
        {
            if (doc.ReadCall(site) is not {} call || doc.TrailingLambda(site) >= 0) return null;
            string? type;
            if (call.Receiver < 0 || doc.Kind(call.Receiver) == "this_expression" && doc.Text(call.Receiver) == "this")
            {
                int owner = doc.tree.Ancestors(site).FirstOrDefault(doc.IsClass, -1);
                if (owner < 0 || doc.tree[owner].Parent != 0) return null;
                type = doc.ReviewTypeName(owner);
            }
            else type = doc.DeclaredReviewReceiver(call.Receiver);
            if (type == null || Member(type, call.Method) is not {} target ||
                !target.Document.AcceptsReviewCall(target.Node, call)) return null;
            int head = doc.Named(site).FirstOrDefault(-1);
            if (call.Receiver < 0 && (target.Document != doc || doc.Lookup(head)?.Declaration != target.Node)) return null;
            return target.Document.HasLocalDispatch(target.Node, doc, site) ? (target.Document, target.Node) : null;
        }

        internal IEnumerable<ReviewFact> Facts(Location anchor)
        {
            if (Find(anchor.Path) is not {} doc || !doc.nodes.TryGetValue((anchor.Start.ByteOffset, anchor.End.ByteOffset), out int node) ||
                !doc.Valid(node)) yield break;
            foreach (var fact in MemberFacts(doc, node)) yield return fact;
            int method = doc.Kind(node) == "function_declaration" ? node :
                doc.tree.Ancestors(node).FirstOrDefault(n => doc.Kind(n) == "function_declaration", -1);
            int owner = doc.DirectMemberOwner(method);
            if (owner < 0 || doc.tree[owner].Parent != 0 || !doc.Valid(method)) yield break;
            string type = doc.ReviewTypeName(owner);
            string name = doc.DeclaredName(method);
            if (Member(type, name) != new Declaration(doc, method)) yield break;
            var shown = new HashSet<(string Path, int Node)>();
            int calls = 0;
            var receiverTypes = new[] { type }.AsEnumerable();
            if (doc.Named(doc.Child(method, "modifiers")).Any(n => doc.Text(n) == "override"))
                receiverTypes = receiverTypes.Concat(doc.DirectReviewBases(owner).Where(parent =>
                    implementations.Value[parent].Take(2).ToArray() is [var implementation] && implementation == type));
            foreach (string receiver in receiverTypes.Distinct(StringComparer.Ordinal))
            foreach (var site in callers.Value[(receiver, name)])
            {
                var caller = site.Document;
                if (caller == doc && site.Function == method || Member(receiver, name) is not {} signature ||
                    !signature.Document.AcceptsReviewCall(signature.Node, site.Call) ||
                    !doc.HasLocalDispatch(method, caller, site.Node, allowOpen: true) ||
                    !caller.BoundedReviewNode(site.Function, 8192)) continue;
                if (shown.Add((caller.Path, site.Function)))
                    yield return new("exact_caller_context", caller.DeclaredName(site.Function), caller.Locate(site.Function),
                        "The declared receiver and unique member identify this source call. Runtime dispatch remains unresolved.");
                foreach (var fact in CallerFacts(caller, site)) yield return fact;
                if (++calls == 4) yield break;
            }
        }

        private IEnumerable<ReviewFact> MemberFacts(KotlinDocument doc, int node)
        {
            var shown = new HashSet<int>();
            for (int n = node; n < doc.tree[node].Next; n++)
            {
                int receiver = doc.Receiver(n);
                if (doc.Kind(receiver) != "this_expression" || doc.Text(receiver) != "this" ||
                    doc.Lookup(n) is not { Member: true } binding || !doc.BoundedReviewNode(binding.Declaration, 4096) ||
                    !shown.Add(binding.Declaration)) continue;
                int owner = doc.tree.Ancestors(n).FirstOrDefault(doc.IsClass, -1);
                yield return new("member_receiver_binding_context", doc.Text(doc.Child(owner, "type_identifier")) + "." + doc.Member(n),
                    doc.Locate(binding.Declaration));
                if (binding.Annotation >= 0 && doc.ProjectTypeName(doc.Text(binding.Annotation), binding.Declaration) is {} type &&
                    types[type].Take(2).ToArray() is [var declaration] && declaration.Document == doc &&
                    doc.Kind(declaration.Node) == "class_declaration" && doc.BoundedReviewNode(declaration.Node, 8192))
                    yield return new("member_receiver_type_context", type, doc.Locate(declaration.Node));
                if (shown.Count == 4) yield break;
            }
        }

        private IEnumerable<ReviewFact> CallerFacts(KotlinDocument doc, ReviewCall site)
        {
            int owner = doc.DirectMemberOwner(site.Function);
            bool controller = doc.IsSpringController(owner);
            if (owner >= 0)
            {
                int body = doc.Child(owner, "class_body");
                if (body >= 0 && doc.tree[body].Start - doc.tree[owner].Start <= 4096)
                    yield return new("caller_owner_context", doc.ReviewTypeName(owner),
                        doc.source.Locate(doc.tree[owner].Start, doc.tree[body].Start));
            }
            if (controller)
                foreach (int binder in doc.DeclaredMembers(owner).Where(n => doc.BoundedReviewNode(n, 4096) &&
                             doc.HasAnnotation(n, Spring, "InitBinder")).Take(4))
                    yield return new("caller_binding_policy_context", doc.DeclaredName(binder), doc.Locate(binder));
            var seen = new HashSet<int>();
            foreach (int argument in site.Call.Arguments)
            {
                int receiver = doc.Receiver(argument);
                if (doc.Kind(receiver) != "simple_identifier" || doc.Lookup(receiver) is not { Annotation: >= 0 } binding ||
                    doc.Kind(binding.Declaration) != "parameter" || doc.Callable(binding.Declaration) != site.Function ||
                    doc.Changed(binding, receiver) || !seen.Add(binding.Declaration) ||
                    doc.ProjectTypeName(doc.Text(binding.Annotation), binding.Declaration) is not {} model ||
                    types[model].Take(2).ToArray() is not [var declaration] || declaration.Document.Kind(declaration.Node) != "class_declaration" ||
                    !declaration.Document.BoundedReviewNode(declaration.Node, 8192)) continue;
                if (controller && doc.HasAnnotation(site.Function, Spring, "GetMapping", "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping", "RequestMapping") &&
                    doc.HasUnannotatedParameter(site.Function, binding.Declaration))
                    yield return new("spring_model_argument_binding_context", doc.Text(receiver), doc.Locate(binding.Declaration),
                        "Spring MVC can bind this model argument. Check the controller binder and the property passed by the caller.");
                yield return new("request_model_type_context", model, declaration.Document.Locate(declaration.Node));
                foreach (string parent in declaration.Document.DirectReviewBases(declaration.Node).Take(4))
                    if (types[parent].Take(2).ToArray() is [var inherited] && inherited.Document.BoundedReviewNode(inherited.Node, 4096))
                        yield return new("request_model_base_context", parent, inherited.Document.Locate(inherited.Node));
                if (seen.Count == 4) yield break;
            }
        }
    }

    private bool IsSpringController(int owner) =>
        HasAnnotation(owner, Spring, "RestController") || HasAnnotation(owner, "org.springframework.stereotype.", "Controller");

    internal SourceText ReviewSource => source;

    private bool BoundedReviewNode(int node, int limit) => Valid(node) && tree[node].End - tree[node].Start <= limit;
    private string ReviewTypeName(int node) => Qualified(Package, Text(Child(node, "type_identifier")));
    private string DeclaredName(int node) => Text(Child(node, "simple_identifier"));
    private IEnumerable<int> DeclaredMembers(int owner) =>
        Named(Child(owner, "class_body")).Where(node => Kind(node) == "function_declaration");

    private bool IsConcreteReviewClass(int node) => Kind(node) == "class_declaration" &&
        !tree.Children(node).Any(n => Text(n) == "interface") &&
        !Named(Child(node, "modifiers")).Any(n => Text(n) is "abstract" or "sealed" or "expect");

    private IEnumerable<string> DirectReviewBases(int owner)
    {
        foreach (int specifier in Named(owner).Where(node => Kind(node) == "delegation_specifier"))
        {
            if (Child(specifier, "explicit_delegation") >= 0 || !Valid(specifier)) continue;
            int constructor = Child(specifier, "constructor_invocation");
            int type = Child(constructor >= 0 ? constructor : specifier, "user_type");
            if (ProjectTypeName(Text(type), type) is {} canonical) yield return canonical;
        }
    }

    private int DirectMemberOwner(int function)
    {
        if (function < 0 || Kind(tree[function].Parent) != "class_body") return -1;
        int owner = tree[tree[function].Parent].Parent;
        return IsClass(owner) ? owner : -1;
    }

    private bool HasLocalDispatch(int method, KotlinDocument caller, int site, bool allowOpen = false)
    {
        var modifiers = Named(Child(method, "modifiers")).Select(Text).ToArray();
        if (!allowOpen && modifiers.Any(m => m is "open" or "abstract" or "override" or "external")) return false;
        return !modifiers.Any(m => m is "private" or "protected") ||
            caller == this && DirectMemberOwner(method) == tree.Ancestors(site).FirstOrDefault(IsClass, -1);
    }

    private bool AcceptsReviewCall(int function, Call call)
    {
        if (call.NamedArguments) return false;
        int list = Child(function, "function_value_parameters");
        int[] children = tree.Children(list).Where(n => !tree[n].Extra).ToArray();
        if (children.Any(n => Kind(n) == "parameter_modifiers" && Named(n).Any(m => Text(m) == "vararg"))) return false;
        int count = 0, required = 0;
        for (int i = 0; i < children.Length; i++)
            if (Kind(children[i]) == "parameter")
            {
                count++;
                if (i + 1 == children.Length || Text(children[i + 1]) != "=") required = count;
            }
        return call.Arguments.Length >= required && call.Arguments.Length <= count;
    }

    private bool HasUnannotatedParameter(int function, int parameter)
    {
        var prior = Named(Child(function, "function_value_parameters")).TakeWhile(n => n != parameter).LastOrDefault(-1);
        return Kind(prior) != "parameter_modifiers" && Child(parameter, "parameter_modifiers") < 0;
    }

    private string? DeclaredReviewReceiver(int receiver) =>
        Lookup(receiver) is { Annotation: >= 0, Mutable: false } binding && !Changed(binding, receiver)
            ? ProjectTypeName(Text(binding.Annotation), binding.Declaration) : null;

    private IEnumerable<KeyValuePair<(string Type, string Name), ReviewCall>> ReviewCalls(
        ILookup<(string Type, string Name), Declaration> methods)
    {
        if (!Path.EndsWith(".kt", StringComparison.OrdinalIgnoreCase)) yield break;
        for (int node = 1; node < tree.Count; node++)
        {
            if (ReadCall(node) is not { Receiver: >= 0, NamedArguments: false } call || TrailingLambda(node) >= 0 ||
                DeclaredReviewReceiver(call.Receiver) is not {} type || !methods.Contains((type, call.Method)) ||
                Callable(node) is not (>= 0 and var function) || Kind(function) != "function_declaration" || !Valid(node)) continue;
            yield return new((type, call.Method), new(this, node, function, call));
        }
    }
}
