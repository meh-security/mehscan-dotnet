namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string CallbackEngine = "tree-sitter c-family callback-lifetime relationship";
    private static readonly string[] CallbackCwes = ["CWE-416", "CWE-562", "CWE-825"];
    private sealed record CallbackWrapper(NativeDocument Doc, string Name, string Signature, string OwnerType,
        int Arity, int Owner, int Callback, int Context, string Member, int Invoke, int Dereference, bool FileLocal);
    private sealed record CallbackEscape(string Name, string OwnerType, string Member, int Store, StateMember Target,
        int Address, int Restoration);

    internal static void LinkCallbackLifetimes(NativeDocument?[] documents, NativeSourceProject project, Func<string, string, string?> fromHeaders)
    {
        var files = documents.OfType<NativeDocument>().Where(doc => doc.HasText("->"u8)).ToArray();
        var wrappers = files.SelectMany(doc => doc.FindCallbackWrappers(fromHeaders))
            .ToLookup(wrapper => (wrapper.Doc.SyntaxLanguage, wrapper.Name));
        if (wrappers.Count == 0) return;
        var byPath = documents.OfType<NativeDocument>().ToDictionary(doc => doc.FullPath,
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var doc in files)
            doc.TraceCallbackHandoffs(wrappers, fromHeaders, name => project.IncludedPaths(doc.FullPath)
                .SelectMany(path => byPath[path].FunctionPrototypes(name)));
    }

    private IEnumerable<CallbackWrapper> FindCallbackWrappers(Func<string, string, string?> fromHeaders)
    {
        if (!HasText("(*"u8) && !HasText("( *"u8)) yield break;
        foreach (var (function, sites) in Scopes())
        {
            int[] parameters = FunctionParameters(function);
            if (!parameters.Any(p => Kind(Field(p, "declarator")) == "function_declarator") ||
                !Names.FreeFunctionName(function, out string name) || Available(function).State != "always" ||
                ParameterSignature(Field(function, "declarator"), out int arity) is not {} signature) continue;
            foreach (var invoke in sites.Calls)
            {
                if (invoke.Args is not [var argument] || Kind(invoke.Callee) != "identifier" || !Applicable(invoke.Node)) continue;
                int callback = ParameterOf(parameters, invoke.Callee), context = ParameterOf(parameters, Unwrap(argument));
                if (callback < 0 || context < 0 || callback == context ||
                    Kind(Field(parameters[callback], "declarator")) != "function_declarator" ||
                    !Unchanged(sites, invoke.Callee, function, invoke.Node) || !Unchanged(sites, argument, function, invoke.Node)) continue;

                foreach (int dereference in Within(function, "field_expression"))
                {
                    if (dereference <= invoke.Node || !TryStateMember(Field(dereference, "argument"), out var field) ||
                        !Is(Field(dereference, "operator"), "->"u8) || !Applicable(dereference) ||
                        !Dominates(invoke.Node, dereference) || !Covers(invoke.Node, dereference) ||
                        !Unchanged(sites, field.Owner, invoke.Node, dereference) ||
                        RecordType(field.Owner, fromHeaders) is not {} ownerType) continue;
                    int owner = ParameterOf(parameters, LocalRoot(sites, field.Owner));
                    if (owner < 0 || owner == callback || owner == context) continue;
                    yield return new(this, name, Text(Field(function, "type")) + "\0" + signature, ownerType, arity,
                        owner, callback, context, Text(field.Member), invoke.Node, dereference, FileLocalFunction(function));
                    break;
                }
            }
        }
    }

    private int[] FunctionParameters(int function) => Children(Field(Field(function, "declarator"), "parameters")).ToArray();

    private int ParameterOf(int[] parameters, int use)
    {
        if (Kind(use) != "identifier") return -1;
        return Array.IndexOf(parameters, Names.BindingDeclaration(use, Text(use)));
    }

    private int LocalRoot(FunctionSites sites, int local)
    {
        int initializer = LocalInitializer(sites, local);
        return initializer < 0 ? local : WithoutCast(Field(initializer, "value"));
    }

    private IEnumerable<CallbackEscape> FindCallbackEscapes(Func<string, string, string?> fromHeaders)
    {
        if (!HasText("="u8) || !HasText("&"u8)) yield break;
        foreach (var (function, sites) in Scopes())
        {
            if (!Names.FreeFunctionName(function, out string name) || FunctionParameters(function) is not [var parameter] ||
                Kind(Field(parameter, "declarator")) != "pointer_declarator") continue;
            int body = Field(function, "body");
            int exit = Children(body).LastOrDefault(-1);
            if (Kind(exit) != "return_statement") continue;
            foreach (int store in sites.Changes)
            {
                if (!Is(Field(store, "operator"), "="u8) || !TryStateMember(Field(store, "left"), out var target) ||
                    !Applicable(store) || !Dominates(store, exit) || !Covers(store, exit) ||
                    ParameterOf([parameter], LocalRoot(sites, target.Owner)) != 0 ||
                    RecordType(target.Owner, fromHeaders) is not {} type) continue;
                int value = Unwrap(Field(store, "right")), local = Field(value, "argument");
                if (Kind(value) != "pointer_expression" || !Is(Field(value, "operator"), "&"u8) || Kind(local) != "identifier") continue;
                int declared = Names.BindingDeclaration(local, Text(local));
                int declaration = Kind(declared) == "init_declarator" ? Parent(declared) : declared;
                if (Kind(declaration) != "declaration" || Function(declaration) != function || Flag(declaration, "static"u8) ||
                    Flag(declaration, "thread_local"u8) || Flag(declaration, "_Thread_local"u8)) continue;
                int restoration = FindCallbackRestoration(function, sites, store, target, exit);
                yield return new(name, type, Text(target.Member), store, target, value, restoration);
            }
        }
    }

    private int FindCallbackRestoration(int function, FunctionSites sites, int store, StateMember target, int exit)
    {
        int proof = -1;
        foreach (int change in sites.Changes)
        {
            if (change <= store || !TryStateMember(Field(change, "left"), out var field) || !SameStateMember(field, target) ||
                !Applicable(change)) continue;
            int original = LocalInitializer(sites, Unwrap(Field(change, "right")));
            proof = Is(Field(change, "operator"), "="u8) && original >= 0 && original < store &&
                TryStateMember(Field(original, "value"), out var saved) && SameStateMember(saved, target) &&
                Unchanged(sites, target.Owner, original, change) && Dominates(change, exit) && Covers(change, exit) &&
                Within(function, "return_statement").Where(n => n > store && Function(n) == function && Applicable(n))
                    .All(n => n > change && Dominates(change, n) && Covers(change, n)) ? change : -1;
        }
        return proof;
    }

    private bool SameStateMember(StateMember first, StateMember second) =>
        SameLocal(first.Owner, second.Owner) && tree.Text(first.Member).SequenceEqual(tree.Text(second.Member));

    private void TraceCallbackHandoffs(ILookup<(AstGrep.Language Language, string Name), CallbackWrapper> wrappers,
        Func<string, string, string?> fromHeaders, Func<string, IEnumerable<string>> visiblePrototypes)
    {
        var escapes = FindCallbackEscapes(fromHeaders).ToLookup(escape => escape.Name, StringComparer.Ordinal);
        if (escapes.Count == 0) return;
        var prototypes = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var sites in Scopes().Values)
            foreach (var call in sites.Calls)
            {
                if (call.Args.Length < 3 || !Applicable(call.Node)) continue;
                string? name = Names.OwnedProjectName(call.Node, call.Name, n => wrappers.Contains((tree.Language, n)), types: false);
                if (name == null) continue;
                var possible = wrappers[(tree.Language, name)].Where(w => w.Arity == call.Args.Length && (!w.FileLocal || w.Doc == this)).ToArray();
                if (possible is not [var wrapper]) continue;
                if (wrapper.Doc != this)
                {
                    if (!prototypes.TryGetValue(name, out var declarations))
                        prototypes.Add(name, declarations = visiblePrototypes(name).ToHashSet(StringComparer.Ordinal));
                    if (!declarations.SetEquals([wrapper.Signature])) continue;
                }
                if (!SameLocal(call.Arg(wrapper.Owner), call.Arg(wrapper.Context))) continue;
                string? callback = Names.OwnedProjectName(call.Node, Text(Unwrap(call.Arg(wrapper.Callback))), escapes.Contains, types: false);
                if (callback == null) continue;
                foreach (var escape in escapes[callback])
                {
                    if (escape.Member != wrapper.Member || escape.OwnerType != wrapper.OwnerType ||
                        RecordType(Unwrap(call.Arg(wrapper.Owner)), fromHeaders) != escape.OwnerType) continue;
                    EmitCallbackLifetime(call, wrapper, escape);
                }
            }
    }

    private void EmitCallbackLifetime(Call handoff, CallbackWrapper wrapper, CallbackEscape escape)
    {
        var origin = Observe(escape.Store, "c-family-stack-address-state-escape", "source", "stack_address_escape",
            CallbackCwes, ["native", "address-of-automatic-storage"], CallbackEngine,
            [("owner", escape.Target.Owner), ("member", escape.Target.Member), ("stack_address", escape.Address)]);
        var bind = Observe(handoff.Node, "c-family-callback-lifetime-handoff", "resource", "lifetime_callback_handoff",
            CallbackCwes, ["native", "same-owner-callback-handoff"], CallbackEngine,
            [("wrapper", handoff.Callee), ("callback", handoff.Arg(wrapper.Callback)), ("owner", handoff.Arg(wrapper.Owner))], [origin.Id]);
        var sink = wrapper.Doc.Observe(wrapper.Dereference, "c-family-post-callback-state-dereference", "sink", "post_return_dereference",
            CallbackCwes, ["native", "post-callback-state-use"], CallbackEngine,
            [("callback_invocation", wrapper.Invoke), ("dereference", wrapper.Dereference)], [bind.Id]);
        var proof = escape.Restoration < 0 ? null : Observe(escape.Restoration, "c-family-stack-state-restoration", "validation",
            "stack_lifetime_restoration", CallbackCwes, ["native", "original-state-restored-before-return"], CallbackEngine,
            [("restoration", escape.Restoration)], [origin.Id]);
        string state = proof == null ? "Unknown" : "Protected";
        PathStep[] steps = proof == null ? [Step("source", origin), Step("alias", bind), Step("sink", sink)] :
            [Step("source", origin), Step("protection", proof), Step("alias", bind), Step("sink", sink)];
        wrapper.Doc.Paths.Add(new(FlowId(origin, sink, state, steps), origin.Id, sink.Id, sink.Capability, CallbackCwes, state.ToLowerInvariant(),
            steps, proof == null ? ["callback_local_address_lifetime_after_return_requires_confirmation",
                "concrete_callback_and_owner_handoff_requires_confirmation"] : null,
            new("mehscan c-family callback-lifetime relationship 1", 2), proof == null ? null : [proof.Id]));
    }
}
