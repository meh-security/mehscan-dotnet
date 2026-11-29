namespace Mehscan;

internal sealed partial class NativeDocument
{
    internal const string VectorBorrowRule = "cpp-vector-loop-borrow-review";
    internal const string VectorPublicationRule = "cpp-vector-element-publication-review";
    internal const string ExceptionCleanupRule = "cpp-pending-collection-exception-review";

    private readonly record struct VectorPublication(int Mutation, int Borrow, int Insertion, int Outward);
    private readonly record struct CollectionInsertion(int Allocation, int Insertion);

    private void CollectContainerReviews()
    {
        if (!HasText("vector"u8)) return;
        bool borrow = HasText("resize"u8) || HasText("reserve"u8) || HasText("push_back"u8) || HasText("emplace_back"u8) || HasText("insert"u8);
        bool exception = HasText("throw"u8) && HasText("new"u8);
        if (!(borrow || exception)) return;
        foreach (var (function, sites) in Scopes())
        {
            if (borrow)
            {
                CollectVectorPublications(function, sites);
                CollectVectorElementCalls(function, sites);
            }
            if (exception) CollectExceptionalCollection(function, sites);
        }
    }

    private void CollectVectorElementCalls(int function, FunctionSites sites)
    {
        var groups = new Dictionary<(int Declaration, int Loop), List<VectorPublication>>();
        foreach (var publication in sites.Calls)
        {
            if (!OutwardInsertion(publication, out int outward)) continue;
            int loop = Loop(publication.Node);
            int outwardDeclaration = Declares(outward);
            if (loop < 0 || outwardDeclaration < 0 || outwardDeclaration >= loop || !Applicable(outwardDeclaration)) continue;
            foreach (int argument in publication.Args)
            {
                int node = Unwrap(argument);
                if (Kind(node) != "call_expression" || !Applicable(node)) continue;
                var borrow = Site(node);
                if (!Member(borrow, out int vector, out string accessor) ||
                    accessor is not ("back" or "front" or "at" or "data") || Names.Macro(accessor, node) ||
                    SameLocal(vector, outward)) continue;
                int declaration = Declares(vector), type = Field(declaration, "type");
                if (declaration < 0 || declaration >= loop || !Applicable(declaration) || type < 0 ||
                    !Names.StandardTemplate(type, "vector") || !Compatible(declaration, outwardDeclaration, publication.Node)) continue;

                foreach (var change in sites.Calls)
                {
                    if (change.Node >= publication.Node) break;
                    if (Loop(change.Node) != loop || !Growth(change, out int target) || !SameLocal(target, vector) ||
                        !Dominates(change.Node, publication.Node) || !Unchanged(sites, vector, change.Node, node) ||
                        !Compatible(declaration, outwardDeclaration, change.Node, publication.Node)) continue;
                    AddPublication(groups, (declaration, loop), new(change.Node, node, publication.Node, outwardDeclaration));
                }
            }
        }
        foreach (var (key, publications) in groups)
            EmitVector(function, key.Declaration, key.Loop, -1, true, publications);
    }

    private void CollectVectorPublications(int function, FunctionSites sites)
    {
        var groups = new Dictionary<(int Declaration, int Loop, int Storage, bool ReferenceCall), List<VectorPublication>>();
        for (int i = 0; i < sites.Calls.Count; i++)
        {
            var mutation = sites.Calls[i];
            if (!Growth(mutation, out int vector) || Kind(vector) != "identifier" ||
                LocalInitializer(sites, vector, coversUse: false) is not (>= 0 and var initializer)) continue;
            int declaration = Parent(initializer), type = Field(declaration, "type");
            if (type < 0 || !Names.StandardTemplate(type, "vector")) continue;
            int loop = Loop(mutation.Node);
            int storage = Unwrap(Field(initializer, "value"));
            bool referenceCall = Kind(storage) == "call_expression";
            int receiver = Kind(storage) == "subscript_expression" ? Field(storage, "argument") : -1;
            if (loop < 0 || Kind(Field(initializer, "declarator")) != "reference_declarator" ||
                !Compatible(declaration, mutation.Node) ||
                !(PersistentContainer(receiver, loop) || referenceCall && SourceOwnedVectorReference(storage))) continue;
            for (int j = i + 1; j < sites.Calls.Count; j++)
            {
                var publication = sites.Calls[j];
                if (publication.Node >= tree[loop].Next) break;
                if (!OutwardInsertion(publication, out int outward) || SameLocal(outward, vector) ||
                    !PersistentContainer(outward, loop) || !Dominates(mutation.Node, publication.Node) ||
                    !Compatible(declaration, mutation.Node, publication.Node, Declares(outward)) ||
                    !Unchanged(sites, vector, mutation.Node, publication.Node)) continue;
                int address = Within(publication.Node, "pointer_expression").FirstOrDefault(candidate =>
                    Is(Field(candidate, "operator"), "&"u8) && Field(candidate, "argument") is >= 0 and var access &&
                    Kind(access) == "subscript_expression" && SameLocal(Field(access, "argument"), vector), -1);
                if (address >= 0)
                    AddPublication(groups, (declaration, loop, storage, referenceCall),
                        new(mutation.Node, address, publication.Node, Declares(outward)));
            }
        }
        foreach (var (key, publications) in groups)
            EmitVector(function, key.Declaration, key.Loop, key.Storage, key.ReferenceCall, publications);
    }

    private bool Growth(Call call, out int receiver) => Member(call, out receiver, out string method) &&
        method is "resize" or "reserve" or "push_back" or "emplace_back" or "insert" &&
        !Names.Macro(method, call.Node) && Applicable(call.Node);

    private bool OutwardInsertion(Call call, out int receiver) => Member(call, out receiver, out string method) &&
        method is "insert" or "emplace" or "push_back" or "emplace_back" &&
        !Names.Macro(method, call.Node) && Applicable(call.Node);

    private static void AddPublication<TKey>(Dictionary<TKey, List<VectorPublication>> groups, TKey key, VectorPublication value)
        where TKey : notnull
    {
        if (!groups.TryGetValue(key, out var captures)) groups.Add(key, captures = []);
        if (!captures.Contains(value)) captures.Add(value);
    }

    private void EmitVector(int function, int declaration, int loop, int storage, bool reference, List<VectorPublication> publications)
    {
        publications.Sort((a, b) => a.Borrow.CompareTo(b.Borrow));
        var captures = new List<(string Role, int Node)> { ("container_binding", declaration), ("persistent_storage", storage),
            ("iteration", Bounded(loop)), ("operation_definition", Bounded(function)) };
        var alternatives = new List<Availability>(publications.Count);
        for (int i = 0; i < publications.Count; i++)
        {
            var item = publications[i];
            captures.AddRange([($"mutation_{i}", item.Mutation), ($"borrow_{i}", item.Borrow),
                ($"outward_call_{i}", item.Insertion), ($"outward_storage_{i}", item.Outward)]);
            alternatives.Add(AllAvailable([Available(item.Mutation), Available(item.Insertion), Available(item.Outward)]));
        }
        Observe(publications[0].Borrow, reference ? VectorPublicationRule : VectorBorrowRule, "sensitive_operation",
            "container_borrow_lifetime", ["CWE-416"],
            ["native-container-borrow-review", reference ? "loop-carried-reference-publication" : "loop-carried-pointer-stability",
                "storage-effect-and-later-use-require-review"], "bounded C++ persistent-vector borrow relationship", [.. captures],
            confidence: "medium", availability: AllAvailable([Available(declaration), AnyAvailable(alternatives)]));
    }

    private bool SourceOwnedVectorReference(int call)
    {
        var site = Site(call);
        if (Kind(site.Callee) != "identifier" || site.Args.Length != 0) return false;
        int definition = Names.BindingDeclaration(call, site.Name);
        if (Kind(definition) != "function_definition" || Available(definition).State != "always") return false;
        int type = Field(definition, "type"), declarator = Field(definition, "declarator");
        return type >= 0 && Names.StandardTemplate(type, "vector") && Kind(declarator) == "reference_declarator";
    }

    private void CollectExceptionalCollection(int function, FunctionSites sites)
    {
        var groups = new Dictionary<(int Declaration, int Loop, int Exit), List<CollectionInsertion>>();
        foreach (var publication in sites.Calls)
        {
            if (!Member(publication, out int receiver, out string method) || method is not ("push_back" or "emplace_back") ||
                Names.Macro(method, publication.Node) || publication.Args.Length != 1 || !Applicable(publication.Node)) continue;
            int allocation = Unwrap(publication.Arg(0));
            if (Kind(allocation) != "new_expression" || !OrdinaryNew(allocation)) continue;
            int declaration = Declares(receiver), type = Field(declaration, "type");
            if (type < 0 || !Names.StandardTemplate(type, "vector") || Kind(declaration) != "declaration" ||
                !Within(type, "abstract_pointer_declarator").Any() || Function(declaration) != function) continue;
            int loop = Loop(publication.Node);
            if (loop < 0 || declaration >= loop || !Applicable(declaration) ||
                !Compatible(declaration, publication.Node) || DeclaratorNode(Field(declaration, "declarator")) < 0) continue;
            foreach (int exit in Within(loop, "throw_statement"))
            {
                if (exit >= publication.Node) break;
                if (Function(exit) != function || !Applicable(exit) || Names.Macro("throw", exit) ||
                    !Compatible(declaration, exit, publication.Node) || !Unchanged(sites, receiver, declaration, publication.Node)) continue;
                var key = (declaration, loop, exit);
                if (!groups.TryGetValue(key, out var insertions)) groups.Add(key, insertions = []);
                insertions.Add(new(allocation, publication.Node));
            }
        }
        foreach (var (key, insertions) in groups)
        {
            var captures = new List<(string Role, int Node)> { ("collection_binding", key.Declaration), ("exceptional_exit", key.Exit),
                ("iteration", Bounded(key.Loop)), ("operation_definition", Bounded(function)) };
            for (int i = 0; i < insertions.Count; i++)
                captures.AddRange([($"allocation_{i}", insertions[i].Allocation), ($"collection_insert_{i}", insertions[i].Insertion)]);
            Observe(key.Exit, ExceptionCleanupRule, "sensitive_operation", "exceptional_ownership_cleanup", ["CWE-401"],
                ["pending-raw-pointer-collection", "explicit-exception-cleanup-review", "ownership-transfer-and-handlers-require-review"],
                "bounded C++ pending collection ownership relationship", [.. captures], confidence: "medium",
                identity: $"{ExceptionCleanupRule}:{tree[Field(key.Declaration, "declarator")].Start}",
                availability: AllAvailable([Available(key.Declaration), Available(key.Exit),
                    AnyAvailable(insertions.Select(i => Available(i.Insertion)))]));
        }
    }

    private bool Compatible(params ReadOnlySpan<int> nodes)
    {
        for (int i = 0; i < nodes.Length; i++)
            for (int j = i + 1; j < nodes.Length; j++)
                if (!Conditions.CanCoexist(tree[nodes[i]], tree[nodes[j]])) return false;
        return true;
    }

    private static Availability AllAvailable(Availability[] values)
    {
        string[] terms = values.Where(v => v.State != "always").Select(v => v.Condition).OfType<string>()
            .Distinct(StringComparer.Ordinal).ToArray();
        string state = values.Any(v => v.State == "unknown") ? "unknown" : values.Any(v => v.State == "conditional") ? "conditional" : "always";
        return new(state, terms.Length switch { 0 => null, 1 => terms[0], _ => string.Join(" && ", terms.Select(t => $"({t})")) });
    }

    private static Availability AnyAvailable(IEnumerable<Availability> values)
    {
        var alternatives = values.Distinct().ToArray();
        if (alternatives.Any(v => v.State == "always")) return new("always");
        var terms = alternatives.Select(v => v.Condition).OfType<string>().Distinct(StringComparer.Ordinal).ToArray();
        return new(alternatives.All(v => v.State == "unknown") ? "unknown" : "conditional",
            terms.Length switch { 0 => null, 1 => terms[0], _ => "(" + string.Join(" || ", terms.Select(t => $"({t})")) + ")" });
    }

    private int Bounded(int node) => node >= 0 && tree[node].End - tree[node].Start <= 32768 ? node : -1;

    private bool Member(Call call, out int receiver, out string name)
    {
        receiver = -1;
        name = "";
        if (Kind(call.Callee) != "field_expression") return false;
        receiver = Unwrap(Field(call.Callee, "argument"));
        name = Text(Field(call.Callee, "field"));
        return receiver >= 0 && name.Length != 0;
    }

    private int Loop(int node) => tree.Ancestors(node).FirstOrDefault(n => Kind(n) is
        "for_statement" or "for_range_loop" or "while_statement" or "do_statement", -1);

    private int Declares(int receiver)
    {
        if (Kind(receiver) != "identifier") return -1;
        int binding = Names.BindingDeclaration(receiver, Text(receiver));
        return Kind(binding) == "init_declarator" ? Parent(binding) : binding;
    }

    private bool PersistentContainer(int receiver, int loop)
    {
        int declaration = Declares(receiver), type = Field(declaration, "type");
        return declaration >= 0 && declaration < loop && type >= 0 && Applicable(declaration) &&
            (Names.StandardTemplate(type, "map") || Names.StandardTemplate(type, "unordered_map") || Names.StandardTemplate(type, "vector"));
    }
}
