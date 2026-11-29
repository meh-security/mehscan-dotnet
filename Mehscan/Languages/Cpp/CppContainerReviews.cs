namespace Mehscan;

internal sealed partial class NativeDocument
{
    internal const string VectorBorrowRule = "cpp-vector-loop-borrow-review";
    internal const string VectorPublicationRule = "cpp-vector-element-publication-review";
    internal const string ExceptionCleanupRule = "cpp-pending-collection-exception-review";

    private void CollectContainerReviews()
    {
        if (!HasText("vector"u8)) return;
        bool borrow = HasText("resize"u8) || HasText("reserve"u8) || HasText("push_back"u8);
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
        var reported = new HashSet<(int Declaration, int Loop)>();
        foreach (var publication in sites.Calls)
        {
            if (!Member(publication, out int outward, out string method) || method is not ("insert" or "emplace" or "push_back" or "emplace_back") ||
                Names.Macro(method, publication.Node) || !Applicable(publication.Node)) continue;
            int loop = Loop(publication.Node);
            int outwardDeclaration = Declares(outward);
            if (loop < 0 || outwardDeclaration < 0 || outwardDeclaration >= loop) continue;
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
                    !Names.StandardTemplate(type, "vector") || reported.Contains((declaration, loop))) continue;

                var growth = sites.Calls.FindLastIndex(c => c.Node < publication.Node && Loop(c.Node) == loop &&
                    Member(c, out int target, out string change) && change is "resize" or "reserve" or "push_back" or "emplace_back" or "insert" &&
                    SameLocal(target, vector) && !Names.Macro(change, c.Node) && Applicable(c.Node) &&
                    Dominates(c.Node, publication.Node) && Unchanged(sites, vector, c.Node, node));
                if (growth < 0) continue;
                int mutation = sites.Calls[growth].Node;
                var availability = Available(mutation);
                if (availability.State == "always") availability = Available(node);
                Observe(node, VectorPublicationRule, "sensitive_operation", "container_borrow_lifetime", ["CWE-416"],
                    ["native-container-borrow-review", "loop-carried-reference-publication", "storage-effect-and-later-use-require-review"],
                    "bounded C++ persistent-vector borrow relationship", [("container_binding", declaration), ("mutation_0", mutation),
                        ("borrow_0", node), ("outward_call_0", publication.Node), ("outward_storage_0", outwardDeclaration),
                        ("iteration", Bounded(loop)), ("operation_definition", Bounded(function))], confidence: "medium", availability: availability);
                reported.Add((declaration, loop));
            }
        }
    }

    private void CollectVectorPublications(int function, FunctionSites sites)
    {
        for (int i = 0; i < sites.Calls.Count; i++)
        {
            var mutation = sites.Calls[i];
            if (!Member(mutation, out int vector, out string method) || method is not ("resize" or "reserve" or "push_back" or "emplace_back") ||
                Kind(vector) != "identifier" || !Applicable(mutation.Node) || LocalInitializer(sites, vector) is not (>= 0 and var initializer)) continue;
            int declaration = Parent(initializer), type = Field(declaration, "type");
            if (type < 0 || !Names.StandardTemplate(type, "vector")) continue;
            int loop = Loop(mutation.Node);
            int storage = Unwrap(Field(initializer, "value"));
            bool referenceCall = Kind(storage) == "call_expression";
            int receiver = Kind(storage) == "subscript_expression" ? Field(storage, "argument") : -1;
            if (loop < 0 || Kind(Field(initializer, "declarator")) != "reference_declarator" ||
                !(PersistentContainer(receiver, loop) || referenceCall && SourceOwnedVectorReference(storage))) continue;
            for (int j = i + 1; j < sites.Calls.Count; j++)
            {
                var publication = sites.Calls[j];
                if (publication.Node >= tree[loop].Next) break;
                if (!Member(publication, out int outward, out string insert) || insert is not ("insert" or "emplace" or "push_back" or "emplace_back") ||
                    SameLocal(outward, vector) || !PersistentContainer(outward, loop) ||
                    !Applicable(publication.Node) || !Dominates(mutation.Node, publication.Node) ||
                    !Covers(mutation.Node, publication.Node) || !Unchanged(sites, vector, mutation.Node, publication.Node)) continue;

                int address = Within(publication.Node, "pointer_expression").FirstOrDefault(candidate =>
                    Is(Field(candidate, "operator"), "&"u8) && Field(candidate, "argument") is >= 0 and var access &&
                    Kind(access) == "subscript_expression" && SameLocal(Field(access, "argument"), vector), -1);
                if (address < 0) continue;
                Observe(address, referenceCall ? VectorPublicationRule : VectorBorrowRule, "sensitive_operation", "container_borrow_lifetime", ["CWE-416"],
                    ["native-container-borrow-review", referenceCall ? "loop-carried-reference-publication" : "loop-carried-pointer-stability",
                     "storage-effect-and-later-use-require-review"], "bounded C++ persistent-vector borrow relationship",
                    [("container_binding", declaration), ("persistent_storage", storage), ("mutation_0", mutation.Node),
                     ("borrow_0", address), ("outward_call_0", publication.Node), ("outward_storage_0", Declares(outward)),
                     ("iteration", Bounded(loop)), ("operation_definition", Bounded(function))], confidence: "medium");
                break;
            }
        }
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
        int body = Field(function, "body");
        foreach (var publication in sites.Calls)
        {
            if (!Member(publication, out int receiver, out string method) || method is not ("push_back" or "emplace_back") ||
                publication.Args.Length != 1 || !Applicable(publication.Node)) continue;
            int allocation = Unwrap(publication.Arg(0));
            if (Kind(allocation) != "new_expression" || !OrdinaryNew(allocation)) continue;
            int declaration = Declares(receiver), type = Field(declaration, "type");
            if (type < 0 || !Names.StandardTemplate(type, "vector") || Kind(declaration) != "declaration" ||
                !Within(type, "abstract_pointer_declarator").Any() || Function(declaration) != function) continue;
            int loop = Loop(publication.Node);
            if (loop < 0 || declaration >= loop || !Applicable(declaration) || !Covers(declaration, publication.Node)) continue;
            int local = DeclaratorNode(Field(declaration, "declarator"));
            if (local < 0) continue;
            foreach (int exit in Within(loop, "throw_statement"))
            {
                if (exit >= publication.Node) break;
                if (Function(exit) != function || !Applicable(exit) || !Covers(exit, publication.Node) ||
                    !Unchanged(sites, receiver, declaration, publication.Node)) continue;
                Observe(exit, ExceptionCleanupRule, "sensitive_operation", "exceptional_ownership_cleanup", ["CWE-401"],
                    ["pending-raw-pointer-collection", "explicit-exception-cleanup-review", "ownership-transfer-and-handlers-require-review"],
                    "bounded C++ pending collection ownership relationship",
                    [("collection_binding", declaration), ("exceptional_exit", exit), ("allocation_0", allocation),
                     ("collection_insert_0", publication.Node), ("iteration", Bounded(loop)), ("operation_definition", Bounded(function))],
                    confidence: "medium", identity: $"{ExceptionCleanupRule}:{tree[Field(declaration, "declarator")].Start}");
            }
        }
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
