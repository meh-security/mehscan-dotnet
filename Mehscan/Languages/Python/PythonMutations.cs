namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal const string MutationRule = "python-bound-mutation-review";
    internal const string MutationTag = "python-bound-mutation";
    private static readonly RuleDefinition MutationDefinition = new(MutationRule, "sensitive_operation", "authorization", "medium", 1,
        ["CWE-862", "CWE-639"], ["review-admission-marker", "review-invariant:action-resource-authorization", MutationTag], []);
    private const int MutationSearchBudget = 192;

    private MutationIndex? mutations;
    private sealed class MutationIndex
    {
        internal readonly List<MutationRegistration> Registrations = [];
        internal readonly Dictionary<int, string> Effects = [];
        internal readonly Dictionary<int, Location> WriteCommits = [];
        internal readonly Dictionary<int, (Callable Target, bool Thread)?> Targets = [];
        internal ILookup<int, int>? Calls;
    }
    private sealed record MutationRegistration(int Handler, int Anchor, int Path, Location Registration, PythonHttpRoute[] Routes, Location[] Mounts);
    private sealed record MutationCall(Callable Callable, OperandFact[] Handoffs, int Depth);

    internal static void LinkMutations(PythonProject project, PythonDocument?[] documents, FileEvidence<PythonEvidence>[] reports)
    {
        if (!documents.Any(document => document?.mutations?.Registrations.Count > 0)) return;
        if (!documents.Any(document => document?.mutations?.Effects.Count > 0)) return;

        Dictionary<Callable, ArgumentSlot[]?> signatures = [];
        for (int i = 0; i < documents.Length; i++)
        {
            if (documents[i] is not { mutations: { Registrations.Count: > 0 } index } document) continue;
            foreach (var group in index.Registrations.GroupBy(registration => registration.Handler))
            {
                var effects = MutationEffects(new(document, group.Key), project, signatures);
                if (effects.Count != 0) reports[i].Evidence.Add(document.MutationObservation(group, effects));
            }
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = reports[i].Evidence.Count } };
        }
    }

    private void AddFilesystemMutation(int call, string canonical, IReadOnlySet<string> localModules)
    {
        bool threaded = canonical == "asyncio.to_thread";
        string? operand = FilesystemMutationOperand(canonical);
        if ((operand == null && !threaded) || Kind(scopes[call]) != "function_definition" || !MutationBodyCall(call) ||
            threaded && !Awaited(call)) return;
        var args = new PythonArguments(this, Field(call, "arguments"));
        if (threaded)
        {
            canonical = Resolve(args.Operand(0, null), localModules)?.Canonical ?? "";
            operand = FilesystemMutationOperand(canonical);
        }
        if (operand == null) return;
        int offset = threaded ? 1 : 0;
        int path = args.Operand(offset, operand);
        if (args.OpaqueKeywords || !args.FixedPositionalCount || path < 0 ||
            operand == "src" && args.Operand(offset + 1, "dst") < 0 || !Valid(call)) return;
        if (canonical is "os.remove" or "os.unlink" && OwnTemporaryFile(path, localModules)) return;
        mutations!.Effects[call] = canonical;
    }

    private static string? FilesystemMutationOperand(string canonical) => canonical switch
    {
        "os.remove" or "os.unlink" or "os.rmdir" or "shutil.rmtree" => "path",
        "shutil.move" or "os.replace" or "os.rename" => "src",
        _ => null
    };

    private bool OwnTemporaryFile(int path, IReadOnlySet<string> localModules)
    {
        if (Kind(path) != "attribute" || Name(path, "attribute") != "name" || MemberWritten(path)) return false;
        int owner = Field(path, "object");
        int creation = Initializer(owner);
        if (Kind(creation) != "call" || scopes[creation] != scopes[path] ||
            Resolve(Field(creation, "function"), localModules)?.Canonical != "tempfile.NamedTemporaryFile") return false;
        var args = new PythonArguments(this, Field(creation, "arguments"));
        if (!args.FixedPositionalCount || args.PositionalCount != 0 || args.OpaqueKeywords ||
            args.KeywordNames.Any(name => name is not ("mode" or "buffering" or "encoding" or "newline" or "errors" or "delete" or "delete_on_close")))
            return false;

        // The file object must stay local. Reading its generated path and closing it are allowed.
        int assignment = Field(tree[creation].Parent, "left");
        int body = Field(scopes[path], "body");
        string name = Text(owner);
        for (int use = body + 1; use < tree[body].Next; use++)
        {
            if (use == assignment || Kind(use) != "identifier" || Text(use) != name) continue;
            int member = tree[use].Parent;
            if (Kind(member) != "attribute" || Field(member, "object") != use || MemberWritten(member)) return false;
            if (Name(member, "attribute") == "name") continue;
            int close = tree[member].Parent;
            if (Name(member, "attribute") != "close" || Kind(close) != "call" || Field(close, "function") != member) return false;
        }
        return true;
    }

    private bool MutationBodyCall(int call)
    {
        int body = Field(scopes[call], "body");
        return body >= 0 && call >= body && call < tree[body].Next;
    }

    private void AddSqlMutation(int call, int operand, IReadOnlySet<string> localModules, bool boundText)
    {
        if (mutations == null || Kind(scopes[call]) != "function_definition" || !MutationBodyCall(call)) return;
        int function = Field(call, "function");
        string method = Name(function, "attribute");
        if (method is not ("execute" or "executemany" or "exec_driver_sql")) return;
        int receiver = Field(function, "object");
        var type = DatabaseReceiver(receiver, localModules, 12);
        if (!Awaited(call) && (type == DatabaseType.AsyncPg || AsyncDatabaseOrigin(receiver, localModules, 8))) return;
        bool alchemy = type is DatabaseType.AlchemySession or DatabaseType.AlchemyConnection;
        if (boundText && (!alchemy || method != "execute")) return;
        operand = UnwrapSql(operand);
        if (Kind(operand) == "identifier" && Initializer(operand) is >= 0 and var initializer)
            operand = UnwrapSql(initializer);
        string? effect = alchemy && method == "execute" && !boundText ? SqlAlchemyMutation(operand, localModules) :
            String(operand) is {} sql ? SqlMutationVerb(sql) : null;
        if (effect != null) mutations.Effects[call] = effect;
    }

    private bool AsyncDatabaseOrigin(int node, IReadOnlySet<string> localModules, int depth)
    {
        if (node < 0 || depth <= 0) return false;
        node = UnwrapSql(node);
        if (Kind(node) == "identifier")
        {
            if (parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation))
                return IsAsyncDatabase(Resolve(annotation, localModules)?.Canonical);
            return AsyncDatabaseOrigin(Initializer(node), localModules, depth - 1);
        }
        if (Kind(node) != "call") return false;
        if (SessionProvider(node) is { Async: true }) return true;
        int function = Field(node, "function");
        if (IsAsyncDatabase(Resolve(function, localModules)?.Canonical)) return true;
        return Kind(function) == "identifier" ? AsyncDatabaseOrigin(Initializer(function), localModules, depth - 1) :
            AsyncDatabaseOrigin(Field(function, "object"), localModules, depth - 1);
    }

    private static bool IsAsyncDatabase(string? canonical) => canonical is "aiosqlite.connect" or "aiosqlite.Connection" or "aiosqlite.Cursor" or
        "psycopg.AsyncConnection" || canonical?.StartsWith("sqlalchemy.ext.asyncio.", StringComparison.Ordinal) == true;

    private static string? SqlMutationVerb(ReadOnlySpan<char> sql)
    {
        sql = sql.TrimStart();
        int end = sql.IndexOfAny(' ', '\t', '\r');
        int newline = sql.IndexOf('\n');
        if (end < 0 || newline >= 0 && newline < end) end = newline;
        if (end <= 0 || sql[(end + 1)..].TrimStart().IsEmpty) return null;
        ReadOnlySpan<char> verb = sql[..end];
        if (verb.Equals("UPDATE", StringComparison.OrdinalIgnoreCase)) return "SQL UPDATE";
        if (verb.Equals("DELETE", StringComparison.OrdinalIgnoreCase)) return "SQL DELETE";
        if (verb.Equals("INSERT", StringComparison.OrdinalIgnoreCase)) return "SQL INSERT";
        return null;
    }

    private string? SqlAlchemyMutation(int operand, IReadOnlySet<string> localModules)
    {
        for (int depth = 0; depth < 8 && Kind(operand) == "call"; depth++)
        {
            int function = Field(operand, "function");
            var effect = Resolve(function, localModules)?.Canonical switch
            {
                "sqlalchemy.update" or "sqlalchemy.sql.update" => "SQLAlchemy UPDATE",
                "sqlalchemy.delete" or "sqlalchemy.sql.delete" => "SQLAlchemy DELETE",
                "sqlalchemy.insert" or "sqlalchemy.sql.insert" => "SQLAlchemy INSERT",
                _ => null
            };
            if (effect != null)
                return new PythonArguments(this, Field(operand, "arguments")).Operand(0, "table") >= 0 ? effect : null;
            if (Kind(function) != "attribute" || MemberWritten(function) ||
                Name(function, "attribute") is not ("where" or "filter" or "filter_by" or "values" or "returning")) break;
            operand = UnwrapSql(Field(function, "object"));
        }
        return null;
    }

    private static List<OperandFact> MutationEffects(Callable handler, PythonProject project, Dictionary<Callable, ArgumentSlot[]?> signatures)
    {
        List<OperandFact> facts = [];
        HashSet<Callable> visited = [handler];
        Queue<MutationCall> pending = new();
        pending.Enqueue(new(handler, [], 0));
        int budget = MutationSearchBudget, effects = 0;
        while (pending.TryDequeue(out var current) && budget > 0 && effects < 6)
        {
            var (document, owner) = current.Callable;
            if (document.mutations is not {} index) continue;
            index.Calls ??= document.calls.Where(call => document.Kind(document.scopes[call]) == "function_definition" &&
                document.MutationBodyCall(call)).ToLookup(call => document.scopes[call]);
            foreach (int call in index.Calls[owner])
            {
                if (--budget < 0) break;
                if (index.Effects.TryGetValue(call, out string? effect))
                {
                    facts.AddRange(current.Handoffs);
                    facts.Add(new("mutation_effect", "semantic_definition", document.Locate(call), effect, ["resource_scope", "authorization_policy"]));
                    if (index.WriteCommits.TryGetValue(call, out var commit))
                        facts.Add(new("mutation_effect", "semantic_definition", commit, "commit on the same SQLAlchemy session", ["runtime_transaction"]));
                    if (++effects == 6) break;
                }
                else if (current.Depth < 4 && document.MutationTarget(call, project, signatures) is {} bound && visited.Add(bound.Target))
                {
                    var site = new OperandFact("mutation_handoff", "semantic_definition", document.Locate(call),
                        bound.Thread ? "awaited asyncio.to_thread handoff" : "bound call to implementation", ["runtime_reachability"]);
                    pending.Enqueue(new(bound.Target, [.. current.Handoffs, site], current.Depth + 1));
                }
            }
        }
        return [.. facts.DistinctBy(fact => (fact.Role, fact.Location))];
    }

    private (Callable Target, bool Thread)? MutationTarget(int call, PythonProject project, Dictionary<Callable, ArgumentSlot[]?> signatures)
    {
        var index = mutations!;
        if (!index.Targets.TryGetValue(call, out var target))
            index.Targets[call] = target = BoundProjectCall(call, project, signatures) is {} bound &&
                bound.Target.Document.mutations != null && bound.Target.Document.Valid(bound.Target.Node)
                ? (bound.Target, bound.Thread) : null;
        return target;
    }

    private PythonEvidence MutationObservation(IGrouping<int, MutationRegistration> registrations, List<OperandFact> effects)
    {
        var first = registrations.First();
        int handler = registrations.Key;
        string name = Name(handler, "name");
        var at = Locate(first.Anchor);
        int owner = tree[handler].Parent;
        var facts = new List<OperandFact> { new("resource_operation", "query_structure",
            Locate(Kind(owner) == "decorated_definition" ? owner : handler), "local_callable_context", []) };
        facts.AddRange(registrations.Select(registration => registration.Registration).Distinct().Where(site => site != at).Take(4)
            .Select(site => new OperandFact("mutation_registration", "semantic_definition", site, "framework route registration", ["runtime_registration"])));
        facts.AddRange(registrations.SelectMany(registration => registration.Mounts).Distinct().Take(3).Select(site =>
            new OperandFact("mutation_registration", "semantic_definition", site, "framework router mount", ["runtime_registration"])));
        facts.AddRange(effects);
        var operands = new Dictionary<string, int> { ["operation"] = Field(handler, "name") };
        if (first.Path >= 0) operands.Add("route", first.Path);
        var evidence = Observe(MutationDefinition, first.Anchor, at, operands, MutationDefinition.Tags, [.. facts], null);
        return evidence with
        {
            EnclosingSymbol = name,
            Context = evidence.Context with
            {
                HttpRoutes = [.. registrations.SelectMany(registration => registration.Routes)
                    .DistinctBy(route => (route.Method, route.Path))]
            }
        };
    }
}
