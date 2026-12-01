namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly Dictionary<int, bool> enteredContexts = [];
    private readonly Dictionary<int, SessionProof?> sessionProviders = [];
    private sealed record SessionProof(bool Async, Location[] Sites);

    private SessionProof? SessionProvider(int expression)
    {
        expression = StableValue(expression);
        if (!enteredContexts.ContainsKey(expression) || bindingProject == null) return null;
        if (!sessionProviders.TryGetValue(expression, out var proof))
            sessionProviders[expression] = proof = SessionContext(expression, bindingProject, 8);
        return proof;
    }

    private SessionProof? SessionContext(int call, PythonProject project, int depth)
    {
        if (depth == 0 || !enteredContexts.TryGetValue(call, out bool async)) return null;
        int function = Field(call, "function");
        if (CallableTarget(function, project, Resolve(function, project.LocalModules, allowProject: true)) is not {} target)
            return null;
        var document = target.Document;
        if (document.DecoratedContextKind(target.Node, project.LocalModules) != async || !document.Valid(target.Node) ||
            document.Signature(target.Node) is not {} signature || BindOperands(Args(call), signature, 0) == null) return null;
        return document.YieldedSession(target.Node, async, project, depth - 1);
    }

    private bool? DecoratedContextKind(int function, IReadOnlySet<string> modules)
    {
        int[] decorators = Decorators(function).Take(2).ToArray();
        if (decorators.Length != 1) return null;
        return DecoratorIdentity(decorators[0], modules).Canonical switch
        {
            "contextlib.contextmanager" when SynchronousFunction(function) => false,
            "contextlib.asynccontextmanager" when !SynchronousFunction(function) => true,
            _ => null
        };
    }

    private SessionProof? YieldedSession(int owner, bool async, PythonProject project, int depth)
    {
        int body = Field(owner, "body");
        if (depth == 0 || body < 0) return null;
        List<Location> sites = [Locate(Field(owner, "name")), .. Decorators(owner).Select(Locate)];
        int count = 0;
        for (int node = body + 1; node < tree[body].Next; node++)
        {
            if (!tree[node].Named || scopes[node] != owner || Kind(node) != "yield") continue;
            if (++count > 8 || tree.Children(node).Any(child => Kind(child) == "from")) return null;
            int value = Children(node).FirstOrDefault(-1);
            var proof = SessionValue(value, node, project, depth - 1);
            if (proof == null || proof.Async != async) return null;
            sites.Add(Locate(node));
            sites.AddRange(proof.Sites);
        }
        return count == 0 ? null : new(async, [.. sites.Distinct().Take(8)]);
    }

    private SessionProof? SessionValue(int value, int yieldSite, PythonProject project, int depth)
    {
        if (depth == 0) return null;
        value = StableValue(value);
        if (Kind(value) == "identifier")
        {
            if (GuardedSessionType(value, yieldSite, project.LocalModules) is {} guarded) return guarded;
            return null;
        }
        if (Kind(value) != "call") return null;
        int function = Field(value, "function");
        var symbol = Resolve(function, project.LocalModules)?.Canonical;
        if (SessionKind(symbol) is {} direct) return new(direct, [Locate(value)]);
        int factory = StableValue(function);
        if (Kind(factory) == "call")
        {
            var factoryName = Resolve(Field(factory, "function"), project.LocalModules)?.Canonical;
            if (factoryName is "sqlalchemy.orm.sessionmaker" or "sqlalchemy.ext.asyncio.async_sessionmaker")
                return new(factoryName == "sqlalchemy.ext.asyncio.async_sessionmaker", [Locate(factory)]);
        }
        return SessionContext(value, project, depth - 1);
    }

    private static bool? SessionKind(string? canonical) => canonical switch
    {
        "sqlalchemy.orm.Session" or "sqlalchemy.orm.session.Session" => false,
        "sqlalchemy.ext.asyncio.AsyncSession" or "sqlalchemy.ext.asyncio.session.AsyncSession" => true,
        _ => null
    };

    private SessionProof? GuardedSessionType(int value, int site, IReadOnlySet<string> modules)
    {
        foreach (int parent in tree.Ancestors(site))
        {
            if (parent == scopes[site]) break;
            if (Kind(parent) != "if_statement") continue;
            int branch = Field(parent, "consequence");
            if (branch <= 0 || site <= branch || site >= tree[branch].Next) continue;
            if (InstanceSessionGuard(Field(parent, "condition"), value, modules, 5) is {} guard) return guard;
        }
        return null;
    }

    private SessionProof? InstanceSessionGuard(int node, int value, IReadOnlySet<string> modules, int depth)
    {
        if (depth == 0) return null;
        node = UnwrapSql(node);
        if (Kind(node) == "boolean_operator" && Name(node, "operator") == "and")
            return InstanceSessionGuard(Field(node, "left"), value, modules, depth - 1) ??
                InstanceSessionGuard(Field(node, "right"), value, modules, depth - 1);
        if (Kind(node) != "call") return null;
        int function = Field(node, "function");
        bool builtin = Resolve(function, modules)?.Canonical == "isinstance" || Kind(function) == "identifier" &&
            Text(function) == "isinstance" && LookupScopes(function).All(scope => !names.ContainsKey((scope, "isinstance")) && WildcardsLeave(scope, "isinstance", -1));
        if (!builtin) return null;
        var args = Args(node);
        int argument = args.Operand(0, null);
        if (Kind(argument) != "identifier" || scopes[argument] != scopes[value] || Text(argument) != Text(value) ||
            !flowParameters.ContainsKey((scopes[value], Text(value)))) return null;
        return SessionKind(Resolve(args.Operand(1, null), modules)?.Canonical) is {} async ? new(async, [Locate(node)]) : null;
    }

    private void AddSessionWrites(IReadOnlySet<string> modules)
    {
        if (mutations == null) return;
        Dictionary<(int Block, int Receiver), List<(int Call, string Method)>> pending = [];
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || MemberWritten(function)) continue;
            string method = Name(function, "attribute");
            if (method is not ("add" or "add_all" or "delete" or "commit" or "rollback") || Kind(scopes[call]) != "function_definition") continue;
            int statement = tree[call].Parent;
            if (Kind(statement) == "await") statement = tree[statement].Parent;
            if (Kind(statement) != "expression_statement") continue;
            int block = tree[statement].Parent;
            int receiver = Field(function, "object");
            if (Kind(block) != "block" || DatabaseReceiver(receiver, modules, 12) != DatabaseType.AlchemySession || !Valid(call)) continue;
            if (method is not ("add" or "add_all") && !Awaited(call) && AsyncDatabaseOrigin(receiver, modules, 8)) continue;
            int origin = StableValue(receiver);
            if (Kind(origin) == "identifier")
                origin = flowParameters.GetValueOrDefault((scopes[receiver], Text(origin)), -1);
            if (origin < 0) continue;
            var key = (block, origin);
            if (method == "rollback") { pending.Remove(key); continue; }
            if (method == "commit")
            {
                if (!pending.Remove(key, out var writes)) continue;
                foreach (var (write, operation) in writes)
                {
                    mutations.Effects[write] = "SQLAlchemy Session." + operation;
                    mutations.WriteCommits[write] = Locate(call);
                }
                continue;
            }
            if (Args(call).Operand(0, method == "add_all" ? "instances" : "instance") < 0) continue;
            if (!pending.TryGetValue(key, out var stages)) pending[key] = stages = [];
            if (stages.Count < 8) stages.Add((call, method));
        }
    }
}
