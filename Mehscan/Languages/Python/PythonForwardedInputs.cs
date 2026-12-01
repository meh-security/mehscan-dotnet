using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const int FlowBudget = 192;
    private const int MaximumPathCount = 16;
    private readonly Dictionary<(int Function, string Name), int> flowParameters = [];
    private readonly List<ForwardedSink> forwardedSinks = [];
    private HashSet<int>? generatorFunctions;
    private Dictionary<int, PythonEvidence>? requestInputs;
    private List<DirectPath>? linkedPaths;

    private sealed record ForwardedSink(PythonEvidence Evidence, int Operand, RuleCatalog.Relation Relation, bool FollowComposition, PathStep? Protection);
    private sealed record IncomingCall(PythonDocument Caller, int Site, Dictionary<int, int> Operands, bool Thread);
    private sealed record ReturnedValue(Callable Target, int[] Expressions, Dictionary<int, int> Operands, bool Thread);
    private sealed record ReturnFrame(PythonDocument Caller, ReturnedValue Value, ReturnFrame? Parent);
    private readonly record struct Callable(PythonDocument Document, int Node);
    private readonly record struct ArgumentSlot(int Declaration, string Name, bool Positional, bool Keyword, bool Defaulted);
    private sealed record FlowOrigin(PythonEvidence Source, PathStep[] Steps, Location[] Calls);

    private void AddForwardedSink(int call, PythonEvidence evidence, Dictionary<string, int> operands, bool followComposition)
    {
        int scope = scopes[call];
        if (Kind(scope) != "function_definition") return;
        foreach (var relation in RuleCatalog.Relations.Value[evidence.Capability])
        foreach (string role in relation.Inputs)
            if (operands.TryGetValue(role, out int operand))
            {
                var input = InputFlow(evidence, operand, role, relation.Protection);
                forwardedSinks.Add(new(evidence, input.Value, relation, followComposition, input.Protection));
            }
    }

    internal static void LinkForwardedInputs(PythonProject project, PythonDocument[] documents)
    {
        if (!documents.Any(document => document.requestInputs is { Count: > 0 }) || !documents.Any(document => document.forwardedSinks.Count != 0)) return;
        var incoming = new Dictionary<Callable, List<IncomingCall>>();
        var signatures = new Dictionary<Callable, ArgumentSlot[]?>();
        var returnExpressions = new Dictionary<Callable, int[]>();
        var returns = new Dictionary<(PythonDocument Document, int Site), ReturnedValue>();
        foreach (var document in documents) document.IndexForwardingCalls(project, signatures, incoming, returnExpressions, returns);
        if (incoming.Count == 0 && returns.Count == 0) return;

        foreach (var document in documents)
            document.LinkForwardedInputs(incoming, returns);
    }

    private void IndexForwardingCalls(PythonProject project, Dictionary<Callable, ArgumentSlot[]?> signatures,
        Dictionary<Callable, List<IncomingCall>> incoming, Dictionary<Callable, int[]> returnExpressions,
        Dictionary<(PythonDocument Document, int Site), ReturnedValue> returns)
    {
        var importNames = names.Where(row => row.Value is {} binding && (binding.Canonical.StartsWith('.') ||
            Head(binding.Canonical) == "asyncio" || project.HasModuleRoot(Head(binding.Canonical))))
            .Select(row => row.Key.Name).ToHashSet(StringComparer.Ordinal);
        if (importNames.Count == 0 && moduleFunctions.Count == 0 && classMethods.Count == 0 && moduleClasses.Count == 0) return;
        foreach (int call in calls)
        {
            if (!MightForward(Field(call, "function"), importNames) ||
                BoundProjectCall(call, project, signatures) is not {} bound) continue;
            var (owner, operands, thread) = bound;
            if (!returnExpressions.TryGetValue(owner, out var expressions))
            {
                expressions = owner.Document.linkedPaths == null ? [] : owner.Document.ReturnExpressions(owner.Node);
                returnExpressions.Add(owner, expressions);
            }
            if (expressions.Length > 0) returns.Add((this, call), new(owner, expressions, operands, thread));
            if (operands.Count == 0) continue;
            if (!incoming.TryGetValue(owner, out var sites)) incoming[owner] = sites = [];
            // Keep one sentinel beyond the bound so very common helpers remain unresolved.
            if (sites.Count <= 24) sites.Add(new(this, call, operands, thread));
        }
    }

    private (Callable Target, Dictionary<int, int> Operands, bool Thread)? BoundProjectCall(int call,
        PythonProject project, Dictionary<Callable, ArgumentSlot[]?> signatures)
    {
        int function = Field(call, "function");
        var symbol = Resolve(function, project.LocalModules, allowProject: true);
        bool thread = symbol?.Canonical == "asyncio.to_thread" &&
            Resolve(function, project.LocalModules)?.Canonical == "asyncio.to_thread";
        PythonArguments? args = thread ? new(this, Field(call, "arguments")) : null;
        int reference = thread ? args!.Operand(0, null) : function;
        var targetSymbol = thread ? Resolve(reference, project.LocalModules, allowProject: true) : symbol;
        if ((CallableTarget(reference, project, targetSymbol) ?? MemberCallable(reference, project)) is not {} target || !Valid(call) ||
            !target.Document.PlainForwarder(target.Node)) return null;
        bool synchronous = target.Document.SynchronousFunction(target.Node);
        if ((thread || !synchronous) && !Awaited(call) || thread && !synchronous) return null;
        if (!signatures.TryGetValue(target, out var signature))
        {
            signature = target.Document.Signature(target.Node);
            if (target.Document.OwnedMethod(target.Node))
                signature = signature is { Length: > 0 } ? signature[1..] : null;
            signatures[target] = signature;
        }
        args ??= new(this, Field(call, "arguments"));
        return signature != null && BindOperands(args, signature, thread ? 1 : 0) is {} operands
            ? (target, operands, thread) : null;
    }

    private bool MightForward(int function, HashSet<string> importNames)
    {
        if (Kind(function) == "identifier")
        {
            string name = Text(function);
            return moduleFunctions.ContainsKey(name) || importNames.Contains(name);
        }
        int receiver = function;
        for (int depth = 0; depth < 12 && Kind(receiver) == "attribute"; depth++)
            receiver = Field(receiver, "object");
        if (Kind(receiver) != "identifier") return false;
        string owner = Text(receiver);
        return importNames.Contains(owner) || instanceParameters.GetValueOrDefault(scopes[function]) == owner ||
            initializers.TryGetValue((0, owner), out var declaration) && Kind(declaration.Value) == "call";
    }

    private Callable? CallableTarget(int reference, PythonProject project, ResolvedSymbol? known)
    {
        if (Kind(reference) == "identifier")
        {
            string name = Text(reference);
            foreach (int scope in LookupScopes(reference))
            {
                if (!names.ContainsKey((scope, name)))
                {
                    if (!WildcardsLeave(scope, name, -1)) return null;
                    continue;
                }
                if (scope == 0 && moduleFunctions.TryGetValue(name, out int function) && function < reference && WildcardsLeave(scope, name, function))
                    return new(this, function);
                break;
            }
        }
        return known != null && project.ExportedFunction(this, known.Canonical, 8) is {} target
            ? new(target.Document, target.Function) : null;
    }

    private bool PlainForwarder(int function) => Kind(tree[function].Parent) != "decorated_definition";

    private bool Awaited(int call)
    {
        int parent = tree[call].Parent;
        while (Kind(parent) == "parenthesized_expression") parent = tree[parent].Parent;
        return Kind(parent) == "await";
    }

    private ArgumentSlot[]? Signature(int function, bool allowVariadic = false)
    {
        List<ArgumentSlot> parameters = [];
        bool positional = true;
        foreach (int node in Children(Field(function, "parameters")))
        {
            string kind = Kind(node);
            if (kind == "positional_separator")
            {
                for (int i = 0; i < parameters.Count; i++) parameters[i] = parameters[i] with { Keyword = false };
                continue;
            }
            if (kind == "keyword_separator")
            {
                positional = false;
                continue;
            }
            if (allowVariadic && (kind is "list_splat_pattern" or "dictionary_splat_pattern" ||
                kind == "typed_parameter" && Children(node).FirstOrDefault(-1) is >= 0 and var declarator &&
                Kind(declarator) is "list_splat_pattern" or "dictionary_splat_pattern"))
            {
                positional = false;
                continue;
            }
            bool defaulted = kind is "default_parameter" or "typed_default_parameter";
            int declaration = defaulted ? Field(node, "name") : kind == "typed_parameter" ? Children(node).FirstOrDefault(-1) : node;
            if (Kind(declaration) != "identifier" || parameters.Count == 16) return null;
            parameters.Add(new(declaration, Text(declaration), positional, Keyword: true, defaulted));
        }
        return [.. parameters];
    }

    private static Dictionary<int, int>? BindOperands(PythonArguments args, ArgumentSlot[] signature, int offset)
    {
        if (args.OpaqueKeywords || !args.FixedPositionalCount || args.PositionalCount - offset > signature.Count(slot => slot.Positional) ||
            args.KeywordNames.Any(name => !signature.Any(slot => slot.Keyword && slot.Name == name))) return null;
        Dictionary<int, int> result = [];
        int position = offset;
        foreach (var slot in signature)
        {
            if (slot.Positional && position < args.PositionalCount && args.HasKeyword(slot.Name) && slot.Keyword) return null;
            int operand = slot.Positional ? args.Operand(position++, slot.Keyword ? slot.Name : null) : args.Keyword(slot.Name);
            if (operand >= 0) result[slot.Declaration] = operand;
            else if (!slot.Defaulted || args.HasKeyword(slot.Name)) return null;
        }
        return result;
    }

    private int[] ReturnExpressions(int function)
    {
        int body = Field(function, "body");
        if (!Valid(body) || generatorFunctions?.Contains(function) == true) return [];
        List<int> values = [];
        int budget = 32;
        return Collect(body, 4).Valid ? [.. values] : [];

        (bool Valid, bool FallsThrough) Collect(int block, int depth)
        {
            if (depth == 0 || block < 0) return (false, false);
            foreach (int statement in Children(block))
            {
                if (--budget < 0) return (false, false);
                switch (Kind(statement))
                {
                    case "return_statement":
                        if (values.Count == 8) return (false, false);
                        if (Children(statement).FirstOrDefault(-1) is >= 0 and var returned) values.Add(returned);
                        return (true, false);
                    case "raise_statement":
                        return (true, false);
                    case "if_statement":
                        bool fallsThrough = !HasElse(statement);
                        foreach (int arm in IfBlocks(statement))
                        {
                            var branch = Collect(arm, depth - 1);
                            if (!branch.Valid) return (false, false);
                            fallsThrough |= branch.FallsThrough;
                        }
                        if (!fallsThrough) return (true, false);
                        break;
                    case "expression_statement" when Children(statement).ToArray() is [var expression] &&
                        (Kind(expression) == "string" && String(expression) != null || Kind(expression) == "assignment" &&
                         Kind(Field(expression, "left")) == "identifier" && Field(expression, "right") >= 0):
                        break;
                    default:
                        return (false, false);
                }
            }
            return (true, true);
        }
    }

    private void LinkForwardedInputs(Dictionary<Callable, List<IncomingCall>> incoming,
        Dictionary<(PythonDocument Document, int Site), ReturnedValue> returns)
    {
        if (forwardedSinks.Count == 0 || linkedPaths == null) return;
        var emitted = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var target in forwardedSinks)
        {
            int budget = FlowBudget;
            foreach (var origin in Origins(this, target.Operand, target.FollowComposition, depth: 8)
                .Where(origin => origin.Calls.Length != 0 && target.Relation.Sources.Contains(origin.Source.Capability)).Take(MaximumPathCount))
            {
                var sink = target.Evidence;
                var key = new StringBuilder().Append(origin.Source.Id).Append('\0').Append(sink.Id).Append('\0')
                    .AppendJoin(',', target.Relation.Cwes);
                foreach (var site in origin.Calls)
                    key.Append('\0').Append(site.Path).Append('\0').Append(site.Start.ByteOffset.ToString(CultureInfo.InvariantCulture));
                string id = EvidenceId.Hash("path-", key.ToString());
                var protection = target.Protection;
                bool replaces = emitted.TryGetValue(id, out int index);
                if (replaces && (protection != null || linkedPaths[index].State != "protected")) continue;
                PathStep[] chain = [new("source", origin.Source.Location, origin.Source.Id), .. origin.Steps];
                if (protection != null) chain = [.. chain, protection];
                DirectPath path = new(id, origin.Source.Id, sink.Id, sink.Capability, target.Relation.Cwes, protection == null ? "propagated" : "protected",
                    [.. chain, new("sink", sink.Location, sink.Id)], null, new("mehscan Python bound call flow 1", origin.Steps.Length),
                    protection == null ? null : [protection.EvidenceId!]);
                if (replaces) linkedPaths[index] = path;
                else
                {
                    emitted.Add(id, linkedPaths.Count);
                    linkedPaths.Add(path);
                }
            }

            IEnumerable<FlowOrigin> Origins(PythonDocument document, int node, bool compose, int depth, ReturnFrame? frame = null)
            {
                if (depth == 0 || --budget < 0) yield break;
                node = document.UnwrapSql(node);
                if (document.requestInputs?.GetValueOrDefault(node) is {} source)
                {
                    yield return new(source, [], []);
                    yield break;
                }
                if (document.RouteParameterSource(node) is >= 0 and var declaration &&
                    document.requestInputs?.GetValueOrDefault(declaration) is {} declared)
                {
                    yield return new(declared, [new("alias", document.Locate(node), null, document.Text(node))], []);
                    yield break;
                }
                if (document.Kind(node) == "identifier")
                {
                    int scope = document.scopes[node];
                    string name = document.Text(node);
                    if (frame != null && document.flowParameters.TryGetValue((scope, name), out int returnedParameter))
                    {
                        if (frame.Value.Target == new Callable(document, scope) && frame.Value.Operands.TryGetValue(returnedParameter, out int argument))
                            foreach (var origin in Origins(frame.Caller, argument, compose, depth - 1, frame.Parent))
                                yield return origin with { Steps = [.. origin.Steps, new("alias", document.Locate(returnedParameter), null, name)] };
                        yield break;
                    }
                    if (document.flowParameters.TryGetValue((scope, name), out int parameter) &&
                        incoming.TryGetValue(new(document, scope), out var callers) && callers.Count <= 24)
                    {
                        foreach (var caller in callers)
                        {
                            if (!caller.Operands.TryGetValue(parameter, out int argument)) continue;
                            var site = caller.Caller.Locate(caller.Site);
                            string label = caller.Thread ? "asyncio.to_thread argument " + name : "call argument " + name;
                            foreach (var origin in Origins(caller.Caller, argument, compose, depth - 1))
                                yield return origin with
                                {
                                    Steps = [.. origin.Steps, new("alias", site, null, label), new("alias", document.Locate(parameter), null, name)],
                                    Calls = [.. origin.Calls, site]
                                };
                        }
                        yield break;
                    }
                }
                if (document.Kind(node) == "call" && returns.TryGetValue((document, node), out var returned))
                {
                    var site = document.Locate(node);
                    var caller = new ReturnFrame(document, returned, frame);
                    string label = returned.Thread ? "asyncio.to_thread return value" : "call return value";
                    foreach (int expression in returned.Expressions)
                    foreach (var origin in Origins(returned.Target.Document, expression, compose, depth - 1, caller))
                        yield return origin with
                        {
                            Steps = [.. origin.Steps, new("alias", returned.Target.Document.Locate(expression), null, "returned expression"), new("alias", site, null, label)],
                            Calls = [.. origin.Calls, site]
                        };
                    yield break;
                }
                foreach (int part in document.ValueInputs(node, compose, target.Evidence.Capability == "resource_access"))
                foreach (var origin in Origins(document, part, compose, depth - 1, frame))
                    yield return origin with
                    {
                        Steps = [.. origin.Steps, new(document.Kind(node) == "identifier" ? "assignment" : "alias",
                            document.Locate(node), null, document.Kind(node) == "identifier" ? document.Text(node) : "value composition")]
                    };
            }
        }
    }
}
