using System.Text;

namespace Mehscan;

internal sealed partial class GoProject
{
    private readonly Dictionary<Function, (GoDocument Document, int Call)[]> directCallers = [];

    internal IEnumerable<(GoDocument Document, int Call)> PrivateCallers(GoDocument[] documents, Function target)
    {
        if (!directCallers.TryGetValue(target, out var callers))
        {
            string name = target.Document.FunctionName(target.Node);
            var package = Package(target.Document);
            bool method = target.Document.IsMethod(target.Node);
            callers = [];
            if (name.Length > 0 && !Rune.IsUpper(Rune.GetRuneAt(name, 0)) && documents.Where(d => Package(d) == package)
                .All(d => d.UsesDirectCalls(name, method)))
            {
                var resolved = Callers(documents, target).ToArray();
                if (resolved.Length > 0)
                {
                    // Require a bound caller first. Other same-package calls to the private method name
                    // can constrain the argument proof even when their receiver type is unresolved.
                    callers = method ? [.. resolved, .. callsByName![name].Where(c => Package(c.Document) == package &&
                        c.Document.IsUnresolvedMethodCall(this, c.Call))] : resolved;
                }
            }
            directCallers.Add(target, callers);
        }
        return callers;
    }
}

internal sealed partial class GoDocument
{
    private List<int>? xormInterfaceCalls;

    private bool IsXormInterface(string? owner, string method) => owner != null && !localTypes.ContainsKey(owner) &&
        projectContext?.HasInterfaceMethod(this, owner, method) == true;

    private void CollectXormInterface(Call call, string? owner)
    {
        if (projectContext?.UsesXorm == true && XormQuery("xorm.io/xorm.Session", call.Method) && IsXormInterface(owner, call.Method))
            (xormInterfaceCalls ??= []).Add(call.Node);
    }

    internal void LinkXormReceivers(GoProject project, GoDocument[] documents)
    {
        if (xormInterfaceCalls == null) return;
        foreach (int node in xormInterfaceCalls)
        {
            var call = Site(node);
            int budget = 48;
            if (ResolveXormReceiver(project, documents, call.Receiver, call.Method, 0, ref budget) is {} owner)
            {
                CollectXorm(call, owner);
                var key = ("go-xorm-query", node);
                if (observations.TryGetValue(key, out var observation))
                    observations[key] = observation with { Item = observation.Item with { Tags = [.. observation.Item.Tags, "xorm-interface-receiver"] } };
            }
        }
    }

    // An interface call is modeled only when every scanned direct caller supplies a compatible SDK receiver.
    private string? ResolveXormReceiver(GoProject project, GoDocument[] documents, int value, string method, int depth, ref int budget)
    {
        if (--budget < 0 || depth >= 7 || !Valid(value)) return null;
        const string engine = "xorm.io/xorm.Engine", session = "xorm.io/xorm.Session";
        string? type = Type(value);
        if (type is engine or session) return XormQuery(type, method) ? type : null;
        if (type != null && !localTypes.ContainsKey(type) && project.HasEmbeddedMethods(this, type))
        {
            string? promoted = project.PromotedMethod(this, type, method);
            if (promoted is engine or session && XormQuery(promoted, method)) return promoted;
        }

        int identifier = Unwrap(value);
        if (!IsXormInterface(type, method) || Lookup(identifier) is not { Slot: 0, Scope: > 0 } binding ||
            Kind(binding.Type) == "pointer_type" || !Stable(binding, identifier, future: true) || addresses.Contains(Text(identifier))) return null;
        int initializer = Initializer(identifier, future: true);
        if (initializer >= 0) return ResolveXormReceiver(project, documents, initializer, method, depth + 1, ref budget);
        if (Kind(binding.Declaration) != "parameter_declaration") return null;

        int function = Function(binding.Name);
        if (Kind(function) is not ("function_declaration" or "method_declaration")) return null;
        var (slot, arity) = ParameterSlot(function, binding.Name);
        if (slot < 0) return null;
        string? result = null;
        foreach (var (caller, node) in project.PrivateCallers(documents, new(this, function)))
        {
            var call = caller.Site(node);
            if (call.Args.Length != arity || caller.ResolveXormReceiver(project, documents, call.Arg(slot), method, depth + 1, ref budget) is not {} owner)
                return null;
            if (result == null || owner == engine) result = owner;
        }
        return result;
    }

    internal bool IsMethod(int node) => Kind(node) == "method_declaration";

    internal bool IsUnresolvedMethodCall(GoProject project, int node)
    {
        var call = Site(node);
        return call.Receiver >= 0 && call.Module == null && InvocationTarget(project, call) == null;
    }

    internal bool UsesDirectCalls(string name, bool method)
    {
        if (source.Bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(name)) < 0) return true;
        string kind = method ? "selector_expression" : "identifier";
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != kind || (method ? Name(n, "field") : Text(n)) != name) continue;
            int parent = tree[n].Parent;
            if (!method && (Lookup(n) != null || Field(parent, "name") == n)) continue;
            if (Kind(parent) != "call_expression" || Field(parent, "function") != n) return false;
        }
        return true;
    }

    private (int Slot, int Arity) ParameterSlot(int function, int parameter)
    {
        int position = 0, slot = -1;
        foreach (int declaration in Children(Field(function, "parameters")))
        {
            if (Kind(declaration) == "variadic_parameter_declaration") return (-1, 0);
            foreach (int name in Children(declaration).Where(n => tree.FieldName(n) == "name"))
            {
                if (name == parameter) slot = position;
                position++;
            }
        }
        return (slot, position);
    }
}
