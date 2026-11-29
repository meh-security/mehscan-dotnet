namespace Mehscan;

internal sealed partial class GoDocument
{
    private const int FieldTraceDepth = 16;
    private readonly record struct FieldValue(GoDocument Document, int Node, FieldFrame? Frame = null);
    private sealed record FieldFrame(int Function, FieldValue Invocation);
    private List<int>? fieldConsumers;
    internal bool HasFieldConsumers => fieldConsumers != null;

    private void DeferFieldConsumer(Call call, int origin)
    {
        if (Kind(origin) != "selector_expression") return;
        bool decode = call.Method == "Decode";
        if (decode ? projectContext?.UsesGob != true : projectContext?.UsesExec != true) return;
        string expected = decode ? "encoding/gob.Decoder" : "os/exec.Cmd";
        string? receiver = Type(call.Receiver);
        if (receiver == null || receiver == expected) (fieldConsumers ??= []).Add(call.Node);
    }

    internal IEnumerable<(string? Owner, string Member)> FieldWrites()
    {
        if (fieldWrites == null) yield break;
        foreach (int node in fieldWrites)
        {
            int operand = Field(node, "operand");
            string member = Name(node, "field");
            string? owner = Type(operand);
            yield return (owner, member);
            if (owner == "os/exec.Cmd" && member is "" or "Path" or "Args")
            {
                int command = OriginValue(operand);
                if (Kind(command) == "selector_expression")
                    yield return (Type(Field(command, "operand")), Name(command, "field"));
            }
        }
    }

    private GoProject.Function? InvocationTarget(GoProject project, Call call)
    {
        if (call.Method.Length == 0) return null;
        if (call.Receiver < 0 && Lookup(call.Function) != null) return null;
        var declaration = this;
        string? module = call.Module, receiver = null;
        if (call.Receiver >= 0 && module == null)
        {
            receiver = Type(call.Receiver);
            if (receiver == null)
            {
                var factory = Site(OriginValue(call.Receiver));
                if (factory.Method.Length == 0 || factory.Receiver >= 0 && factory.Module == null ||
                    factory.Receiver < 0 && Lookup(factory.Function) != null ||
                    project.Resolve(this, factory.Module, null, factory.Method) is not {} target) return null;
                declaration = target.Document;
                receiver = declaration.DeclaredType(declaration.Field(target.Node, "result"));
                if (receiver == null) return null;
            }
            if (declaration.localTypes.ContainsKey(receiver)) return null;
            int separator = receiver.LastIndexOf('.');
            if (separator >= 0)
            {
                module = receiver[..separator];
                receiver = receiver[(separator + 1)..];
            }
        }
        return project.Resolve(declaration, module, receiver, call.Method);
    }

    internal bool Imports(string name) => imports.ContainsValue(name);

    internal string FunctionName(int node) => Name(node, "name");

    internal GoProject.Function? InvocationTarget(GoProject project, int node) => InvocationTarget(project, Site(node));

    internal IEnumerable<(string Name, GoDocument Document, int Call)> NamedCalls()
    {
        foreach (int node in calls) yield return (Site(node).Method, this, node);
    }

    internal void LinkFieldConsumers(GoProject project, GoDocument[] documents, Func<Location, bool> isReported)
    {
        if (fieldConsumers == null) return;
        foreach (int node in fieldConsumers)
        {
            var call = Site(node);
            if (TraceFieldValue(project, documents, new(this, call.Receiver), FieldTraceDepth) is not {} origin) continue;
            var constructor = origin.Document.Site(origin.Node);
            if (call.Method == "Decode" && constructor.Canonical == "encoding/gob.NewDecoder" && constructor.Arg(0) >= 0)
                CollectFieldOperation(project, call, origin, "go-gob-deserialization",
                    Operands(("payload", constructor.Arg(0))), Operands(("type", call.Arg(0))), GobTags, isReported);
            else if (call.Method != "Decode" && ProcessConstructor(constructor))
                CollectFieldProcess(project, call, origin, constructor, isReported);
        }
    }

    private static FieldValue? TraceFieldValue(GoProject project, GoDocument[] documents, FieldValue value, int remaining)
    {
        var doc = value.Document;
        int node = doc.Unwrap(value.Node);
        if (remaining == 0 || !doc.Valid(node)) return null;
        value = value with { Node = node };
        FieldValue? next = doc.Kind(node) switch
        {
            "identifier" => doc.FieldInput(project, documents, value),
            "unary_expression" when doc.Name(node, "operator") == "&" => value with { Node = doc.Field(node, "operand") },
            "selector_expression" => SelectField(project, documents, value, remaining - 1),
            "call_expression" => FactoryReturn(project, value),
            _ => null
        };
        if (next is {} input) return TraceFieldValue(project, documents, input, remaining - 1);
        return doc.Kind(node) is "composite_literal" or "call_expression" ? value : null;
    }

    private FieldValue? FieldInput(GoProject project, GoDocument[]? documents, FieldValue value)
    {
        int node = value.Node;
        if (Lookup(node) is not { Scope: > 0, Slot: 0 } binding || !Stable(binding, node, future: true) || addresses.Contains(Text(node))) return null;
        if (documents != null && EscapedBefore(binding, node)) return null;
        if (binding.Value >= 0 && !Contains(binding.Value, node)) return value with { Node = binding.Value };
        if (Kind(binding.Declaration) != "parameter_declaration") return null;
        int function = Function(binding.Name);
        if (Kind(function) is not ("function_declaration" or "method_declaration")) return null;
        var frame = value.Frame;
        if (frame == null && documents != null && project.UniqueFieldCaller(documents, new(this, function)) is {} caller)
            frame = new(function, new(caller.Document, caller.Call));
        if (frame == null || frame.Function != function) return null;
        var invocation = frame.Invocation;
        var call = invocation.Document.Site(invocation.Node);
        if (Contains(Field(function, "receiver"), binding.Name)) return invocation with { Node = call.Receiver };
        int position = 0, slot = -1;
        foreach (int declaration in Children(Field(function, "parameters")))
        {
            if (Kind(declaration) == "variadic_parameter_declaration") return null;
            foreach (int name in Children(declaration).Where(n => tree.FieldName(n) == "name"))
            {
                if (name == binding.Name) slot = position;
                position++;
            }
        }
        return slot >= 0 && position == call.Args.Length ? invocation with { Node = call.Arg(slot) } : null;
    }

    private bool EscapedBefore(Binding binding, int use)
    {
        // This trace does not model mutations from earlier calls using the object or an alias.
        foreach (int node in calls)
        {
            if (node >= use) break;
            if (node <= binding.Declaration || !Contains(binding.Scope, node) || Contains(node, use)) continue;
            var call = Site(node);
            if (Aliases(call.Receiver) || call.Args.Any(Aliases)) return true;
        }
        return false;

        bool Aliases(int expression)
        {
            for (int depth = 0; depth < FlowDepth && expression >= 0; depth++)
            {
                int identifier = Unwrap(expression);
                if (Lookup(identifier) == binding) return true;
                expression = Initializer(identifier);
            }
            return false;
        }
    }

    private static FieldValue? FactoryReturn(GoProject project, FieldValue value)
    {
        var doc = value.Document;
        var call = doc.Site(value.Node);
        if (ProcessConstructor(call) || call.Canonical == "encoding/gob.NewDecoder" ||
            doc.InvocationTarget(project, call) is not {} target) return null;
        var factory = target.Document;
        int body = factory.Field(target.Node, "body");
        if (!factory.Valid(body)) return null;
        int list = factory.Children(body).FirstOrDefault(-1);
        var statements = factory.Kind(list) == "statement_list" ? factory.Children(list) : factory.Children(body);
        int result = -1;
        foreach (int statement in statements)
        {
            if (result >= 0) return null;
            if (factory.Kind(statement) == "return_statement") result = statement;
            else if (factory.Kind(statement) is not ("short_var_declaration" or "const_declaration" or "var_declaration")) return null;
        }
        int expressions = factory.Children(result).FirstOrDefault(-1);
        if (factory.Children(expressions).ToArray() is not [var returned]) return null;
        return new(factory, returned, new(target.Node, value));
    }

    private static FieldValue? SelectField(GoProject project, GoDocument[] documents, FieldValue value, int remaining)
    {
        var doc = value.Document;
        string field = doc.Name(value.Node, "field");
        if (TraceFieldValue(project, documents, value with { Node = doc.Field(value.Node, "operand") }, remaining) is not {} container ||
            container.Document.Kind(container.Node) != "composite_literal") return null;
        var owner = container.Document;
        if (owner.DeclaredType(owner.Field(container.Node, "type")) is not {} type || owner.localTypes.ContainsKey(type) ||
            !project.StableField(doc, owner, type, field)) return null;
        int initializer = -1;
        foreach (var entry in owner.Elements(container.Node))
        {
            if (entry.Name != field) continue;
            if (initializer >= 0) return null;
            initializer = entry.Value;
        }
        return initializer >= 0 ? container with { Node = initializer } : null;
    }

    private static FieldValue ConstructorArgument(GoProject project, FieldValue value)
    {
        for (int remaining = FieldTraceDepth; remaining > 0; remaining--)
        {
            if (value.Document.FieldInput(project, null, value with { Node = value.Document.Unwrap(value.Node) }) is not {} input) break;
            value = input;
        }
        return value;
    }

    private void CollectFieldProcess(GoProject project, Call call, FieldValue origin, Call constructor, Func<Location, bool> isReported)
    {
        int command = constructor.Method == "CommandContext" ? 1 : 0;
        if (constructor.Arg(command) < 0) return;
        var operands = ProcessOperands(constructor, command);
        for (int i = command + 1; i < constructor.Args.Length; i++) operands.Add("process_argument_" + (i - command - 1), constructor.Args[i]);
        var executable = ConstructorArgument(project, origin with { Node = constructor.Arg(command) });
        string? name = executable.Document.String(executable.Document.Unwrap(executable.Node));
        const string rule = "go-process-execution";
        bool shell = Shell(name);
        GoEvidence? control = null;
        if (!shell && name != null && constructor.Arg(command + 1) >= 0)
        {
            const string separation = "go-process-argument-separation";
            Catalog(call.Node, separation, []);
            if (observations.TryGetValue((separation, call.Node), out var evidence))
            {
                var argument = ConstructorArgument(project, origin with { Node = constructor.Arg(command + 1) });
                control = evidence.Item with { Captures = new() { ["command"] = executable.Document.Capture(executable.Node),
                    ["argument"] = argument.Document.Capture(argument.Node) } };
                observations[(separation, call.Node)] = evidence with { Item = control };
            }
        }
        CollectFieldOperation(project, call, origin, rule, operands, [], ProcessTags(rule, shell, name != null),
            isReported, origin.Document.Symbol(constructor, rule), control, !shell && name != null);
    }

    private void CollectFieldOperation(GoProject project, Call call, FieldValue origin, string rule, Dictionary<string, int> operands,
        Dictionary<string, int> local, string[] tags, Func<Location, bool> isReported, ResolvedSymbol? symbol = null,
        GoEvidence? argumentProtection = null, bool separated = false)
    {
        Catalog(call.Node, rule, local, symbol, tags: [.. tags, "bounded-field-constructor"]);
        if (!observations.TryGetValue((rule, call.Node), out var sink)) return;
        var captures = sink.Item.Captures ?? new(StringComparer.Ordinal);
        var literals = sink.Item.Context.Literals ?? new(StringComparer.Ordinal);
        captures.Add("constructor", origin.Document.Capture(origin.Node));
        foreach (var (role, node) in operands)
        {
            var input = ConstructorArgument(project, origin with { Node = node });
            captures.Add(role, input.Document.Capture(input.Node));
            literals.Add(role, input.Document.Literal(input.Node));
            bool argument = role.StartsWith("process_argument_", StringComparison.Ordinal);
            if (role != "arguments" && (!argument || !separated || argumentProtection != null))
                LinkFieldPaths(sink.Item, input, origin, argument ? "argument" : role, isReported, argument ? argumentProtection : null);
        }
        observations[(rule, call.Node)] = sink with { Item = sink.Item with { Captures = captures, Context = sink.Item.Context with { Literals = literals } } };
    }

    private void LinkFieldPaths(GoEvidence sink, FieldValue input, FieldValue constructor, string role, Func<Location, bool> isReported, GoEvidence? protection)
    {
        var doc = input.Document;
        foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
        {
            if (!relation.Inputs.Contains(role == "argument" ? "arguments" : role)) continue;
            doc.IndexPathOrigins();
            foreach (var origin in doc.Origins(input.Node, role, 0))
            {
                if (!relation.Sources.Contains(origin.Source.Capability) || origin.Source.Location.Path != Path && !isReported(origin.Source.Location)) continue;
                var step = new PathStep("assignment", constructor.Document.Location(constructor.Node), null, "field constructor");
                var path = Link(origin with { Steps = [.. origin.Steps, step] }, sink, relation.Cwes, protection, fieldConstructor: true);
                if (!Paths.Any(p => p.Id == path.Id)) Paths.Add(path);
            }
        }
    }
}
