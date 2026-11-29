namespace Mehscan;

internal sealed partial class NativeDocument
{
    private void CollectCppFileStreams()
    {
        if (!HasText("fstream"u8)) return;
        foreach (int declaration in Within(0, "declaration"))
        {
            int type = Field(declaration, "type");
            if (Kind(type) is not ("qualified_identifier" or "type_identifier") ||
                Kind(type) == "qualified_identifier" && tree.Text(type).IndexOf("fstream"u8) < 0 ||
                Names.StandardFileStream(type) is not {} stream || !WellFormed(type)) continue;

            foreach (int declarator in Children(declaration))
            {
                if (tree.FieldName(declarator) != "declarator" || !WellFormed(declarator) ||
                    !StreamArguments(declarator, out int path, out int mode) || mode < 0 && MovesFileStream(path)) continue;
                ObserveCppFileStream(declarator, type, stream, path, mode);
            }
        }
    }

    private bool StreamArguments(int declarator, out int path, out int mode)
    {
        path = mode = -1;
        if (Kind(Field(declarator, "declarator")) != "identifier") return false;
        int args = Field(declarator, "value");
        bool ambiguous = Kind(declarator) == "function_declarator";
        if (ambiguous)
        {
            args = Field(declarator, "parameters");
            if (args < 0 || tree[args].End != tree[declarator].End) return false;
        }
        else if (Kind(args) is not ("argument_list" or "initializer_list")) return false;

        foreach (int item in Children(args))
        {
            if (mode >= 0) return false;
            int operand = ambiguous ? Names.ParenthesizedValueParameter(item) : item;
            if (operand < 0) return false;
            if (path < 0) path = operand;
            else mode = operand;
        }
        return path >= 0;
    }

    private bool MovesFileStream(int operand)
    {
        operand = Unwrap(operand);
        if (Kind(operand) == "call_expression")
        {
            int callee = Field(operand, "function");
            string name = Text(callee);
            const string suffix = "::move";
            if (!name.EndsWith(suffix, StringComparison.Ordinal) ||
                !Names.StandardQualifiedName(callee, name[..^suffix.Length], "move")) return false;
            operand = Unwrap(SingleOperand(Field(operand, "arguments")));
        }
        if (Kind(operand) is not ("identifier" or "type_identifier")) return false;
        int binding = Names.BindingDeclaration(operand, Text(operand));
        int declaration = Kind(binding) is "init_declarator" or "function_declarator" ? Parent(binding) : binding;
        return Names.StandardFileStream(Field(declaration, "type")) != null;
    }

    private bool CollectCppStreamOpen(Call call)
    {
        if (call.Args.Length is < 1 or > 2 || !Member(call, out int receiver, out string name) || name != "open" ||
            CppStreamBinding(receiver) is not (>= 0 and var binding) || !WellFormed(binding) || !Covers(binding, call.Node) ||
            Names.StandardFileStream(CppStreamType(binding)) is not {} stream || Names.Macro(name, call.Callee)) return false;
        ObserveCppFileStream(call.Node, call.Callee, stream, call.Arg(0), call.Arg(1), receiver);
        return true;
    }

    private int CppStreamBinding(int receiver) => Kind(receiver) == "identifier" ? Names.StreamBindingDeclaration(receiver, Text(receiver)) : -1;

    private int CppStreamType(int binding) => Field(Kind(binding) is "init_declarator" or "function_declarator" ? Parent(binding) : binding, "type");

    private void ObserveCppFileStream(int site, int callee, string stream, int path, int mode, int receiver = -1)
    {
        bool? write = stream == "ofstream" ? true : mode < 0 ? stream == "fstream" : StreamWriteMode(mode);
        string label = write switch { true => "write", false => "read", null => "unresolved" };
        string rule = write == true ? "cpp-filesystem-write" : "cpp-filesystem-read";
        string capability = write == true ? "filesystem_write" : "filesystem_read";
        var captures = new Dictionary<string, SourceMatch>(2, StringComparer.Ordinal) { ["path"] = Match(path) };
        var facts = new Dictionary<string, LiteralFact>(2, StringComparer.Ordinal) { ["path"] = Literals.Evaluate(path) };
        if (mode >= 0)
        {
            captures.Add("mode", Match(mode));
            facts.Add("mode", Literals.Evaluate(mode));
        }
        if (receiver >= 0) captures.Add("stream", Match(receiver));

        var modeFact = new OperandFact("filesystem_mode", "local_operand_origin", Locate(site),
            mode < 0 ? "default:" + label : label + ":" + captures["mode"].Text,
            write == null ? ["effective_mode_and_successful_open"] : []);
        string[] tags = ["filesystem", "path", "sdk-owned-open", "filesystem-mode:" + label];
        if (recovered) tags = [.. tags, "parse-recovery:locally-complete"];
        var item = Make(site, rule, "sink", capability, TraversalCwe, tags, "mehscan filesystem-api-modes 1",
            captures, facts, version: 3, callee: callee, canonical: receiver < 0 ? "std::" + stream : "std::" + stream + "::open");
        Record(item with { OperandFacts = [modeFact] });
    }

    private bool? StreamWriteMode(int operand, int depth = 0)
    {
        if (depth >= 8) return null;
        operand = Unwrap(operand);
        if (Is(Field(operand, "operator"), "|"u8))
        {
            bool? left = StreamWriteMode(Field(operand, "left"), depth + 1);
            bool? right = StreamWriteMode(Field(operand, "right"), depth + 1);
            return left.HasValue && right.HasValue ? left.Value || right.Value : null;
        }

        if (Kind(operand) != "qualified_identifier") return null;
        string text = string.Concat(Text(operand).Where(c => !char.IsWhiteSpace(c)));
        int split = text.LastIndexOf("::", StringComparison.Ordinal);
        if (split < 0) return null;
        string term = text[(split + 2)..];
        string owner = text[..split];
        int separator = owner.LastIndexOf("::", StringComparison.Ordinal);
        if (separator < 0 || owner[(separator + 2)..] is not ("ios" or "ios_base") || Names.Macro(term, operand) ||
            !Names.StandardQualifiedName(operand, owner[..separator], owner[(separator + 2)..])) return null;
        return term switch
        {
            "out" or "app" or "trunc" => true,
            "in" or "binary" or "ate" or "noreplace" => false,
            _ => null
        };
    }
}
