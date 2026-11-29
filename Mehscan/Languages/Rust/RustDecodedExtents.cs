namespace Mehscan;

internal sealed partial class RustDocument
{
    private void CollectDecoderBackReference(Call copy, int function)
    {
        if (copy.Method is "extend_from_within" or "extend_from_within_overlapping" && copy.Arguments.Length > 0)
        {
            bool vector = Vector(Type(copy.Receiver));
            int start = ValueOrigin(copy.Arg(0));
            if (vector && Kind(start) == "range_expression") start = Children(start).FirstOrDefault(-1);
            var offset = Site(ValueOrigin(start));
            var position = Site(ValueOrigin(offset.Receiver));
            if (offset.Method != "saturating_sub" || offset.Arguments.Length != 1 ||
                position.Method != (vector ? "len" : "pos") || position.Arguments.Length != 0 ||
                !SameValue(position.Receiver, copy.Receiver) || !vector && !MutableParameter(copy.Receiver)) return;
            int distance = offset.Arg(0);
            if (DistanceGuard(function, offset.Node, distance, position) >= 0) return;
            if (DistanceDecoder(distance, function, raw: false) is {} decoded)
                BackReference(copy, function, distance, offset.Node, position.Node, decoded.Parameter, decoded.Definition);
            return;
        }

        if (copy.Arguments.Length != 3 || !MutableReference(copy.Arg(0))) return;
        int cursor = copy.Arg(0);
        var startPointer = Site(ValueOrigin(copy.Arg(1)));
        if (startPointer.Method != "sub" || !SameBinding(startPointer.Receiver, cursor)) return;
        var clamp = Site(ValueOrigin(startPointer.Arg(0)));
        int bound = ValueOrigin(clamp.Arg(0));
        if (clamp.Method != "min" || Kind(bound) != "binary_expression" || Named(bound, "operator") != "+") return;
        var prefix = Site(ValueOrigin(Field(bound, "left")));
        var dictionary = Site(ValueOrigin(Field(bound, "right")));
        var basePointer = Site(ValueOrigin(prefix.Arg(0)));
        if (prefix.Method != "offset_from" || !SameBinding(prefix.Receiver, cursor) || dictionary.Method != "len" ||
            basePointer.Method is not ("as_mut_ptr" or "base_mut_ptr") || DistanceGuard(function, clamp.Node, clamp.Receiver, Site(bound)) >= 0 ||
            !CopiesIntoCursor(copy)) return;
        if (DistanceDecoder(clamp.Receiver, function, raw: true) is {} source)
            BackReference(copy, function, clamp.Receiver, clamp.Node, prefix.Node, source.Parameter, source.Definition);
    }

    private bool MutableParameter(int expression)
    {
        int n = ValueOrigin(expression);
        return Kind(n) == "identifier" && Lookup(n, Text(n)) is {} binding &&
            Kind(binding.Site) == "parameter" && MutableType(binding.Type);
    }

    private int DistanceGuard(int function, int before, int distance, Call prefix)
    {
        int statement = Ancestor(before, "let_declaration");
        if (statement < 0) return -1;
        int previous = Children(Scope(statement)).Where(n => n < statement).LastOrDefault(-1);
        int branch = UnwrapStatement(previous);
        if (Kind(branch) != "if_expression" || Function(branch) != function ||
            !IsEarlyExit(UnwrapStatement(Children(Field(branch, "consequence")).FirstOrDefault(-1)))) return -1;
        int condition = Field(branch, "condition");
        if (Kind(condition) != "binary_expression" || Named(condition, "operator") is not (">" or ">=") ||
            !SameValue(Field(condition, "left"), distance)) return -1;
        var limit = Site(ValueOrigin(Field(condition, "right")));
        return limit.Node == prefix.Node || limit.Method == prefix.Method && limit.Method.Length > 0 &&
            SameValue(limit.Receiver, prefix.Receiver) ? condition : -1;
    }

    private (int Parameter, RustSite? Definition)? DistanceDecoder(int distance, int function, bool raw)
    {
        int origin = ValueOrigin(distance);
        if (!raw && Kind(origin) == "index_expression")
        {
            int inputParameter = ParameterOrigin(origin, function, 0, allowCallDependencies: true);
            return ByteSlice(Field(Field(inputParameter, "type"), "type")) ? (inputParameter, null) : null;
        }
        var decoder = Site(origin);
        int input = decoder.Arg(0);
        if (raw)
        {
            var acquisition = Site(ValueOrigin(input));
            if (!MutableReference(input) || acquisition.Method != "as_ptr" || acquisition.Arguments.Length != 0) return null;
            input = acquisition.Receiver;
        }
        int parameter = ParameterOrigin(input, function, 0, allowCallDependencies: true);
        if (!ByteSlice(Field(Field(parameter, "type"), "type"))) return null;
        if (!raw && CallPath(decoder) is "u16::from_le_bytes" or "u16::from_be_bytes" or "u32::from_le_bytes" or "u32::from_be_bytes")
            return (parameter, null);
        if (CallDefinition(decoder) is not {} definition || !definition.Document.DecodesDistance(definition.Node, raw)) return null;
        return (parameter, definition);
    }

    private bool DecodesDistance(int function, bool raw)
    {
        int parameter = Children(Field(function, "parameters")).FirstOrDefault(-1);
        int type = Field(Field(parameter, "type"), "type");
        var tail = Site(UnwrapStatement(Children(Field(function, "body")).LastOrDefault(-1)));
        if (CallPath(tail) == "Ok") tail = Site(Unwrap(tail.Arg(0)));
        string path = CallPath(tail);
        if (!raw)
            return ByteSlice(type) && path is "u16::from_le_bytes" or "u16::from_be_bytes" &&
                ParameterOrigin(tail.Arg(0), function, 0, allowCallDependencies: true) == parameter;
        if (Kind(type) != "pointer_type" || DeclaredType(type) != "u8" ||
            path is not ("u16::from_le" or "u16::from_be")) return false;
        return CallsIn(function).Any(call => call.Node < tail.Node && CopyOperation(CallPath(call)) &&
            DereferencedParameter(call.Arg(0), function, parameter) && SameBinding(call.Arg(1), tail.Arg(0)) && Integer(call.Arg(2)) == 2);
    }

    private bool DereferencedParameter(int argument, int function, int parameter)
    {
        int n = Unwrap(argument);
        return Kind(n) == "unary_expression" && tree.Text(n).StartsWith("*"u8) &&
            ParameterOrigin(Children(n).FirstOrDefault(-1), function, 0) == parameter;
    }

    private bool CopiesIntoCursor(Call copy)
    {
        if (CallDefinition(copy) is not {} definition) return false;
        var doc = definition.Document;
        var parameters = doc.Children(doc.Field(definition.Node, "parameters")).Take(4).ToArray();
        if (parameters is not [var destination, var source, var count]) return false;
        return doc.CallsIn(definition.Node).Any(c => CopyOperation(doc.CallPath(c)) &&
            doc.ParameterOrigin(c.Arg(0), definition.Node, 0) == source && doc.DereferencedParameter(c.Arg(1), definition.Node, destination) &&
            doc.ParameterOrigin(c.Arg(2), definition.Node, 0) == count);
    }

    private void BackReference(Call copy, int function, int distance, int adjustment, int prefix, int parameter, RustSite? decoder)
    {
        var operands = Operands(("copy_effect", copy.Node), ("initialized_prefix", prefix), ("distance", distance),
            ("history_adjustment", adjustment), ("input_parameter", parameter), ("definition", function));
        AddEvidence(copy.Node, "rust-decoder-back-reference-review", "sensitive_operation", RawMemory, operands,
            ["CWE-125", "CWE-119"], ["review-admission-marker", "rust-back-reference-obligation"], "medium", "mehscan bounded Rust review 1",
            1, null, decoder is {} site ? new() { ["offset_decoder_definition"] = site.Document.Match(site.Node) } : null);
    }
}
