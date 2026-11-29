namespace Mehscan;

internal sealed partial class RustDocument
{
    private (int Parameter, int Read, int Decode)? ReadExtent(int expression, int function)
    {
        int value = PeelValueWrappers(expression);
        var decode = Site(value);
        if (CallPath(decode) is not ("u16::from_le_bytes" or "u16::from_be_bytes" or "u32::from_le_bytes" or "u32::from_be_bytes" or
            "u64::from_le_bytes" or "u64::from_be_bytes" or "usize::from_le_bytes" or "usize::from_be_bytes")) return null;
        int bytes = Unwrap(decode.Arg(0));
        if (Kind(bytes) != "identifier" || Lookup(bytes, Text(bytes)) is not { Value: >= 0 } storage ||
            Kind(Unwrap(storage.Value)) != "array_expression") return null;
        foreach (var fill in CallsIn(function))
        {
            if (fill.Node >= value) break;
            if (fill.Node <= storage.Site || Scope(fill.Node) != Scope(value) || fill.Method != "read_exact" ||
                fill.Arguments.Length != 1 || !SameBinding(fill.Arg(0), bytes) || !Reader(fill.Receiver, function)) continue;
            int origin = ParameterOrigin(fill.Receiver, function, 0);
            if (origin >= 0) return (origin, fill.Node, decode.Node);
        }
        return null;
    }

    private bool Reader(int expression, int function)
    {
        if (Type(expression) is "std::fs::File" or "std::net::TcpStream" or "std::io::BufReader" or "std::io::Cursor" or "std::io::Read") return true;
        int parameter = ParameterOrigin(expression, function, 0);
        string name = DeclaredType(Field(parameter, "type"));
        if (name.Length == 0) return false;
        var generics = Field(function, "type_parameters");
        foreach (int type in Children(generics))
        {
            if (Named(type, "name") != name) continue;
            int bounds = Field(type, "bounds");
            return Children(bounds).Any(n => Canonical(n, TypeSpelling(n), localValue: false) == "std::io::Read");
        }
        return false;
    }

    private void CollectDecoderBackReference(Call copy, int function)
    {
        if (copy.Method != "extend_from_within" || copy.Arguments.Length != 1 || !Vector(Type(copy.Receiver))) return;
        int range = ValueOrigin(copy.Arg(0));
        if (Kind(range) != "range_expression") return;
        int start = Children(range).FirstOrDefault(-1);
        var offset = Site(ValueOrigin(start));
        if (offset.Method != "saturating_sub" || offset.Arguments.Length != 1 ||
            Site(ValueOrigin(offset.Receiver)) is not { Method: "len", Receiver: >= 0 } prefix ||
            !SameValue(prefix.Receiver, copy.Receiver)) return;
        int distance = offset.Arg(0), parameter = ParameterOrigin(distance, function, 0, allowCallDependencies: true);
        if (parameter < 0) return;
        int type = Field(parameter, "type");
        if (Kind(type) != "reference_type" || !ByteSlice(Field(type, "type"))) return;
        int decoded = ValueOrigin(distance);
        bool fromBytes = Kind(decoded) == "index_expression" ||
            CallPath(Site(decoded)) is "u16::from_le_bytes" or "u16::from_be_bytes" or "usize::from" or "u32::from_le_bytes" or "u32::from_be_bytes";
        if (!fromBytes) return;
        Marker(copy.Node, "rust-decoder-back-reference-review", RawMemory,
            Operands(("copy_effect", copy.Node), ("initialized_prefix", prefix.Node), ("distance", distance), ("offset_clamp", offset.Node),
                ("input_parameter", parameter), ("definition", function)), ["CWE-125", "CWE-119"], "rust-back-reference-obligation");
    }
}
