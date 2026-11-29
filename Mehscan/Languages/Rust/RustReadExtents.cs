namespace Mehscan;

internal sealed partial class RustDocument
{
    private readonly record struct ReadLength(int Parameter, int Read, int Decode, int Buffer, int Guard, int ReaderType);

    private ReadLength? ReadExtent(int expression, int allocation, int function, int destination)
    {
        var decode = Site(LengthOrigin(expression));
        if (decode.Node < 0 || Scope(decode.Node) != Scope(allocation)) return null;
        int bound = ReadGuard(decode.Node, allocation);
        if (ScalarLength(decode, function) is >= 0 and var scalar)
            return new(-1, decode.Node, decode.Node, -1, bound, scalar);
        string path = CallPath(decode);
        if (path is "byteorder::BigEndian::read_u32" or "byteorder::LittleEndian::read_u32" or
            "byteorder::BigEndian::read_u64" or "byteorder::LittleEndian::read_u64")
            return ReadFieldLength(decode, allocation, function, destination, bound);
        if (path is not ("u32::from_le_bytes" or "u32::from_be_bytes" or "u32::from_ne_bytes" or
            "u64::from_le_bytes" or "u64::from_be_bytes" or "u64::from_ne_bytes" or
            "u128::from_le_bytes" or "u128::from_be_bytes" or "u128::from_ne_bytes" or
            "usize::from_le_bytes" or "usize::from_be_bytes" or "usize::from_ne_bytes")) return null;

        int bytes = DecodedBuffer(decode.Arg(0));
        if (Kind(bytes) != "identifier" || Lookup(bytes, Text(bytes)) is not { Value: >= 0 } storage ||
            Kind(Unwrap(storage.Value)) != "array_expression" || storage.Scope != Scope(decode.Node)) return null;

        int read = -1, readerType = -1, parameter = -1;
        foreach (int statement in Children(storage.Scope))
        {
            if (statement <= storage.Site) continue;
            if (Inside(decode.Node, statement)) break;
            var fill = PropagatedRead(statement);
            int reader = fill.Receiver, buffer = fill.Arg(0);
            bool qualified = CallPath(fill) == "std::io::Read::read_exact" && fill.Arguments.Length == 2;
            if (qualified) { reader = buffer; buffer = fill.Arg(1); }
            if ((qualified || fill.Method == "read_exact" && fill.Arguments.Length == 1) &&
                MutableReference(buffer) && SameBinding(buffer, bytes) &&
                (qualified || ReaderProof(reader, function, "std::io::Read", fill.Method) >= 0))
            {
                read = fill.Node;
                readerType = ReaderType(reader);
                parameter = ParameterOrigin(reader, function, 0);
            }
            else if (read >= 0 && CanChangeReadBuffer(statement, bytes))
                read = -1;
        }
        return read >= 0 ? new(parameter, read, decode.Node, storage.Site, bound, readerType) : null;
    }

    private int LengthOrigin(int expression)
    {
        int node = PeelValueWrappers(expression);
        for (int depth = 0; depth < BindingDepth; depth++)
        {
            var conversion = Site(node);
            if (conversion.Arguments.Length != 1 || CallPath(conversion) != "usize::try_from") break;
            node = PeelValueWrappers(conversion.Arg(0));
        }
        return node;
    }

    private int DecodedBuffer(int expression)
    {
        int node = PeelValueWrappers(expression);
        var adapter = Site(node);
        if (adapter.Method == "try_into" && adapter.Arguments.Length == 0) node = Unwrap(adapter.Receiver);
        else if (adapter.Arguments.Length == 1 && CallDefinition(adapter) is {} definition &&
            definition.Document.SliceAdapter(definition.Node)) node = Unwrap(adapter.Arg(0));
        return Kind(node) == "index_expression" ? Children(node).FirstOrDefault(-1) : node;
    }

    private bool SliceAdapter(int function)
    {
        if (Children(Field(function, "parameters")).Take(2).ToArray() is not [var parameter]) return false;
        if (!ByteSlice(Field(Field(parameter, "type"), "type"))) return false;
        var body = Children(Field(function, "body")).Take(2).ToArray();
        if (body is not [var result]) return false;
        var conversion = Site(PeelValueWrappers(result));
        return conversion.Method == "try_into" && conversion.Arguments.Length == 0 &&
            Kind(Unwrap(conversion.Receiver)) == "index_expression" &&
            ParameterOrigin(conversion.Receiver, function, 0) == parameter;
    }

    private Call PropagatedRead(int statement)
    {
        int expression = Children(statement).FirstOrDefault(-1);
        if (Kind(statement) != "expression_statement" || Kind(expression) != "try_expression") return Site(-1);
        var call = Site(Unwrap(expression));
        return call.Method == "map_err" ? Site(Unwrap(call.Receiver)) : call;
    }

    private bool MutableReference(int node) =>
        Kind(node) == "reference_expression" && Children(node).Any(n => Kind(n) == "mutable_specifier");

    private bool CanChangeReadBuffer(int statement, int buffer)
    {
        for (int n = statement; n < tree[statement].Next; n++)
        {
            int changed = Kind(n) switch
            {
                "assignment_expression" or "compound_assignment_expr" => Field(n, "left"),
                "reference_expression" when MutableReference(n) => Field(n, "value"),
                "call_expression" => Site(n).Receiver,
                "macro_invocation" or "unsafe_block" => n,
                _ => -1
            };
            if (changed < 0) continue;
            if (SameBinding(changed, buffer) || Within(changed, "identifier").Any(id => SameBinding(id, buffer)))
                return true;
        }
        return false;
    }

    private int ReadGuard(int decode, int allocation)
    {
        foreach (int statement in Children(Scope(allocation)))
        {
            if (statement >= allocation || Inside(allocation, statement)) break;
            if (statement <= decode) continue;
            int branch = Kind(statement) == "expression_statement" ? Children(statement).FirstOrDefault(-1) : statement;
            if (Kind(branch) != "if_expression") continue;
            int condition = Field(branch, "condition"), consequence = Field(branch, "consequence");
            if (Kind(condition) != "binary_expression" || !(Within(consequence, "return_expression").Any() ||
                Within(consequence, "break_expression").Any())) continue;
            if (LengthOrigin(Field(condition, "left")) == decode || LengthOrigin(Field(condition, "right")) == decode)
                return condition;
        }
        return -1;
    }

    private int ScalarLength(Call decode, int function)
    {
        if (decode.Method is not ("read_i32" or "read_i64") || decode.Arguments.Length != 0 ||
            Kind(Parent(decode.Node)) != "try_expression" || Kind(Unwrap(decode.Receiver)) != "field_expression" ||
            Canonical(decode.Node, "ReadBytesExt") != "byteorder::ReadBytesExt") return -1;
        int endian = Children(decode.TypeArguments).FirstOrDefault(-1);
        if (DeclaredType(endian) is not ("byteorder::BigEndian" or "byteorder::LittleEndian")) return -1;
        return ReaderProof(decode.Receiver, function, "std::io::Read", decode.Method);
    }

    private ReadLength? ReadFieldLength(Call decode, int allocation, int function, int destination, int guard)
    {
        if (!SameValue(decode.Arg(0), destination) || Site(allocation).Method != "resize" ||
            Canonical(decode.Node, "ByteOrder") != "byteorder::ByteOrder") return null;
        int decoderStatement = Ancestor(decode.Node, "let_declaration");
        int header = -1, read = -1;
        foreach (int statement in Children(Scope(allocation)))
        {
            if (statement >= decoderStatement) break;
            if (Kind(statement) == "attribute_item") continue;
            header = read;
            read = statement;
        }
        var resize = Site(Children(header).FirstOrDefault(-1));
        int width = decode.Method == "read_u32" ? 4 : 8;
        if (resize.Method != "resize" || !SameValue(resize.Receiver, destination) ||
            Integer(resize.Arg(0)) != width || Integer(resize.Arg(1)) != 0) return null;
        var fill = PropagatedRead(read);
        if (fill.Method != "read_exact" || fill.Arguments.Length != 1 || !MutableReference(fill.Arg(0)) ||
            !SameValue(fill.Arg(0), destination) || Ancestor(fill.Node, "await_expression") < 0 ||
            Canonical(fill.Node, "AsyncReadExt") != "tokio::io::AsyncReadExt") return null;
        int reader = ReaderProof(fill.Receiver, function, "tokio::io::AsyncRead", fill.Method);
        return reader >= 0 ? new(-1, fill.Node, decode.Node, resize.Node, guard, reader) : null;
    }

    private int ReaderType(int expression)
    {
        int node = ValueOrigin(expression);
        if (Kind(node) == "identifier" && Lookup(node, Text(node)) is { Type: >= 0 } binding)
            return binding.Type;
        if (Kind(node) != "field_expression" || ReceiverMember(node, 0) is not {} field || field.Document != this)
            return -1;
        int declared = Field(field.Node, "type"), model = Ancestor(field.Node, "struct_item");
        int implementation = Ancestor(node, "impl_item");
        if (Kind(Field(node, "value")) != "self" || Kind(declared) != "type_identifier") return declared;
        var parameters = Children(Field(model, "type_parameters")).Where(n => Kind(n) == "type_parameter");
        var arguments = Children(Field(Field(implementation, "type"), "type_arguments")).Where(n => Kind(n) != "lifetime");
        foreach (var (parameter, argument) in parameters.Zip(arguments))
            if (Named(parameter, "name") == Text(declared)) return argument;
        return declared;
    }

    private int ReaderProof(int expression, int function, string contract, string method)
    {
        if (OwnerOf(expression) is {} owner && AccessibleMethod(owner, method) != null) return -1;
        int type = ReaderType(expression);
        string declared = DeclaredType(type);
        if (contract == "std::io::Read" && (declared == contract ||
            declared is "std::fs::File" or "std::net::TcpStream" or "std::io::BufReader" or "std::io::Cursor" &&
            Canonical(expression, "Read") == contract)) return type;
        while (Kind(type) == "reference_type") type = Field(type, "type");
        if (Kind(type) is "abstract_type" or "dynamic_type")
            return TraitBound(Field(type, "trait"), contract, method, 0) > 0 ? type : -1;
        if (Kind(type) != "type_identifier") return -1;
        string name = Text(type);
        int proof = -1;
        foreach (int definition in new[] { function, Ancestor(function, "impl_item") })
        {
            foreach (int clause in Children(definition))
            {
                if (Kind(clause) is not ("type_parameters" or "where_clause")) continue;
                foreach (int constraint in Children(clause))
                {
                    if (Named(constraint, "name") != name && Named(constraint, "left") != name) continue;
                    foreach (int bound in Children(Field(constraint, "bounds")))
                    {
                        int status = TraitBound(bound, contract, method, 0);
                        if (status < 0) return -1;
                        if (status > 0) proof = bound;
                    }
                }
            }
        }
        return proof;
    }

    private int TraitBound(int bound, string contract, string method, int depth)
    {
        if (depth >= BindingDepth || bound < 0) return 0;
        string canonical = Canonical(bound, TypeSpelling(bound), localValue: false);
        if (canonical == contract || contract == "std::io::Read" && canonical == "byteorder::ReadBytesExt") return 1;
        int local = LocalDeclaration(bound, TypeSpelling(bound), "trait_item");
        if (local < 0) return 0;
        if (Children(Field(local, "body")).Any(n => Named(n, "name") == method)) return -1;
        int result = 0;
        foreach (int parent in Children(Field(local, "bounds")))
        {
            int status = TraitBound(parent, contract, method, depth + 1);
            if (status < 0) return -1;
            if (status > 0) result = status;
        }
        return result;
    }
}
