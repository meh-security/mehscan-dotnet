namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private int TrailingLambda(int site) => Child(Child(Child(site, "call_suffix"), "annotated_lambda"), "lambda_literal");

    private bool KtorArguments(int site, string[] parameters)
    {
        int args = Child(Child(site, "call_suffix"), "value_arguments");
        var used = new HashSet<int>();
        int index = 0;
        foreach (int arg in Named(args).Where(c => Kind(c) == "value_argument"))
        {
            bool named = tree.Children(arg).Any(c => Text(c) == "=");
            int slot = named ? Array.IndexOf(parameters, Text(Named(arg).FirstOrDefault(-1))) : index;
            if (slot < 0 || slot >= parameters.Length || !used.Add(slot)) return false;
            index++;
        }
        return true;
    }

    private int Argument(int call, string name, int position, bool includeLabel = false)
    {
        int args = Child(Kind(call) == "constructor_invocation" ? call : Child(call, "call_suffix"), "value_arguments");
        int index = 0;
        foreach (int arg in Named(args).Where(c => Kind(c) == "value_argument"))
        {
            bool named = tree.Children(arg).Any(c => Text(c) == "=");
            if (named ? Text(Named(arg).FirstOrDefault(-1)) == name : index == position)
                return includeLabel ? arg : Named(arg).LastOrDefault(-1);
            index++;
        }
        return -1;
    }

    private void NormalizeOperands(int site, string rule, Dictionary<string, int> operands)
    {
        foreach (string key in operands.Keys.ToArray())
            if (Kind(operands[key]) == "value_argument")
                operands[key] = Named(operands[key]).LastOrDefault(operands[key]);
        // Ordinary Java methods and Kotlin extension calls have different
        // argument contracts. Match the extension's bound argument, not its label.
        void Set(string role, int n)
        {
            if (n >= 0) operands[role] = n;
        }
        switch (rule)
        {
            case "kotlin-method-authorization":
                Set("policy", Argument(Child(site, "constructor_invocation"), "value", 0));
                break;
            case "kotlin-ktor-html-output":
                bool bytes = ReadCall(site)?.Method == "respondBytes";
                int typeArgument = Argument(site, "contentType", 1, includeLabel: true);
                Set("type", bytes && tree.Children(typeArgument).Any(n => Text(n) == "=") ?
                    typeArgument : Named(typeArgument).LastOrDefault(-1));
                Set("content", Argument(site, bytes ? "bytes" : "text", 0));
                break;
            case "kotlin-ktor-redirect":
                Set("location", Argument(site, "url", 0));
                break;
            case "kotlin-ktor-client-request":
                Set("endpoint", Argument(site, "urlString", 0));
                Set("builder", Child(TrailingLambda(site), "statements"));
                break;
            case "kotlin-process-builder":
                int receiver = ReadCall(site)?.Receiver ?? -1;
                int command = FluentCommand(receiver);
                if (command >= 0) Set("command", command);
                break;
            case "kotlin-file-write":
                Set("content", Argument(site, ReadCall(site)?.Method is "writeBytes" or "appendBytes" ? "array" : "text", 0));
                break;
            case "kotlin-url-connection-consumer":
                int connection = ReadCall(site)?.Receiver ?? Receiver(site);
                if (ReadCall(LocalOrigin(connection)) is { Method: "openConnection", Arguments: [], NamedArguments: false } opened &&
                    UrlInput(opened.Receiver) is >= 0 and var endpoint)
                {
                    Set("connection", connection);
                    Set("endpoint", endpoint);
                }
                break;
            case "kotlin-okhttp-dispatch":
                int initial = LocalOrigin(ReadCall(site)?.Receiver ?? -1);
                if (ReadCall(initial) is { Method: "newCall", Arguments: [int request] } factory && Is(factory.Receiver, "okhttp3.OkHttpClient"))
                {
                    Set("client", factory.Receiver);
                    Set("request", request);
                    int target = OkHttpUrl(request, 0);
                    // Even a precisely bound initial URL leaves interceptor policy open.
                    Set(PlainOkHttpClient(factory.Receiver) ? "endpoint" : "initial_endpoint", target);
                }
                break;
        }
    }

    private int LocalOrigin(int n)
    {
        for (int depth = 0; depth < MaxDepth && n >= 0; depth++)
        {
            if (Kind(n) is "parenthesized_expression" or "as_expression")
            {
                n = Named(n).FirstOrDefault(-1);
                continue;
            }
            int value = ImmutableValue(n);
            if (value == n) return n;
            n = value;
        }
        return -1;
    }

    private int UrlInput(int url)
    {
        int producer = LocalOrigin(url);
        if (ReadCall(producer) is { Method: "toURL", Arguments: [], NamedArguments: false } conversion &&
            Is(conversion.Receiver, "java.net.URI")) producer = LocalOrigin(conversion.Receiver);
        if (ReadCall(producer) is not { Arguments: [var endpoint], NamedArguments: false } constructor || KnownNonString(endpoint))
            return -1;
        int callee = Named(producer).FirstOrDefault(-1);
        return Exact(Text(callee), "java.net.URL", producer) || Exact(Text(callee), "java.net.URI", producer) ||
            constructor.Method == "create" && Static(constructor.Receiver, "java.net.URI", producer) ? endpoint : -1;
    }

    private bool PlainOkHttpClient(int receiver)
    {
        int client = LocalOrigin(receiver);
        if (ReadCall(client) is not { Arguments: [], NamedArguments: false } factory) return false;
        return Exact(Text(Named(client).FirstOrDefault(-1)), "okhttp3.OkHttpClient", client) ||
            factory.Method == "build" && ReadCall(factory.Receiver) is { Arguments: [], NamedArguments: false } &&
            Exact(Text(Named(factory.Receiver).FirstOrDefault(-1)), "okhttp3.OkHttpClient.Builder", factory.Receiver);
    }

    private int FluentCommand(int n)
    {
        for (int i = 0; i < MaxDepth && ReadCall(n) is { NamedArguments: false } call; i++)
        {
            if (call.Method == "command" && Is(call.Receiver, "java.lang.ProcessBuilder"))
                return call.Arguments.FirstOrDefault(-1);
            if (Is(n, "java.lang.ProcessBuilder") && Exact(Text(Named(n).FirstOrDefault(-1)), "java.lang.ProcessBuilder", n))
                return call.Arguments.FirstOrDefault(-1);
            n = call.Receiver;
        }
        return -1;
    }

    private int ImmutableValue(int n)
    {
        if (Lookup(n) is { Value: >= 0, Member: false, Mutable: false } b &&
            Callable(b.Declaration) == Callable(n) && !Changed(b, n)) return b.Value;
        return n;
    }

    private int OkHttpUrl(int n, int depth)
    {
        if (depth >= MaxDepth) return -1;
        int value = ImmutableValue(n);
        if (value != n) return OkHttpUrl(value, depth + 1);
        if (ReadCall(n) is not { NamedArguments: false } call) return -1;
        int receiver = ImmutableValue(call.Receiver);
        if (call.Method == "build") return OkHttpUrl(receiver, depth + 1);
        if (call.Method is "get" or "post" or "head" or "put" or "delete" or "method" or "header" or "addHeader")
            return OkHttpUrl(receiver, depth + 1);
        if (call.Method != "url" || call.Arguments is not [var url]) return -1;
        for (int i = depth; i < MaxDepth && ReadCall(receiver) is {} builder; i++)
        {
            if (Exact(Text(Named(receiver).FirstOrDefault(-1)), "okhttp3.Request.Builder", receiver)) return url;
            if (builder.Method is not ("url" or "get" or "post" or "head" or "put" or "delete" or "method" or "header" or "addHeader")) break;
            receiver = ImmutableValue(builder.Receiver);
        }
        return -1;
    }
    private int AddPreparedUses(int producer, List<OperandFact> facts)
    {
        int owner = Callable(producer);
        if (owner < 0 || tree[owner].End - tree[owner].Start > 16384) return -1;
        int count = 0;
        int execution = -1;
        int first = tree[tree[producer].Parent].Parent;
        if (first < 0 || ReadCall(first)?.Receiver != producer) first = tree[producer].Next;
        for (int at = first; at < tree[owner].Next && count < 16; at++)
        {
            if (Kind(at) != "call_expression" || !Valid(at) || Callable(at) != owner || ReadCall(at) is not { NamedArguments: false } call ||
                !RefersTo(call.Receiver, producer)) continue;
            string? operation = call.Method switch
            {
                "execute" or "executeQuery" or "executeUpdate" or "executeLargeUpdate" when call.Arguments.Length == 0 => "execution",
                "executeBatch" or "executeLargeBatch" when call.Arguments.Length == 0 => "batch_execution",
                "clearParameters" or "clearBatch" or "close" or "addBatch" when call.Arguments.Length == 0 => "lifecycle",
                "setString" or "setInt" or "setLong" or "setBoolean" or "setObject" or "setNull" or "setBytes" or "setDate" or
                    "setTimestamp" or "setDouble" or "setFloat" or "setBigDecimal" or "setShort" or "setByte" when call.Arguments.Length >= 2 => "binding",
                _ => null
            };
            if (operation == null) continue;
            facts.Add(new("kotlin_prepared_use", "query_structure", Locate(at), operation,
                ["verify execution order, receiver identity and binding lifetime"]));
            if (execution < 0 && operation is ("execution" or "batch_execution") &&
                (call.Receiver == producer || ImmutableValue(call.Receiver) == producer)) execution = at;
            count++;
        }
        return execution;
    }

    private bool RefersTo(int receiver, int producer)
    {
        for (int depth = 0; depth < MaxDepth; depth++)
        {
            if (receiver == producer) return true;
            int value = ImmutableValue(receiver);
            if (value == receiver) return false;
            receiver = value;
        }
        return false;
    }

}
