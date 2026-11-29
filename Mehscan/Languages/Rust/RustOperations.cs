namespace Mehscan;

internal sealed partial class RustDocument
{
    private static bool CommandBuilderMethod(string name) => name is "arg" or "args" or "env" or "envs" or "env_clear" or "env_remove" or
        "current_dir" or "stdin" or "stdout" or "stderr" or "kill_on_drop" or "creation_flags" or "uid" or "gid";
    private static bool CommandFactory(string name) => name is "std::process::Command::new" or "tokio::process::Command::new";

    private void CollectProcess(Call call, string canonical)
    {
        int n = call.Node;
        if (CommandFactory(canonical) && call.Arguments.Length == 1)
        {
            Catalog(n, ProcessRule, Operands(("command", call.Arg(0)), ("executable", call.Arg(0))), "resource");
            return;
        }
        if (call.Receiver < 0) return;
        if (call.Method is "arg" or "args" && call.Arguments.Length == 1 &&
            (CommandType(Type(call.Receiver)) || CommandConstruction(call.Receiver, 0, []) >= 0))
        {
            Catalog(n, ProcessRule, Operands(("arguments", call.Arg(0))), "resource");
            var direct = Site(Unwrap(call.Receiver));
            if (CommandFactory(CallPath(direct)))
                Catalog(n, "rust-process-argument-separation", Operands(("command", direct.Arg(0)), ("arguments", call.Arg(0))));
            return;
        }
        if (call.Method is not ("spawn" or "status" or "output") || call.Arguments.Length != 0) return;
        List<int> arguments = [];
        int constructor = CommandConstruction(call.Receiver, 0, arguments);
        if (constructor < 0 && !CommandType(Type(call.Receiver))) return;
        int executable = Site(constructor).Arg(0);
        var operands = Operands(("command", executable), ("executable", executable));
        arguments.Reverse();
        if (arguments.Count > 0) operands.Add("arguments", arguments[0]);
        for (int i = 0; i < arguments.Count; i++) operands.Add($"process_argument_{i}", arguments[i]);
        var tags = definitions[ProcessRule].Tags;
        if (executable < 0 || Kind(Unwrap(call.Receiver)) == "identifier")
            tags = [..tags, "process-invocation:unresolved-builder-state"];
        Catalog(n, ProcessRule, operands, "sink", tags,
            constructor < 0 ? null : [EvidenceId.For(Path, ProcessRule, tree[constructor].Start, tree[constructor].End)]);
    }

    private int CommandConstruction(int n, int depth, List<int> arguments)
    {
        if (depth >= BindingDepth) return -1;
        int origin = CallOrigin(n, 0);
        var call = Site(origin);
        if (origin < 0) return -1;
        if (CommandFactory(CallPath(call))) return origin;
        if (!CommandBuilderMethod(call.Method)) return -1;
        if (call.Method is "arg" or "args" && call.Arg(0) >= 0) arguments.Add(call.Arg(0));
        return CommandConstruction(call.Receiver, depth + 1, arguments);
    }

    private void CollectOutbound(Call call, string canonical)
    {
        int n = call.Node;
        if (canonical is "reqwest::get" or "reqwest::blocking::get" && call.Arguments.Length == 1)
        {
            Catalog(n, HttpRule, Operands(("endpoint", call.Arg(0))));
            return;
        }
        if (call.Receiver < 0) return;
        bool request = call.Method is "get" or "post" or "put" or "patch" or "delete" or "head";
        if ((request && call.Arguments.Length == 1 || call.Method == "request" && call.Arguments.Length == 2) &&
            (ReqwestClient(Type(call.Receiver)) || ReqwestClientFromBuilder(call.Receiver, 0)))
        {
            Catalog(n, HttpRule, Operands(("client", call.Receiver), ("method", request ? -1 : call.Arg(0)),
                ("endpoint", call.Arg(request ? 0 : 1))), "resource");
            return;
        }
        int builder = call.Method == "send" && call.Arguments.Length == 0 ? call.Receiver :
            call.Method == "execute" && ReqwestClient(Type(call.Receiver)) ? call.Arg(0) : -1;
        var origin = OutboundConstruction(builder, 0);
        var rule = definitions[HttpRule];
        if (origin.Node < 0)
        {
            if (Type(builder) is "reqwest::RequestBuilder" or "reqwest::blocking::RequestBuilder")
                AddEvidence(n, "rust-reqwest-request-dispatch", "sink", rule.Capability, Operands(("request", builder)), rule.Cwe,
                    [.. rule.Tags, "outbound-request:dispatch", "outbound-request:unresolved-client-options"], rule.Confidence, RustEngine, rule.Version, null);
            return;
        }
        var roles = Operands(("request", builder), ("endpoint", origin.Arg(origin.Method == "request" ? 1 : 0)));
        string[] tags = [..rule.Tags, "outbound-request:dispatch"];
        if (Kind(Unwrap(builder)) == "identifier")
            tags = [..tags, "outbound-request:unresolved-client-options"];
        AddEvidence(n, "rust-reqwest-request-dispatch", "sink", rule.Capability, roles, rule.Cwe, tags, rule.Confidence,
            AstGrepEngine, rule.Version, [EvidenceId.For(Path, HttpRule, tree[origin.Node].Start, tree[origin.Node].End)]);
    }

    private RustSite? RequestFactory(int expression)
    {
        int node = PeelValueWrappers(expression);
        for (int depth = 0; depth < BindingDepth; depth++)
        {
            var call = Site(node);
            if (call.Method is ("header" or "headers" or "body" or "json" or "query" or "form" or "basic_auth" or "bearer_auth" or "timeout") &&
                call.Receiver >= 0) node = PeelValueWrappers(call.Receiver);
            else return CallDefinition(call);
        }
        return null;
    }

    private Call OutboundConstruction(int n, int depth)
    {
        int origin = depth < BindingDepth ? CallOrigin(n, 0) : -1;
        var call = Site(origin);
        if (origin < 0 || call.Receiver < 0) return Site(-1);
        if (call.Method is "get" or "post" or "put" or "patch" or "delete" or "head" or "request" &&
            (ReqwestClient(Type(call.Receiver)) || ReqwestClientFromBuilder(call.Receiver, 0)))
            return call;
        return call.Method is "header" or "headers" or "body" or "json" or "query" or "form" or "basic_auth" or "bearer_auth" or "timeout" ?
            OutboundConstruction(call.Receiver, depth + 1) : Site(-1);
    }

    private bool ReqwestClientFromBuilder(int n, int depth)
    {
        if (depth >= BindingDepth) return false;
        var call = Site(CallOrigin(n, 0));
        if (call.Node < 0) return false;
        return call.Method == "build" && BuilderType(call.Receiver) is "reqwest::ClientBuilder" or "reqwest::blocking::ClientBuilder" ||
            call.Method is "unwrap" or "expect" or "clone" && ReqwestClientFromBuilder(call.Receiver, depth + 1);
    }

    private void CollectFilesystem(Call call, string canonical)
    {
        if (call.Arg(0) < 0) return;
        int n = call.Node, path = call.Arg(0);
        var operands = Operands(("path", path));
        const string read = "rust-filesystem-read", write = "rust-filesystem-write";
        switch (canonical)
        {
            case "std::fs::read" or "std::fs::read_to_string":
                Catalog(n, "rust-file-content-input", operands);
                Catalog(n, read, operands);
                break;
            case "std::fs::File::open" or "tokio::fs::File::open":
                Catalog(n, read, operands);
                break;
            case "std::fs::File::create" or "tokio::fs::File::create" or "std::fs::remove_file" or "std::fs::remove_dir" or "std::fs::remove_dir_all":
                Catalog(n, write, operands);
                break;
            case "std::fs::write" when call.Arg(1) >= 0:
                Catalog(n, write, Operands(("path", path), ("content", call.Arg(1))));
                break;
            case "std::fs::copy" or "std::fs::rename" when call.Arg(1) >= 0:
                if (canonical == "std::fs::copy") Catalog(n, read, Operands(("path", path), ("destination", call.Arg(1))));
                Catalog(n, write, Operands(("path", call.Arg(1)), ("source", path)));
                break;
            case "std::fs::canonicalize":
                Catalog(n, "rust-path-canonicalization", Operands(("value", path)));
                break;
        }
        if (call.Method != "open" || call.Receiver < 0) return;
        var flags = new Dictionary<string, bool?>(StringComparer.Ordinal);
        if (!OpenFlags(call.Receiver, flags, 0)) return;
        if (flags.GetValueOrDefault("read") == true) Catalog(n, read, operands, engine: RustEngine);
        if (flags.Any(pair => pair.Key != "read" && pair.Value == true)) Catalog(n, write, operands, engine: RustEngine);
        if (flags.Any(pair => pair.Value == null))
            Synthetic(n, "rust-open-options-unresolved", "resource", "resource_access", operands, [],
                ["filesystem", "open-options", "file-root:unresolved-options"]);
    }

    private bool OpenFlags(int receiver, Dictionary<string, bool?> flags, int depth)
    {
        if (depth >= BindingDepth) return false;
        int n = Unwrap(receiver);
        if (Kind(n) == "identifier")
        {
            if (Lookup(n, Text(n)) is not { Value: >= 0 } binding || !Stable(binding, n) || !OpenFlags(binding.Value, flags, depth + 1)) return false;
            foreach (int effect in calls)
            {
                if (effect <= binding.Site || effect >= n || Function(effect) != Function(n) || !Admitted(effect)) continue;
                var setter = Site(effect);
                if (Kind(setter.Receiver) != "identifier" || Lookup(setter.Receiver, Text(setter.Receiver)) != binding || !ModeFlag(setter.Method)) continue;
                flags[setter.Method] = Scope(effect) == Scope(n) ? Boolean(setter.Arg(0)) : null;
            }
            return true;
        }
        var call = Site(n);
        if (call.Node < 0 || call.Function < 0) return false;
        if (CallPath(call) is "std::fs::OpenOptions::new" or "std::fs::File::options") return true;
        if (call.Arguments.Length == 1 && call.Method is "mode" or "custom_flags")
            return OpenFlags(call.Receiver, flags, depth + 1);
        if (!ModeFlag(call.Method) || !OpenFlags(call.Receiver, flags, depth + 1)) return false;
        flags[call.Method] = Boolean(call.Arg(0));
        return true;
    }

    private static bool ModeFlag(string method) => method is "read" or "write" or "append" or "truncate" or "create" or "create_new";

    private void CollectFilesystemControls()
    {
        foreach (int n in calls)
        {
            var call = Site(n);
            if (call.Method == "canonicalize" && call.Arguments.Length == 0 && PathType(Type(call.Receiver)))
                Catalog(n, "rust-path-canonicalization", Operands(("value", call.Receiver)));
        }
    }
}
