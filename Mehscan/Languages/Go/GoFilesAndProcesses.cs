namespace Mehscan;

internal sealed partial class GoDocument
{
    private void CollectFile(Call call)
    {
        switch (call.Canonical)
        {
            case "os.Open" or "os.ReadFile": Symbols(call, "go-filesystem-read"); break;
            case "os.Create" or "os.WriteFile" or "os.Remove" or "os.Rename" or "os.RemoveAll": Symbols(call, "go-filesystem-write"); break;
            case "os.OpenFile":
                if (call.Arg(2) < 0) break;
                int flags = call.Arg(1);
                bool write = Flag(flags, "O_WRONLY") || Flag(flags, "O_RDWR") || Flag(flags, "O_CREATE") || Flag(flags, "O_APPEND") || Flag(flags, "O_TRUNC");
                string rule = write ? "go-filesystem-write" : "go-filesystem-read";
                Catalog(call.Node, rule, Operands(("path", call.Arg(0)), ("flags", flags)), Symbol(call, rule),
                    tags: write ? [.. definitions[rule].Tags, "filesystem-mode:write"] : null);
                break;
            case "path/filepath.Clean" or "path/filepath.Abs" or "path/filepath.EvalSymlinks":
                if (call.Arg(0) >= 0) Catalog(call.Node, "go-path-canonicalization", Operands(("value", call.Arg(0))));
                break;
            case "path/filepath.IsLocal":
                if (call.Arg(0) >= 0) Catalog(call.Node, "go-path-containment-check", Operands(("path", call.Arg(0))));
                break;
        }
        if (call.Arg(0) < 0) return;
        if (call.Canonical == "os.Create")
            Synthetic(call.Node, "go-os-create-symlink-following-review", "sensitive_operation", "filesystem_write", Cwes("CWE-59"),
                ["filesystem", "symlink", "go-os"], Operands(("path", call.Arg(0))), FsEngine);
        if (call.Canonical == "os.OpenFile" && Flag(call.Arg(1), "O_CREATE") && Flag(call.Arg(1), "O_EXCL"))
            Synthetic(call.Node, "go-openfile-exclusive-create-control", "validation", "filesystem_write", Cwes("CWE-59"),
                ["filesystem", "exclusive-create", "control"], Operands(("path", call.Arg(0)), ("flags", call.Arg(1))), FsEngine, "high");
        if (call.Canonical is "os.Mkdir" or "os.MkdirAll" or "os.Chmod" && Integer(call.Arg(1)) is uint mode && (mode & 2) != 0)
            Synthetic(call.Node, "go-world-writable-directory-mode", "security_configuration", "filesystem_write", Cwes("CWE-732"),
                ["filesystem", "permissions", "world-writable"], Operands(("path", call.Arg(0)), ("mode", call.Arg(1))), FsEngine, "high");
    }

    private bool Flag(int n, string flag)
    {
        n = Unwrap(n);
        if (Kind(n) == "binary_expression" && Name(n, "operator") == "|")
            return Flag(Field(n, "left"), flag) || Flag(Field(n, "right"), flag);
        return Kind(n) == "selector_expression" && Name(n, "field") == flag && Imported(Field(n, "operand")) == "os";
    }

    private uint? Integer(int n)
    {
        if (Kind(n) != "int_literal") return null;
        string text = Text(n).Replace("_", "", StringComparison.Ordinal).ToLowerInvariant();
        int radix = text.StartsWith("0x", StringComparison.Ordinal) ? 16 : text.StartsWith("0b", StringComparison.Ordinal) ? 2 :
            text.StartsWith('0') && text.Length > 1 ? 8 : 10;
        if (radix is 2 or 16 || text.StartsWith("0o", StringComparison.Ordinal)) text = text[2..];
        try { return Convert.ToUInt32(text, radix); }
        catch (Exception e) when (e is FormatException or OverflowException or ArgumentException) { return null; }
    }

    private void CollectProcess(Call call)
    {
        const string rule = "go-process-execution";
        if (call.Canonical is "os.StartProcess" or "syscall.Exec")
        {
            if (call.Arg(2) < 0) return;
            var symbol = definitions[rule].Symbols.First(s => s.Canonical == call.Canonical);
            var operands = symbol.Captures.ToDictionary(p => p.Key, p => call.Arg(p.Value));
            Catalog(call.Node, rule, operands, Symbol(call, rule), tags: ProcessTags(rule, false, String(call.Arg(0)) != null));
            return;
        }
        if (call.Method is not ("Run" or "Start" or "Output" or "CombinedOutput") || call.Receiver < 0) return;
        int builder = OriginValue(call.Receiver);
        var constructor = Site(builder);
        if (!ProcessConstructor(constructor))
        {
            DeferFieldConsumer(call, builder);
            return;
        }
        int slot = constructor.Method == "CommandContext" ? 1 : 0;
        int command = constructor.Arg(slot);
        int firstArg = slot + 1;
        if (command < 0) return;
        var operandsBuilder = ProcessOperands(constructor, slot);
        Catalog(builder, rule, operandsBuilder, Symbol(constructor, rule), "resource", tags: [.. definitions[rule].Tags, "process-context:consumed-builder"]);
        var operandsSink = new Dictionary<string, int>(operandsBuilder, StringComparer.Ordinal);
        for (int i = firstArg; i < constructor.Args.Length; i++) operandsSink.Add("process_argument_" + (i - firstArg), constructor.Args[i]);
        string? executable = String(command);
        bool shell = Shell(executable);
        Catalog(call.Node, rule, operandsSink, Symbol(constructor, rule), tags: ProcessTags(rule, shell, executable != null));
        if (observations.TryGetValue((rule, call.Node), out var sink) && observations.TryGetValue((rule, builder), out var resource))
        {
            observations[(rule, call.Node)] = sink with { Item = sink.Item with { RelatedEvidence = [resource.Item.Id] } };
            observations[(rule, builder)] = resource with { Item = resource.Item with { RelatedEvidence = [.. resource.Item.RelatedEvidence ?? [], sink.Item.Id] } };
        }
        if (!shell && executable != null && constructor.Arg(firstArg) >= 0)
            Catalog(builder, "go-process-argument-separation", Operands(("command", command), ("argument", constructor.Arg(firstArg))));
    }

    private static bool ProcessConstructor(Call call) => call.Canonical is "os/exec.Command" or "os/exec.CommandContext";

    private static bool Shell(string? name) => name is "sh" or "bash" or "dash" or "/bin/sh" or "/bin/bash" or "cmd" or "cmd.exe" or "powershell" or "pwsh";

    private static Dictionary<string, int> ProcessOperands(Call constructor, int command) =>
        Operands(("command", constructor.Arg(command)), ("context", command > 0 ? constructor.Arg(0) : -1), ("arguments", constructor.Arg(command + 1)));

    private string[] ProcessTags(string rule, bool shell, bool known) =>
        [.. definitions[rule].Tags, "process-invocation:actual-launch", shell ? "process-invocation:explicit-shell" : "process-invocation:executable-selection",
            .. !known || shell ? new[] { "review-origin:decision-critical", "review-language:go" } : []];

    private int OriginValue(int n)
    {
        n = Unwrap(n);
        for (int depth = 0; depth < 6 && Initializer(n) is int value && value >= 0; depth++) n = Unwrap(value);
        return n;
    }
}
