namespace Mehscan;

internal sealed partial class JavaDocument
{
    private JavaEvidence? ArgumentSeparation(Observation sink)
    {
        if (Kind(sink.Node) != "object_creation_expression" || !sink.Operands.TryGetValue("command", out int command) ||
            Literal(command).Value is not StringLiteral { Value.Length: > 0 } executable ||
            !observations.TryGetValue(("java-process-argument-separation", sink.Node), out var separation)) return null;
        string program = executable.Value.Replace('\\', '/').Split('/')[^1].ToLowerInvariant();
        if (program.EndsWith(".exe", StringComparison.Ordinal)) program = program[..^4];
        if (program is "sh" or "bash" or "dash" or "zsh" or "fish" or "ksh" or "ash" or "csh" or "tcsh" or
            "cmd" or "powershell" or "pwsh" or "env" or "busybox" or "node" or "deno" or "bun" or "java" or "dotnet" or
            "ruby" or "perl" or "php" or "lua" || program.StartsWith("python", StringComparison.Ordinal)) return null;
        return separation.Item;
    }

    private void CollectProcess()
    {
        foreach (int n in operations)
        {
            string method = Operation(n);
            if (method is not ("command" or "exec") || observations.ContainsKey(("java-process-execution", n))) continue;
            bool builder = method == "command";
            if (!Instance(Receiver(n), builder ? "java.lang.ProcessBuilder" : "java.lang.Runtime") || Args(n) is not [int command, ..]) continue;
            Add(n, "java-process-execution", "sink", "process_execution", new() { ["command"] = command }, ["CWE-78"],
                ["command", "process", "java", builder ? "process-builder-command" : "exact-runtime-receiver", "process-invocation:executable-selection"],
                "high", FrameworkEngine);
        }
    }
}
