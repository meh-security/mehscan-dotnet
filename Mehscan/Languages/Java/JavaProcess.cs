namespace Mehscan;

internal sealed partial class JavaDocument
{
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
