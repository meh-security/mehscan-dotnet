namespace Mehscan;

internal static partial class Program
{
    private static void RunProject(string command, string root, Dictionary<string, string> options)
    {
        switch (command)
        {
            case "project-prepare":
                Write(ReviewBundles.PrepareProject(root, RequireOption(options, "--config"), RequireOption(options, "--output"), options.GetValueOrDefault("--stream"),
                    options.GetValueOrDefault("--base"), options.GetValueOrDefault("--artifact"), options.GetValueOrDefault("--memory-mode"), ReadReviewFlag(options, "--pull"),
                    options.GetValueOrDefault("--base-inventory"), options.GetValueOrDefault("--deployment"), options.GetValueOrDefault("--syntax-cache")), OutputContext.Default.JsonObject);
                return;

            case "project-resolve":
                Write(Reporting.ProjectReceipt.Resolve(RequireOption(options, "--project-run")), OutputContext.Default.JsonObject);
                return;

            case "project-bind":
                Write(ReviewBundles.BindProject(RequireOption(options, "--source-root"), RequireOption(options, "--inventory"), RequireOption(options, "--stream"), options.GetValueOrDefault("--store"),
                    options.GetValueOrDefault("--memory-store"), options.GetValueOrDefault("--memory-mode"), options.GetValueOrDefault("--deployment")), OutputContext.Default.JsonObject);
                return;

            default:
                throw new InvalidOperationException($"Unexpected command: {command}");
        }
    }

    private static void RunState(string command, string root, Dictionary<string, string> options)
    {
        if (command is "state-plan-template" or "state-runtime-template")
        {
            Write(ReviewBundles.StateTemplate(command, options), OutputContext.Default.JsonObject);
            return;
        }

        if (root != ".") throw new ArgumentException("State operations accept named options only");
        Write(ReviewBundles.StateCommand(command, options), OutputContext.Default.JsonObject);
    }
}
