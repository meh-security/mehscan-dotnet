namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private const string FilesystemRead = "kotlin-filesystem-read";
    private const string FilesystemWrite = "kotlin-filesystem-write";
    private const string StandardOpenOption = "java.nio.file.StandardOpenOption.";
    private static readonly RuleDefinition ReadOpen = FilesystemOpen(FilesystemRead, "filesystem_read", "read");
    private static readonly RuleDefinition WriteOpen = FilesystemOpen(FilesystemWrite, "filesystem_write", "write");
    private static readonly RuleDefinition UnresolvedOpen = FilesystemOpen(FilesystemRead, "filesystem_read", "unresolved");

    internal static readonly string[] FilesystemOpenRules = [FilesystemRead, FilesystemWrite];

    private static RuleDefinition FilesystemOpen(string id, string capability, string access) =>
        new(id, "sink", capability, "high", 3, ["CWE-22"],
            ["filesystem", "path", "sdk-owned-open", "filesystem-mode:" + access], []);

    private void CollectFilesystemOpens()
    {
        for (int node = 1; node < tree.Count; node++)
            if (Kind(node) == "call_expression") CollectFilesystemOpen(node);
    }

    private void CollectFilesystemOpen(int node)
    {
        int callee = Named(node).FirstOrDefault(-1);
        if (Kind(callee) == "navigation_expression" && Member(callee) is "open" or "newByteChannel")
        {
            CollectChannelOpen(node, callee);
            return;
        }
        if (Kind(callee) != "simple_identifier" &&
            !(Kind(callee) == "navigation_expression" && FileConstructor(Member(callee)))) return;
        string name = Text(callee);
        string api = Short(imports.GetValueOrDefault(name) ?? name);
        if (!FileConstructor(api) || !Exact(name, "java.io." + api, node) || !Valid(node) || TrailingLambda(node) >= 0 ||
            ReadCall(node) is not { NamedArguments: false, Arguments.Length: > 0 } call) return;

        int path = call.Arguments[0];
        if (Literal(path) is { State: "known", Value: not StringLiteral } || FileDescriptorOperand(path)) return;
        var operands = new Dictionary<string, int> { ["path"] = path };
        int arity = call.Arguments.Length;
        var rule = api switch
        {
            "FileInputStream" when arity == 1 => ReadOpen,
            "FileReader" when arity <= 2 => ReadOpen,
            "FileOutputStream" when arity <= 2 => WriteOpen,
            "FileWriter" when arity <= 3 => WriteOpen,
            "RandomAccessFile" when arity == 2 => RandomAccessOpen(call.Arguments[1], operands),
            _ => null
        };
        if (rule != null) EmitFilesystemOpen(node, rule, operands, operands.ContainsKey("mode") ? [operands["mode"]] : []);
    }

    private void CollectChannelOpen(int node, int callee)
    {
        string owner = Member(callee) == "open" ? "java.nio.channels.FileChannel" : "java.nio.file.Files";
        if (!Static(Receiver(callee), owner, node) || !Valid(node) || TrailingLambda(node) >= 0 ||
            ReadCall(node) is not { NamedArguments: false, Arguments.Length: > 0 } call) return;
        int[] options = call.Arguments[1..];
        string[] names = options.Select(ChannelOption).ToArray();
        var rule = names.Any(string.IsNullOrEmpty) ? UnresolvedOpen :
            names.Any(name => name is "WRITE" or "APPEND" or "DELETE_ON_CLOSE") ? WriteOpen : ReadOpen;
        var operands = new Dictionary<string, int> { ["path"] = call.Arguments[0] };
        if (options.Length > 0) operands["mode"] = options[0];
        for (int i = 1; i < Math.Min(options.Length, 8); i++)
            operands["open_option_" + (i + 1)] = options[i];
        EmitFilesystemOpen(node, rule, operands, options);
    }

    private string ChannelOption(int node)
    {
        string observed = Text(node);
        string option = Short(imports.GetValueOrDefault(observed) ?? observed);
        return option is ("READ" or "WRITE" or "APPEND" or "CREATE" or "CREATE_NEW" or "TRUNCATE_EXISTING" or
            "DELETE_ON_CLOSE" or "SPARSE" or "SYNC" or "DSYNC") && Exact(observed, StandardOpenOption + option, node) ? option : "";
    }

    private void EmitFilesystemOpen(int node, RuleDefinition rule, Dictionary<string, int> operands, int[] options)
    {
        string access = rule == ReadOpen ? "read" : rule == WriteOpen ? "write" : "unresolved";
        string value = options.Length == 0 ? "default:" + access : access + ":" + string.Join(", ", options.Take(8).Select(Text));
        Add(node, rule, operands, "mehscan filesystem-api-modes 1",
            new("filesystem_mode", "local_operand_origin", Locate(node), value,
                rule == UnresolvedOpen ? ["effective_mode_and_successful_open"] : []));
    }

    private static bool FileConstructor(string name) =>
        name is "FileInputStream" or "FileOutputStream" or "FileReader" or "FileWriter" or "RandomAccessFile";

    private bool FileDescriptorOperand(int node)
    {
        if (Is(node, "java.io.FileDescriptor")) return true;
        int owner = Receiver(node);
        string member = Member(node).Trim('`');
        if (member is "in" or "out" or "err" && Static(owner, "java.io.FileDescriptor", node)) return true;
        if (ReadCall(node) is { Method: "getFD", Receiver: >= 0, Arguments: [] } call) owner = call.Receiver;
        else if (member != "fd") return false;
        return Is(owner, "java.io.FileInputStream") || Is(owner, "java.io.FileOutputStream") || Is(owner, "java.io.RandomAccessFile");
    }

    private RuleDefinition? RandomAccessOpen(int mode, Dictionary<string, int> operands)
    {
        operands["mode"] = mode;
        return Literal(mode) switch
        {
            { Value: StringLiteral { Value: "r" } } => ReadOpen,
            { Value: StringLiteral { Value: "rw" or "rws" or "rwd" } } => WriteOpen,
            { State: "known" } => null,
            _ => UnresolvedOpen
        };
    }
}
