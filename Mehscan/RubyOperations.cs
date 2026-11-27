namespace Mehscan;

internal sealed record RubyRule(string Id, string Capability, string Role, string? Cwe = null);

internal sealed partial class RubyOperations(RubySyntax syntax, RubyProject project)
{
    private static readonly RubyRule Open3 = new("ruby-open3-command-string", "process_execution", "command", "CWE-78");
    private static readonly RubyRule Kernel = new("ruby-kernel-command-string", "process_execution", "command", "CWE-78");
    private static readonly RubyRule Request = new("ruby-rails-request-parameter", "http_request_data", "field");
    private static readonly RubyRule RecordQuery = new("ruby-active-record-query-text", "database_query", "query", "CWE-89");
    private static readonly RubyRule ArelQuery = new("ruby-arel-query-text", "database_query", "query", "CWE-89");
    private static readonly RubyRule RawHtml = new("ruby-rails-raw-html", "html_output", "content", "CWE-79");
    private static readonly RubyRule Template = new("ruby-rails-inline-template", "template_evaluation", "template", "CWE-1336");
    private static readonly RubyRule RenderFile = new("ruby-rails-render-file", "filesystem_read", "path", "CWE-22");
    private static readonly RubyRule Redirect = new("ruby-rails-redirect", "redirect", "destination", "CWE-601");
    private static readonly RubyRule SendFile = new("ruby-rails-send-file", "filesystem_read", "path", "CWE-22");
    private static readonly RubyRule FileRead = new("ruby-file-read", "filesystem_read", "path", "CWE-22");
    private static readonly RubyRule FileWrite = new("ruby-file-write", "filesystem_write", "path", "CWE-22");
    private static readonly RubyRule MarshalLoad = new("ruby-marshal-load", "deserialization", "input", "CWE-502");
    private static readonly RubyRule YamlLoad = new("ruby-yaml-unsafe-load", "deserialization", "input", "CWE-502");
    private static readonly RubyRule Http = new("ruby-net-http-request", "outbound_network_request", "url", "CWE-918");
    private static readonly RubyRule[] Rules = [Open3, Kernel, Request, RecordQuery, ArelQuery, RawHtml, Template,
        RenderFile, Redirect, SendFile, FileRead, FileWrite, MarshalLoad, YamlLoad, Http];
    public static readonly string[] RuleIds = Rules.Select(r => r.Id).ToArray();

    private sealed record Operation(RubyRule Rule, int Operand, SourceMatch? Binding = null);
    private readonly Dictionary<string, int> loads = new(StringComparer.Ordinal);
    private readonly Dictionary<int, bool> shadowedParams = [];
    private bool open3Replaced;

    private string Kind(int n) => syntax.Kind(n);
    private int Field(int n, string name) => syntax.Field(n, name);
    private string FieldText(int n, string name) => syntax.Text(Field(n, name));
    private int MethodScope(int n) => syntax.Ancestors(n).FirstOrDefault(
        i => Kind(i) is "method" or "singleton_method" or "class" or "module", -1);

    private void IndexLoads()
    {
        for (int n = 0; n < syntax.Tree.Count; n++)
        {
            string kind = Kind(n);
            if (kind is "method" or "singleton_method" or "alias" && FieldText(n, "name") == "require") return;
            int target = kind switch
            {
                "module" or "class" => Field(n, "name"),
                "assignment" or "operator_assignment" => Field(n, "left"),
                "singleton_method" when IsOpen3(Field(n, "object")) => Field(n, "object"),
                "singleton_class" when IsOpen3(Field(n, "value")) => Field(n, "value"),
                _ => -1
            };
            if (!open3Replaced && target >= 0) open3Replaced = syntax.ContainsName(target, "constant", "Open3");
        }
        foreach (int n in syntax.Children(0))
        {
            if (Kind(n) != "call" || Field(n, "receiver") >= 0 || Field(n, "block") >= 0 ||
                FieldText(n, "method") != "require" || syntax.Arguments(n) is not [var arg] || Kind(arg) != "string") continue;
            string text = syntax.Text(arg);
            if (text.Length < 2 || text[0] is not ('\'' or '"') || text[^1] != text[0]) continue;
            string library = text[1..^1];
            if (library is "open3" or "net/http" or "yaml" or "psych") loads.TryAdd(library, n);
        }
    }

    private int Load(string library, int call) =>
        loads.TryGetValue(library, out int load) && syntax.Tree[load].End <= syntax.Tree[call].Start ? load : -1;

    private bool IsOpen3(int n) => Kind(n) switch
    {
        "constant" => syntax.Text(n) == "Open3",
        "scope_resolution" => Field(n, "scope") < 0 && FieldText(n, "name") == "Open3",
        _ => false
    };

    private bool Open3Call(int n, int receiver, int[] args)
    {
        if (open3Replaced || !IsOpen3(receiver) || Load("open3", n) < 0 ||
            args is not [var operand] || !syntax.Interpolated(operand)) return false;
        return Kind(receiver) != "constant" || !syntax.Ancestors(n).Any(i =>
            Kind(i) == "singleton_class" || Kind(i) == "class" && Field(i, "superclass") >= 0);
    }

    private Operation? RecordOperation(int receiver, string method, int operand, string? owner)
    {
        if (!syntax.Interpolated(operand)) return null;
        if (method == "sql")
        {
            if (syntax.Constant(receiver) is not {} name || project.Resolve(name, owner) != "Arel" || project.Defines("Arel"))
                return null;
            return project.ActiveRecordBase is {} binding ? new(ArelQuery, operand, binding) : null;
        }
        string? record = RecordReceiver(receiver, owner, 0);
        return project.Witness(record, false, method) is {} witness ? new(RecordQuery, operand, witness) : null;
    }

    private string? RecordReceiver(int n, string? owner, int depth)
    {
        if (syntax.Constant(n) is {} name) return project.Resolve(name, owner);
        if (depth == 4 || Kind(n) != "call" || Field(n, "block") >= 0) return null;
        string method = FieldText(n, "method");
        if (method is not ("all" or "where" or "order" or "joins" or "includes" or "limit" or "offset" or "distinct")) return null;
        string? record = RecordReceiver(Field(n, "receiver"), owner, depth + 1);
        return project.Witness(record, false, method) != null ? record : null;
    }

    private string? Keyword(int n) => Kind(n) == "pair" && Kind(Field(n, "key")) == "hash_key_symbol" ? FieldText(n, "key") : null;
    private bool Opaque(int n) => Kind(n) is "hash_splat_argument" or "splat_argument" or "forward_argument";
    private bool ScalarOperand(int n) => n >= 0 && Kind(n) is not ("hash" or "pair" or "array" or "block_argument" or "splat_argument");

    private Operation? ControllerOperation(int receiver, string method, int[] args, string? owner)
    {
        if (receiver >= 0 && Kind(receiver) != "self" || project.Witness(owner, true, method) is not {} witness) return null;
        if (method != "render")
            return ScalarOperand(args[0]) ? new(method == "redirect_to" ? Redirect : SendFile, args[0], witness) : null;
        if (args.Any(Opaque)) return null;
        int mode = -1;
        foreach (int arg in args)
        {
            if (Keyword(arg) is not ("html" or "inline" or "file" or "plain" or "body" or "json" or "xml" or "js"
                or "partial" or "template" or "action" or "renderable")) continue;
            if (mode >= 0) return null;
            mode = arg;
        }
        int value = Field(mode, "value");
        RubyRule? rule = Keyword(mode) switch { "html" => RawHtml, "inline" => Template, "file" => RenderFile, _ => null };
        if (rule == RawHtml)
        {
            if (Kind(value) != "call" || Field(value, "block") >= 0 || FieldText(value, "method") != "html_safe" ||
                syntax.Arguments(value).Length != 0) return null;
            value = Field(value, "receiver");
        }
        return rule != null && ScalarOperand(value) ? new(rule, value, witness) : null;
    }

    private Operation? LibraryOperation(int call, int receiver, string method, int[] args, string? owner)
    {
        if (!ScalarOperand(args[0]) || syntax.Constant(receiver) is not {} observed) return null;
        string name = project.Resolve(observed, owner);
        int separator = name.IndexOf("::", StringComparison.Ordinal);
        if (project.Defines(name) || separator >= 0 && project.Defines(name[..separator])) return null;
        RubyRule? rule = (name, method) switch
        {
            ("Kernel", "exec" or "spawn" or "system") when observed == "::Kernel" && args.Length == 1 && syntax.Interpolated(args[0]) => Kernel,
            ("File", "read" or "binread") => FileRead,
            ("File", "write" or "binwrite") => FileWrite,
            ("Marshal", "load" or "restore") => MarshalLoad,
            ("YAML" or "Psych", "unsafe_load") => YamlLoad,
            ("Net::HTTP", "get" or "get_response" or "post") => Http,
            _ => null
        };
        if (rule == null) return null;
        string? library = name switch { "YAML" => "yaml", "Psych" => "psych", "Net::HTTP" => "net/http", _ => null };
        if (library == null) return new(rule, args[0]);
        int load = Load(library, call);
        return load < 0 ? null : new(rule, args[0], syntax.Capture(load));
    }
}
