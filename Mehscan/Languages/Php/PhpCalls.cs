namespace Mehscan;

internal sealed partial class PhpDocument
{
    private void CollectFunction(int call)
    {
        int callable = Field(call, "function");
        string? function = Kind(callable) == "name" && Text(callable).Equals("eval", StringComparison.OrdinalIgnoreCase)
            ? "eval" : Resolve(callable, true);
        if (function is not ("eval" or "unserialize" or "shell_exec" or "exec" or "system" or "popen" or "passthru" or "proc_open" or "pcntl_exec" or
            "htmlspecialchars" or "htmlentities" or "escapeshellarg" or "file_get_contents" or "readfile" or "file" or "fopen" or
            "file_put_contents" or "rename" or "unlink" or "rmdir" or "touch" or "copy" or "realpath" or "move_uploaded_file" or "header" or
            "parse_url" or "curl_exec" or "curl_setopt" or "md5" or "sha1" or "mysqli_query" or "mysqli_real_query" or "mysqli_execute_query" or
            "pg_query" or "pg_query_params" or "pg_send_query" or "pg_send_query_params" or "pg_prepare" or "pg_send_prepare" or
            "ldap_search" or "ldap_list" or "ldap_read")) return;
        if (Arguments(call) is not { Length: > 0 } args) return;
        int first = args[0];
        switch (function)
        {
            case "eval":
                Emit("php-dynamic-code", call, new() { ["code"] = first }, function);
                break;
            case "unserialize":
                Emit("php-deserialization", call, new() { ["payload"] = first }, function);
                break;
            case "shell_exec" or "exec" or "system" or "popen" or "passthru" or "proc_open" or "pcntl_exec":
                ProcessCall(call, function, args);
                break;
            case "htmlspecialchars" or "htmlentities":
                Emit("php-html-encoding", call, new() { ["value"] = first }, function);
                break;
            case "escapeshellarg":
                Emit("php-shell-argument-quoting", call, new() { ["value"] = first }, function);
                break;
            case "file_get_contents" or "readfile" or "file" or "fopen":
                Stream(call, function, args);
                break;
            case "file_put_contents" or "rename" or "unlink" or "rmdir" or "touch":
                var operands = new Dictionary<string, int> { ["path"] = function == "rename" && args.Length >= 2 ? args[1] : first };
                if (function == "rename" && args.Length >= 2)
                {
                    operands["source"] = first;
                    operands["filesystem_source"] = first;
                }
                if (function == "file_put_contents" && args.Length >= 2) operands["content"] = args[1];
                Emit("php-filesystem-write", call, operands, function);
                break;
            case "copy" when args.Length >= 2:
                Emit("php-filesystem-copy-read", call, new() { ["path"] = first, ["destination"] = args[1] }, function);
                Emit("php-filesystem-copy-write", call, new() { ["path"] = args[1], ["source"] = first }, function);
                break;
            case "realpath":
                Emit("php-path-canonicalization", call, new() { ["path"] = first }, function);
                break;
            case "move_uploaded_file" when args.Length >= 2:
                Emit("php-upload-move", call, new() { ["source"] = first, ["path"] = args[1] }, function);
                break;
            case "header":
                var header = tree.Text(first);
                if (header.Length >= 10 && header[0] is (byte)'\'' or (byte)'"' &&
                    Text(first).AsSpan(1).StartsWith("Location:", StringComparison.OrdinalIgnoreCase))
                    Emit("php-header-redirect", call, new() { ["location"] = first }, function);
                break;
            case "parse_url":
                var parsed = new Dictionary<string, int> { ["value"] = first };
                if (args.Length > 1) parsed["component"] = args[1];
                Emit("php-url-parsing", call, parsed, function);
                break;
            case "curl_exec" or "curl_setopt":
                Curl(call, function, args);
                break;
            case "md5" or "sha1":
                Emit("php-weak-hash-selection", call, new() { ["algorithm"] = Field(call, "function"), ["value"] = first }, function);
                break;
            case "mysqli_query" or "mysqli_real_query" or "mysqli_execute_query" when args.Length >= 2:
                int parameters = function == "mysqli_execute_query" && args.Length >= 3 ? args[2] : -1;
                Query("php-mysqli-query", call, args[1], parameters, function, first);
                if (parameters >= 0) Parameterization("php-mysqli-parameterization", call, args[1], parameters, function);
                break;
            case "pg_query" or "pg_query_params" or "pg_send_query" or "pg_send_query_params" or "pg_prepare" or "pg_send_prepare":
                Postgres(call, function, args);
                break;
            case "ldap_search" or "ldap_list" or "ldap_read" when args.Length >= 3:
                Emit("php-extended-ldap-query", call, new() { ["connection"] = first, ["base"] = args[1], ["filter"] = args[2] }, function);
                break;
        }
    }

    private void ProcessCall(int call, string function, int[] args)
    {
        Dictionary<string, int> operands = new() { ["command"] = args[0] };
        string[]? tags = null;
        if (function == "pcntl_exec")
        {
            tags = ["process-invocation:direct-api"];
            if (args.Length > 1) operands["arguments"] = args[1];
            if (args.Length > 2) operands["environment"] = args[2];
        }
        else if (function == "proc_open")
        {
            if (args.Length > 3) operands["working_directory"] = args[3];
            if (args.Length > 4) operands["environment"] = args[4];
            if (args.Length > 5) operands["process_options_operand"] = args[5];
            int value = StableValue(args[0]);
            if (Kind(value) == "array_creation_expression" && Children(value).Take(33).ToArray() is { Length: > 0 and <= 32 } vector &&
                vector.All(item => Kind(item) == "array_element_initializer" && Children(item).Count() == 1 &&
                    Kind(Children(item).First()) != "variadic_unpacking"))
            {
                operands["command"] = Children(vector[0]).First();
                operands["arguments"] = args[0];
                tags = ["process-invocation:direct-api"];
            }
            else if (Kind(value) is not ("string" or "encapsed_string") || args.Length > 5) tags = ["process-invocation:unresolved-shell"];
        }
        Emit("php-command-execution", call, operands, function, tags);
    }

    private void Stream(int call, string function, int[] args)
    {
        int path = args[0];
        string? literal = FixedText(path);
        string? prefix = literal ?? LeftText(path);
        bool http = prefix?.StartsWith("http://", StringComparison.OrdinalIgnoreCase) == true ||
            prefix?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true;
        if (literal == "php://input") return;
        bool reads = true, writes = false;
        if (function == "fopen")
        {
            if (args.Length < 2 || FixedText(args[1]) is not { Length: > 0 } mode ||
                mode[0] is not ('r' or 'w' or 'a' or 'x' or 'c')) return;
            reads = mode[0] == 'r' || mode.Contains('+');
            writes = mode[0] != 'r' || mode.Contains('+');
        }
        string[]? tags = function == "fopen" ? ["php-open-mode-bound"] : null;
        if (reads && !http) Emit("php-filesystem-read", call, new() { ["path"] = path }, function, tags);
        if (writes) Emit("php-filesystem-write", call, new() { ["path"] = path }, function, tags);
        if (reads && (http || literal == null && IncludeTarget(path) == null && prefix?.StartsWith('/') != true))
        {
            var fixedEndpoint = http ? FixedHttpDestination(literal, prefix) : null;
            Emit("php-url-stream-read", call, new() { ["endpoint"] = path }, function,
                fixedEndpoint == null ? [RelationshipResearch] : null, fixedRole: fixedEndpoint is {} endpoint ? ("endpoint", endpoint) : null);
        }
    }

    private static string? FixedHttpDestination(string? literal, string? prefix)
    {
        if (literal != null) return literal;
        if (prefix == null) return null;
        int delimiter = prefix.IndexOf("://", StringComparison.Ordinal);
        int authorityEnd = prefix.AsSpan(delimiter + 3).IndexOfAny('/', '?', '#');
        return authorityEnd >= 0 && Uri.TryCreate(prefix, UriKind.Absolute, out var uri) && uri.Host.Length != 0 ? prefix : null;
    }

    private string? LeftText(int node)
    {
        node = StableValue(node);
        for (int i = 0; i < 6 && IsConcat(node); i++) node = Unwrap(Field(node, "left"));
        return StringValue(node);
    }
}
