using AstGrep;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static string? CaptureText(JsonNode e, string name) => Str(e["captures"]?[name]?["text"])?.Trim();
    private static bool Tagged(JsonNode e, string name) => Words(e,"tags").Contains(name);
    private static bool KnownString(JsonNode e, string name) => Str(e["context"]?["literals"]?[name]?["state"]) == "known" &&
        Str(e["context"]?["literals"]?[name]?["value"]?["kind"]) == "string";

    private static JsonObject? ClosedOperand(JsonNode e)
    {
        string? capability = Str(e["capability"]), rule = Str(e["rule_id"]);
        if (Str(e["kind"]) != "sink") return null;
        string role;
        if (capability == "html_output" && rule is "csharp-aspnet-explicit-html-output" or "csharp-html-output" or "php-html-output" && Words(e,"cwe_candidates").SequenceEqual(["CWE-79"])) role = "content";
        else if (capability is "filesystem_read" or "filesystem_write" && Words(e,"cwe_candidates").SequenceEqual(["CWE-22"]) &&
            !Tagged(e,"file-root:unresolved-options") && e["captures"]?["filesystem_source"] == null) role = "path";
        else if (capability == "database_query" && Words(e,"cwe_candidates").SequenceEqual(["CWE-89"])) role = "query";
        else return null;
        var capture = e["captures"]?[role];
        return Objects(e["context"]?["operand_facts"]).FirstOrDefault(f => Str(f["role"]) == role && JsonNode.DeepEquals(f["location"], capture?["location"]) &&
            JsonNode.DeepEquals(f["value"], capture?["text"]) && Str(f["kind"]) switch
            {
                "encoded_html_operand" => role == "content" && Words(f,"remaining_checks").SequenceEqual(["html_text_context_only"]),
                "non_html_response" => role == "content" && Words(f,"remaining_checks").SequenceEqual(["explicit_non_html_response"]),
                "numeric_output" => rule == "php-html-output" && Words(f,"remaining_checks").SequenceEqual([PhpDocument.NumericOutputProof]),
                "operand_boundary" => rule == "php-html-output" && Words(f,"remaining_checks").SequenceEqual([PhpDocument.FixedOutputProof]),
                "query_structure" => role == "query" && (Words(f,"remaining_checks").SequenceEqual([JavaDocument.FixedSqlTextProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([CsharpDocument.FixedSqlTextProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([JavaScriptDocument.FixedSqlTextProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([GoDocument.FixedSqlProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([RustDocument.FixedSqlProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([PhpDocument.FixedSqlProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([KotlinDocument.FixedSqlProof]) ||
                    Words(f,"remaining_checks").SequenceEqual([PythonDocument.FixedSqlProof])),
                "fixed_filesystem_path" or "temporary_filesystem_path" => role == "path" && !Words(f,"remaining_checks").Contains("partial_semantic_context"),
                _ => false
            });
    }

    private static bool CoveredByPath(JsonNode e, IEnumerable<JsonObject> candidates, bool exactSiteOnly)
    {
        var loc = e["location"]!;
        return candidates.Any(c =>
        {
            if (!Words(e,"cwe_candidates").Intersect(Words(c,"cwe_candidates")).Any()) return false;
            var sink = c["sink"]!;
            var other = sink["location"]!;
            if (exactSiteOnly) return JsonNode.DeepEquals(loc, other);
            return Num(other["start"]!["byte_offset"]) < Num(loc["end"]!["byte_offset"]) && Num(loc["start"]!["byte_offset"]) < Num(other["end"]!["byte_offset"]) ||
                Str(e["capability"]) != "html_output" && e["enclosing_symbol"] != null && JsonNode.DeepEquals(e["enclosing_symbol"],sink["enclosing_symbol"]) &&
                JsonNode.DeepEquals(e["capability"], c["capability"]) && Math.Abs((long)(ulong)loc["start"]!["line"]! - (long)(ulong)other["start"]!["line"]!) <= 8;
        });
    }

    private static bool Superseded(JsonNode e, JsonObject[] local)
    {
        string? rule = Str(e["rule_id"]);
        if (rule == "csharp-cookie-httponly-flag" && CaptureText(e,"http_only") == "false")
            return local.Any(other => Str(other["rule_id"]) == "csharp-session-cookie-policy-risk" && Num(other["location"]!["start"]!["line"]) <= Num(e["location"]!["start"]!["line"]) &&
                Num(other["location"]!["end"]!["line"]) >= Num(e["location"]!["end"]!["line"]));
        if (rule is not ("csharp-process-start" or "csharp-filesystem-read") || Str(e["kind"]) != "sink") return false;
        bool process = rule == "csharp-process-start";
        var operand = e["captures"]?[process ? "command" : "path"];
        return operand != null && local.Any(other => Str(other["rule_id"]) == (process ? "csharp-process-start-info" : "csharp-file-copy-source") &&
            JsonNode.DeepEquals(e["kind"],other["kind"]) && JsonNode.DeepEquals(e["capability"],other["capability"]) && JsonNode.DeepEquals(e["cwe_candidates"],other["cwe_candidates"]) &&
            JsonNode.DeepEquals(e["location"],other["location"]) && JsonNode.DeepEquals(operand,other["captures"]?[process ? "start_info" : "path"]) && !FixedOperand(other));
    }

    private static bool FixedOperand(JsonNode e)
    {
        string? cap = Str(e["capability"]);
        if (Tagged(e,"file-root:unresolved-options") || e["captures"]?["root"] != null && !KnownString(e,"root") || cap == "outbound_network_request" &&
            (Tagged(e,"outbound-request:unresolved-proxy-policy") || Tagged(e,"outbound-request:unresolved-client-options"))) return false;
        if (ClosedOperand(e) != null) return true;
        if (Str(e["kind"]) != "sink" || Str(e["rule_id"]) == "php-file-inclusion") return false;
        if (cap == "process_execution")
            return e["captures"]?["command"] != null && !Words(e,"tags").Any(t => t is "process-invocation:unresolved-builder-state" or "process-invocation:unresolved-shell" or "process-invocation:unresolved-execution") &&
                !Objects(e["context"]?["operand_facts"]).Any(f => Str(f["role"]) == "process_options" && (Str(f["kind"]) == "operand_boundary" || Str(f["value"]) == "unresolved")) &&
                e["captures"]!.AsObject().Where(p => p.Key is not ("context" or "shell_mode")).All(p => Str(e["context"]?["literals"]?[p.Key]?["state"]) == "known" || PlainQuoted(Str(p.Value?["text"])?.Trim()));
        if (cap == "redirect" && (Tagged(e,"redirect-closure:fixed-origin") || Tagged(e,"redirect-closure:constant-targets"))) return true;
        if (cap == "database_query" && Str(e["rule_id"]) == "csharp-extended-nosql-json") return KnownString(e,"nosql_query");
        if (cap == "database_query" && (Tagged(e,"query-role:structured-filter") || Tagged(e, JavaScriptDocument.FixedDynamoExpressionTag))) return true;
        if (cap == "ldap_query") return KnownString(e,"filter") || KnownString(e,"distinguished_name");
        if (cap == "xpath_query") return KnownString(e,"expression");
        bool fixedUrl = cap == "redirect" && Tagged(e,"url-shape:fixed-navigation-prefix") || cap == "outbound_network_request" && Tagged(e,"url-shape:fixed-http-authority");
        if (fixedUrl || Tagged(e,"review-origin:decision-critical")) return fixedUrl;
        if (cap == "resource_access" && Words(e,"cwe_candidates").Contains("CWE-639"))
        {
            var facts = Objects(e["context"]?["operand_facts"]).Where(f => Str(f["role"]) == "filter").ToArray();
            if (facts.Any(f => Str(f["kind"]) == "operand_boundary" && Str(f["value"]) == "effective_selector_slot")) return false;
            string selector = CaptureText(e,"filter") ?? "";
            var m = FixedEquality().Match(selector);
            return facts.Any(f => Str(f["kind"]) == "query_structure" && Str(f["value"]) == "resource_selector:fixed_equality") ||
                FixedSelector(selector) || m.Success && !selector.Contains("&&") && !selector.Contains("||") && !selector.Contains('?') && FixedScalar(m.Groups[2].Value.Trim());
        }
        if (cap is "filesystem_read" or "filesystem_write")
            return Words(e,"cwe_candidates").Contains("CWE-22") && KnownString(e,"path") && (e["captures"]?["filesystem_source"] == null || KnownString(e,"filesystem_source"));
        string? role = cap switch { "database_query" => "query", "dynamic_code_execution" => "code", "template_evaluation" => "template", "outbound_network_request" => "endpoint",
            "redirect" => "location", "html_output" => "content", "format_string_output" => "format",
            "deserialization" when Str(e["rule_id"]) == "rust-data-deserialization" => "payload", _ => null };
        return role != null && KnownString(e,role);
    }

    [GeneratedRegex(@"^\(?([A-Za-z_]\w*)\)?\s*(?:=>|->)\s*\1\.[A-Za-z_]\w*\s*===?\s*(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex FixedEquality();
    private static bool FixedSelector(string selector)
    {
        if (FixedScalar(selector)) return true;
        if (!selector.StartsWith('{') || !selector.EndsWith('}')) return false;
        var fields = selector[1..^1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return fields.Length > 0 && fields.All(field =>
        {
            int split = field.IndexOf(':');
            if (split < 1) return false;
            string name = field[..split].Trim();
            return name.Length > 0 && (name[0] == '_' || char.IsAsciiLetter(name[0])) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') &&
                FixedScalar(field[(split + 1)..].Trim());
        });
    }

    private static bool FixedScalar(string value)
    {
        if (value is "true" or "false" or "null" || PlainQuoted(value, selector: true)) return true;
        var digits = value.AsSpan();
        if (digits.Length > 0 && digits[^1] is 'l' or 'L') digits = digits[..^1];
        return Int128.TryParse(digits, System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out _);
    }

    private static bool PlainQuoted(string? value, bool selector = false)
    {
        if (value is not { Length: >= 2 } || value[0] is not ('\'' or '"')) return false;
        char quote = value[0];
        for (int i = 1; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\') { i++; continue; }
            if (c == quote) return i == value.Length - 1;
            if (c == '$' && (!selector || quote == '"') || selector && c is '\r' or '\n') return false;
        }
        return false;
    }

    private static bool OnlyInventory(JsonNode e, bool connected, bool hasFlow, Func<string, SourceText> load)
    {
        string? rule = Str(e["rule_id"]), cap = Str(e["capability"]);
        if (rule?.EndsWith("-public-metrics-route-review", StringComparison.Ordinal) == true || rule?.EndsWith("-http-listener-deployment-review", StringComparison.Ordinal) == true) return true;
        if (Tagged(e,"review:source-flow-required") && !hasFlow || rule == "csharp-http-request-uri" ||
            cap == "database_query" && Words(e,"cwe_candidates").SequenceEqual(["CWE-89"]) && (Tagged(e,"query-closure:native-local-literal") || Tagged(e,"query-closure:pg-fixed-bound-object"))) return true;
        if (rule?.StartsWith("kotlin-", StringComparison.Ordinal) == true && Str(e["context"]?["reachability"]?["state"]) == "unreachable") return true;
        if (rule == "kotlin-tls-trust-context" && CaptureText(e, "trust_managers") == "null" ||
            rule == "kotlin-xml-configuration" && CaptureText(e, "feature") == "\"http://apache.org/xml/features/disallow-doctype-decl\"" &&
            CaptureText(e, "value") == "true") return true;
        if (cap == "cookie_configuration")
        {
            var roles = new[] { "secure", "http_only", "httponly", "value" }.Where(r => e["captures"]?[r] != null).ToArray();
            if (roles.Length != 0 && roles.All(r => string.Equals(CaptureText(e,r),"true",StringComparison.OrdinalIgnoreCase) || CaptureText(e,r) == "CookieSecurePolicy.Always" || e["context"]?["literals"]?[r]?["value"]?["kind"]?.ToString() == "boolean" && (bool?)e["context"]?["literals"]?[r]?["value"]?["value"] == true)) return true;
        }
        if (cap == "tls_configuration" &&
            (rule == "csharp-tls-certificate-validation" && string.Equals(CaptureText(e,"decision"),"false",StringComparison.OrdinalIgnoreCase) ||
             rule == "php-curl-tls-validation" && Tagged(e, PhpDocument.EnabledCurlVerification) ||
             rule == "rust-reqwest-tls-verification" && e["context"]?["literals"]?["verification"]?["value"]?["value"]
                 is JsonValue flag && flag.TryGetValue<bool>(out bool disabled) && !disabled)) return true;
        string Text(bool line)
        {
            var loc = e["location"]!;
            var source = load(EvidencePath(e));
            if (line) { int n = (int)(ulong)loc["start"]!["line"]!; return source.Slice(n,n,out _).Text; }
            int lo = (int)(ulong)loc["start"]!["byte_offset"]!, hi = (int)(ulong)loc["end"]!["byte_offset"]!;
            return Encoding.UTF8.GetString(source.Bytes,lo,hi-lo);
        }
        if (Words(e,"cwe_candidates").SequenceEqual(["CWE-942"]) && rule != SourceQuestionRule)
            return !connected && !Words(e,"tags").Any(t => t is "credentials" or "credentials-enabled" or "credentialed" or "sensitive-response") &&
                !Text(false).Contains("very_permissive",StringComparison.OrdinalIgnoreCase) && !Text(false).Contains("allow_credentials(true)",StringComparison.OrdinalIgnoreCase);
        if (cap == "cryptographic_hash" && Str(e["kind"]) == "security_configuration" && !connected)
        {
            string local = (Str(e["enclosing_symbol"]) + " " + Text(true)).ToLowerInvariant();
            string expanded = local + " " + string.Join(' ',e["captures"]?.AsObject().Select(p => Str(p.Value?["text"])?.ToLowerInvariant()) ?? []);
            bool purpose = Words(e,"tags").Any(t => t is "password" or "password-storage" or "credential" or "security-purpose" or "authentication" or "signature") ||
                new[] { "password","passwd","secret","token","nonce","signature","signing","authenticate","verify","integrity","hmac","credential" }.Any(expanded.Contains);
            string? literal = KnownString(e, "algorithm") ? Str(e["context"]!["literals"]!["algorithm"]!["value"]!["value"]) : null;
            var captured = CaptureText(e, "algorithm");
            string? algo = (literal ?? (PlainQuoted(captured) ? captured![1..^1] : null) ??
                Str(e["symbol_resolution"]?["canonical"])?.Split('.').ElementAtOrDefault(3))?.Replace("-","").ToLowerInvariant();
            bool suitable = algo is "sha256" or "sha384" or "sha512" or "sha3256" or "sha3384" or "sha3512" or "blake2b" or "blake2s" or
                "sha256managed" or "sha384managed" or "sha512managed" or "sha256cng" or "sha384cng" or "sha512cng" or "sha256cryptoserviceprovider" or "sha384cryptoserviceprovider" or "sha512cryptoserviceprovider";
            return !purpose || rule == "csharp-hash-algorithm-selection" && suitable && !local.Contains("password") && !local.Contains("passwd");
        }
        return false;
    }

    private static bool QueryOnlyRedirect(JsonObject candidate, JsonNode source, JsonNode sink, Dictionary<string,SourceFile> files)
    {
        if (Str(source["rule_id"]) != "csharp-aspnet-controller-parameter-source" || Str(sink["rule_id"]) != "csharp-controller-http-redirect") return false;
        string expression = CaptureText(sink,"location") ?? "";
        int open = expression.IndexOf('('), close = expression.LastIndexOf(')');
        if (open < 1 || close <= open) return false;
        string method = MarkerToken().Match(expression[..open].Trim()).Value;
        var args = expression[(open+1)..close].Split(',',StringSplitOptions.TrimEntries);
        string? parameter = CaptureText(source,"parameter");
        if (method.Length == 0 || args.Count(a => a == parameter) != 1 || !args.All(Identifier)) return false;
        var definitions = new List<string>();
        var candidatePaths = Objects(candidate["steps"]).Select(EvidencePath).ToHashSet(StringComparer.Ordinal);
        var owners = candidatePaths.Where(path => files[path].Language == Language.Csharp).Select(path => Encoding.UTF8.GetString(SourceText.ReadBytes(files[path]))).ToArray();
        foreach (var file in files.Values.Where(f => f.Language == Language.Csharp && new FileInfo(f.FullPath).Length <= 512 * 1024))
        {
            SourceText text;
            try { text = new(file); } catch (InvalidDataException) { continue; }
            string code = Encoding.UTF8.GetString(text.Bytes);
            if (!code.Contains(method, StringComparison.Ordinal)) continue;
            var tree = new SyntaxTree(Language.Csharp, text.Bytes);
            foreach (var sym in Symbols.FromTree(tree,text).Where(s => s.Name == method && s.AstKind == "method_declaration"))
            {
                int offset = sym.Location.Start.ByteOffset;
                if (candidatePaths.Contains(file.Relative) || owners.Any(owner => OwnsReceiver(owner, method, code, Encoding.UTF8.GetString(text.Bytes, 0, offset))))
                    definitions.Add(Encoding.UTF8.GetString(text.Bytes, offset, sym.Location.End.ByteOffset - offset));
            }
        }
        if (definitions.Count != 1) return false;
        string definition = definitions[0];
        int decl = definition.IndexOf(method + "(",StringComparison.Ordinal);
        if (decl < 0) return false;
        int start = decl+method.Length+1, end = definition.IndexOf(')',start);
        if (end < 0) return false;
        string? target = definition[start..end].Split(',').ElementAtOrDefault(System.Array.IndexOf(args,parameter));
        if (target == null) return false;
        target = MarkerToken().Match(target.Trim()).Value;
        if (!Identifier(target)) return false;
        var lines = definition[(end+1)..].Split('\n').Select(l => l.Trim()).Where(l => !l.StartsWith("//",StringComparison.Ordinal) && ContainsToken(l,target)).ToArray();
        return lines.Length > 0 && lines.All(l => FixedQueryUse(l,target));

        static string? Namespace(string code) => code.Split('\n').Select(l => l.Trim().TrimStart('\ufeff')).FirstOrDefault(l => l.StartsWith("namespace ", StringComparison.Ordinal))?[10..].TrimEnd(' ', '{', ';');
        static bool Declares(string code, string name) => code.Split('\n').Select(l => string.Join(' ', l.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)))
            .Any(l => new[] { "class ", "struct ", "record ", "interface " }.Any(k => l.Contains(k + name, StringComparison.Ordinal)));
        static bool OwnsReceiver(string caller, string method, string definition, string prefix)
        {
            var receivers = Regex.Matches(caller, @"([A-Za-z_][A-Za-z0-9_]*)\." + Regex.Escape(method) + @"\(").Select(m => m.Groups[1].Value).Distinct().ToArray();
            if (receivers.Length != 1) return false;
            string receiver = receivers[0];
            var lines = caller.Split('\n');
            string? ns = Namespace(definition);
            bool imports = ns != null && (Namespace(caller) == ns || lines.Any(l => l.Trim().TrimStart('\ufeff') == $"using {ns};"));
            if (char.IsUpper(receiver[0]) && !Declares(caller,receiver) && Declares(prefix,receiver) && imports) return true;
            var types = new HashSet<string>();
            foreach (var line in lines)
            {
                if (line.TrimStart().StartsWith("//",StringComparison.Ordinal)) continue;
                int hit = line.IndexOf(receiver, StringComparison.Ordinal);
                if (hit <= 0 || !char.IsWhiteSpace(line[hit-1])) continue;
                string before = line[..hit].TrimEnd(), after = line[(hit+receiver.Length)..].TrimStart();
                if (before.AsSpan().ContainsAny('=', '(') || after.Length == 0 || after[0] is not (';' or '=' or ',' or ')')) continue;
                string? type = before.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Split('.').Last();
                if (type is {Length: > 0} && char.IsUpper(type[0])) types.Add(type);
            }
            return types.Count == 1 && Declares(definition,types.First()) && (ns == null || imports || caller.Contains(ns + "." + types.First(),StringComparison.Ordinal));
        }
        static bool Identifier(string s) => s.Length > 0 && (char.IsAsciiLetter(s[0]) || s[0]=='_') && s.All(c => char.IsAsciiLetterOrDigit(c) || c=='_');
        static bool ContainsToken(string line, string name) => Regex.IsMatch(line,@"\b" + Regex.Escape(name) + @"\b",RegexOptions.CultureInvariant);
        static bool FixedQueryUse(string line,string name)
        {
            if (AbsoluteUrlFormat(line) is not { } format) return false;
            var (literal, values) = format;
            int query = literal.IndexOf('?');
            if (query < 0) return false;
            if (values.Count(a => a==name)!=1 || !values.All(Identifier)) return false;
            string placeholder = "{" + System.Array.IndexOf(values,name);
            return !literal[..query].Contains(placeholder) && literal[(query+1)..].Contains(placeholder);
        }
    }

    private static (string Literal, string[] Values)? AbsoluteUrlFormat(string line)
    {
        string compact = string.Concat(line.Where(c => !char.IsWhiteSpace(c)));
        const string call = "string.Format(\"";
        int start = compact.IndexOf(call, StringComparison.Ordinal);
        if (start < 0) start = compact.IndexOf("String.Format(\"", StringComparison.Ordinal);
        if (start < 0) return null;
        start += call.Length;
        int end = compact.IndexOf('"', start);
        if (end < 0 || !compact.AsSpan(end + 1).StartsWith(",") || !compact.EndsWith(");", StringComparison.Ordinal)) return null;
        string literal = compact[start..end];
        if (!literal.StartsWith("http://", StringComparison.Ordinal) && !literal.StartsWith("https://", StringComparison.Ordinal)) return null;
        return (literal, compact[(end + 2)..^2].Split(','));
    }

    private static bool RedirectHelperControlsAuthority(string expression, string parameter, List<JsonObject> facts)
    {
        int open = expression.IndexOf('('), close = expression.LastIndexOf(')');
        if (open < 1 || close <= open || expression.AsSpan(open + 1, close - open - 1).ContainsAny('(', ')')) return false;
        var arguments = expression[(open + 1)..close].Split(',', StringSplitOptions.TrimEntries);
        if (arguments.Count(a => a == parameter) != 1) return false;
        int slot = System.Array.IndexOf(arguments, parameter);
        string method = MarkerToken().Match(expression[..open].Trim()).Value;
        if (method.Length == 0) return false;
        foreach (var fact in facts.Where(f => Str(f["role"]) == "helper_definition_context" && Str(f["symbol"]) == method))
        {
            string definition = Str(fact["excerpt"])!;
            int declaration = definition.IndexOf(method + "(", StringComparison.Ordinal);
            if (declaration < 0) continue;
            int start = declaration + method.Length + 1, end = definition.IndexOf(')', start);
            if (end < 0 || definition[start..end].Split(',').ElementAtOrDefault(slot) is not { } argument) continue;
            string local = MarkerToken().Match(argument.Trim()).Value;
            if (local.Length == 0) continue;
            foreach (string line in SourceLines(definition[(end + 1)..]))
            {
                if (line.TrimStart().StartsWith("//", StringComparison.Ordinal) || AbsoluteUrlFormat(line) is not { } format) continue;
                string authority = format.Literal[(format.Literal.IndexOf("://", StringComparison.Ordinal) + 3)..].Split('/', '?', '#')[0];
                foreach (var (index, value) in format.Values.Index())
                    if (value.Equals(local, StringComparison.OrdinalIgnoreCase) && authority.Contains("{" + index + "}")) return true;
            }
        }
        return false;
    }
}
