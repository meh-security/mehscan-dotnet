namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string PasswordEngine = "ast-grep 0.45.1 + bounded-password-lifecycle";
    internal sealed record PasswordTransform(string Algorithm, string State, uint? Work, bool ConstantSalt);
    internal sealed record PasswordHelper(string Module, string Name, PasswordTransform Transform);

    private (PasswordTransform Transform, int Node, int Input, ResolvedSymbol? Symbol)? DirectPasswordTransform(int value)
    {
        for (int n = value; n >= 0 && n < tree[value].Next; n++)
        {
            if (Kind(n) != "call_expression") continue;
            string observed = Member(Callee(n));
            var target = Resolve(observed, n);
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0 || target.Name == null && observed != "hash") continue;
            string? algorithm = target.Name switch
            {
                "bcrypt.hash" or "bcrypt.hashSync" or "bcryptjs.hash" or "bcryptjs.hashSync" => "bcrypt", "argon2.hash" => "argon2",
                "crypto.scrypt" or "crypto.scryptSync" => "scrypt", "crypto.pbkdf2" or "crypto.pbkdf2Sync" => "pbkdf2", _ => null
            };
            if (target.Name == "crypto.createHash")
            {
                int update = calls.FirstOrDefault(c => Contains(value, c) && Text(Field(Callee(c), "property")) == "update", -1);
                int input = Children(Field(update, "arguments")).FirstOrDefault(value);
                return (new(QuotedRoute(args[0])?.ToLowerInvariant() ?? "unknown-fast-digest", "fast-digest", null, false), n, input, null);
            }
            if (algorithm == null && observed == "hash" && Lookup(observed, n)?.Target == null)
                return (new("bcrypt", "unknown", null, false), n, args[0], new("bcrypt.hash", observed, "unqualified", "ambiguous"));
            if (algorithm == null) continue;
            int slot = algorithm switch { "bcrypt" => 1, "pbkdf2" => 2, _ => -1 };
            uint? work = slot >= 0 && slot < args.Length && Kind(args[slot]) == "number" && uint.TryParse(Text(args[slot]).Replace("_", ""), out uint rounds) ? rounds : null;
            int salt = args.Length > 1 && algorithm is "scrypt" or "pbkdf2" ? args[1] : -1;
            bool constant = Kind(salt) == "string";
            bool random = Kind(salt) == "call_expression" && Resolve(Member(Callee(salt)), salt).Name is "crypto.randomBytes" or "crypto.randomFill";
            string state = algorithm switch
            {
                "bcrypt" when work >= 10 => "recognized", "bcrypt" when work != null => "weak-parameters", "argon2" => "recognized",
                "scrypt" when random => "recognized", "pbkdf2" when random && work >= 100000 => "recognized",
                "scrypt" or "pbkdf2" when constant => "weak-parameters", "pbkdf2" when work < 100000 => "weak-parameters", _ => "unknown"
            };
            return (new(algorithm, state, work, constant), n, args[0], new(target.Name!, observed, target.Method!, target.Method == "fully_qualified" ? "exact" : "high"));
        }
        return null;
    }

    internal IEnumerable<PasswordHelper> PasswordHelpers()
    {
        if (!moduleNames.Overlaps(["bcrypt", "bcryptjs", "argon2", "crypto"])) yield break;
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn)) || Scope(fn) != 0 || !ValidSite(fn) || !tree.Ancestors(fn).Take(3).Any(i => Kind(i) == "export_statement")) continue;
            int body = Field(fn, "body"), p = Parameters(fn).FirstOrDefault(-1);
            if (Kind(body) == "statement_block")
            {
                var statements = Children(body).ToArray();
                if (statements.Length != 1 || Kind(statements[0]) != "return_statement") continue;
                body = Children(statements[0]).FirstOrDefault(-1);
            }
            if (body < 0 || DirectPasswordTransform(body) is not {} t || Kind(p) != "identifier" || Text(t.Input) != Text(p)) continue;
            yield return new(ModuleKey(path), FunctionName(fn), t.Transform);
        }
    }

    internal void CollectPasswordStorage(ILookup<(string Module, string Name), PasswordHelper> helpers, JavaScriptImports imports, HashSet<string> modules)
    {
        foreach (int n in calls)
        {
            if (Text(Field(Callee(n), "property")) != "setDataValue" || !ValidSite(n)) continue;
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length != 2 || QuotedRoute(args[0]) != "password") continue;
            int value = args[1], input = value, transform = -1;
            ResolvedSymbol? symbol = null;
            PasswordTransform assessment = new("plaintext-or-unknown", "unknown", null, false);
            if (DirectPasswordTransform(value) is {} direct)
                (assessment, transform, input, symbol) = direct;
            else if (Kind(value) == "call_expression")
            {
                string observed = Member(Callee(value));
                if (Lookup(observed, value) is {} local && Kind(local.Value) == "arrow_function" &&
                    Kind(Field(local.Value, "body")) == "identifier" && Parameters(local.Value) is [int parameter] &&
                    Text(parameter) == Text(Field(local.Value, "body")) && Children(Field(value, "arguments")).ToArray() is [int argument])
                    input = argument;
                string? target = Resolve(observed, value).Name;
                string? module = moduleNames.Where(m => target?.StartsWith(m + ".", StringComparison.Ordinal) == true).MaxBy(m => m.Length);
                if (module != null)
                {
                    var key = imports.Candidates(path, module).Select(ModuleKey).SelectMany(k => new[] { k, k + "/index" }).FirstOrDefault(modules.Contains);
                    if (key != null && helpers[(key, target![(module.Length + 1)..])].ToArray() is [var helper])
                    {
                        assessment = helper.Transform;
                        transform = value;
                        input = Children(Field(value, "arguments")).FirstOrDefault(value);
                        symbol = new(helper.Module + "." + helper.Name, observed, observed.Contains('.') ? "alias" : "imported_namespace", "high");
                    }
                }
            }
            bool strong = assessment.State == "recognized";
            List<string> tags = ["password-lifecycle", "password-storage", "algorithm:" + assessment.Algorithm, "password-kdf:" + assessment.State];
            if (assessment.Algorithm != "plaintext-or-unknown") tags.Add("work-factor:" + (assessment.Work?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"));
            tags.Add(assessment.ConstantSalt ? "salt:constant" : "salt:not-obviously-constant");
            Dictionary<string, int> operands = new() { ["password"] = value, ["storage"] = n };
            if (transform >= 0) operands["transform"] = transform;
            string family = strong ? "password-kdf-configuration" : "password-storage-review";
            Procedural(n, family, strong ? "security_configuration" : "sink", "cryptographic_hash", operands, strong ? [] : ["CWE-916"], [.. tags], "medium", PasswordEngine, symbol);
            if (strong) continue;
            Procedural(input, "password-material", "source", "credential_material", new() { ["name"] = input }, [], ["credential", "password", "storage-input"], "medium", PasswordEngine);
            PasswordRelation((Label + "-" + family, n), observations[(Label + "-password-material", input)], "password reaches a weak or unresolved storage transform");
        }
    }

    private void PasswordRelation((string Rule, int Node) key, JavaScriptEvidence sourceItem, string transfer)
    {
        var item = observations[key];
        observations[key] = item with { RelatedEvidence = [sourceItem.Id] };
        Paths.Add(MakePath(sourceItem, item, [new("alias", item.Location, null, transfer)], null, item.CweCandidates!, false,
            "password_lifecycle_relationship_is_syntactic"));
    }

    private void CollectPasswordChanges()
    {
        int RequestOrigin(int value, int depth)
        {
            if (depth > 4 || value < 0) return -1;
            string[] member = Member(value, unwrapTypeSyntax: true).Split('.');
            if (member is ["req" or "request", "body" or "params" or "query", ..]) return value;
            int operand = RuntimeOperand(value);
            if (member.Length >= 2 && IsDestructuredExpressRequestField(member[0], operand)) return value;
            if (Kind(operand) == "identifier" && ValueBinding(operand) is {} b && Scope(b.Declaration) == Scope(operand))
                return RequestOrigin(b.Value, depth + 1);
            if (Kind(operand) == "call_expression" && Text(Field(Callee(operand), "property")) == "toString" &&
                !Children(Field(operand, "arguments")).Any())
                return RequestOrigin(Field(Callee(operand), "object"), depth + 1);
            return -1;
        }
        static bool Current(string s) => s.Contains("compare(") || s.Contains("verifycurrent") || s.Contains("checkpassword") || s.Contains("hash(current");
        static bool Reset(string s) => s.Contains("verifyresettoken(") || s.Contains("validateresettoken(");
        foreach (int n in calls)
        {
            if (Text(Field(Callee(n), "property")) != "update" || !ValidSite(n)) continue;
            int password = PropertyValue(Children(Field(n, "arguments")).FirstOrDefault(-1), "password");
            int origin = RequestOrigin(password, 0);
            if (origin < 0) continue;
            int owner = Scope(n), authority = -1, optional = -1;
            string tag = "";
            foreach (int branch in BodyNodes(owner).Where(v => Kind(v) == "if_statement" && v < n))
            {
                int condition = Field(branch, "condition"), consequence = Field(branch, "consequence");
                string s = Compact(Text(condition)).ToLowerInvariant().Trim('(', ')');
                bool contains = Contains(consequence, n), rejects = s.StartsWith('!') || s.Contains("!=") || s.Contains("==false");
                bool terminates = Kind(consequence) is "return_statement" or "throw_statement" ||
                    Kind(consequence) == "statement_block" && Children(consequence).LastOrDefault(-1) is int last && Kind(last) is "return_statement" or "throw_statement";
                if (s.StartsWith("currentpassword&&") || s.StartsWith("current_password&&") || s.StartsWith("current&&"))
                {
                    if (Current(s) && rejects && terminates) optional = condition;
                    continue;
                }
                if (contains && s.Contains("hmac(answer)") && (s.Contains("===data.answer") || s.Contains("==data.answer"))) tag = "recovery-answer";
                else if ((contains && !rejects || tree[branch].Next <= n && Contains(tree[branch].Parent, n) && terminates && rejects) && (Current(s) || Reset(s))) tag = Reset(s) ? "reset-token" : "current-credential";
                else continue;
                authority = condition;
                break;
            }
            if (authority >= 0)
            {
                string rule = Label + "-password-change-authority";
                Procedural(authority, "password-change-authority", "guard", "authentication", new() { ["authority"] = authority, ["password_change"] = n }, [],
                    ["password-lifecycle", "password-change", "rejecting-control", tag], "medium", PasswordEngine);
                var key = (rule, authority);
                observations[key] = observations[key] with { Id = EvidenceId.For(path, rule, tree[authority].Start, tree[n].End) };
                continue;
            }
            Procedural(password, "password-change-request-value", "source", "http_request_data", new() { ["name"] = password, ["origin"] = origin },
                ["CWE-20"], ["http", "request", "password-change", "bounded-request-alias"], "medium", PasswordEngine);
            Dictionary<string, int> operands = new() { ["new_password"] = password, ["password_change"] = n };
            if (optional >= 0) operands["optional_check"] = optional;
            Procedural(n, "password-change-without-reauthentication", "sink", "authentication", operands, ["CWE-620"],
                ["password-lifecycle", "password-change", "reauthentication-not-mandatory"], "medium", PasswordEngine);
            PasswordRelation((Label + "-password-change-without-reauthentication", n), observations[(Label + "-password-change-request-value", password)],
                "password update accepted without a mandatory reauthentication control");
        }
    }
}
