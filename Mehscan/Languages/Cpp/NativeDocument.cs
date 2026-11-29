using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed partial class NativeDocument(SourceFile file, SourceText source, SyntaxTree tree, bool recovered)
{
    internal const string SqlResearchTag = "native-query:unresolved-operand-origin";
    internal const string CompileTimeFormatTag = "native-format:compile-time-shape";
    private NativeCallIndex? names;
    private ConditionalAvailability? conditional;
    private NativeLiterals? literals;
    private NativeReachability? flow;
    private LocalBufferCapacity? buffers;
    private NativeCallIndex Names => names ??= new(tree);
    private ConditionalAvailability Conditions => conditional ??= new(source.Bytes, tree, file.BuildSymbols);
    private NativeLiterals Literals => literals ??= new(tree, Names);
    private NativeReachability Flow => flow ??= new(tree, Names, Literals);
    private readonly Dictionary<string, int> evidenceIndices = new(StringComparer.Ordinal);
    internal string FullPath => file.FullPath;
    private Language SyntaxLanguage => tree.Language;
    internal List<CallEvidence> Evidence { get; } = [];
    internal List<DirectPath> Paths { get; } = [];

    private readonly record struct Call(int Node, int Callee, string Name, int[] Args)
    {
        internal int Arg(int i) => Args != null && i < Args.Length ? Args[i] : -1;
    }

    private string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    private string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    private bool Is(int n, ReadOnlySpan<byte> text) => n >= 0 && tree.Text(n).SequenceEqual(text);
    private int Field(int n, string field) => tree.Field(n, field);
    private int Parent(int n) => n < 0 ? -1 : tree[n].Parent;
    private int Ancestor(int n, string kind) => tree.Ancestors(n).FirstOrDefault(a => Kind(a) == kind, -1);
    private int Function(int n) => tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "function_definition" or "lambda_expression", -1);
    private IEnumerable<int> Children(int n) => tree.Children(n).Where(i => tree[i].Named && !tree[i].Extra);
    private IEnumerable<int> Within(int scope, string kind)
    {
        for (int n = scope + 1; scope >= 0 && n < tree[scope].Next; n++)
            if (Kind(n) == kind) yield return n;
    }
    private bool Inside(int node, int scope) => scope >= 0 && node >= scope && node < tree[scope].Next;
    private bool WellFormed(int n)
    {
        if (n < 0 || tree[n].HasError || tree[n].Missing) return false;
        if (!recovered) return true;
        foreach (int ancestor in tree.Ancestors(n))
        {
            if (tree[ancestor].Kind == ushort.MaxValue) return false;
            // An intact function can supply its own lexical context inside a recovered file.
            if (Kind(ancestor) == "function_definition" && !tree[ancestor].HasError) break;
        }
        return true;
    }
    private Availability Available(int n) => Conditions.At(tree[n].Start, tree[n].End);
    private bool Applicable(int n) => WellFormed(n) && Available(n).State != "excluded" && Flow.At(n).State != "unreachable";
    private bool HasText(ReadOnlySpan<byte> value) => source.Bytes.AsSpan().IndexOf(value) >= 0;
    private Location Locate(int n) => source.Locate(tree[n].Start, tree[n].End);
    private SourceMatch Match(int n) => source.Match(tree[n].Start, tree[n].End, false);
    private bool Covers(int from, int to) => Conditions.Covers(tree[from], tree[to]);

    private Call Site(int n)
    {
        int callee = Field(n, "function");
        return callee < 0 ? new(n, -1, "", []) : new(n, callee, Text(callee), Children(Field(n, "arguments")).ToArray());
    }

    private int Unwrap(int n)
    {
        while (Kind(n) is "parenthesized_expression" or "condition_clause")
            n = Children(n).FirstOrDefault(-1);
        return n;
    }

    internal void Collect(PatternSet<RulePattern> rules, NativeSourceProject project)
    {
        foreach (var hit in Scanner.Matches(tree, source, rules, true, null)) CollectCatalog(hit);
        IndexEvidence();
        if (tree.Language == Language.Cpp) CollectCppFileStreams();
        CollectCallRelationships();
        CollectNativeStreamInputs();
        LinkLocalInputs();
        CollectArithmetic();
        CollectCopyRelationships(project);
        CollectInvalidationContracts(project);
        if (tree.Language == Language.Cpp)
        {
            CollectCppOwnership();
            CollectContainerReviews();
        }
    }

    internal void DeduplicatePaths()
    {
        if (Paths.Count > 1)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            Paths.RemoveAll(path => !seen.Add(path.Id));
        }
    }

    private void CollectCatalog(Scanner.Hit hit)
    {
        if (!WellFormed(hit.Node)) return;
        int function = Field(hit.Node, "function");
        var rule = hit.Rule.Definition;
        string? canonical = null;
        if (rule.Capability == "buffer_write")
        {
            if (function < 0) return;
            canonical = Names.CallName(hit.Node, function);
            int arity = NativeCallIndex.Arity(canonical ?? Text(function).Trim());
            if (arity == 0 || arity != Names.ArgumentCount(hit.Node)) return;
        }
        else if (function >= 0 && !CatalogApi(hit.Node, function, rule.Id)) return;

        var captures = new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
        var facts = new Dictionary<string, LiteralFact>(StringComparer.Ordinal);
        foreach (var (role, variable) in hit.Rule.Captures)
        {
            if (hit.Matcher.CaptureFirstNode(variable) is not int operand || !WellFormed(operand)) continue;
            captures.Add(role, Match(operand));
            facts.Add(role, Literals.Evaluate(operand));
            if (role == "format" && rule.Capability == "format_string_output" && CompileTimeFormat(operand))
                rule = rule with { Tags = [..rule.Tags, CompileTimeFormatTag] };
        }
        var call = Make(hit.Node, rule.Id, rule.Kind, rule.Capability, rule.Cwe, rule.Tags,
            "ast-grep 0.45.1", captures, facts, rule.Confidence, rule.Version, function, canonical);
        if (call.Capability == "database_query" && call.CweCandidates.AsSpan().SequenceEqual(["CWE-89"]) &&
            captures.TryGetValue("query", out var query) && facts["query"].Value is not StringLiteral)
        {
            captures["dynamic_operand"] = query;
            call = call with { Tags = [..call.Tags, SqlResearchTag] };
        }
        if (canonical is "memcpy" or "memmove" or "strncpy" or "strncat" && call.Availability.State != "excluded" &&
            captures.TryGetValue("destination", out var destination) && NativeCallIndex.Identifier(destination.Text))
        {
            buffers ??= new(tree, Names, Conditions, source);
            buffers.Append(hit.Node, call, canonical, Evidence);
        }
        else Evidence.Add(call);
    }

    private bool CatalogApi(int call, int function, string rule)
    {
        // The buffer catalog already applies the stricter alias-aware API resolver.
        if (rule.EndsWith("-format-string-output", StringComparison.Ordinal) ||
            rule.EndsWith("-native-external-input", StringComparison.Ordinal)) return true;
        if (rule == "cpp-extended-nosql-query")
        {
            var site = Site(call);
            return Member(site, out int collection, out _) && MongoType(collection) == "collection";
        }
        if (Kind(function) == "field_expression") return true;
        string name = Text(function);
        return !NativeCallIndex.Identifier(name) || Names.IsGlobalApi(call, name);
    }

    private bool CompileTimeFormat(int node, int depth = 0)
    {
        node = Unwrap(node);
        if (depth >= 8 || node < 0) return false;
        if (Literals.Evaluate(node).Value is StringLiteral) return true;
        if (Kind(node) == "conditional_expression")
            return CompileTimeFormat(Field(node, "consequence"), depth + 1) && CompileTimeFormat(Field(node, "alternative"), depth + 1);
        if (Kind(node) == "concatenated_string") return Children(node).All(n => CompileTimeFormat(n, depth + 1));
        if (Kind(node) != "identifier") return false;
        string name = Text(node);
        int binding = Names.BindingDeclaration(node, name);
        return binding <= 0 && name.StartsWith("PRI", StringComparison.Ordinal) && name.Length > 4 ||
            (binding < 0 || Kind(binding) == "preproc_def") && name.Any(char.IsAsciiLetterUpper) &&
            name.All(c => char.IsAsciiLetterUpper(c) || char.IsAsciiDigit(c) || c == '_');
    }

    private string? MongoType(int value, int depth = 0)
    {
        if (depth >= 4) return null;
        value = Unwrap(value);
        if (Kind(value) == "subscript_expression")
            return MongoType(Field(value, "argument"), depth + 1) switch { "client" => "database", "database" => "collection", _ => null };
        if (Kind(value) != "identifier") return null;
        int binding = Names.BindingDeclaration(value, Text(value));
        int owner = Kind(binding) == "init_declarator" ? Parent(binding) : binding;
        int type = Field(owner, "type");
        string name = Text(type).TrimStart(':');
        if (name == "auto") return MongoType(Field(binding, "value"), depth + 1);
        if (name is "collection" or "client" or "database")
            name = Names.ImportedType(type, name) ?? "";
        return name switch
        {
            "mongocxx::collection" or "mongocxx::v_noabi::collection" => "collection",
            "mongocxx::client" or "mongocxx::v_noabi::client" => "client",
            "mongocxx::database" or "mongocxx::v_noabi::database" => "database",
            _ => null
        };
    }

    private CallEvidence Make(int node, string rule, string kind, string capability, string[] cwes, string[] tags,
        string engine, Dictionary<string, SourceMatch> captures, Dictionary<string, LiteralFact> facts,
        string confidence = "high", int version = 1, int callee = -1, string? canonical = null, string[]? related = null) =>
        new(NativeEvidenceId(node, rule, engine), rule, kind, capability, confidence, cwes,
            Locate(node), Names.EnclosingSymbol(node), new(Match(callee >= 0 ? callee : node), canonical == null ? "spelling_only" : "file_local", canonical),
            captures, Available(node), Flow.At(node), facts, new("ast", engine, version), tags, related);

    private string NativeEvidenceId(int node, string rule, string engine)
    {
        var span = tree[node];
        // Older procedural passes have independently versioned ID formats.
        if (engine == CopyEngine)
            return EvidenceId.Hash("ev-", string.Create(System.Globalization.CultureInfo.InvariantCulture,
                $"{file.Relative}\0{rule}\0{span.Start}:{span.End}"));
        if (engine == RequiredStateEngine)
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{rule}:{file.Relative}:{span.Start}:{span.End}");
        string id = EvidenceId.For(file.Relative, rule, span.Start, span.End);
        return engine is RemainingEngine or BlobEngine or LoadedEngine or InvalidationEngine ? "ev_" + id[3..] : id;
    }

    private CallEvidence Observe(int node, string rule, string kind, string capability, string[] cwes, string[] tags, string engine,
        (string Role, int Node)[] operands, string[]? related = null, string confidence = "high", string? identity = null,
        int locationNode = -1, Availability? availability = null, OperandFact[]? operandFacts = null, string? canonical = null)
    {
        var captures = new Dictionary<string, SourceMatch>(operands.Length, StringComparer.Ordinal);
        var facts = new Dictionary<string, LiteralFact>(operands.Length, StringComparer.Ordinal);
        foreach (var (role, n) in operands)
        {
            if (n < 0) continue;
            captures.Add(role, Match(n));
            facts.Add(role, Literals.Evaluate(n));
        }
        if (recovered) tags = [..tags, "parse-recovery:locally-complete"];
        var item = Make(node, rule, kind, capability, cwes, tags, engine, captures, facts, confidence,
            callee: Field(node, "function"), canonical: canonical, related: related);
        if (identity != null) item = item with { Id = EvidenceId.For(file.Relative, identity, tree[node].Start, tree[node].End) };
        if (locationNode >= 0) item = item with { Location = Locate(locationNode) };
        if (availability != null) item = item with { Availability = availability };
        if (operandFacts != null) item = item with { OperandFacts = operandFacts };
        return Record(item);
    }

    private CallEvidence Record(CallEvidence item)
    {
        if (evidenceIndices.TryAdd(item.Id, Evidence.Count)) Evidence.Add(item);
        else
        {
            int index = evidenceIndices[item.Id];
            var old = Evidence[index];
            if (item.RelatedEvidence == null) return old;
            item = old with { RelatedEvidence = [..(old.RelatedEvidence ?? []).Concat(item.RelatedEvidence).Distinct(StringComparer.Ordinal)] };
            Evidence[index] = item;
        }
        return item;
    }

    private void IndexEvidence()
    {
        for (int i = 0; i < Evidence.Count; i++) evidenceIndices.TryAdd(Evidence[i].Id, i);
    }

    private void Relationship(CallEvidence producer, CallEvidence use, string[] cwes, string engine, string reason,
        CallEvidence? protection = null, PathStep[]? via = null, string keySuffix = "", string keyPrefix = "", int depth = 0)
    {
        bool safe = protection != null;
        string state = safe ? "protected" : "unknown";
        string id = EvidenceId.Hash(engine is "mehscan c-family serialized-blob extent relationship 1" or InvalidationPathEngine or RemainingPathEngine
            ? "path_" : "path-", $"{producer.Id}\0{use.Id}\0{keyPrefix}{(safe ? "Protected" : "Unknown")}{keySuffix}");
        PathStep[] steps = [Step("source", producer), .. (via ?? []),
            .. (protection == null ? [] : new[] { Step("protection", protection) }), Step("sink", use)];
        string[]? controls = protection != null ? [protection.Id] : null;
        Paths.Add(new(id, producer.Id, use.Id, use.Capability, cwes, state, steps, safe ? null : [reason], new(engine, depth), controls));
    }

    private static PathStep Step(string kind, CallEvidence evidence) => new(kind, evidence.Location, evidence.Id);

    internal static void RetainChanged(NativeDocument?[] documents, Dictionary<string, ChangedFile> changes)
    {
        bool Changed(Location location) => changes.TryGetValue(location.Path, out var changed) &&
            (changed.ChangedLines is not { Length: > 0 } lines || Scanner.Overlaps(lines, location));
        var keep = new HashSet<string>(StringComparer.Ordinal);
        foreach (var doc in documents.OfType<NativeDocument>())
        {
            doc.Paths.RemoveAll(p => !p.Steps.Any(s => Changed(s.Location)));
            foreach (var path in doc.Paths)
            {
                keep.Add(path.SourceEvidenceId);
                keep.Add(path.SinkEvidenceId);
                foreach (var step in path.Steps) if (step.EvidenceId != null) keep.Add(step.EvidenceId);
                if (path.ProtectionEvidenceIds != null) keep.UnionWith(path.ProtectionEvidenceIds);
            }
            foreach (var item in doc.Evidence)
            {
                if (!Changed(item.Location)) continue;
                keep.Add(item.Id);
                if (item.RelatedEvidence != null) keep.UnionWith(item.RelatedEvidence);
            }
        }
        foreach (var doc in documents.OfType<NativeDocument>()) doc.Evidence.RemoveAll(item => !keep.Contains(item.Id));
    }
}
