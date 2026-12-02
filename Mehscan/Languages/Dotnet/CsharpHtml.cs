using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string BodyWrite = "csharp-html-output", TrustedHtml = "csharp-aspnet-explicit-html-output", HtmlEncoding = "csharp-html-encoding";
    private static readonly Lazy<PatternSet<RulePattern>> HtmlPatterns = new(() => RuleCatalog.CompileCsharp(CsharpPatternPass.Html));

    private readonly List<(int Site, int Value, DotnetEvidence Evidence)> encoders = [];

    private void CollectHtmlPatterns()
    {
        List<(int Operand, DotnetEvidence Evidence)>? sinks = null;
        foreach (var hit in Scanner.Matches(tree, source, HtmlPatterns.Value, true, null))
        {
            var rule = hit.Rule.Definition;
            string role = rule.Id == HtmlEncoding ? "value" : "content";
            if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures[role]) is not int operand) continue;
            var literal = Literal(operand);
            var capture = Capture(operand);
            List<string> tags = [.. rule.Tags];
            string kind = rule.Kind;
            if (rule.Id == TrustedHtml) AnnotateTrustedMarkup(hit.Node, capture.Text.Trim(), literal, tags);
            else if (rule.Id == BodyWrite && IsNonBrowserWriter(hit.Node))
            {
                kind = "resource";
                tags.Add("html-output:buffer-or-console-context");
            }
            int owner = EnclosingMethod(hit.Node);
            var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule.Id, tree[hit.Node].Start, tree[hit.Node].End),
                rule.Id, kind, rule.Capability, hit.Location, owner < 0 ? null : Name(owner), new() { [role] = capture },
                rule.Cwe, [.. tags], rule.Confidence, new("ast", "ast-grep 0.45.1", rule.Version),
                new(false, Reach(hit.Node), (regions ??= new(source.Bytes)).At(tree[hit.Node].Start, tree[hit.Node].End),
                    new() { [role] = literal }));
            Evidence.Add(item);
            if (!Usable(item)) continue;
            if (kind == "sanitizer") encoders.Add((hit.Node, operand, item));
            else if (kind == "sink") (sinks ??= []).Add((operand, item));
        }
        if (sinks != null) foreach (var (operand, item) in sinks) LinkInputParameters(operand, item);
    }

    private void AnnotateTrustedMarkup(int node, string operand, LiteralFact literal, List<string> tags)
    {
        bool marked = DynamicOperand(operand, literal);
        if (marked) tags.Add("review-origin:decision-critical");
        string call = Text(node);
        string context = call.Contains("bypassSecurityTrustScript") || call.Contains("template.JS(") || call.Contains("template.JSStr(") ? "script" :
            call.Contains("bypassSecurityTrustResourceUrl") ? "resource-url" :
            call.Contains("bypassSecurityTrustUrl") || call.Contains("template.URL(") ? "url" :
            call.Contains("template.CSS(") ? "style" : "html-markup";
        tags.Add("browser-interpretation:" + context);
        tags.Add("html-boundary:trusted-markup");
        if (!marked && ReviewLanguageOperand(operand, literal))
            tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
    }

    private static bool ProtectsOperand(DotnetEvidence sink, DotnetEvidence control) => sink.Capability switch
    {
        "html_output" => control.Capability == "html_encoding",
        "ldap_query" => control.Captures?.ContainsKey("value") == true && sink.Captures!.Keys.Any(role =>
            RuleCatalog.LdapValueProtections.Value[role].Any(binding => binding.Capability == control.Capability)),
        _ => false
    };

    private DotnetEvidence[]? EncoderProtections(int target, DotnetEvidence sink, DotnetEvidence input, string parameter, bool conditional)
    {
        if (encoders.Count == 0 || sink.Capability is not ("html_output" or "ldap_query")) return null;
        bool ldap = sink.Capability == "ldap_query";
        List<DotnetEvidence>? matches = null;
        foreach (var (site, value, item) in encoders)
        {
            if (!ProtectsOperand(sink, item)) continue;
            if (sink.EnclosingSymbol != null && item.EnclosingSymbol != null && sink.EnclosingSymbol != item.EnclosingSymbol) continue;
            if ((conditional || ldap) && !EncoderAttached(site, target, requireLocalValue: ldap)) continue;
            if ((!conditional || ldap) && (!IdentifierNodes(value).Any(n => Text(n) == parameter) ||
                input.EnclosingSymbol != null && item.EnclosingSymbol != null && input.EnclosingSymbol != item.EnclosingSymbol)) continue;
            (matches ??= []).Add(item);
        }
        return matches?.ToArray();
    }

    private bool EncoderAttached(int site, int target, bool requireLocalValue = false)
    {
        if (site >= target && site < tree[target].Next) return true;
        foreach (int n in tree.Ancestors(site))
        {
            string kind = Kind(n);
            if (kind is not ("assignment_expression" or "variable_declarator")) continue;
            int value = tree.Field(n, "right");
            if (value < 0) value = requireLocalValue && kind == "variable_declarator" ? Initializer(n) : tree.Field(n, "value");
            if (value < 0 || site < value || site >= tree[value].Next) continue;
            if (tree[n].End > tree[target].Start) return false;
            int left = tree.Field(n, "left");
            if (left < 0) left = tree.Field(n, "name");
            string name = Text(left);
            if (!Identifier(name) || !IdentifierNodes(target).Any(i => Text(i) == name)) return false;
            if (!requireLocalValue) return true;
            int scope = FlowScope(target);
            return FlowScope(n) == scope && BranchContains(n, target) &&
                !LocalWrites(scope).Any(write => write.Name == name && n < write.Node && write.Node < target);
        }
        return false;
    }

    private bool IsNonBrowserWriter(int node)
    {
        int fn = tree.Field(node, "function");
        if (Name(fn) != "WriteAsync") return false;
        int receiver = tree.Field(fn, "expression");
        string name = Compact(Text(receiver));
        if (name is "System.Console.Out" or "System.Console.Error" or "global::System.Console.Out" or "global::System.Console.Error") return true;
        if (name is "Console.Out" or "Console.Error" && Imports("System") && !WriterTypeShadowed("Console") &&
            BindingType(tree.Field(receiver, "expression")) == null) return true;
        string? type = BindingType(receiver);
        return type is "System.IO.StringWriter" or "global::System.IO.StringWriter" ||
            type == "StringWriter" && Imports("System.IO") && !WriterTypeShadowed(type);
    }

    private HashSet<string>? writerTypeNames;
    private bool WriterTypeShadowed(string name)
    {
        if (writerTypeNames == null)
        {
            writerTypeNames = new(StringComparer.Ordinal);
            for (int n = 0; n < tree.Count; n++)
                if (Kind(n) is "class_declaration" or "struct_declaration" or "type_parameter") writerTypeNames.Add(Name(n));
        }
        return writerTypeNames.Contains(name);
    }

    private int OwnerType(int node) => tree.Ancestors(node).FirstOrDefault(i => Kind(i) is "class_declaration" or
        "interface_declaration" or "record_declaration" or "enum_declaration" or "struct_declaration", -1);

    private string? BindingType(int site)
    {
        if (site < 0) return null;
        string spelling = Text(site);
        bool member = spelling.StartsWith("this.", StringComparison.Ordinal);
        string name = member ? spelling[5..] : spelling;
        if (!Identifier(name)) return null;
        int local = -1, field = -1;
        foreach (int decl in ReceiverDeclarations(name))
        {
            if (FindAncestor(decl, "field_declaration") >= 0 && OwnerType(decl) == OwnerType(site))
            {
                if (field < 0) field = decl;
                continue;
            }
            if (member || tree[decl].End > tree[site].Start) continue;
            int block = tree.Ancestors(decl).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement"
                or "using_statement" or "fixed_statement" or "switch_section", -1);
            if (block >= 0 && site < tree[block].Next && site >= block || Kind(decl) == "parameter" && FlowScope(decl) == FlowScope(site)) local = decl;
        }
        int selected = local < 0 ? field : local;
        if (selected < 0) return null;
        int type = tree.Field(selected, "type");
        if (type < 0) type = tree.Field(tree[selected].Parent, "type");
        return type >= 0 ? Text(type) : null;
    }
}
