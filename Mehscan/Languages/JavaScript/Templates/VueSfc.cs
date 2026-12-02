using System.Collections.Frozen;
using System.Text;
using AstGrep;

namespace Mehscan;

internal sealed class VueSfc
{
    internal const string Extension = ".vue";
    private const string StaticHtml = "vue-sfc-static-html-control", HtmlOutput = "vue-sfc-v-html-output";
    internal static readonly string[] RuleIds = [StaticHtml, HtmlOutput];
    internal static bool Supports(string path) => path.EndsWith(Extension, StringComparison.OrdinalIgnoreCase);
    internal Language Language { get; private set; } = Language.Javascript;
    internal byte[] Script { get; }
    internal bool Setup { get; }
    internal List<string> Gaps { get; } = [];
    internal List<JavaScriptEvidence> Evidence { get; } = [];
    internal Dictionary<string, SourceMatch> Refs { get; } = new(StringComparer.Ordinal);
    private static readonly FrozenSet<string> NativeElements =
        "a article aside audio b blockquote button canvas code dd details dialog div dl dt em fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr i iframe img input label legend li main nav ol option p pre section select small span strong summary table tbody td textarea th thead time tr ul video svg g path text".Split(' ').ToFrozenSet(StringComparer.Ordinal);

    internal VueSfc(string path, SourceText source)
    {
        Script = (byte[])source.Bytes.Clone();
        for (int i = 0; i < Script.Length; i++) if (Script[i] is not (10 or 13)) Script[i] = 32;
        if (Script.Length > 512 * 1024) { Gaps.Add("Vue SFC exceeds the 512 KiB syntax limit"); return; }

        var tree = new SyntaxTree(Language.Html, source.Bytes);
        string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
        int Child(int n, string kind) => tree.Children(n).FirstOrDefault(i => tree.KindName(i) == kind, -1);
        IEnumerable<int> Descendants(int n) => Enumerable.Range(n + 1, tree[n].Next - n - 1);
        int Value(int attr) => Descendants(attr).FirstOrDefault(i => tree.KindName(i) == "attribute_value", -1);
        Dictionary<string, string> Attributes(int tag)
        {
            var attrs = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (int attr in tree.Children(tag).Where(i => tree.KindName(i) == "attribute"))
                attrs[Text(Child(attr, "attribute_name"))] = Text(Value(attr));
            return attrs;
        }

        if (tree[0].HasError) Gaps.Add("Vue SFC HTML parser recovered syntax; valid blocks retained, Vue compiler syntax may be unsupported");
        var scripts = new List<(int Start, int End, Language Language, bool Setup)>();
        int templates = 0;
        bool recognized = false;
        foreach (int block in tree.Children(0))
        {
            int open = Child(block, "start_tag"), close = Child(block, "end_tag");
            string name = Text(Child(open, "tag_name"));
            if (name is not ("template" or "script")) continue;
            recognized = true;
            if (tree[open].HasError) { Gaps.Add($"Vue {name} opening tag is malformed"); continue; }
            if (close < 0) { Gaps.Add($"Vue {name} closing tag is missing"); continue; }
            var attrs = Attributes(open);
            if (attrs.TryGetValue("src", out var external)) { Gaps.Add($"Vue {name} src block requires external source lookup: {external}"); continue; }
            if (name == "script")
            {
                string lang = attrs.GetValueOrDefault("lang", "js");
                Language? parsed = lang switch { "js" or "jsx" or "javascript" => Language.Javascript, "ts" or "typescript" => Language.Typescript, "tsx" => Language.Tsx, _ => null };
                if (parsed == null) Gaps.Add($"Vue script language \"{lang}\" is unsupported");
                else scripts.Add((tree[open].End, tree[close].Start, parsed.Value, attrs.ContainsKey("setup")));
                continue;
            }
            if (++templates > 1) { Gaps.Add("Vue SFC has multiple top-level templates"); continue; }
            string markup = attrs.GetValueOrDefault("lang", "html");
            if (markup != "html") { Gaps.Add($"Vue template language \"{markup}\" requires preprocessing"); continue; }
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (int n in Descendants(block))
            {
                string kind = tree.KindName(n);
                if (kind is "start_tag" or "self_closing_tag")
                {
                    var tag = Attributes(n);
                    if (!tag.TryGetValue("ref", out string? key)) continue;
                    if (!seen.Add(key)) { Refs.Remove(key); continue; }
                    if (tree[n].HasError || !NativeElements.Contains(Text(Child(n, "tag_name"))) ||
                        tag.Keys.Any(k => k is "is" or ":is" or "v-bind:is" or ":ref" or "v-bind:ref" or "ref_for" or "v-bind" or "v-for") ||
                        tree.Children(n).Count(a => Text(Child(a, "attribute_name")) == "ref") != 1 ||
                        tree.Ancestors(n).TakeWhile(p => p != block).Any(p => Attributes(Child(p, "start_tag")).ContainsKey("v-for"))) continue;
                    Refs[key] = source.Match(tree[n].Start, tree[n].End, false);
                }
                else if (kind == "attribute" && tree[n].Start >= tree[open].End && tree[n].End <= tree[close].Start &&
                    Text(Child(n, "attribute_name")) == "v-html" && !tree.Ancestors(n).TakeWhile(p => p != block).Any(p => tree.KindName(p) is "script_element" or "style_element"))
                {
                    int v = Value(n);
                    if (tree[n].HasError) { Gaps.Add("Malformed Vue v-html directive"); continue; }
                    if (v < 0) { Gaps.Add("Vue v-html has no expression"); continue; }
                    if (string.IsNullOrWhiteSpace(Text(v))) { Gaps.Add("Vue v-html has an empty expression"); continue; }
                    bool literal = Constant(Text(v));
                    string rule = literal ? StaticHtml : HtmlOutput;
                    Evidence.Add(new(EvidenceId.For(path, rule, tree[n].Start, tree[n].End), rule, literal ? "literal" : "sink", "html_output",
                        source.Locate(tree[n].Start, tree[n].End), "Vue SFC template", new() { ["content"] = source.Match(tree[v].Start, tree[v].End, false) },
                        ["CWE-79"], ["browser", "vue", "vue-sfc", "trusted-markup", "explicit-raw-html", "browser-interpretation:html-markup", "html-boundary:dom-insertion"],
                        "high", new("ast", "mehscan-vue-sfc-html", 1), new(false, new("unknown"), new("unknown"), null, null), null));
                }
            }
        }
        if (scripts.Count > 1) Gaps.Add("Vue dual/multiple script scopes are not linked in this slice; script analysis omitted");
        if (scripts is [var script])
        {
            Setup = script.Setup;
            Language = script.Language;
            source.Bytes.AsSpan(script.Start, script.End - script.Start).CopyTo(Script.AsSpan(script.Start));
        }
        if (templates != 1 || scripts is not [{ Setup: true }]) Refs.Clear();
        if (!recognized) Gaps.Add("Vue SFC has no top-level template or script block; bare template/custom-block analysis is unsupported");
    }

    private static bool Constant(string expression)
    {
        var tree = new SyntaxTree(Language.Javascript, Encoding.UTF8.GetBytes("const value = (" + expression + ");"));
        if (tree[0].HasError) return false;
        int declaration = Enumerable.Range(1, tree.Count - 1).FirstOrDefault(n => tree.KindName(n) == "variable_declarator", -1);
        int value = tree.Field(declaration, "value");
        while (value >= 0 && tree.KindName(value) == "parenthesized_expression")
            value = tree.Children(value).FirstOrDefault(i => tree[i].Named && !tree[i].Extra, -1);
        return value >= 0 && (tree.KindName(value) is "string" or "number" or "true" or "false" or "null" ||
            tree.KindName(value) == "template_string" && !tree.Children(value).Any(n => tree.KindName(n) == "template_substitution"));
    }
}
