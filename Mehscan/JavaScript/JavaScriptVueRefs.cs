namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal void CollectVue(VueSfc component)
    {
        Evidence.AddRange(component.Evidence);
        if (component.Refs.Count == 0) return;
        var refs = new Dictionary<string, (int Declaration, SourceMatch Tag)>(StringComparer.Ordinal);
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "variable_declarator" || tree[tree[n].Parent].Parent != 0 || !ValidSite(n)) continue;
            string name = Text(Field(n, "name"));
            int call = Field(n, "value");
            if (Kind(call) != "call_expression") continue;
            var args = Children(Field(call, "arguments")).ToArray();
            string? key = Lookup(Text(Callee(call)), n)?.Target switch
            {
                "vue.useTemplateRef" when args is [int arg] && !Text(arg).Contains('\\') => ReviewString(arg),
                "vue.ref" or "vue.shallowRef" when args.Length == 0 || args.Length == 1 && Kind(args[0]) == "null" => name,
                _ => null
            };
            if (key != null && component.Refs.TryGetValue(key, out var tag)) refs[name] = (n, tag);
        }
        if (refs.Count == 0) return;
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression")) continue;
            string target = Member(Field(n, Kind(n) == "update_expression" ? "argument" : "left"));
            string name = target.Split('.')[0];
            if ((target == name || target == name + ".value") && refs.TryGetValue(name, out var binding) &&
                Lookup(name, n)?.Declaration == binding.Declaration) refs.Remove(name);
        }
        for (int n = 1; n < tree.Count; n++)
        {
            bool assignment = Kind(n) == "assignment_expression";
            if (!assignment && Kind(n) != "call_expression") continue;
            int operation = assignment ? Field(n, "left") : Callee(n);
            string property = Text(Field(operation, "property"));
            if (assignment ? property is not ("innerHTML" or "outerHTML") : property is not ("insertAdjacentHTML" or "setHTMLUnsafe")) continue;
            int owner = Field(operation, "object");
            if (Kind(owner) == "non_null_expression") owner = Children(owner).FirstOrDefault(-1);
            if (Kind(owner) != "member_expression" || Text(Field(owner, "property")) != "value") continue;
            string name = Text(Field(owner, "object"));
            if (!refs.TryGetValue(name, out var binding) || Lookup(name, n)?.Declaration != binding.Declaration) continue;
            var args = Children(Field(n, "arguments")).ToArray();
            int slot = property == "insertAdjacentHTML" ? 1 : 0;
            int content = assignment ? Field(n, "right") : slot < args.Length ? args[slot] : -1;
            string canonical = "Element." + (assignment ? "innerHTML" : property);
            Html(n, content, "browser-dom-html-output", assignment ? Compact(Text(operation)) : canonical, canonical,
                ["browser", "dom", "html", "xss", "vue", "vue-dom-ref"]);
            if (observations.TryGetValue((Label + "-browser-dom-html-output", n), out var result) && result.Captures is {} captures)
            {
                captures["vue_dom_ref_declaration"] = Capture(binding.Declaration);
                captures["vue_dom_ref_template"] = binding.Tag;
            }
        }
    }
}
