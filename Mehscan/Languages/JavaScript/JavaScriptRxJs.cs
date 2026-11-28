namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string RxJsLoopTag = "callback-parameter-alias-loop-use";
    private const string RxJsJoinTag = "rxjs-fork-join-slot";

    private void CollectRxJs()
    {
        if (!moduleNames.Any(m => m.StartsWith("@angular/", StringComparison.Ordinal))) return;
        var trust = observations.Where(p => p.Value.RuleId == Label + "-angular-html-trust-bypass")
            .Select(p => (p.Key.Node, Content: operandsBySite[p.Key].GetValueOrDefault("content", -1)))
            .Where(p => p.Content >= 0).ToLookup(p => Scope(p.Node), p => p.Content);
        if (trust.Count == 0) return;

        foreach (int call in calls)
        {
            int fn = Callee(call), service = Field(fn, "object");
            if (Text(Field(fn, "property")) != "subscribe" || Kind(service) != "call_expression") continue;
            string producer = Member(Callee(service));
            bool direct = producer.StartsWith("this.", StringComparison.Ordinal);
            if (!direct && RuntimeModuleTarget(Callee(service)) != "rxjs.forkJoin") continue;

            int callback = Children(Field(call, "arguments")).FirstOrDefault(-1);
            if (Kind(callback) == "object") callback = PropertyValue(callback, "next");
            if (!Function(Kind(callback))) continue;
            int input = Parameters(callback).FirstOrDefault(Field(callback, "parameter"));

            if (direct)
            {
                if (Kind(input) != "identifier") continue;
                FollowParameter(input, false);
                if (IsAngularContentService(producer))
                    Add(RxJsLoopUses(trust[callback], input, callback), RxJsLoopTag, false, false);
            }
            else
                foreach (int binding in RxJsArrayBindings(service, input))
                    FollowParameter(binding, true);

            void FollowParameter(int binding, bool joined)
            {
                string name = Text(binding);
                Add(Uses(callback, name), "callback-parameter-use", false, joined);
                foreach (int forward in BodyNodes(callback))
                {
                    if (Kind(forward) != "call_expression" || Kind(Field(Callee(forward), "object")) != "this") continue;
                    var passed = Children(Field(forward, "arguments")).ToArray();
                    if (passed.Any(n => Kind(n) == "spread_element")) continue;
                    int slot = Array.FindIndex(passed, n => Kind(n) == "identifier" && Text(n) == name &&
                        (!joined || RxJsParameterUse(n, callback, name)));
                    if (slot < 0) continue;
                    int owner = tree.Ancestors(forward).FirstOrDefault(i => Kind(i) == "class_body", -1);
                    int method = Children(owner).FirstOrDefault(i => Kind(i) == "method_definition" &&
                        FunctionName(i) == Text(Field(Callee(forward), "property")), -1);
                    if (method < 0) continue;
                    int[] parameters = Parameters(method);
                    if (slot < parameters.Length && Kind(parameters[slot]) == "identifier")
                        Add(Uses(method, Text(parameters[slot])), "callback-parameter-local-helper-use", true, joined);
                }

                IEnumerable<int> Uses(int owner, string parameter) => trust[owner].SelectMany(Subtree)
                    .Where(i => Kind(i) == "identifier" && Text(i) == parameter && (!joined || RxJsParameterUse(i, owner, parameter)));
            }

            void Add(IEnumerable<int> uses, string tag, bool helper, bool joined)
            {
                int[] matches = uses.Distinct().Take(5).ToArray();
                if (matches.Length > 4) return;
                const string rule = "angular-rxjs-stored-source";
                foreach (int i in matches)
                {
                    var key = (Label + "-" + rule, i);
                    if (observations.ContainsKey(key)) continue;
                    string[] tags = ["angular", "rxjs", "service-response", tag,
                        helper || tag == RxJsLoopTag ? "maximum-depth-2" : "maximum-depth-1",
                        "maximum-bindings-4", "maximum-uses-per-binding-4"];
                    if (joined) tags = [.. tags, RxJsJoinTag];
                    Procedural(i, rule, "source", "stored_user_content", new() { ["value"] = i }, [], tags, "medium",
                        RxJsEngine, new("rxjs.Observable.subscribe.next", Compact(Text(fn)), "alias", "high"));
                    observations[key] = observations[key] with { EnclosingSymbol = helper ? null : Enclosing(call) };
                }
            }
        }
    }

    private IEnumerable<int> RxJsArrayBindings(int service, int pattern)
    {
        if (Kind(pattern) != "array_pattern" ||
            Children(Field(service, "arguments")).Take(2).ToArray() is not [int array] || Kind(array) != "array") yield break;
        var origins = Children(array).Take(5).ToArray();
        if (origins.Length is 0 or > 4 || origins.Any(n => Kind(n) == "spread_element")) yield break;
        bool hasElement = false;
        foreach (int n in tree.Children(array))
        {
            if (tree[n].Named && !tree[n].Extra) hasElement = true;
            if (Kind(n) != ",") continue;
            if (!hasElement) yield break;
            hasElement = false;
        }
        int slot = 0;
        foreach (int binding in tree.Children(pattern))
        {
            if (Kind(binding) == ",") { slot++; continue; }
            if (slot >= origins.Length || Kind(binding) == "rest_pattern") yield break;
            if (Kind(binding) != "identifier") continue;
            int producer = RuntimeOperand(origins[slot]);
            if (Kind(producer) == "identifier" && ValueBinding(producer) is {} b && Scope(b.Declaration) == Scope(service))
                producer = RuntimeOperand(b.Value);
            if (Kind(producer) == "call_expression" && IsAngularContentService(Member(Callee(producer)))) yield return binding;
        }
    }

    private IEnumerable<int> RxJsLoopUses(IEnumerable<int> trust, int binding, int callback)
    {
        string name = Text(binding);
        foreach (int content in trust)
        foreach (int loop in tree.Ancestors(content).TakeWhile(n => n != callback))
        {
            if (Kind(loop) != "for_in_statement" || !tree.Children(loop).Any(n => Kind(n) == "of")) continue;
            int item = Field(loop, "left"), sequence = RuntimeOperand(Field(loop, "right"));
            if (Kind(item) != "identifier" || !tree.Children(loop).Any(n => Kind(n) is "const" or "let") ||
                Kind(Field(sequence, "object")) != "this") continue;
            string property = Text(Field(sequence, "property"));
            int block = tree[loop].Parent;
            var assignments = BodyNodes(callback).TakeWhile(n => n < loop)
                .Where(n => Kind(n) is "assignment_expression" or "augmented_assignment_expression" or "update_expression")
                .Where(n =>
                {
                    int left = Field(n, Kind(n) == "update_expression" ? "argument" : "left");
                    return Kind(Field(left, "object")) == "this" && Text(Field(left, "property")) == property;
                }).Take(2).ToArray();
            if (assignments is not [int assignment] || Kind(assignment) != "assignment_expression" ||
                tree[tree[assignment].Parent].Parent != block || !RxJsParameterUse(Field(assignment, "right"), callback, name)) continue;

            string itemName = Text(item);
            foreach (int use in Subtree(content))
            {
                if (Kind(use) != "identifier" || Text(use) != itemName ||
                    Kind(tree[use].Parent) is not ("member_expression" or "subscript_expression") ||
                    Field(tree[use].Parent, "object") != use ||
                    Lookup(itemName, use) is {} shadow && Contains(loop, shadow.Scope) ||
                    writes.GetValueOrDefault(itemName, []).Any(w => w > loop && w < use && Contains(loop, w))) continue;
                yield return use;
            }
        }
    }

    private bool RxJsParameterUse(int use, int owner, string parameter)
    {
        use = RuntimeOperand(use);
        return Kind(use) == "identifier" && Text(use) == parameter && Lookup(parameter, use)?.Declaration == owner &&
            !writes.GetValueOrDefault(parameter, []).Any(w => w < use && Lookup(parameter, w)?.Declaration == owner);
    }

    private static bool IsAngularContentService(string producer) => producer.ToLowerInvariant() is
        "this.productservice.search" or "this.feedbackservice.find" or "this.userservice.find" or "this.trackorderservice.find";
}
