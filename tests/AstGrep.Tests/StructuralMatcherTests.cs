using System.Text;

namespace AstGrep.Tests;

public sealed class StructuralMatcherTests
{
    [Theory]
    [InlineData(Language.Javascript, "const note = 'é🌱';\ntrack('café');")]
    [InlineData(Language.Typescript, "const note: string = 'é🌱';\ntrack('café');")]
    [InlineData(Language.Tsx, "const note = <p>é🌱</p>;\ntrack('café');")]
    [InlineData(Language.Csharp, "class Notes { void Show() { var note = \"é🌱\"; track(\"café\"); } }")]
    public void CaptureSurvivesUtf8BeforeAndInsideTheMatch(Language language, string source)
    {
        var tree = new SyntaxTree(language, Encoding.UTF8.GetBytes(source));
        var matcher = new Pattern(language, "track($VALUE)").ForTree(tree);
        using var matches = matcher.FindAll().GetEnumerator();
        Assert.True(matches.MoveNext());
        var range = Assert.IsType<CaptureRange>(matcher.Capture("VALUE"));
        string literal = language == Language.Csharp ? "\"café\"" : "'café'";

        Assert.Equal(literal, Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        int start = Encoding.UTF8.GetByteCount(source.AsSpan(0, source.IndexOf(literal, StringComparison.Ordinal)));
        Assert.Equal(new(start, start + Encoding.UTF8.GetByteCount(literal)), range);
        int literalNode = Assert.IsType<int>(matcher.CaptureFirstNode("VALUE"));
        Assert.Equal(range.Start, tree[literalNode].Start);
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void RepeatedVariableRejectsDifferentOperandsAndRestoresCaptures()
    {
        var tree = new SyntaxTree(Language.Javascript, "pair(left, right); pair(first, first); pair(second, second);"u8.ToArray());
        var matcher = new Pattern(Language.Javascript, "pair($ITEM, $ITEM)").ForTree(tree);
        var captured = new List<string>();
        foreach (int _ in matcher.FindAll())
        {
            var range = Assert.IsType<CaptureRange>(matcher.Capture("ITEM"));
            captured.Add(Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        }

        Assert.Equal(["first", "second"], captured);
    }

    [Fact]
    public void FailedDirectMatchClearsCapturesBeforeMatcherReuse()
    {
        var tree = new SyntaxTree(Language.Javascript,
            "pair(left, left); mismatch(first, second); final(right, right);"u8.ToArray());
        var matcher = new Pattern(Language.Javascript, "$CALL($ITEM, $ITEM)").ForTree(tree);
        var calls = Enumerable.Range(0, tree.Count).Where(i => tree.KindName(i) == "call_expression").ToArray();
        Assert.Equal(3, calls.Length);

        Assert.True(matcher.Matches(calls[0]));
        Assert.Equal("pair", CaptureText(tree, matcher, "CALL"));
        Assert.Equal("left", CaptureText(tree, matcher, "ITEM"));

        Assert.False(matcher.Matches(calls[1]));
        Assert.Null(matcher.Capture("CALL"));
        Assert.Null(matcher.CaptureFirst("CALL"));
        Assert.Null(matcher.CaptureFirstNode("CALL"));
        Assert.Null(matcher.Capture("ITEM"));

        Assert.True(matcher.Matches(calls[2]));
        Assert.Equal("final", CaptureText(tree, matcher, "CALL"));
        Assert.Equal("right", CaptureText(tree, matcher, "ITEM"));
    }

    [Fact]
    public void VariadicCaptureHandlesEmptyAndNonemptyArguments()
    {
        var tree = new SyntaxTree(Language.Javascript, "log(); log(alpha, beta);"u8.ToArray());
        var matcher = new Pattern(Language.Javascript, "log($$$ARGS)").ForTree(tree);
        using var matches = matcher.FindAll().GetEnumerator();
        Assert.True(matches.MoveNext());
        Assert.Null(matcher.Capture("ARGS"));
        Assert.True(matches.MoveNext());
        var range = Assert.IsType<CaptureRange>(matcher.Capture("ARGS"));
        var first = Assert.IsType<CaptureRange>(matcher.CaptureFirst("ARGS"));
        Assert.Equal("alpha, beta", Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        Assert.Equal("alpha", Encoding.UTF8.GetString(tree.Source[first.Start..first.End]));
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void EllipsisLookaheadRollsBackAnUnsuccessfulAnchorCapture()
    {
        const string pattern = """
            function record() {
                $$$BEFORE
                let $VALUE = getValue()
                $$$AFTER
            }
            """;
        var tree = new SyntaxTree(Language.Javascript,
            "function record() { let wrong = 0; let result = getValue(); let last = 1; }"u8.ToArray());
        var matcher = new Pattern(Language.Javascript, pattern).ForTree(tree);
        using var matches = matcher.FindAll().GetEnumerator();

        Assert.True(matches.MoveNext());
        Assert.Equal("let wrong = 0;", CaptureText(tree, matcher, "BEFORE"));
        Assert.Equal("result", CaptureText(tree, matcher, "VALUE"));
        Assert.Equal("let last = 1;", CaptureText(tree, matcher, "AFTER"));
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void RepeatedEllipsesCompareSequencesAndCaptureTheFirstNode()
    {
        var tree = new SyntaxTree(Language.Javascript,
            "pair([a,b], [a,c]); pair([a, b], [a,b]); pair([], []);"u8.ToArray());
        var matcher = new Pattern(Language.Javascript, "pair([$$$VALUES], [$$$VALUES])").ForTree(tree);
        using var matches = matcher.FindAll().GetEnumerator();

        Assert.True(matches.MoveNext());
        Assert.Equal("pair([a, b], [a,b])", Encoding.UTF8.GetString(tree.Text(matches.Current)));
        Assert.Equal("a,b", CaptureText(tree, matcher, "VALUES"));
        var first = Assert.IsType<int>(matcher.CaptureFirstNode("VALUES"));
        Assert.Equal("a", Encoding.UTF8.GetString(tree.Text(first)));
        Assert.Equal(new CaptureRange(tree[first].Start, tree[first].End), matcher.CaptureFirst("VALUES"));

        Assert.True(matches.MoveNext());
        Assert.Equal("pair([], [])", Encoding.UTF8.GetString(tree.Text(matches.Current)));
        Assert.Null(matcher.Capture("VALUES"));
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void SingleMetavariableRequiresNamedNodeAndSkipsCommentTrivia()
    {
        var tree = new SyntaxTree(Language.Javascript,
            "function run() { return /* nothing */; } function value() { return /* notes */ label; }"u8.ToArray());
        var named = new Pattern(Language.Javascript, "return $VALUE").ForTree(tree);
        using var namedMatches = named.FindAll().GetEnumerator();
        Assert.True(namedMatches.MoveNext());
        Assert.Equal("label", CaptureText(tree, named, "VALUE"));
        Assert.False(namedMatches.MoveNext());

        var unrestricted = new Pattern(Language.Javascript, "return $$VALUE").ForTree(tree);
        using var matches = unrestricted.FindAll().GetEnumerator();
        Assert.True(matches.MoveNext());
        int semicolon = Assert.IsType<int>(unrestricted.CaptureFirstNode("VALUE"));
        Assert.False(tree[semicolon].Named);
        Assert.Equal(";", CaptureText(tree, unrestricted, "VALUE"));
        Assert.True(matches.MoveNext());
        Assert.Equal("label", CaptureText(tree, unrestricted, "VALUE"));
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void PatternSetSkipsAbsentLiteralsAndPreservesMatchOrder()
    {
        var tree = new SyntaxTree(Language.Typescript, "send('a'); send('b');"u8.ToArray());
        (string Name, Pattern Pattern)[] rules = [
            ("generic", new(Language.Typescript, "send($VALUE)")),
            ("specific", new(Language.Typescript, "send('b')")),
            ("absent", new(Language.Typescript, "neverCalled($VALUE)")),
            ("excluded", new(Language.Typescript, "send($OTHER)"))
        ];
        var search = new PatternSet<(string Name, Pattern Pattern)>(rules, rule => rule.Pattern)
            .ForTree(tree, rule => rule.Name != "excluded");

        Assert.Equal(3, search.ConsideredPatternCount);
        Assert.Equal(2, search.ActivePatternCount);
        Assert.Equal(
            [("generic", "send('a')"), ("generic", "send('b')"), ("specific", "send('b')")],
            search.FindAll().Select(m => (m.Value.Name, Encoding.UTF8.GetString(tree.Text(m.Node)))));
    }

    [Theory]
    [InlineData(1, false, false)]
    [InlineData(2, false, false)]
    [InlineData(3, false, false)]
    [InlineData(4, false, false)]
    [InlineData(4, true, false)]
    [InlineData(4, true, true)]
    public void PatternSetMatchesAnUnfilteredTreeWalk(int rootKinds, bool wildcard, bool filter)
    {
        var tree = new SyntaxTree(Language.Javascript, """
            function record() { send(/* note */ 'ready'); send('pending'); return count; }
            let count = 1;
            class Example {}
            """u8.ToArray());
        string[] patterns = ["send($VALUE)", "return $VALUE", "let count = $VALUE", "class Example {}"];
        var selected = patterns.Take(rootKinds).Concat(["send('ready')", "absent($VALUE)"]);
        if (wildcard) selected = selected.Prepend("$VALUE");
        var rules = selected.Select(text => (Text: text, Pattern: new Pattern(Language.Javascript, text))).ToArray();
        Assert.Equal(rootKinds, rules.Select(rule => rule.Pattern.RootKind).OfType<ushort>().Distinct().Count());
        Assert.Equal(wildcard, rules.Any(rule => rule.Pattern.RootKind is null));
        bool Include((string Text, Pattern Pattern) rule) => !filter || rule.Text.StartsWith("send(", StringComparison.Ordinal);

        var actual = new PatternSet<(string Text, Pattern Pattern)>(rules, rule => rule.Pattern).ForTree(tree, Include)
            .FindAll().Select(hit => (hit.Value.Text, hit.Node, Full: hit.Matcher.Capture("VALUE"),
                First: hit.Matcher.CaptureFirstNode("VALUE"))).ToArray();

        var independent = rules.Where(Include).OrderBy(rule => rule.Pattern.RootKind is null)
            .Select(rule => (rule.Text, Matcher: rule.Pattern.ForTree(tree))).ToArray();
        var expected = Enumerable.Range(0, tree.Count).SelectMany(node => independent
            .Where(rule => rule.Matcher.Matches(node))
            .Select(rule => (rule.Text, Node: node, Full: rule.Matcher.Capture("VALUE"),
                First: rule.Matcher.CaptureFirstNode("VALUE"))));

        Assert.NotEmpty(actual);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ContextualSelectorMatchesAnEmbeddedTsxAttribute()
    {
        var tree = new SyntaxTree(Language.Tsx, "const item = <Card label={caption} status={ready} />;"u8.ToArray());
        var matcher = new Pattern(Language.Tsx, "const sample = <Card label={$VALUE} />;", "jsx_attribute").ForTree(tree);
        using var matches = matcher.FindAll().GetEnumerator();
        Assert.True(matches.MoveNext());
        var range = Assert.IsType<CaptureRange>(matcher.Capture("VALUE"));
        Assert.Equal("caption", Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        Assert.False(matches.MoveNext());
    }

    [Fact]
    public void CompiledPatternCanBeSharedAcrossIndependentWorkers()
    {
        var pattern = new Pattern(Language.Javascript, "label($NAME)");
        var results = new string[40];
        Parallel.For(0, results.Length, index =>
        {
            var tree = new SyntaxTree(Language.Javascript, Encoding.UTF8.GetBytes($"label(value{index});"));
            var matcher = pattern.ForTree(tree);
            using var matches = matcher.FindAll().GetEnumerator();
            Assert.True(matches.MoveNext());
            var range = Assert.IsType<CaptureRange>(matcher.Capture("NAME"));
            results[index] = Encoding.UTF8.GetString(tree.Source[range.Start..range.End]);
        });
        Assert.Equal(Enumerable.Range(0, results.Length).Select(i => $"value{i}"), results);
    }

    [Fact]
    public void PatternRejectsATreeFromADifferentGrammar()
    {
        var pattern = new Pattern(Language.Javascript, "track($VALUE)");
        var tree = new SyntaxTree(Language.Typescript, "track(item);"u8.ToArray());
        Assert.Throws<ArgumentException>(() => pattern.ForTree(tree));
    }

    [Fact]
    public void OutlineCarriesTypeScriptParentAndExportContext()
    {
        var tree = new SyntaxTree(Language.Typescript, """
            export class Ledger {
                total(amount: number): number { return amount; }
            }
            """u8.ToArray());
        var outline = Outline.Extract(tree).ToArray();

        Assert.True(Assert.Single(outline, e => e.Name == "Ledger").IsExported);
        var method = Assert.Single(outline, e => e.Name == "total");
        Assert.Equal("Ledger", method.Parent);
        Assert.Contains("amount: number", method.Signature);
        Assert.Equal("method_definition", tree.KindName(method.Node));
    }

    private static string? CaptureText(SyntaxTree tree, Pattern.Matcher matcher, string variable) =>
        matcher.Capture(variable) is { } range ? Encoding.UTF8.GetString(tree.Source[range.Start..range.End]) : null;
}
