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
}
