using System.Text;

namespace AstGrep.Tests;

public sealed class ManagedSyntaxTests
{
    [Theory]
    [InlineData(Language.C, "int value = 1;")]
    [InlineData(Language.Cpp, "template <typename T> T identity(T value) { return value; }")]
    [InlineData(Language.Csharp, "class Example { string Caption => $\"{42}\"; }")]
    [InlineData(Language.Csharp, "class Example { string Caption => \"\"\"alpha\"\"\"; }")]
    [InlineData(Language.Java, "package sample; record Book(String title) { String label() { return \"café 🌱\"; } }")]
    [InlineData(Language.Go, "package example\nfunc Label[T ~string](v T) string { return `café 🌱 ` + string(v) }\n")]
    [InlineData(Language.Javascript, "const card = <div>{title}</div>;")]
    [InlineData(Language.Typescript, "interface Item { label: string }\nconst item = { label: 'é' } satisfies Item;")]
    [InlineData(Language.Tsx, "const card = <Panel title={'café'} />;")]
    [InlineData(Language.Html, "<script>const text = '<b>';</script><p>Résumé 🌱</p>")]
    public void ManagedRowsPreserveHierarchyAndUtf8Ranges(Language language, string source)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(source);
        var tree = new SyntaxTree(language, bytes);
        Assert.False(tree[0].HasError);
        Assert.Equal(-1, tree[0].Parent);
        Assert.Equal(tree.Count, tree[0].Next);
        Assert.Equal(bytes, tree.Text(0).ToArray());

        for (int index = 0; index < tree.Count; index++)
        {
            var row = tree[index];
            Assert.InRange(row.Next, index + 1, tree.Count);
            Assert.InRange(row.Start, 0, row.End);
            Assert.InRange(row.End, row.Start, bytes.Length);
            Assert.False(row.Missing);
            Assert.False(string.IsNullOrEmpty(tree.KindName(index)));
            int nextChild = index + 1;
            foreach (int child in tree.Children(index))
            {
                Assert.Equal(nextChild, child);
                Assert.Equal(index, tree[child].Parent);
                Assert.InRange(tree[child].Start, row.Start, row.End);
                Assert.InRange(tree[child].End, row.Start, row.End);
                nextChild = tree[child].Next;
            }
            Assert.Equal(row.Next, nextChild);
        }
    }

    [Fact]
    public void PythonPatternsKeepFormattedStringsAndNestedBlocksInTheUtf8Tree()
    {
        const string source = """"
            def render(user):
                if user:
                    # The indentation still belongs to the conditional suite.
                    send(f"""café {{hello}} {user.name!r:>12} 🌱""")
                send(r"caf\u00e9")
            """";
        var tree = new SyntaxTree(Language.Python, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);

        var matcher = new Pattern(Language.Python, "send($VALUE)").ForTree(tree);
        var captures = new List<string>();
        foreach (int _ in matcher.FindAll())
        {
            var range = Assert.IsType<CaptureRange>(matcher.Capture("VALUE"));
            captures.Add(Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        }
        Assert.Equal(["f\"\"\"café {{hello}} {user.name!r:>12} 🌱\"\"\"", "r\"caf\\u00e9\""], captures);
    }

    [Fact]
    public void RustPatternsCaptureRawStringsWithoutReadingNestedComments()
    {
        const string source = """
            /// Example containing Unicode
            fn publish() {
                /* draft /* publish("ignored"); */ ignored */
                publish(r##"café "# 🌱"##);
                publish("final");
                let scale = 1.25e2f32;
            }
            """;
        var tree = new SyntaxTree(Language.Rust, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);
        var pattern = new Pattern(Language.Rust, "publish($MESSAGE)");
        var matcher = pattern.ForTree(tree);
        var matched = new List<string>();
        foreach (int _ in matcher.FindAll())
        {
            var capture = Assert.IsType<CaptureRange>(matcher.Capture("MESSAGE"));
            matched.Add(Encoding.UTF8.GetString(tree.Source[capture.Start..capture.End]));
        }
        Assert.Equal(["r##\"café \"# 🌱\"##", "\"final\""], matched);
    }

    [Fact]
    public void PhpPatternsCaptureHeredocAndNowdocAcrossMixedMarkup()
    {
        const string source = """
            <p><?= $title ?></p>
            <?php
            render(<<<LABEL
                Résumé $title
                LABEL);
            render(<<<'PLAIN'
                $title literally
                PLAIN);
            ?>
            """;
        var tree = new SyntaxTree(Language.Php, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);
        var matcher = new Pattern(Language.Php, "<?php render($CONTENT);", "function_call_expression").ForTree(tree);
        var captures = new List<string>();
        foreach (int _ in matcher.FindAll())
        {
            var capture = Assert.IsType<CaptureRange>(matcher.Capture("CONTENT"));
            captures.Add(Encoding.UTF8.GetString(tree.Source[capture.Start..capture.End]));
        }
        Assert.Equal(2, captures.Count);
        Assert.StartsWith("<<<LABEL", captures[0]);
        Assert.Contains("Résumé $title", captures[0]);
        Assert.StartsWith("<<<'PLAIN'", captures[1]);
        Assert.Contains("$title literally", captures[1]);
    }

    [Fact]
    public void KotlinPatternsKeepMultiDollarStringsAndSkipNestedComments()
    {
        const string source = """"
            fun greet(name: String) {
                /* outer /* println("ignored") */ done */
                println($$"""café $$name $${name.uppercase()} 🌱""")
                println("done")
            }
            """";
        var tree = new SyntaxTree(Language.Kotlin, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);

        Assert.Equal(["$$\"\"\"café $$name $${name.uppercase()} 🌱\"\"\"", "\"done\""],
            CaptureValues(tree, "println($VALUE)"));
        var interpolations = Enumerable.Range(0, tree.Count)
            .Where(index => tree.KindName(index) is "interpolation_identifier_start" or "interpolation_expression_start")
            .Select(index => Encoding.UTF8.GetString(tree.Text(index)));
        Assert.Equal(["$$", "$${"], interpolations);
    }

    [Fact]
    public void RubyPatternsKeepHeredocBoundariesAndResumeAfterInterpolation()
    {
        const string source = """
            greet(<<~TEXT)
              café #{name} #@name #$0
              TEXT
            greet(%Q{résumé #{name}})
            """;
        var tree = new SyntaxTree(Language.Ruby, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);

        Assert.Equal(["<<~TEXT", "%Q{résumé #{name}}"], CaptureValues(tree, "greet($VALUE)"));
        int heredoc = Assert.Single(tree.Children(0), index => tree.KindName(index) == "heredoc_body");
        Assert.True(tree[heredoc].Extra);
        var interpolations = tree.Children(heredoc)
            .Where(index => tree.KindName(index) == "interpolation")
            .Select(index => Encoding.UTF8.GetString(tree.Text(index)));
        Assert.Equal(["#{name}", "#@name", "#$0"], interpolations);
    }

    private static List<string> CaptureValues(SyntaxTree tree, string pattern)
    {
        var matcher = new Pattern(tree.Language, pattern).ForTree(tree);
        var captures = new List<string>();
        foreach (int _ in matcher.FindAll())
        {
            var range = Assert.IsType<CaptureRange>(matcher.Capture("VALUE"));
            captures.Add(Encoding.UTF8.GetString(tree.Source[range.Start..range.End]));
        }
        return captures;
    }

    [Fact]
    public void FunctionFieldsAndAncestorsUseTheSameIndex()
    {
        var tree = new SyntaxTree(Language.Typescript, "function caption(name: string) { return name; }"u8.ToArray());
        int function = Assert.Single(tree.Children(0));
        int name = tree.Field(function, "name");
        int body = tree.Field(function, "body");

        Assert.Equal("function_declaration", tree.KindName(function));
        Assert.Equal("caption", Encoding.UTF8.GetString(tree.Text(name)));
        Assert.Equal("statement_block", tree.KindName(body));
        Assert.Equal([function, 0], tree.Ancestors(name));
        Assert.Equal(-1, tree.Field(function, "missing_field"));
    }

    [Fact]
    public void RecoveryRowsKeepOriginalByteOffsetsThroughBomAndCrLf()
    {
        var tree = new SyntaxTree(Language.Javascript,
            "\uFEFF// café 🌱\r\nconst broken = ;\r\nnotify(\"next\");\r\n"u8.ToArray());

        Assert.True(tree[0].HasError);
        int error = Assert.Single(Enumerable.Range(0, tree.Count), i => tree.KindName(i) == "ERROR");
        Assert.Equal(new CaptureRange(33, 34), new(tree[error].Start, tree[error].End));
        Assert.True(tree[error].Extra);
        Assert.True(tree[error].HasError);
        Assert.False(tree[error].Missing);

        var matcher = new Pattern(Language.Javascript, "notify($VALUE)").ForTree(tree);
        int call = Assert.Single(matcher.FindAll());
        Assert.Equal(new CaptureRange(36, 50), new(tree[call].Start, tree[call].End));
        Assert.Equal(new CaptureRange(43, 49), matcher.Capture("VALUE"));
        Assert.False(tree[call].HasError);
        Assert.Equal(tree[error].Parent, tree[call].Parent);
        Assert.Equal(call, tree.Field(tree[call].Parent, "value"));
        Assert.Equal(call, tree[error].Next);
    }

    [Fact]
    public void EndOfFileRecoveryInsertsAZeroWidthMissingChild()
    {
        var tree = new SyntaxTree(Language.Javascript, "function damaged() { notify(\"kept\");"u8.ToArray());
        Assert.True(tree[0].HasError);
        int missing = Assert.Single(Enumerable.Range(0, tree.Count), i => tree[i].Missing);
        var row = tree[missing];
        Assert.Equal("}", tree.KindName(missing));
        Assert.Equal(36, row.Start);
        Assert.Equal(row.Start, row.End);
        Assert.True(row.HasError);
        Assert.False(row.Named);
        Assert.False(row.Extra);
        Assert.Equal("statement_block", tree.KindName(row.Parent));
        Assert.Equal(missing + 1, row.Next);
        Assert.Equal("notify(\"kept\")", Encoding.UTF8.GetString(
            tree.Text(Assert.Single(new Pattern(Language.Javascript, "notify($VALUE)").ForTree(tree).FindAll()))));
    }

    [Fact]
    public void DeepTreesKeepParentAndSubtreeIndicesAfterRowStackGrowth()
    {
        const int levels = 64;
        string source = "const value = " + new string('(', levels) + "leaf" + new string(')', levels) + ";";
        var tree = new SyntaxTree(Language.Javascript, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);
        int leaf = Assert.Single(Enumerable.Range(0, tree.Count),
            i => tree.KindName(i) == "identifier" && tree.Text(i).SequenceEqual("leaf"u8));
        var wrappers = tree.Ancestors(leaf).Take(levels).ToArray();
        Assert.Equal(levels, wrappers.Length);
        int child = leaf;
        foreach (int wrapper in wrappers)
        {
            Assert.Equal("parenthesized_expression", tree.KindName(wrapper));
            Assert.Contains(child, tree.Children(wrapper));
            Assert.Equal(tree[child].Start - 1, tree[wrapper].Start);
            Assert.Equal(tree[child].End + 1, tree[wrapper].End);
            Assert.True(tree[child].Next < tree[wrapper].Next);
            child = wrapper;
        }
        Assert.Equal("value", tree.FieldName(wrappers[^1]));
    }

    [Theory]
    [InlineData(Language.Kotlin, "import demo.foo.\nimport demo.Note\nval label = \"${}\"\n",
        "val label = \"caption\"\n")]
    [InlineData(Language.Ruby, "note(<<~BODY)\ncafé #{name\n", "note(%Q{café #{name}})\n")]
    [InlineData(Language.Python, "def title(value):\n    return f\"{value!r\n",
        "def title(value):\n    return f\"{value!r}\"\n")]
    public void RecoveryDiscardsExternalScannerState(Language language, string incomplete, string valid)
    {
        var bytes = Encoding.UTF8.GetBytes(valid);
        var first = new SyntaxTree(language, bytes);
        Assert.False(first[0].HasError);
        var rows = Enumerable.Range(0, first.Count).Select(i => first[i]).ToArray();

        var broken = new SyntaxTree(language, Encoding.UTF8.GetBytes(incomplete));
        Assert.True(broken[0].HasError);
        var next = new SyntaxTree(language, bytes);

        Assert.Equal(rows, Enumerable.Range(0, next.Count).Select(i => next[i]));
        Assert.Equal(rows, Enumerable.Range(0, first.Count).Select(i => first[i]));
        Assert.True(broken[0].HasError);
    }

    [Fact]
    public void ParserReuseDoesNotChangeAnEarlierTreeAfterRecovery()
    {
        var first = new SyntaxTree(Language.Javascript, "notify('first');"u8.ToArray());
        var broken = new SyntaxTree(Language.Javascript, "function unfinished("u8.ToArray());
        var last = new SyntaxTree(Language.Javascript, "notify('last');"u8.ToArray());
        var pattern = new Pattern(Language.Javascript, "notify($VALUE)");

        Assert.True(broken[0].HasError);
        Assert.False(last[0].HasError);
        Assert.Equal("'first'", MatchValue(first, pattern));
        Assert.Equal("'last'", MatchValue(last, pattern));

        static string MatchValue(SyntaxTree tree, Pattern pattern)
        {
            var matcher = pattern.ForTree(tree);
            using var matches = matcher.FindAll().GetEnumerator();
            Assert.True(matches.MoveNext());
            var range = Assert.IsType<CaptureRange>(matcher.Capture("VALUE"));
            string text = Encoding.UTF8.GetString(tree.Source[range.Start..range.End]);
            Assert.False(matches.MoveNext());
            return text;
        }
    }
}
