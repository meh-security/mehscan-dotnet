using System.Text;

namespace AstGrep.Tests;

public sealed class GrammarSyntaxTests
{
    [Fact]
    public void CPreprocessorBranchesPreserveFunctionAndSubscriptFields()
    {
        var tree = Parse(Language.C, """
            #if defined(ENABLED)
            int read(const int *items, int index) { return items[index]; }
            #endif
            """);
        int function = Node(tree, "function_definition", "int read(const int *items, int index) { return items[index]; }");
        Assert.Equal("preproc_if", tree.KindName(tree[function].Parent));
        Assert.Equal("read(const int *items, int index)", Text(tree, tree.Field(function, "declarator")));
        int subscript = Node(tree, "subscript_expression", "items[index]");
        Assert.Equal("items", Text(tree, tree.Field(subscript, "argument")));
        Assert.Equal("index", Text(tree, tree.Field(subscript, "index")));
    }

    [Fact]
    public void CppTemplatesAndRawStringsKeepTheirOwnSyntax()
    {
        var tree = Parse(Language.Cpp, """
            namespace notes {
            template <class T> T identity(T value) { return value; }
            auto caption = R"tag(café "quoted" )other")tag";
            }
            """);
        int function = Node(tree, "function_definition", "T identity(T value) { return value; }");
        Assert.Equal("template_declaration", tree.KindName(tree[function].Parent));
        int literal = Node(tree, "raw_string_literal", "R\"tag(café \"quoted\" )other\")tag\"");
        Assert.Equal(literal, tree.Field(tree[literal].Parent, "value"));
    }

    [Fact]
    public void CSharpMultiDollarRawInterpolationKeepsDoubleBraces()
    {
        var tree = Parse(Language.Csharp, """"
            class Notes
            {
                string Render(string name) => $$"""café {{name}} 🌱""";
            }
            """");
        int literal = Node(tree, "interpolated_string_expression", "$$\"\"\"café {{name}} 🌱\"\"\"");
        int interpolation = Node(tree, "interpolation", "{{name}}");
        Assert.Equal(literal, tree[interpolation].Parent);
        Assert.Contains(tree.Children(interpolation), child => tree.KindName(child) == "identifier" && Text(tree, child) == "name");
    }

    [Fact]
    public void GoGenericReceiversAndSelectCasesRetainFieldNames()
    {
        var tree = Parse(Language.Go, """
            package notes
            type Queue[T any] struct { items chan T }
            func (q Queue[T]) Next() T {
                select {
                case item := <-q.items:
                    return item
                }
            }
            """);
        int parameters = Node(tree, "type_parameter_list", "[T any]");
        Assert.Equal("type_parameters", tree.FieldName(parameters));
        int receiver = Node(tree, "parameter_list", "(q Queue[T])");
        Assert.Equal(receiver, tree.Field(tree[receiver].Parent, "receiver"));
        int receive = Node(tree, "receive_statement", "item := <-q.items");
        Assert.Equal(receive, tree.Field(tree[receive].Parent, "communication"));
    }

    [Fact]
    public void HtmlClosesListItemsImplicitlyAndKeepsScriptRawText()
    {
        var tree = Parse(Language.Html, """<ul><li>first<li>second</ul><script>if (a < b) alert("café")</script>""");
        int first = Node(tree, "element", "<li>first");
        int second = Node(tree, "element", "<li>second");
        Assert.Equal(tree[first].Parent, tree[second].Parent);
        Assert.Equal(tree[first].End, tree[second].Start);
        int script = Node(tree, "raw_text", """if (a < b) alert("café")""");
        Assert.Equal("script_element", tree.KindName(tree[script].Parent));
    }

    [Fact]
    public void JavaRecordComponentsAndTextBlocksKeepTheirRanges()
    {
        var tree = Parse(Language.Java, """"
            record Note(String name) {
                String label() {
                    return """
                        café
                        """;
                }
            }
            """");
        int parameters = Node(tree, "formal_parameters", "(String name)");
        int record = tree[parameters].Parent;
        Assert.Equal("record_declaration", tree.KindName(record));
        Assert.Equal(parameters, tree.Field(record, "parameters"));
        int literal = Node(tree, "string_literal", "\"\"\"\n            café\n            \"\"\"");
        Assert.Equal("return_statement", tree.KindName(tree[literal].Parent));
    }

    [Fact]
    public void JavaScriptDistinguishesDivisionFromRegexInsideJsx()
    {
        var tree = Parse(Language.Javascript, """
            const ratio = 12 / 3
            const tile = <Tile title={/a+/gi.test(label) ? `café ${label}` : label} />
            """);
        int division = Node(tree, "binary_expression", "12 / 3");
        Assert.Equal("/", Text(tree, tree.Field(division, "operator")));
        int attribute = Node(tree, "jsx_attribute", "title={/a+/gi.test(label) ? `café ${label}` : label}");
        Assert.Contains(attribute, tree.Ancestors(Node(tree, "regex", "/a+/gi")));
        Assert.Contains(attribute, tree.Ancestors(Node(tree, "template_substitution", "${label}")));
    }

    [Fact]
    public void TypeScriptKeepsMappedTypesAndSatisfiesExpressions()
    {
        var tree = Parse(Language.Typescript, """
            type Optional<T> = { [K in keyof T]?: T[K] };
            const model = { title: 'café' } satisfies Optional<{ title: string }>;
            """);
        int mapped = Node(tree, "mapped_type_clause", "K in keyof T");
        Assert.Contains(tree.Ancestors(mapped), i => tree.KindName(i) == "type_alias_declaration");
        int satisfies = Node(tree, "satisfies_expression", "{ title: 'café' } satisfies Optional<{ title: string }>");
        Assert.Equal(satisfies, tree.Field(tree[satisfies].Parent, "value"));
    }

    [Fact]
    public void TsxDistinguishesGenericArrowsFromTypedJsxElements()
    {
        var tree = Parse(Language.Tsx, """
            const identity = <T,>(value: T): T => value;
            const grid = <Grid<Row> items={rows} />;
            """);
        int arrow = Node(tree, "arrow_function", "<T,>(value: T): T => value");
        Assert.Equal("<T,>", Text(tree, tree.Field(arrow, "type_parameters")));
        int grid = Node(tree, "jsx_self_closing_element", "<Grid<Row> items={rows} />");
        Assert.Equal("<Row>", Text(tree, tree.Field(grid, "type_arguments")));
        Assert.Equal("items={rows}", Text(tree, tree.Field(grid, "attribute")));
    }

    [Fact]
    public void PhpTracksAttributesAndNullsafeCallsAfterHtml()
    {
        var tree = Parse(Language.Php, """
            <p>Résumé</p>
            <?php
            #[Route('/notes')]
            function title($note) {
                return $note?->title() ?? 'café';
            }
            ?>
            """);
        int attributes = Node(tree, "attribute_list", "#[Route('/notes')]");
        Assert.Equal(attributes, tree.Field(tree[attributes].Parent, "attributes"));
        int call = Node(tree, "nullsafe_member_call_expression", "$note?->title()");
        Assert.Equal(call, tree.Field(tree[call].Parent, "left"));
    }

    [Fact]
    public void PythonDedentsAfterAFormattedMatchArm()
    {
        var tree = Parse(Language.Python, """
            def title(value):
                match value:
                    case ("note", name):
                        return f"café {name!r}"
                return [item for item in value]
            """);
        int interpolation = Node(tree, "interpolation", "{name!r}");
        Assert.Contains(tree.Ancestors(interpolation), i => tree.KindName(i) == "case_clause");
        int comprehension = Node(tree, "list_comprehension", "[item for item in value]");
        var parents = tree.Ancestors(comprehension).Select(tree.KindName).ToArray();
        Assert.Equal(["return_statement", "block", "function_definition", "module"], parents);
    }

    [Fact]
    public void RustMacroTokenTreesKeepRawStringsAfterNestedComments()
    {
        var tree = Parse(Language.Rust, """
            fn note<'a>(name: &'a str) -> &'a str {
                /* outer /* inner */ outer */
                format_args!(r##"café "# \ 🌱"##, name);
                name
            }
            """);
        int comment = Node(tree, "block_comment", "/* outer /* inner */ outer */");
        Assert.True(tree[comment].Extra);
        int literal = Node(tree, "raw_string_literal", """r##"café "# \ 🌱"##""");
        Assert.Equal("token_tree", tree.KindName(tree[literal].Parent));
        Assert.Equal("macro_invocation", tree.KindName(tree[tree[literal].Parent].Parent));
    }

    [Fact]
    public void KotlinConstructorAndMemberCallContinueAcrossNewlines()
    {
        var tree = Parse(Language.Kotlin, """
            import demo.Note
            class Ledger
                @Marker(")")
                private constructor(val name: String)
            fun record() {
                val note = source()
                    /* one /* two */ */
                    .label()
            }
            """);
        int constructor = Node(tree, "primary_constructor", "@Marker(\")\")\n    private constructor(val name: String)");
        Assert.Equal("class_declaration", tree.KindName(tree[constructor].Parent));
        int receiver = Node(tree, "call_expression", "source()");
        int suffix = Node(tree, "navigation_suffix", ".label");
        Assert.Equal(tree[receiver].Parent, tree[suffix].Parent);
        Assert.Equal("call_expression", tree.KindName(tree[tree[suffix].Parent].Parent));
    }

    [Fact]
    public void RubyQueuedHeredocsRetainTheirOwnInterpolationModes()
    {
        var tree = Parse(Language.Ruby, """
            note(<<~DETAIL, <<'LITERAL')
              café #{name} #@note
            DETAIL
            The text #{remains} literal.
            LITERAL
            note(%Q{final #{name}})
            """);
        int firstEnd = Node(tree, "heredoc_end", "DETAIL");
        int secondEnd = Node(tree, "heredoc_end", "LITERAL");
        int first = tree[firstEnd].Parent, second = tree[secondEnd].Parent;
        Assert.Equal("heredoc_body", tree.KindName(first));
        Assert.Equal("heredoc_body", tree.KindName(second));
        Assert.True(tree[first].Extra);
        Assert.True(tree[second].Extra);
        Assert.Equal(tree[first].End, tree[second].Start);
        Assert.Equal(["#{name}", "#@note"], tree.Children(first)
            .Where(i => tree.KindName(i) == "interpolation").Select(i => Text(tree, i)));
        Assert.Equal("\nThe text #{remains} literal.\n", Text(tree,
            Assert.Single(tree.Children(second), i => tree.KindName(i) == "heredoc_content")));
    }

    private static SyntaxTree Parse(Language language, string source)
    {
        var tree = new SyntaxTree(language, Encoding.UTF8.GetBytes(source));
        Assert.False(tree[0].HasError);
        return tree;
    }

    private static int Node(SyntaxTree tree, string kind, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        return Assert.Single(Enumerable.Range(0, tree.Count),
            i => tree.KindName(i) == kind && tree.Text(i).SequenceEqual(bytes));
    }

    private static string Text(SyntaxTree tree, int node) => Encoding.UTF8.GetString(tree.Text(node));
}
