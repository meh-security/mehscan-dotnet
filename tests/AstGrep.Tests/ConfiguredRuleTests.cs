using YamlDotNet.RepresentationModel;

namespace AstGrep.Tests;

public sealed class ConfiguredRuleTests
{
    [Theory]
    [InlineData("neighbor", false)]
    [InlineData("end", true)]
    public void HasRespectsTheSelectedFieldAndSearchDepth(string stopBy, bool findsNestedName)
    {
        var tree = new SyntaxTree(Language.Javascript,
            "const result = make(leaf); const leaf = make(other);"u8.ToArray());
        var declarations = Nodes(tree, "variable_declarator");
        Assert.Equal(2, declarations.Length);
        var rule = Rule($"""
            has:
              field: value
              stopBy: {stopBy}
              kind: identifier
              regex: '^leaf$'
            """);

        Assert.Equal(findsNestedName, rule.Matches(new(tree), declarations[0]));
        Assert.False(rule.Matches(new(tree), declarations[1]));
    }

    [Theory]
    [InlineData("neighbor", false)]
    [InlineData("end", true)]
    public void InsideChecksTheFieldAtTheMatchingAncestor(string stopBy, bool findsNestedValue)
    {
        var tree = new SyntaxTree(Language.Javascript, "const leaf = make(leaf);"u8.ToArray());
        int declaration = Assert.Single(Nodes(tree, "variable_declarator"));
        int name = tree.Field(declaration, "name");
        int value = tree.Field(declaration, "value");
        var nested = Nodes(tree, "identifier").Last();
        Assert.Contains(value, tree.Ancestors(nested));
        var rule = Rule($"""
            inside:
              field: value
              stopBy: {stopBy}
              kind: variable_declarator
            """);

        Assert.True(rule.Matches(new(tree), value));
        Assert.Equal(findsNestedValue, rule.Matches(new(tree), nested));
        Assert.False(rule.Matches(new(tree), name));
    }

    [Fact]
    public void FailedCompositeAndNegatedRulesRestoreCaptures()
    {
        var tree = new SyntaxTree(Language.Javascript, "pair(left, right);"u8.ToArray());
        int call = Assert.Single(Nodes(tree, "call_expression"));
        var context = new MatchContext(tree);
        var rule = Rule("""
            any:
              - all:
                  - pattern: pair($VALUE, $_)
                  - regex: '^absent'
              - not:
                  pattern: pair($VALUE, $_)
              - pattern: pair($_, $VALUE)
            """);

        Assert.True(rule.Matches(context, call));
        Assert.Equal("right", context.Value("VALUE"));
    }

    [Fact]
    public void RustOutlineFiltersNestedFunctionsAndTransformsSignatures()
    {
        var tree = new SyntaxTree(Language.Rust, """
            pub mod ledger {
                pub fn total(value: i32) -> i32
                {
                    fn normalize(value: i32) -> i32 { value }
                    normalize(value)
                }

                fn hidden() {}
            }
            """u8.ToArray());
        Assert.False(tree[0].HasError);
        var entries = Outline.Extract(tree).ToArray();

        Assert.Equal(["ledger", "total", "hidden"], entries.Select(e => e.Name));
        Assert.True(entries[0].IsExported);
        Assert.Equal("pub mod ledger", entries[0].Signature);
        Assert.Equal("ledger", entries[1].Parent);
        Assert.True(entries[1].IsPublic);
        Assert.Equal("pub fn total(value: i32) -> i32", entries[1].Signature);
        Assert.False(entries[2].IsPublic);
    }

    [Fact]
    public void RubyOutlineKeepsInstanceAndSingletonMethodsWithTheClass()
    {
        var tree = new SyntaxTree(Language.Ruby, """
            require 'date'

            class Ledger
              def self.open(name)
                name
              end

              def total(amount)
                amount
              end
            end

            def standalone(value)
              value
            end
            """u8.ToArray());
        Assert.False(tree[0].HasError);
        var entries = Outline.Extract(tree).ToArray();

        Assert.Equal(["'date'", "Ledger", "open", "total", "standalone"], entries.Select(e => e.Name));
        Assert.True(entries[0].IsImport);
        Assert.Equal("Ledger", entries[2].Parent);
        Assert.Equal("singleton_method", tree.KindName(entries[2].Node));
        Assert.Equal("Ledger", entries[3].Parent);
        Assert.Equal("method", tree.KindName(entries[3].Node));
        Assert.Null(entries[4].Parent);
    }

    private static ConfiguredRule Rule(string yaml)
    {
        var document = new YamlStream();
        document.Load(new StringReader(yaml));
        return new(Language.Javascript, (YamlMappingNode)document.Documents[0].RootNode);
    }

    private static int[] Nodes(SyntaxTree tree, string kind) =>
        Enumerable.Range(0, tree.Count).Where(i => tree.KindName(i) == kind).ToArray();
}
