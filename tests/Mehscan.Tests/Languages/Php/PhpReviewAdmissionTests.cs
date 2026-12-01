using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Php.Tests;

public sealed class PhpReviewAdmissionTests
{
    [Fact]
    public void KeepsCodeRelativeIncludesAndCitesWritersOutsideTheSelectedFiles()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("lib/entry.php", """
            <?php
            function first() { require __DIR__ . '/mode.php'; }
            function second() { require __DIR__ . '/fixed.php'; }
            function choose() { require __DIR__ . '/' . $_GET['view']; }
            """);
        source.Write("lib/mode.php", "<?php return 'mode';");
        source.Write("lib/fixed.php", "<?php return 'fixed';");
        source.Write("lib/setup.php", """
            <?php
            namespace Demo;
            use function \copy as publish;
            publish('/srv/staged', __DIR__ . '/mode.php');
            """);
        var scope = ChangeRequest.Read(source.Repository, null, source.Write("selected.txt", "lib/entry.php\n"), null, false, "files", "full");
        var scan = source.Evidence(scope);
        var bound = Assert.Single(scan.Evidence.OfType<PhpEvidence>(),
            e => e.RuleId == "php-file-inclusion" && e.EnclosingSymbol == "first");
        Assert.Contains(bound.Context.OperandFacts!, fact => fact.Role == "include_target_writer" && fact.Location.Path == "lib/setup.php");
        Assert.DoesNotContain(scan.Evidence.OfType<PhpEvidence>().Single(e => e.EnclosingSymbol == "second").Context.OperandFacts!,
            fact => fact.Role == "include_target_writer");
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, scope, null, null, out _);
        Assert.Equal(1, Count(inventory, "value", "filesystem_read"));
        Assert.Equal(3, Count(inventory, "comprehensive", "filesystem_read"));
    }

    [Fact]
    public void KeepsAnUnlinkedQueryNextToAnOpenPathAndClosesOnlyFixedQueryAlternatives()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("catalog.php", """
            <?php
            function search(PDO $pdo, string $otherQuery, bool $preview) {
                $pdo->query($_GET['query']);
                $pdo->query($otherQuery);
                $pdo->query($preview ? 'SELECT label FROM catalog' : 'SELECT label FROM archive');
            }
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Equal(1, Count(inventory, "value", "database_query"));
        Assert.Equal(2, Count(inventory, "comprehensive", "database_query"));
        var scan = source.Evidence();
        var proof = Assert.Single(scan.Evidence.OfType<PhpEvidence>(),
            e => e.Context.OperandFacts?.Any(f => f.RemainingChecks.Contains(PhpDocument.FixedSqlProof)) == true);
        Assert.Contains("'SELECT label FROM archive'", proof.Captures["query"].Text);
    }

    [Fact]
    public void KeepsBoundHtmlProducersAndDistinguishesQuotedAttributeContexts()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("card.phtml", """
            <button title="<?= $label ?>" onclick="<?= $action ?>">Open</button>
            <?php
            function lookup(PDO $db) { return $db->query('SELECT notice FROM alerts')->fetchColumn(); }
            function render(PDO $db, bool $empty) {
                $message = lookup($db);
                if ($empty) { $message = ''; }
                echo $message;
                $message = 'replaced';
                echo $message;
            }
            function appendUnresolved($replace) {
                $content = $_GET['notice'];
                $content .= $replace($content);
                echo $content;
            }
            function aliasUnresolved() {
                $content = $_GET['notice'];
                $alias =& $content;
                $alias = 'replaced';
                echo $content;
            }
            """);
        var scan = source.Evidence();
        var outputs = scan.Evidence.OfType<PhpEvidence>().Where(e => e.RuleId == "php-html-output").ToArray();
        var stored = Assert.Single(outputs, e => e.Context.OperandFacts?.Any(f => f.Kind == "local_operand_origin") == true);
        Assert.Contains(stored.Context.OperandFacts!, f => f.Value == "stored_data_read" && f.Location.Start.Line == 3);
        Assert.Contains(outputs, e => e.Context.OperandFacts?.Any(f => f.Value == "html_quoted_attribute") == true);
        Assert.Contains(outputs, e => e.Context.OperandFacts?.Any(f => f.Value == "active_attribute:onclick") == true);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Equal(1, Count(inventory, "value", "html_output"));
        Assert.Equal(5, Count(inventory, "comprehensive", "html_output"));
        Assert.Empty(scan.SecurityPaths!);
    }

    private static int Count(string inventory, string selection, string capability)
    {
        JsonObject queue = ReviewBundles.InventoryList(inventory, new(Selection: selection, Capability: capability));
        return (int)queue["matching_count"]!;
    }
}
