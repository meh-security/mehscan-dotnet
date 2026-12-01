using Mehscan.Testing;

namespace Mehscan.Php.Tests;

public sealed class PhpScanTests
{
    [Fact]
    public void BindsIncludedConnectionsAndSeparatesQueryTextFromBoundValues()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("db/connection.php", """
            <?php
            $connection = new PDO('sqlite::memory:');
            """);
        source.Write("web/search.phtml", """
            <?php
            namespace Catalog;
            use PDO as Database;

            function search() {
                require __DIR__ . '/../db/connection.php';
                $term = $_GET['term'];
                $connection->query('SELECT title FROM books WHERE title = ' . $term);
                $handle = $connection->prepare('SELECT title FROM books WHERE id = ?');
                $handle->execute([$_GET['id']]);
            }

            function changed(Database $connection) {
                replace_connection($connection);
                $connection->query($_GET['other']);
            }

            function system($command) {}
            function lookalike() { system($_GET['command']); }
            ?>
            """);
        var list = source.Write("selected.txt", "web/search.phtml\n");
        var scope = ChangeRequest.Read(source.Repository, null, list, null, false, "files", "full");
        var result = source.Evidence(scope);
        Assert.Equal("web/search.phtml", Assert.Single(result.Coverage).Path);
        var evidence = result.Evidence.OfType<PhpEvidence>().ToArray();
        Assert.Equal(2, evidence.Count(row => row.RuleId == "php-pdo-query"));
        Assert.Single(evidence, row => row.RuleId == "php-pdo-statement-parameters");
        Assert.DoesNotContain(evidence, row => row.RuleId == "php-command-execution");
        var path = Assert.Single(result.SecurityPaths!);
        Assert.Equal("database_query", path.Capability);
        Assert.Equal("'term'", Assert.Single(evidence, row => row.Id == path.SourceEvidenceId).Captures["field"].Text);

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, scope, null, null, out _);
        var queue = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "database_query"));
        Assert.Equal(1, (int)queue["matching_count"]!);
    }

    [Fact]
    public void KeepsCopyOperandsSeparateAndResolvesOnlyKnownCurlUrls()
    {
        using var source = new TestRepository();
        source.Write("public/index.php", """
            <?php
            namespace Catalog;
            use function \copy as duplicate;

            function move_attachment() {
                $name = $_POST['attachment'];
                duplicate('/srv/upload/' . $name, '/srv/archive/current');
            }

            function stage_outbound() {
                $client = curl_init('https://example.test/');
                curl_setopt($client, CURLOPT_URL, $_GET['target']);
                curl_exec($client);
            }

            function replaced() {
                $client = curl_init($_GET['target']);
                curl_setopt($client, CURLOPT_URL, 'https://example.test/');
                curl_setopt($client, CURLOPT_SSL_VERIFYHOST, 2);
                curl_exec($client);
            }

            function structured() {
                $json = json_decode(file_get_contents('php://input'), true);
                echo $json['title'];
            }
            """);
        var result = source.Evidence();
        var evidence = result.Evidence.OfType<PhpEvidence>().ToDictionary(row => row.Id);
        Assert.Equal(["filesystem_read", "html_output", "outbound_network_request"], result.SecurityPaths!.Select(path => path.Capability).Order());
        var request = Assert.Single(result.SecurityPaths!, path => path.Capability == "outbound_network_request");
        Assert.Equal("stage_outbound", evidence[request.SinkEvidenceId].EnclosingSymbol);
        Assert.Contains(evidence.Values, row => row.RuleId == "php-filesystem-copy-write");
        Assert.Contains(evidence.Values, row => row.RuleId == "php-http-json-field");
        var verification = Assert.Single(evidence.Values, row => row.RuleId == "php-curl-tls-validation");
        Assert.Contains(PhpDocument.EnabledCurlVerification, verification.Tags);
    }

    [Fact]
    public void DistinguishesRawQueriesAndKeepsEncoderContextOpen()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("public/read.php", """
            <?php
            use Doctrine\DBAL\Connection as Reader;
            use Illuminate\Support\Facades\DB;

            function report(Reader $connection, $unknown) {
                $connection->executeQuery($_GET['query']);
                $unknown->executeQuery($_GET['ignored']);
                DB::select('SELECT 1');
                DB::table('books')->where('active', true)->orderByRaw($_GET['order']);
                pg_query_params('SELECT title FROM books WHERE id = $1', [$_GET['id']]);
                echo htmlspecialchars($_GET['title'], ENT_QUOTES, 'UTF-8');
            }

            function process($tool) { return `$tool`; }
            """);
        var result = source.Evidence();
        var ops = result.Evidence.OfType<PhpEvidence>().ToDictionary(row => row.Id);
        Assert.Equal(2, ops.Values.Count(row => row.RuleId == "php-extended-sql-builder"));
        Assert.Single(ops.Values, row => row.RuleId == "php-extended-pgsql-query");
        Assert.Single(ops.Values, row => row.RuleId == "php-extended-sql-facade");
        Assert.Single(ops.Values, row => row.RuleId == "php-shell-command-operator");
        Assert.Equal(2, result.SecurityPaths!.Count(path => path.Capability == "database_query"));
        var html = Assert.Single(result.SecurityPaths!, path => path.Capability == "html_output");
        Assert.Equal("unknown", html.State);

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Equal(0, (int)ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "html_output"))["matching_count"]!);
        Assert.Equal(1, (int)ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "html_output"))["matching_count"]!);
    }

    [Fact]
    public void ComposesLaravelMountsAndBindsOnlyApplicableMiddleware()
    {
        using var source = new TestRepository();
        source.Write("app/Items.php", """
            <?php
            namespace Demo;
            use Illuminate\Http\Request;
            use Illuminate\Support\Facades\DB;

            class Items {
                public function show(Request $request, string $item) {
                    DB::select($request->query('text') . $item);
                }
            }
            """);
        source.Write("bootstrap/app.php", """
            <?php
            use Illuminate\Foundation\Application;
            return Application::configure()->withRouting(api: [__DIR__ . '/../routes/api.php'], apiPrefix: 'svc')->create();
            """);
        source.Write("routes/api.php", """
            <?php
            use Illuminate\Support\Facades\Route;
            Route::prefix('inventory')->middleware('auth:api')->group(base_path('routes/items.php'));
            """);
        source.Write("routes/items.php", """
            <?php
            use Illuminate\Support\Facades\Route;
            use Demo\Items;

            Route::get('/{item}', [Items::class, 'show']);
            Route::get('/public/{item}', [Items::class, 'show'])->withoutMiddleware('auth:api');
            """);
        var list = source.Write("selected.txt", "app/Items.php\n");
        var scope = ChangeRequest.Read(source.Repository, null, list, null, false, "files", "full");
        var result = source.Evidence(scope);
        var entry = Assert.Single(result.Evidence.OfType<PhpEvidence>(), row => row.RuleId == PhpDocument.FrameworkEntry.Id);
        var routes = entry.Context.HttpRoutes!.ToDictionary(route => route.Path);
        Assert.Equal("authenticated", routes["/svc/inventory/{item}"].Access);
        Assert.Equal("unknown", routes["/svc/inventory/public/{item}"].Access);
        Assert.Equal(2, result.SecurityPaths!.Count(path => path.Capability == "database_query"));
        Assert.Contains(entry.Context.OperandFacts!, fact => fact.Location.Path == "bootstrap/app.php");
    }
}
