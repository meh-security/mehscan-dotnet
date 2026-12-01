using Mehscan.Testing;

namespace Mehscan.Php.Tests;

public sealed class PhpFrameworkTests
{
    [Fact]
    public void KeepsTypedRepositoryHandoffsAndTheTransactionSave()
    {
        using var source = new TestRepository();
        source.Write("routes/web.php", """
            <?php
            use Illuminate\Support\Facades\Route;
            use Demo\Catalog;
            Route::patch('/inventory/{sku}', [Catalog::class, 'update'])->middleware('auth');
            """);
        source.Write("app/Catalog.php", """
            <?php
            namespace Demo;
            use Illuminate\Http\Request;
            use Illuminate\Database\Eloquent\Model;

            final class Item extends Model {}

            final class Catalog {
                public function __construct(private Store $store) {}
                public function update(Request $request, string $sku) {
                    $this->store->change($sku, $request->all());
                }
            }
            """);
        source.Write("app/Store.php", """
            <?php
            namespace Demo;
            use Illuminate\Support\Facades\DB;

            final class Store {
                public function change(string $sku, array $fields) {
                    $this->inspect($fields);
                    $model = Item::where('sku', $sku)->firstOrFail();
                    $this->write($model, $fields);
                    $this->reset($fields);
                    $this->writeAfterReset($model, $fields);
                }
                private function inspect(array $data): void {}
                private function reset(array &$data): void { $data = []; }
                private function write(Item $model, array $fields): void {
                    $model->fill($fields);
                    DB::transaction(function () use ($model) { $model->save(); });
                }
                private function writeAfterReset(Item $model, array $fields): void { $model->fill($fields); }
            }
            """);

        var selected = source.Write("selected.txt", "app/Store.php\n");
        var scope = ChangeRequest.Read(source.Repository, null, selected, null, false, "files", "full");
        var scan = source.Evidence(scope);
        Assert.Equal("app/Store.php", Assert.Single(scan.Coverage).Path);
        var evidence = scan.Evidence.OfType<PhpEvidence>().ToDictionary(row => row.Id);
        var fill = Assert.Single(evidence.Values, row => row.RuleId == PhpDocument.ModelFill.Id);
        Assert.Equal("write", fill.EnclosingSymbol);
        Assert.Contains(fill.Context.OperandFacts!, fact => fact.Role == "model_persistence");
        Assert.Equal("authenticated", Assert.Single(fill.Context.HttpRoutes!).Access);
        var path = Assert.Single(scan.SecurityPaths!, path => path.SinkEvidenceId == fill.Id && path.CweCandidates.SequenceEqual(["CWE-915"]));
        Assert.Equal("app/Catalog.php", evidence[path.SourceEvidenceId].Location.Path);
        Assert.Equal(2, path.Steps.Count(step => step.Kind == "alias"));
        Assert.Single(scan.SecurityPaths!, path => path.SinkEvidenceId == fill.Id && path.CweCandidates.SequenceEqual(["CWE-639"]));
        Assert.DoesNotContain(evidence.Values, row => row.Capability == "database_query");
    }

    [Fact]
    public void MapsLiteralBladeCallsWithoutAnalyzingEscapedOrCommentedMarkers()
    {
        using var source = new TestRepository();
        using var inventoryOutput = new TestRepository();
        source.Write("app/Read.php", """
            <?php
            use Illuminate\Support\Facades\Route;
            Route::get('/preview', function () {
                return view('cards.preview', ['message' => $_GET['label']]);
            });
            """);
        source.Write("resources/views/cards/preview.blade.php", """
            <p>Résumé {!! $message !!}</p>
            {{-- {!! $_GET['ignoredComment'] !!} --}}
            @verbatim
            {!! $_GET['ignoredVerbatim'] !!}
            @endverbatim
            <p>@{!! $_GET['ignoredEscape'] !!}</p>
            <p>{{ $_GET['escapedDefault'] }}</p>
            <script>const selected = '{!! $initialSelection !!}';</script>
            <p {!! $hidden ? 'hidden' : '' !!}>Fixed attributes</p>
            """);

        var scan = source.Evidence();
        var rows = scan.Evidence.OfType<PhpEvidence>().ToArray();
        var output = Assert.Single(rows, row => row.RuleId == "php-html-output" && row.Captures["content"].Text == "$message");
        Assert.Equal(3, rows.Count(row => row.RuleId == "php-html-output"));
        Assert.Equal("$message", output.Captures["content"].Text);
        Assert.Equal(1, output.Location.Start.Line);
        Assert.Equal(15, output.Location.Start.Column);
        Assert.Contains(output.Context.OperandFacts!, fact => fact.Role == "template_caller" && fact.Location.Path == "app/Read.php");
        Assert.Contains(output.Context.OperandFacts!, fact => fact.Kind == "output_context" && fact.Value == "html_text");
        Assert.Single(scan.SecurityPaths!, path => path.SinkEvidenceId == output.Id);

        string inventory = Path.Combine(inventoryOutput.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "html_output"));
        var comprehensive = ReviewBundles.InventoryList(inventory,
            new(Selection: "comprehensive", Capability: "html_output", Grouping: "implementation"));
        Assert.Equal(1, (int)value["matching_count"]!);
        Assert.Equal(2, (int)comprehensive["matching_review_count"]!);
        Assert.Equal(1, (int)comprehensive["implementation_count"]!);
    }

    [Fact]
    public void TracksSymfonyLocalRoutePolicyAndPhpIniWithoutInferringRuntimeValues()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("app/Notes.php", """
            <?php
            namespace Demo;
            use Doctrine\ORM\EntityManagerInterface;
            use Symfony\Component\HttpFoundation\Request;
            use Symfony\Component\Routing\Attribute\Route as Endpoint;
            use Symfony\Component\Security\Http\Attribute\IsGranted;

            #[Endpoint('/notes')]
            #[IsGranted('ROLE_READER')]
            final class Notes {
                #[Endpoint(path: '/{slug}', methods: ['GET'])]
                public function read(Request $request, string $slug) {
                    file_get_contents($request->query->get('template'));
                    echo (int) $slug;
                }
            }

            #[Endpoint('/notes/write', methods: ['POST'])]
            final class SaveNote {
                #[Endpoint('')]
                public function write(EntityManagerInterface $manager, Note $note) {
                    $manager->persist($note);
                    $manager->flush();
                }
                #[Endpoint('/preview')]
                public function preview(FakeManager $manager, Note $note) {
                    $manager->persist($note);
                    $manager->flush();
                }
            }
            """);
        source.Write("config/php.ini", "; defaults in this checkout\nallow_url_fopen = Off\nfile_uploads = On\n");

        var scan = source.Evidence();
        var evidence = scan.Evidence.OfType<PhpEvidence>().ToArray();
        var handler = Assert.Single(evidence, row => row.RuleId == PhpDocument.FrameworkEntry.Id && row.EnclosingSymbol == "read");
        var route = Assert.Single(handler.Context.HttpRoutes!);
        Assert.Equal("GET", route.Method);
        Assert.Equal("/notes/{slug}", route.Path);
        Assert.Equal("role_restricted", route.Access);
        var stream = Assert.Single(evidence, row => row.RuleId == "php-url-stream-read");
        Assert.Contains(stream.Context.OperandFacts!, fact => fact.Location.Path == "config/php.ini" && fact.Value == "allow_url_fopen = Off");
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == stream.Id);
        var echo = Assert.Single(evidence, row => row.RuleId == "php-html-output");
        Assert.Contains(echo.Context.OperandFacts!, fact => fact.Kind == "numeric_output");
        var write = Assert.Single(evidence, row => row.RuleId == PhpDocument.SymfonyWrite.Id);
        Assert.Equal("write", write.EnclosingSymbol);
        Assert.Contains(write.Context.OperandFacts!, fact => fact.Role == "mutation_producer");

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Equal(0, (int)ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "html_output"))["matching_count"]!);
    }
}
