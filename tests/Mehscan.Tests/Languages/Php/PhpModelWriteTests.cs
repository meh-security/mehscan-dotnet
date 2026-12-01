using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Php.Tests;

public sealed class PhpModelWriteTests
{
    [Fact]
    public void GroupsTheReturnedModelPredicatesAndTheAttributeWriteWithItsInheritedPermission()
    {
        using var repo = new TestRepository();
        using var output = new TestRepository();
        repo.Write("routes/web.php", """
            <?php
            use Demo\Editor;
            use Illuminate\Support\Facades\Route;
            Route::patch('/{collection}/{slug}', [Editor::class, 'update']);
            Route::get('/preview/{slug}', [Editor::class, 'preview']);
            """);
        repo.Write("app/Editor.php", """
            <?php
            namespace Demo;
            use Illuminate\Http\Request;
            final class Editor extends PolicyController {
                public function __construct(private Catalogue $catalogue, private Service $service) {}
                public function update(Request $request, string $collection, string $slug) {
                    $item = $this->catalogue->lookup($collection, $slug);
                    $this->checkEditPermission($item);
                    $this->service->update($item, $request->all());
                }
                public function preview(string $slug): Item {
                    return $this->catalogue->lookup('public', $slug);
                }
            }
            """);
        repo.Write("app/PolicyController.php", """
            <?php
            namespace Demo;
            use Illuminate\Support\Facades\Gate;
            class PolicyController {
                protected function checkEditPermission(Item $item): void { Gate::authorize('edit', $item); }
            }
            """);
        repo.Write("app/Catalogue.php", """
            <?php
            namespace Demo;
            use Illuminate\Database\Eloquent\Builder;
            use Illuminate\Database\Eloquent\Model;
            class Item extends Model {}
            final class Catalogue {
                public function lookup(string $collection, string $slug): Item {
                    $item = Item::query()->whereHas('collection', function (Builder $builder) use ($collection) {
                        $builder->where('slug', $collection);
                    })->where('slug', $slug)->first();
                    if (is_null($item)) { throw new \RuntimeException(); }
                    return $item;
                }
            }
            """);
        repo.Write("app/Service.php", """
            <?php
            namespace Demo;
            final class Service {
                public function __construct(private Store $store) {}
                public function update(Item $item, array $fields): Item {
                    $item = $this->store->persist($item, $fields);
                    return $item;
                }
            }
            final class Store {
                public function persist(Item $item, array $fields): Item {
                    $item->fill($fields);
                    $item->save();
                    return $item;
                }
            }
            """);

        var report = repo.Evidence(workers: 2);
        var rows = report.Evidence.OfType<PhpEvidence>().ToDictionary(row => row.Id);
        var selected = report.SecurityPaths!.Where(path => path.Provenance.Engine == PhpDocument.ModelWritePath).ToArray();
        Assert.Equal(["$collection", "$slug"], selected.Select(path => rows[path.SourceEvidenceId].Captures["field"].Text).Order());
        Assert.All(selected, path =>
        {
            Assert.Equal("update", rows[path.SourceEvidenceId].EnclosingSymbol);
            Assert.Equal("persist", rows[path.SinkEvidenceId].EnclosingSymbol);
            Assert.Equal("propagated", path.State);
            Assert.Contains(path.Steps, step => step.Symbol == PhpDocument.ModelAuthorization && step.Location.Path == "app/PolicyController.php");
        });
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var queue = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Grouping: "implementation"));
        var group = Assert.Single(queue["groups"]!.AsArray(), item => (string?)item?["grouping_basis"] == "model_write")!;
        Assert.Equal(3, (int)group["review_count"]!);
        Assert.Equal(["CWE-639", "CWE-915"], group["cwe_candidates"]!.AsArray().Select(cwe => (string)cwe!));
        Assert.Contains(queue["groups"]!.AsArray(), item => (string?)item?["path"] == "app/Catalogue.php");
        Assert.Contains(repo.Reviews()["reviews"]!.AsArray().SelectMany(review => review!["facts"]!.AsArray()),
            fact => (string?)fact?["role"] == "php_model_authorization_context" && (string?)fact?["location"]?["path"] == "app/PolicyController.php");
    }

    [Fact]
    public void RetainsTheRouteBoundModelAndTheFormRequestAuthorizationAtTheTransactionWrite()
    {
        using var repo = new TestRepository();
        repo.Write("routes/api.php", """
            <?php
            use Demo\Editor;
            use Illuminate\Support\Facades\Route;
            Route::patch('/items/{item}', [Editor::class, 'update']);
            Route::put('/items/{item}', [Editor::class, 'update']);
            """);
        repo.Write("app/EditRequest.php", """
            <?php
            namespace Demo;
            use Illuminate\Foundation\Http\FormRequest;
            use Illuminate\Support\Facades\Gate;
            final class EditRequest extends FormRequest {
                public function authorize(): bool { return Gate::allows('edit', $this->item); }
            }
            """);
        repo.Write("app/Editor.php", """
            <?php
            namespace Demo;
            use Illuminate\Database\Eloquent\Model;
            use Illuminate\Support\Facades\DB;
            class Item extends Model {}
            final class Editor {
                public function update(EditRequest $request, Item $item) {
                    return $this->persist($item, $request);
                }
                private function persist(Item $item, EditRequest $request) {
                    $item->fill($request->validated());
                    DB::transaction(function () use ($item) { $item->save(); });
                }
            }
            """);
        var report = repo.Evidence();
        var path = Assert.Single(report.SecurityPaths!, path => path.Provenance.Engine == PhpDocument.ModelWritePath);
        var origin = Assert.Single(report.Evidence.OfType<PhpEvidence>(), row => row.Id == path.SourceEvidenceId);
        Assert.Equal("update", origin.EnclosingSymbol);
        Assert.Equal("$item", origin.Captures["field"].Text);
        Assert.Equal(2, path.Steps.Count(step => step.Location.Path == "routes/api.php"));
        Assert.Contains(path.Steps, step => step.Symbol == PhpDocument.FormAuthorization && step.Location.Path == "app/EditRequest.php");
        var assignment = Assert.Single(repo.Reviews()["reviews"]!.AsArray(), review =>
            review?["candidate"]?["cwe_candidates"] is JsonArray cwes && cwes.Any(cwe => (string?)cwe == "CWE-915"))!;
        var helper = Assert.Single(assignment["facts"]!.AsArray(), fact => (string?)fact?["role"] == "php_form_request_authorization_context")!;
        Assert.Equal("app/EditRequest.php", (string?)helper["location"]?["path"]);
        Assert.Contains("Gate::allows", (string)helper["excerpt"]!);
        Assert.Contains(assignment["facts"]!.AsArray(), fact => (string?)fact?["role"] == "php_model_persistence_context" &&
            ((string?)fact?["excerpt"])?.Contains("$item->save()", StringComparison.Ordinal) == true);
        Assert.Null(assignment["decision_facts"]?["effective_controls"]);
    }
}
