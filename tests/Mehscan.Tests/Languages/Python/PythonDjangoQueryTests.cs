using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonDjangoQueryTests
{
    [Fact]
    public void FollowsGeneratedRoutesAndOwnedLookupResultsThroughNestedModelExports()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("service/models/__init__.py", "from .records import *\n");
        source.Write("service/models/records.py", """
            from django.db.models import Model

            __all__ = ("Record", "Container")

            class Record(Model):
                pass

            class Container(Model):
                pass
            """);
        source.Write("service/views.py", """
            from django.shortcuts import get_object_or_404
            from django.views.generic import View
            from .models import *

            class PermissionMixin:
                def dispatch(self, request, *args, **kwargs):
                    if denied(request):
                        return rejected()
                    return super().dispatch(request, *args, **kwargs)

            class InspectRecord(PermissionMixin, View):
                queryset = Record.objects.all()

                def load_record(self, key):
                    return get_object_or_404(self.queryset, pk=key)

                def get(self, request, pk):
                    record = self.load_record(pk)
                    return Container.objects.filter(record=record).first()

            class OpaqueDispatch:
                def dispatch(self, request, *args, **kwargs):
                    return substituted(request)

            class OpaqueView(OpaqueDispatch, View):
                def get(self, request, pk):
                    return request.GET["ignored"]
            """);
        source.Write("service/patterns.py", """
            from django.urls import path
            from .views import InspectRecord, OpaqueView

            def routes():
                return [path("<int:pk>/", InspectRecord.as_view()), path("opaque/<int:pk>/", OpaqueView.as_view())]
            """);
        source.Write("service/urls.py", """
            from django.urls import include, path
            from .patterns import routes

            urlpatterns = [path("records/", include(routes()))]
            """);

        var scopeFile = source.Write("generated-files.txt", "service/views.py\n");
        var scope = ChangeRequest.Read(source.Repository, null, scopeFile, null, false, "files", "full");
        var report = source.Evidence(scope);
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        var handler = Assert.Single(evidence, row => row.RuleId == "python-django-handler-entrypoint");
        var route = Assert.Single(handler.Context.HttpRoutes!);
        Assert.Equal(("GET", "/records/<int:pk>/", "unknown"), (route.Method, route.Path, route.Access));
        Assert.Contains(handler.Context.OperandFacts!, fact => fact.Location.Path == "service/urls.py");
        Assert.Contains(handler.Context.OperandFacts!, fact => fact.Location.Path == "service/patterns.py");
        var loader = Assert.Single(evidence, row => row.RuleId == PythonDocument.DjangoResource && row.EnclosingSymbol == "load_record");
        Assert.Contains(loader.Context.OperandFacts!, fact => fact.Value == "declared view queryset");
        var lookup = Assert.Single(evidence, row => row.RuleId == PythonDocument.DjangoResource && row.EnclosingSymbol == "get");
        var path = Assert.Single(report.SecurityPaths!, row => row.SinkEvidenceId == lookup.Id);
        Assert.Contains(path.Steps, step => step.Symbol == "call return value");

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, scope, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "resource_access"));
        Assert.Equal(0, (int)value["matching_count"]!);
    }

    [Fact]
    public void BindsModelSelectorsAcrossAReExportAndKeepsWritesOutOfSelectorFlow()
    {
        using var source = new TestRepository();
        source.Write("service/models/__init__.py", "from .records import *\n");
        source.Write("service/models/records.py", """
            from django.db.models import Model, QuerySet

            __all__ = ("Record", "Lookalike")

            class RecordSet(QuerySet):
                pass

            class Record(Model):
                objects = RecordSet.as_manager()

            class Lookalike:
                objects = something
            """);
        source.Write("service/views.py", """
            from django.views.decorators.http import require_POST
            from .models import Record as Entry, Lookalike

            @require_POST
            def edit(incoming, key):
                selected = Entry.objects.filter(pk=key)
                selected.first()
                selected.update(name=incoming.POST.get("new_name"))
                Entry.objects.filter(pk=key, owner=incoming.user).first()
                Lookalike.objects.get(pk=key)
                Entry.objects.raw(incoming.POST.get("statement"))
                Entry.objects.raw("SELECT name FROM app_record WHERE id = %s", params=[key])
            """);
        source.Write("service/urls.py", """
            from django.urls import path
            from .views import edit
            writes = [path("records/<int:key>", edit)]
            urlpatterns = [] + writes
            """);

        var scopeFile = source.Write("files.txt", "service/views.py\n");
        var scope = ChangeRequest.Read(source.Repository, null, scopeFile, null, false, "files", "full");
        var report = source.Evidence(scope);
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        var reads = evidence.Where(e => e.RuleId == PythonDocument.DjangoResource).ToArray();
        Assert.Equal(2, reads.Length);
        Assert.All(reads, e =>
        {
            Assert.Equal("key", e.Captures!["filter"].Text);
            Assert.Contains(e.Context.OperandFacts!, fact => fact.Role == "orm_model" && fact.Location.Path == "service/models/records.py");
        });
        Assert.Equal("owner_scoped", Assert.Single(evidence, e => e.RuleId == "python-django-orm-owner-scoped-control").Context.ResourcePolicy!.State);
        Assert.Equal(2, report.SecurityPaths!.Count(path => path.Capability == "resource_access"));
        Assert.Single(report.SecurityPaths!, path => path.Capability == "database_query");
        Assert.Single(evidence.Where(e => e.RuleId == "python-extended-django-query"),
            row => row.Context.OperandFacts!.Any(fact => fact.RemainingChecks.Contains(PythonDocument.FixedSqlProof)));
    }
}
