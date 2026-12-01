using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonDjangoQueryTests
{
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
