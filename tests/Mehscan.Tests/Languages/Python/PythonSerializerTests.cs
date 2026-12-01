using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonSerializerTests
{
    [Fact]
    public void LinksWritableSerializerFieldsAndTheFinalModelAssignment()
    {
        using var source = new TestRepository();
        source.Write("service/models.py", """
            from django.db import models

            class Account(models.Model):
                role = models.CharField()
                is_staff = models.BooleanField()
            """);
        source.Write("service/serializers.py", """
            from rest_framework import serializers
            from .models import Account

            class Editable(serializers.ModelSerializer):
                class Meta:
                    model = Account
                    fields = ("role", "is_staff")
                    read_only_fields = ("is_staff",)

            class Protected(serializers.ModelSerializer):
                class Meta:
                    model = Account
                    fields = ("role", "is_staff")
                    read_only_fields = ("role", "is_staff")
            """);
        source.Write("service/views.py", """
            from rest_framework.request import Request
            from .models import Account
            from .serializers import Editable, Protected

            def edit(request: Request):
                account = Account.objects.get(pk=1)
                pending = Editable(account, data=request.data)
                if pending.is_valid():
                    pending.save()
                protected = Protected(account, data=request.data)
                protected.is_valid(raise_exception=True)
                protected.save()
                account.role = request.data["role"]
                account.is_staff = request.data["is_staff"]
                account.is_staff = False
                account.save()
            """);
        var report = source.Evidence();
        var byId = report.Evidence.OfType<PythonEvidence>().ToDictionary(row => row.Id);
        var writes = report.SecurityPaths!.Where(path => path.CweCandidates.Contains("CWE-915"))
            .Select(path => byId[path.SinkEvidenceId]).ToArray();
        Assert.Equal(2, writes.Length);
        var serialized = Assert.Single(writes, row => row.RuleId == "python-drf-sensitive-serializer-write");
        Assert.Contains(serialized.Context.OperandFacts!, fact => fact.Value == "writable fields: role" && fact.Location.Path == "service/serializers.py");
        var assigned = Assert.Single(writes, row => row.RuleId == "python-django-sensitive-field-mutation");
        Assert.Equal("account.role", assigned.Captures!["operation"].Text);
    }
}
