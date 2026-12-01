using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonTemplateTests
{
    [Fact]
    public void LinksOnlyProvedTemplateSlotsAndCitesTheExternalContext()
    {
        using var source = new TestRepository();
        source.Write("portal/templates/preview.html", """
            <!-- {{ normal|safe }} -->
            {% comment %}{{ normal|safe }}{% endcomment %}
            {{ normal }}
            <p>{{ markup|safe }}</p>
            <script>window.preview = "{{ code }}";</script>
            <script>window.safe = "{{ normal|escapejs }}";</script>
            """);
        source.Write("other/templates/shared.html", "{{ markup|safe }}");
        source.Write("portal/templates/shared.html", "{{ markup }}");
        source.Write("portal/urls.py", """
            from django.urls import path
            from .views import preview
            urlpatterns = [path("preview/", preview)]
            """);
        source.Write("portal/views.py", """
            from django.shortcuts import render as template

            def preview(request):
                context = {"normal": request.POST["name"], "markup": request.POST["markup"], "code": request.POST["code"]}
                template(request, "shared.html", context)
                return template(request, "preview.html", context)
            """);
        var report = source.Evidence();
        var templates = report.Evidence.OfType<PythonEvidence>().Where(row => row.RuleId == "python-django-template-unsafe-output").ToArray();
        Assert.Equal(2, templates.Length);
        Assert.All(templates, row => Assert.Equal("portal/templates/preview.html", Assert.Single(row.Context.OperandFacts!).Location.Path));
        Assert.Equal(2, report.SecurityPaths!.Length);
        Assert.All(report.SecurityPaths!, path => Assert.Equal("html_output", path.Capability));
        var reviews = source.Reviews().ToJsonString();
        Assert.Contains("python_template_context", reviews, StringComparison.Ordinal);
    }
}
