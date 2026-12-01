using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonDrfRouterTests
{
    [Fact]
    public void ResolvesGeneratedActionSlotsAndUsesAnExplicitActionPermission()
    {
        using var source = new TestRepository();
        source.Write("project/urls.py", """
            from django.urls import include, path
            urlpatterns = [path("api/", include("portal.urls"))]
            """);
        source.Write("portal/urls.py", """
            from rest_framework.routers import SimpleRouter
            from .views import Notes
            router = SimpleRouter()
            router.register("notes", Notes, basename="note")
            urlpatterns = router.urls
            """);
        source.Write("portal/views.py", """
            from rest_framework.viewsets import ModelViewSet
            from rest_framework.decorators import action
            from rest_framework.permissions import IsAuthenticated, AllowAny
            import requests

            class Notes(ModelViewSet):
                lookup_url_kwarg = "slug"
                permission_classes = [IsAuthenticated]

                @action(detail=True, methods=["post"], url_path="preview", permission_classes=[AllowAny])
                def preview(self, incoming, slug, *args, **kwargs):
                    return requests.get(incoming.data["destination"] + slug)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        var handler = Assert.Single(evidence, row => row.RuleId == "python-django-handler-entrypoint");
        var route = Assert.Single(handler.Context.HttpRoutes!);
        Assert.Equal(("POST", "/api/notes/<slug>/preview/", "explicitly_public"), (route.Method, route.Path, route.Access));
        Assert.Equal(2, report.SecurityPaths!.Length);
        Assert.Contains(handler.Context.OperandFacts!, fact => fact.Location.Path == "project/urls.py");
    }
}
