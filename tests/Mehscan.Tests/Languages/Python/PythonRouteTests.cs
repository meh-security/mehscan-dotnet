using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonRouteTests
{
    [Fact]
    public void FollowsNestedFastApiMountsThroughRelativeReExportsInAFileList()
    {
        using var source = new TestRepository();
        source.Write("svc/main.py", """
            from fastapi import FastAPI
            from .parent import api
            app = FastAPI()
            app.include_router(api, prefix="/v2")
            """);
        source.Write("svc/parent.py", """
            import fastapi as web
            from .routes import accounts
            api = web.APIRouter(prefix="/admin")
            api.include_router(accounts, prefix="/users")
            """);
        source.Write("svc/routes/__init__.py", "from .account import router as accounts\n");
        source.Write("svc/routes/account.py", """
            from fastapi import APIRouter, Depends
            router = APIRouter(prefix="/accounts")

            def can_read():
                return True

            @router.patch("/{identifier}")
            def edit(identifier, gate=Depends(can_read)):
                return identifier

            def test_other(router):
                @router.patch("/alias")
                def opaque():
                    pass
            """);
        var full = source.Evidence().Evidence.OfType<PythonEvidence>().Where(e => e.RuleId == "python-http-entrypoint");
        var route = Assert.Single(full);
        Assert.Equal("edit", route.EnclosingSymbol);
        var context = Assert.Single(route.Context.HttpRoutes!);
        Assert.Equal(("PATCH", "/v2/admin/users/accounts/{identifier}", "unknown"), (context.Method, context.Path, context.Access));
        Assert.Equal(["svc/main.py", "svc/parent.py"], route.Context.OperandFacts!.Where(fact => fact.Role == "route_registration")
            .Select(fact => fact.Location.Path));
        Assert.Equal("fastapi.Depends: can_read", Assert.Single(route.Context.OperandFacts!, fact => fact.Role == "route_dependency").Value);

        var list = source.Write("scope.txt", "svc/routes/account.py\n");
        var changes = ChangeRequest.Read(source.Repository, null, list, null, false, "files", "full");
        var changed = source.Evidence(changes);
        Assert.Equal("svc/routes/account.py", Assert.Single(changed.Coverage).Path);
        var scopedEvidence = changed.Evidence.OfType<PythonEvidence>().ToArray();
        var scopedRoute = Assert.Single(scopedEvidence, e => e.RuleId == "python-http-entrypoint");
        Assert.Equal(route.Context.HttpRoutes!.Select(r => r.Path), scopedRoute.Context.HttpRoutes!.Select(r => r.Path));
        Assert.Equal("identifier", Assert.Single(scopedEvidence, e => e.RuleId == "python-fastapi-route-parameter").Captures!["name"].Text);
    }

    [Fact]
    public void ComposesDjangoUrlConfAndFlaskBlueprintWithTheirOwnPrefixRules()
    {
        using var source = new TestRepository();
        source.Write("portal/urls.py", """
            from django.urls import include, path
            urlpatterns = [path("portal/", include("portal.views"))]
            """);
        source.Write("portal/views.py", """
            from django.urls import path
            from .handler import profile
            urlpatterns = [path("profile/", profile)]
            """);
        source.Write("portal/handler.py", """
            from django.contrib.auth.decorators import login_required as requires_login

            @requires_login
            def profile(request):
                return None
            """);
        source.Write("flaskapp.py", """
            from flask import Blueprint, Flask
            app = Flask(__name__)
            blueprint = Blueprint("library", __name__, url_prefix="/default")

            @blueprint.route("/book", methods=["GET", "POST"])
            def book():
                return ""

            app.register_blueprint(blueprint, url_prefix="/library")
            """);
        var routeEvidence = source.Evidence().Evidence.OfType<PythonEvidence>()
            .Where(e => e.RuleId == "python-http-entrypoint").ToArray();
        var django = Assert.Single(routeEvidence, e => e.Location.Path == "portal/views.py");
        Assert.Equal("authenticated", Assert.Single(django.Context.HttpRoutes!).Access);
        Assert.Contains(django.Context.OperandFacts!, fact => fact.Role == "route_guard" && fact.Location.Path == "portal/handler.py");
        var routes = routeEvidence.SelectMany(e => e.Context.HttpRoutes ?? [])
            .Select(route => $"{route.Method} {route.Path}").Order().ToArray();
        Assert.Equal(["ANY /portal/profile/", "GET /library/book", "POST /library/book"], routes);
    }

    [Fact]
    public void BindsDjangoAndDrfParametersThroughTheUrlConf()
    {
        using var source = new TestRepository();
        source.Write("portal/urls.py", """
            from django.urls import path, re_path
            from . import views
            urlpatterns = [
                path("publish/", views.publish),
                re_path(r"^assets/(?P<asset>[^/]+)$", views.Assets.as_view()),
                path("opaque/", views.Opaque.as_view()),
            ]
            """);
        source.Write("portal/views.py", """
            from django.views.decorators.http import require_POST
            from rest_framework.views import APIView
            from rest_framework.permissions import IsAuthenticated
            import requests

            @require_POST
            def publish(incoming):
                content = incoming.POST.get("destination")
                return requests.get(content)

            class Assets(APIView):
                permission_classes = [IsAuthenticated]

                def get(self, incoming, asset):
                    payload = incoming.query_params
                    return requests.get(payload["target"] + asset)

                def post(self, incoming, asset):
                    incoming = unknown
                    return requests.get(incoming.data["target"])

            class Opaque:
                def get(self, incoming):
                    return requests.get(incoming.query_params["target"])
            """);
        var list = source.Write("scope.txt", "portal/views.py\n");
        var scope = ChangeRequest.Read(source.Repository, null, list, null, false, "files", "full");
        var report = source.Evidence(scope);
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        Assert.All(evidence, row => Assert.Equal("portal/views.py", row.Location.Path));
        var paths = report.SecurityPaths!;
        Assert.Equal(3, paths.Length);
        var routeParameter = Assert.Single(evidence, e => e.RuleId == "python-django-route-parameter" && e.EnclosingSymbol == "get");
        Assert.Equal("asset", routeParameter.Captures!["name"].Text);
        Assert.Equal("portal/urls.py", Assert.Single(routeParameter.Context.OperandFacts!).Location.Path);
        Assert.Contains(paths, path => path.SourceEvidenceId == routeParameter.Id);

        var publish = Assert.Single(evidence, e => e.RuleId == "python-django-handler-entrypoint" && e.EnclosingSymbol == "publish");
        Assert.Equal("POST", Assert.Single(publish.Context.HttpRoutes!).Method);
        var assets = Assert.Single(evidence, e => e.RuleId == "python-django-handler-entrypoint" && e.EnclosingSymbol == "get");
        Assert.Equal("authenticated", Assert.Single(assets.Context.HttpRoutes!).Access);
    }
}
