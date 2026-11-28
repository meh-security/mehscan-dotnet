using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed record AuthMarker(string Scope, string Path, int Line, string Role, string Symbol, JsonObject Fact);
        private static readonly string[] AuthRoles = ["authorization_exception_context", "authorization_requirement_context", "resource_authorization_context",
            "authorization_attachment_context", "authorization_default_context", "authorization_activation_context", "authorization_order_context", "authorization_guard_definition_context", "authorization_boundary_context"];
        private static readonly (int Role, string Symbol, string[] Syntax)[] AuthSyntax =
        [
            (0, "AllowAnonymous", ["[AllowAnonymous", ".AllowAnonymous("]), (1, "Authorize", ["[Authorize", ".RequireAuthorization("]),
            (1, "RequireRole", [".RequireRole("]), (1, "RequireClaim", [".RequireClaim("]), (1, "RequireAuthenticatedUser", [".RequireAuthenticatedUser("]),
            (1, "RequireAssertion", [".RequireAssertion("]), (4, "FallbackPolicy", ["FallbackPolicy"]), (4, "DefaultPolicy", ["DefaultPolicy"]),
            (4, "RazorPagesConvention", ["AuthorizeFolder(", "AuthorizePage(", "AllowAnonymousToPage("]), (3, "MinimalApiAuthorization", [".RequireAuthorization("]),
            (3, "EndpointGroupAuthorization", ["RequireAuthorization("]), (5, "UseAuthentication", [".UseAuthentication("]), (5, "UseAuthorization", [".UseAuthorization("]),
            (6, "AspNetMiddlewareOrder", [".UseAuthentication(", ".UseAuthorization("]), (2, "AuthorizeAsync", [".AuthorizeAsync("]),
            (2, "PrincipalRoleOrClaim", [".IsInRole(", ".HasClaim("])
        ];

        private List<AuthMarker> AuthorizationIndex()
        {
            var result = new List<AuthMarker>();
            var enabled = frameworks.Value.ToLookup(f => f.Scope, f => Str(f.Fact["symbol"])!);
            if (enabled.Count == 0) return result;
            var scopes = input.Files.Values.Where(Repository.IsReviewText).Select(f => f.Relative).Where(Manifest).Select(DirectoryOf).Distinct().OrderByDescending(s => s.Length).ToArray();
            foreach (var file in input.Files.Values.Where(f => f.Language == Language.Csharp || JavaScriptAnalysis.Supports(f.Language)).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                string scope = scopes.FirstOrDefault(s => InsideScope(s, file.Relative)) ?? DirectoryOf(file.Relative);
                if (!enabled.Contains(scope) || file.Language == Language.Csharp && !enabled[scope].Contains("aspnet-core") || IsReviewMaterial(file.Relative) || Repository.IsNonproduction(file.Relative)) continue;
                SourceText source;
                try
                {
                    if (new FileInfo(file.FullPath).Length > 512 * 1024) continue;
                    if (!sources.TryGetValue(file.Relative, out source!)) sources.Add(file.Relative, source = new(file));
                }
                catch (Exception e) when (e is InvalidDataException or UnauthorizedAccessException or IOException) { continue; }
                string[] lines = SourceLines(Encoding.UTF8.GetString(source.Bytes));
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.Length == 0 || line.StartsWith("//") || line.StartsWith("/*") || line.StartsWith('*')) continue;
                    SourceMatch? slice = null;
                    var markers = file.Language == Language.Csharp
                        ? AuthSyntax.Where(m => m.Syntax.Any(line.Contains) && (m.Symbol != "EndpointGroupAuthorization" || line.Contains("MapGroup("))).Select(m => (m.Role, m.Symbol))
                        : JavaScriptAuthorization(enabled[scope], line);
                    foreach (var (role, symbol) in markers)
                    {
                        slice ??= source.Slice(i + 1, i + 1, out _);
                        var location = JsonSerializer.SerializeToNode(slice.Location, OutputContext.Default.Location)!;
                        var fact = ContextFact(AuthRoles[role], symbol, location, slice.Text, "bounded exact framework authorization syntax; custom policy meaning and effective execution unproved 1");
                        result.Add(new(scope, file.Relative, i + 1, AuthRoles[role], symbol, fact));
                    }
                }
            }
            return result;
        }

        private bool AddAuthorizations(List<JsonObject> facts, JsonObject[] items)
        {
            var byPath = items.ToLookup(EvidencePath);
            int Distance(AuthMarker marker) => byPath[marker.Path].Select(a => Math.Max(0, Math.Max(Start(a) - End(marker.Fact), marker.Line - End(a)))).DefaultIfEmpty(int.MaxValue).Min();
            var counts = new Dictionary<string, int>();
            int added = 0;
            foreach (var m in authorizations.Value.Where(m => byPath.Contains(m.Path) ||
                    m.Role is "authorization_default_context" or "authorization_activation_context" && byPath.Any(g => InsideScope(m.Scope, g.Key)))
                .OrderByDescending(m => byPath.Contains(m.Path)).ThenBy(Distance).ThenBy(m => System.Array.IndexOf(AuthRoles, m.Role))
                .ThenBy(m => m.Path, ChangedSnapshot.PathOrder).ThenBy(m => m.Line))
            {
                int cap = m.Role is "authorization_requirement_context" or "authorization_attachment_context" or "authorization_activation_context" or "authorization_order_context" ? 2 : 1;
                if (counts.GetValueOrDefault(m.Role) == cap) continue;
                if (added == 8) return true;
                counts[m.Role] = counts.GetValueOrDefault(m.Role) + 1;
                facts.Add((JsonObject)m.Fact.DeepClone());
                added++;
            }
            return false;
        }
    }
}
