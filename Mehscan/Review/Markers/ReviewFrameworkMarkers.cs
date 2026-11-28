using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static readonly (string Name, string Token)[] ManifestTokens = [
            ("aspnet-core", "microsoft.net.sdk.web"), ("aspnet-core", "microsoft.aspnetcore"), ("spring-boot", "spring-boot-starter"),
            ("spring-security", "spring-security"), ("ktor", "io.ktor"), ("ktor", "ktor-server"), ("express", "\"express\""),
            ("fastify", "\"fastify\""), ("nestjs", "\"@nestjs/core\""), ("nextjs", "\"next\""), ("apollo-server", "\"@apollo/server\""),
            ("gin", "github.com/gin-gonic/gin"), ("echo", "github.com/labstack/echo"), ("fiber", "github.com/gofiber/fiber"),
            ("chi", "github.com/go-chi/chi"), ("gorilla-mux", "github.com/gorilla/mux"), ("actix-web", "actix-web"),
            ("laravel", "laravel/framework"), ("symfony", "symfony/framework-bundle")];
        private static readonly (string Name, string Package)[] ExactPackages = [
            ("django", "django"), ("django-rest-framework", "djangorestframework"), ("flask", "flask"), ("fastapi", "fastapi"),
            ("axum", "axum"), ("warp", "warp"), ("rocket", "rocket"), ("drogon", "drogon")];
        private static readonly (string Name, string Module)[] PythonFrameworks = [
            ("django", "django"), ("django-rest-framework", "rest_framework"), ("flask", "flask"), ("fastapi", "fastapi")];
        private static readonly (Language Language, string Name, string Marker)[] ImportPrefixes = [
            (Language.Php, "laravel", "use illuminate\\"), (Language.Php, "symfony", "use symfony\\component\\"),
            (Language.Rust, "axum", "use axum::"), (Language.Rust, "actix-web", "use actix_web::"), (Language.Rust, "warp", "use warp::"),
            (Language.Rust, "rocket", "use rocket::"), (Language.Cpp, "drogon", "#include <drogon/"),
            (Language.Cpp, "crow", "#include <crow"), (Language.Cpp, "crow", "#include \"crow")];
        private static readonly (string Name, string Marker)[] GoModules = [
            ("gin", "\"github.com/gin-gonic/gin\""), ("echo", "\"github.com/labstack/echo"), ("fiber", "\"github.com/gofiber/fiber"),
            ("chi", "\"github.com/go-chi/chi"), ("gorilla-mux", "\"github.com/gorilla/mux\"")];
        private static readonly (string Name, string Marker)[] JavaImports = [
            ("spring-boot", "org.springframework.boot"), ("spring-security", "org.springframework.security"),
            ("spring-web", "org.springframework.web"), ("ktor", "io.ktor.")];

        private static bool DependencyToken(string line, string package)
        {
            if (line.Contains('"' + package + '"') || line.Contains('\'' + package + '\'')) return true;
            for (int at = line.IndexOf(package, StringComparison.Ordinal); at >= 0; at = line.IndexOf(package, at + package.Length, StringComparison.Ordinal))
            {
                int end = at + package.Length;
                if ((at == 0 || char.IsWhiteSpace(line[at - 1]) || "=<>~!".Contains(line[at - 1])) &&
                    (end == line.Length || char.IsWhiteSpace(line[end]) || "=<>~![:,;".Contains(line[end]))) return true;
            }
            return false;
        }

        private static string? ImportModule(string line)
        {
            if (!(line.StartsWith("import ", StringComparison.Ordinal) || line.StartsWith("export ", StringComparison.Ordinal) && line.Contains(" from ") ||
                line.StartsWith("from ", StringComparison.Ordinal) || line.StartsWith("using ", StringComparison.Ordinal) ||
                line.StartsWith("require(", StringComparison.Ordinal) || line.Contains(" require(") || line.Contains("import("))) return null;
            foreach (char quote in new[] { '\'', '"' })
            {
                int end = line.LastIndexOf(quote);
                if (end <= 0) continue;
                string module = line[..end].Split(quote)[^1];
                if (module.Length != 0 && !module.Any(char.IsWhiteSpace)) return module;
            }
            return null;
        }

        private static IEnumerable<string> FrameworkMarkers(Language? language, string line, bool manifest)
        {
            if (manifest)
            {
                string lower = line.ToLowerInvariant();
                foreach (var (name, token) in ManifestTokens)
                    if (lower.Contains(token, StringComparison.Ordinal)) yield return name;
                foreach (var (name, package) in ExactPackages)
                    if (DependencyToken(lower, package)) yield return name;
                yield break;
            }
            if (line.Length == 0 || (language is Language.Python or Language.Php or Language.Ruby ? line.StartsWith('#') :
                line.StartsWith("//", StringComparison.Ordinal) || line.StartsWith("/*", StringComparison.Ordinal) || line.StartsWith('*'))) yield break;
            switch (language)
            {
                case Language.Csharp:
                    if (line.StartsWith("using Microsoft.AspNetCore.", StringComparison.Ordinal) || line.Contains("WebApplication.CreateBuilder(")) yield return "aspnet-core";
                    break;
                case Language.Javascript or Language.Typescript or Language.Tsx:
                    if (ImportModule(line) is not { } module) yield break;
                    if (module is "express" or "fastify") yield return module;
                    if (module.StartsWith("@nestjs/", StringComparison.Ordinal)) yield return "nestjs";
                    if (module == "next" || module.StartsWith("next/", StringComparison.Ordinal)) yield return "nextjs";
                    if (module == "@apollo/server" || module.StartsWith("apollo-server", StringComparison.Ordinal)) yield return "apollo-server";
                    break;
                case Language.Python:
                    string import = line.ToLowerInvariant();
                    if (!import.StartsWith("from ", StringComparison.Ordinal) && !import.StartsWith("import ", StringComparison.Ordinal)) yield break;
                    foreach (var (name, package) in PythonFrameworks)
                        if (import == "import " + package || import.StartsWith("import " + package + " as ", StringComparison.Ordinal) ||
                            import.StartsWith("import " + package + ".", StringComparison.Ordinal) || import.StartsWith("from " + package + " ", StringComparison.Ordinal) ||
                            import.StartsWith("from " + package + ".", StringComparison.Ordinal)) yield return name;
                    break;
                case Language.Java or Language.Kotlin:
                    if (!line.StartsWith("import ", StringComparison.OrdinalIgnoreCase)) yield break;
                    foreach (var (name, marker) in JavaImports)
                        if (line.Contains(marker, StringComparison.OrdinalIgnoreCase)) yield return name;
                    break;
                case Language.Go:
                    foreach (var (name, marker) in GoModules)
                        if (line.Contains(marker, StringComparison.OrdinalIgnoreCase)) yield return name;
                    break;
                default:
                    foreach (var (matching, name, marker) in ImportPrefixes)
                        if (language == matching && line.StartsWith(marker, StringComparison.OrdinalIgnoreCase)) yield return name;
                    break;
            }
        }
    }
}
