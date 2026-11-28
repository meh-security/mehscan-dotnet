namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static IEnumerable<(int Role, string Symbol)> JavaScriptAuthorization(IEnumerable<string> frameworks, string line)
        {
            foreach (string framework in frameworks)
            {
                switch (framework)
                {
                    case "nestjs":
                        if (line.Contains("@UseGuards(")) yield return (3, "NestUseGuards");
                        if (line.Contains("@Roles(") || line.Contains("@Permissions(") || line.Contains("@SetMetadata(")) yield return (3, "NestAuthorizationMetadata");
                        if (line.Contains("APP_GUARD")) yield return (5, "NestGlobalGuard");
                        if (line.Contains("CanActivate") && (line.Contains("implements") || line.Contains("canActivate("))) yield return (7, "NestCanActivate");
                        break;
                    case "express":
                        if (line.Contains("passport.authenticate(")) yield return (1, "PassportAuthenticate");
                        break;
                    case "fastify":
                        if (line.Contains("addHook(") && (line.Contains("onRequest") || line.Contains("preHandler") || line.Contains("preValidation"))) yield return (3, "FastifyLifecycleHook");
                        if (line.Contains("preHandler:") || line.Contains("onRequest:")) yield return (3, "FastifyRouteHook");
                        break;
                    case "nextjs":
                        if (line.Contains("function middleware(") || line.Contains("const middleware")) yield return (8, "NextMiddleware");
                        if (line.Contains("matcher:") || line.Contains("matcher =")) yield return (3, "NextMiddlewareMatcher");
                        if (line.Contains("getServerSession(") || line.Contains("getToken(") || line.Contains("auth(")) yield return (1, "NextServerSession");
                        if (line.Contains("publicroutes", StringComparison.OrdinalIgnoreCase) || line.Contains("public_paths", StringComparison.OrdinalIgnoreCase)) yield return (0, "NextPublicRoute");
                        if ((line.Contains("session.user") || line.Contains("auth.user") || line.Contains("userId") || line.Contains("tenantId")) &&
                            (line.Contains("redirect(") || line.Contains("unauthorized(") || line.Contains("forbidden(") || line.Contains("throw new"))) yield return (2, "NextAuthorizationDecision");
                        break;
                }
            }
        }
    }
}
