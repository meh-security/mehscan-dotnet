using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class ExpressFileDeliveryTests
{
    [Fact]
    public void TypedResponsePreservesThePathAndRootAsSeparateOperands()
    {
        using var repo = new TestRepository();
        repo.Write("manuals.ts", """
            import type { Response as HttpResponse } from 'express'

            export function manual(outgoing: HttpResponse) {
              outgoing.status(200).download('guide.pdf', 'Help Guide.pdf', { root: '/srv/manuals' })
            }
            """);

        var evidence = Assert.Single(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId == "typescript-express-file-delivery");
        Assert.Equal("express.Response.download", evidence.SymbolResolution!.Canonical);
        Assert.Equal("'guide.pdf'", evidence.Captures!["path"].Text);
        Assert.Equal("'/srv/manuals'", evidence.Captures["root"].Text);
        Assert.Equal("known", evidence.Context.Literals!["root"].State);
        Assert.DoesNotContain("Help Guide", evidence.Captures["path"].Text);
    }

    [Fact]
    public void RegisteredJavaScriptHandlerBindsAnAliasedResponse()
    {
        using var repo = new TestRepository();
        repo.Write("manuals.js", """
            import express from 'express'
            const router = express.Router()

            function manual(incoming, outgoing) {
              const response = outgoing
              response.sendFile('/srv/manuals/guide.pdf', () => {})
            }
            router.get('/manual', manual)
            """);

        var evidence = Assert.Single(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId == "javascript-express-file-delivery");
        Assert.Equal("express.Response.sendFile", evidence.SymbolResolution!.Canonical);
        Assert.False(evidence.Captures!.ContainsKey("file_options"));
    }

    [Theory]
    [InlineData("const app = express(); app.get('/manual', (request, response) => response.sendFile('guide.pdf'))")]
    [InlineData("const outgoing = { sendFile() {} }; outgoing.sendFile('guide.pdf')")]
    [InlineData("function test(outgoing: { sendFile(file: string): void }) { outgoing.sendFile('guide.pdf') }")]
    [InlineData("function test(outgoing: Response) { outgoing = replacement(); outgoing.sendFile('guide.pdf') }")]
    [InlineData("function test(outgoing: Response) { outgoing.sendFile = replacement; outgoing.sendFile('guide.pdf') }")]
    [InlineData("function test(outgoing: Response) { const alias = outgoing; alias.sendFile = replacement; outgoing.sendFile('guide.pdf') }")]
    public void ALookalikeOrReboundReceiverIsNotAnExpressFileBoundary(string source)
    {
        using var repo = new TestRepository();
        repo.Write("manuals.ts", "import type { Response } from 'express'\n" + source);

        Assert.DoesNotContain(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId == "typescript-express-file-delivery");
    }

    [Fact]
    public void ASpreadKeepsRootSelectionUnresolved()
    {
        using var repo = new TestRepository();
        repo.Write("manuals.ts", """
            import type { RequestHandler } from 'express'

            export const manual: RequestHandler = (incoming, outgoing) => {
              outgoing.sendFile('guide.pdf', { ...options, root: '/srv/manuals' })
            }
            """);
        var evidence = Assert.Single(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId == "typescript-express-file-delivery");
        Assert.Contains("file-root:unresolved-options", evidence.Tags);
        Assert.False(evidence.Captures!.ContainsKey("root"));
    }
}
