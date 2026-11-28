using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class TypeScriptOperandTests
{
    [Theory]
    [InlineData("request.body.caption as string")]
    [InlineData("<string>request.body.caption")]
    [InlineData("(request.body.caption as string)!")]
    [InlineData("request.body.caption satisfies string")]
    [InlineData("(request.body.caption as string).toString()")]
    public void TypeSyntaxDoesNotDiscardAKnownRejectingCredentialCheck(string expression)
    {
        using var repo = new TestRepository();
        repo.Write("preferences.ts", $$"""
            export function savePreference(request: { body: { caption: string } }) {
              const preference = {{expression}}
              if (!verifyCurrentPassword()) return
              profile.update({ password: preference })
            }
            """);

        var evidence = repo.Evidence().Evidence.OfType<JavaScriptEvidence>().ToArray();
        var authority = Assert.Single(evidence, item => item.RuleId == "typescript-password-change-authority");
        Assert.Equal("guard", authority.Kind);
        Assert.Contains("current-credential", authority.Tags);
        Assert.DoesNotContain(evidence, item => item.RuleId == "typescript-password-change-without-reauthentication");
    }

    [Fact]
    public void RenamedDestructuredExpressFieldsRetainTheirTypedRequestBinding()
    {
        using var repo = new TestRepository();
        repo.Write("preferences.ts", """
            import type { Request } from 'express'
            export function savePreference({ body: form }: Request) {
              const preference = form.caption as string
              if (!verifyCurrentPassword()) return
              profile.update({ password: preference })
            }
            """);

        var authority = Assert.Single(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            item => item.RuleId == "typescript-password-change-authority");
        Assert.Equal("guard", authority.Kind);
    }

    [Theory]
    [InlineData("Number")]
    [InlineData("parseInt")]
    [InlineData("parseFloat")]
    public void NumericConversionRemainsScalarThroughAnAssertion(string convert)
    {
        using var repo = new TestRepository();
        repo.Write("inventory.ts", $$"""
            export function stock(req: { query: { size: string } }, itemsCollection: any) {
              const size = {{convert}}(req.query.size) as number
              if (!Number.isFinite(size)) return []
              return itemsCollection.find({ $where: 'this.size === ' + size })
            }
            """);

        Assert.DoesNotContain(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            item => item.RuleId == "typescript-nosql-query-selector");
    }

    [Fact]
    public void StaticFieldAllowlistStillAppliesAfterAConditionalRecordLookup()
    {
        using var repo = new TestRepository();
        repo.Write("profile.ts", """
            interface User { displayName: string; apiKey?: string }
            export function project(req: any, res: any, authenticatedUsers: Map<string, { data: User }>) {
              let profile;
              if (req.session) profile = authenticatedUsers.get(req.session);
              if (!profile) return;
              const requested = req.query.fields as string;
              const publicFields = ['displayName'];
              const fields = requested.split(',').map(field => field.trim())
                .filter(field => publicFields.includes(field));
              const selected = {};
              for (const field of fields) selected[field] = profile.data[field as keyof User];
              let output;
              output = { data: selected };
              res.json(output);
            }
            """);

        Assert.DoesNotContain(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            item => item.RuleId == "typescript-dynamic-sensitive-response-field");
    }
}
