using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class StoredModelTests
{
    [Theory]
    [InlineData("", true)]
    [InlineData("profile = { username: 'Guest' };", false)]
    public void RecognizesTheOnlySameScopeAssignmentFromAnImportedModel(string replacement, bool linked)
    {
        using var repo = new TestRepository();
        repo.Write("models/user.ts", """
            export class UserModel {
              static async findByPk(id: number) { return { username: 'Guest' }; }
            }
            """);
        repo.Write("views/welcome.ts", $$"""
            import { UserModel } from '../models/user';
            export async function greeting() {
              let profile;
              try {
                profile = await UserModel.findByPk(1);
              } catch {
                return 'Welcome';
              }
              {{replacement}}
              const label = profile.username;
              return label.slice(0, 20);
            }
            """);

        var sources = repo.Evidence().Evidence.OfType<JavaScriptEvidence>()
            .Where(e => e.RuleId == "typescript-stored-user-content").ToArray();
        if (linked)
            Assert.Contains("model-lookup-assignment", Assert.Single(sources).Tags);
        else
            Assert.Empty(sources);
    }
}
