using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class SequelizeParametersTests
{
    [Theory]
    [InlineData("js", "javascript")]
    [InlineData("ts", "typescript")]
    [InlineData("tsx", "tsx")]
    public void ReportsOnlyEffectiveLiteralBindingsInBothScanFormats(string extension, string language)
    {
        using var repo = new TestRepository();
        repo.Write("example." + extension, """
            sequelize.query('SELECT 1 WHERE 1=$1', { plain: true, bind: [a] });
            db.sequelize.query('SELECT 1 WHERE 1=?', { 'replacements': [b], plain: true });
            sequelize.query('SELECT 1 WHERE 1=$1', { bind: [discarded], ...maybe });
            sequelize.query('SELECT 1 WHERE 1=$1', { bind: [discarded], ...maybe, bind: [kept] });
            sequelize.query('SELECT 1 WHERE 1=$1', { bind: [discarded], [unknown]: true });
            sequelize.query('SELECT 1 WHERE 1=$1', { bind: [discarded], bind() {} });
            sequelize.query('SELECT 1 WHERE 1=?', { replacements, plain: true });
            sequelize.query('SELECT 1', { plain: true });
            """);
        string rule = language + "-sql-parameterization";
        string[] expected = ["[a]", "[b]", "[kept]", "replacements"];
        Assert.Equal(expected, repo.Evidence().Evidence.OfType<JavaScriptEvidence>().Where(e => e.RuleId == rule)
            .Select(e => e.Captures!["parameters"].Text));
        var raw = Scanner.Run(repo.Repository, false, 1, null);
        Assert.Equal(expected, Assert.Single(raw.Files).Matches.Where(m => m.RuleId == rule)
            .Select(m => m.Captures["parameters"].Text));
    }
}
