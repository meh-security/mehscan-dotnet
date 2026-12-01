using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonConnectionTests
{
    [Fact]
    public void TracesConnectionEventsThroughACommonLocalForwarder()
    {
        using var repository = new TestRepository();
        repository.Write("store.py", """
            from sqlalchemy import create_engine, event
            from sqlalchemy.ext.asyncio import create_async_engine
            from sqlalchemy.event import listen as register

            def factory(url):
                "Pass the caller URL to SQLAlchemy."
                return create_engine(url)

            if use_direct_driver:
                engine = create_engine("sqlite:///books.db")
            else:
                engine = factory("sqlite:///books.db")

            def configure(connection):
                cursor = connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute(statement)

            def on_connect(connection, record):
                configure(connection)

            register(engine, "connect", on_connect)

            async_engine = create_async_engine("sqlite+aiosqlite:///books.db")

            @event.listens_for(async_engine.sync_engine, "connect")
            def async_on_connect(connection, record):
                local = connection
                configure(connection=local)
            """);

        var evidence = repository.Evidence().Evidence.OfType<PythonEvidence>().Where(e => e.RuleId == "python-database-query").ToArray();
        Assert.Equal(2, evidence.Length);
        Assert.Contains(evidence[0].Context.OperandFacts!, fact => fact.RemainingChecks.Contains(PythonDocument.FixedSqlProof));
        Assert.DoesNotContain(evidence[1].Context.OperandFacts!, fact => fact.RemainingChecks.Contains(PythonDocument.FixedSqlProof));
        Assert.Equal(4, evidence[1].Context.OperandFacts!.Count(fact => fact.Role == "database_receiver"));
    }

    [Fact]
    public void LeavesAnUnboundRegistrationAndCompetingDeliveryUnresolved()
    {
        using var repository = new TestRepository();
        repository.Write("store.py", """
            from sqlalchemy import create_engine, event

            engine = create_engine("sqlite:///books.db")

            def escaped(connection):
                connection.cursor().execute(statement)

            def shared(connection):
                connection.cursor().execute(statement)

            def application_callback(connection, record):
                escaped(connection)
                shared(connection)

            event.listen(engine, "connect", application_callback)
            escaped(unknown)
            reuse = shared

            def unrelated(connection, record):
                connection.cursor().execute(statement)

            event.listen(fake_engine, "connect", unrelated)
            event.listen(engine, "checkout", unrelated)

            @event.listens_for(engine, "connect", named=True)
            def reordered(connection_record, dbapi_connection):
                connection_record.cursor().execute(statement)
            """);

        Assert.DoesNotContain(repository.Evidence().Evidence.OfType<PythonEvidence>(), e => e.RuleId == "python-database-query");
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FollowsOnlyCompatibleArgumentsToAnOwnedInstanceMethod(bool opaqueCaller)
    {
        using var repository = new TestRepository();
        repository.Write("books.py", $$"""
            import sqlite3

            class Store:
                def __init__(self):
                    conn = sqlite3.connect("books.db")
                    self._setup(connection=conn)

                def _setup(self, connection):
                    connection.cursor().execute("SELECT title FROM books")

                def alternate(self, adapter):
                    {{(opaqueCaller ? "self._setup(adapter)" : "pass")}}
            """);
        var operations = repository.Evidence().Evidence.OfType<PythonEvidence>().Where(e => e.RuleId == "python-database-query");
        if (opaqueCaller) Assert.Empty(operations);
        else
        {
            var evidence = Assert.Single(operations);
            var fact = Assert.Single(evidence.Context.OperandFacts!, item => item.Role == "database_receiver");
            Assert.Equal(6, fact.Location.Start.Line);
        }
    }
}
