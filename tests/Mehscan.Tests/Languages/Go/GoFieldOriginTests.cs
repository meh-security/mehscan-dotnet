using Mehscan.Testing;

namespace Mehscan.Go.Tests;

public sealed class GoFieldOriginTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AttributesAStoredDecoderToItsActualFactoryArgument(bool separatePackage)
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/records\n");
        string package = separatePackage ? "codec" : "records";
        string factory = separatePackage ? "codec/build.go" : "build.go";
        string import = separatePackage ? "code \"example.test/records/codec\"" : "";
        string qualifier = separatePackage ? "code." : "";
        source.Write(factory, $$"""
            package {{package}}
            import (wire "encoding/gob"; "io")
            type Archive struct { Reader *wire.Decoder }
            func Open(input io.Reader) *Archive {
                decoder := wire.NewDecoder(input)
                return &Archive{Reader: decoder}
            }
            """);
        source.Write("handler.go", $$"""
            package records
            import ("net/http"; "strings"; {{import}})
            func read(r *http.Request, value *string) {
                archive := {{qualifier}}Open(strings.NewReader(r.FormValue("record")))
                decoder := archive.Reader
                decoder.Decode(value)
            }
            """);

        var scan = source.Evidence(workers: 4);
        var decode = Assert.Single(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-gob-deserialization");
        Assert.Equal("handler.go", decode.Location.Path);
        Assert.Equal(factory, decode.Captures!["constructor"].Location.Path);
        Assert.Equal("strings.NewReader(r.FormValue(\"record\"))", decode.Captures["payload"].Text);
        Assert.Equal("value", decode.Captures["type"].Text);
        var path = Assert.Single(scan.SecurityPaths!, p => p.SinkEvidenceId == decode.Id);
        Assert.Equal("propagated", path.State);
        Assert.Contains(path.Steps, s => s.Location.Path == factory);
    }

    [Fact]
    public void ConnectsAMethodReceiverToItsConcreteCallerAndConstructor()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/records\n");
        source.Write("task.go", """
            package records
            import commands "os/exec"
            type Task struct { child *commands.Cmd }
            func Make(program, arg string) *Task {
                return &Task{child: commands.Command(program, arg)}
            }
            """);
        source.Write("collect.go", """
            package records
            func (t *Task) collect() { t.child.Output() }
            """);
        source.Write("handler.go", """
            package records
            import "net/http"
            func handler(r *http.Request) {
                t := Make(r.FormValue("program"), "--version")
                t.collect()
                unused := Make("go", "version")
                _ = unused
            }
            """);

        var scan = source.Evidence(workers: 4);
        var execution = Assert.Single(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-execution" && e.Kind == "sink");
        Assert.Equal("collect.go", execution.Location.Path);
        Assert.Equal("r.FormValue(\"program\")", execution.Captures!["command"].Text);
        Assert.Equal("handler.go", execution.Captures["command"].Location.Path);
        Assert.Equal("\"--version\"", execution.Captures["process_argument_0"].Text);
        Assert.Equal("task.go", execution.Captures["constructor"].Location.Path);
        var path = Assert.Single(scan.SecurityPaths!, p => p.SinkEvidenceId == execution.Id);
        Assert.Equal("handler.go", path.Steps[0].Location.Path);
        Assert.Equal("collect.go", path.Steps[^1].Location.Path);
        Assert.Contains(path.Steps, s => s.Location.Path == "task.go");
    }

    [Fact]
    public void KeepsArgumentsSeparateOnAStoredCommandWithContext()
    {
        using var source = new TestRepository();
        source.Write("job.go", """
            package records
            import ("context"; "os/exec")
            type Runner struct { command *exec.Cmd }
            func compose(ctx context.Context, arg string) *Runner {
                return &Runner{command: exec.CommandContext(ctx, "catalogue", arg)}
            }
            """);
        source.Write("app.go", """
            package records
            import "net/http"
            func serve(r *http.Request) {
                compose(r.Context(), r.FormValue("edition")).command.CombinedOutput()
            }
            """);

        var scan = source.Evidence();
        var operation = Assert.Single(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-execution");
        Assert.Equal("r.Context()", operation.Captures!["context"].Text);
        Assert.Equal("\"catalogue\"", operation.Captures["command"].Text);
        Assert.Equal("r.FormValue(\"edition\")", operation.Captures["process_argument_0"].Text);
        var path = Assert.Single(scan.SecurityPaths!, p => p.SinkEvidenceId == operation.Id);
        Assert.Equal("protected", path.State);
        Assert.Contains(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-argument-separation" &&
            path.ProtectionEvidenceIds!.Contains(e.Id));
    }

    [Theory]
    [InlineData("t.child = e.Command(\"go\", \"env\")")]
    [InlineData("_ = &t.child")]
    [InlineData("alias := t; alias.child.Args = []string{\"go\", \"env\"}")]
    [InlineData("*t = Task{}")]
    public void LeavesWritesAndAddressedFieldsUnresolved(string mutate)
    {
        using var source = new TestRepository();
        source.Write("task.go", $$"""
            package records
            import e "os/exec"
            type Task struct { child *e.Cmd }
            func makeTask() *Task { return &Task{child: e.Command("go", "version")} }
            func change(t *Task) { {{mutate}} }
            """);
        source.Write("use.go", """
            package records
            func use() {
                t := makeTask()
                change(t)
                t.child.Run()
            }
            """);

        Assert.DoesNotContain(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-execution");
    }

    [Fact]
    public void LeavesAmbiguousCallersAndBranchingFactoriesUnresolved()
    {
        using var source = new TestRepository();
        source.Write("task.go", """
            package records
            import "os/exec"
            type Task struct { child *exec.Cmd }
            func makeTask() *Task { return &Task{child: exec.Command("go", "version")} }
            func choose(flag bool) *Task {
                if flag { return makeTask() }
                return &Task{child: exec.Command("go", "env")}
            }
            func (t *Task) collect() { t.child.Run() }
            """);
        source.Write("use.go", """
            package records
            func use(flag bool) {
                makeTask().collect()
                choose(flag).collect()
                choose(flag).child.Run()
            }
            """);

        Assert.DoesNotContain(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-execution");
    }

    [Fact]
    public void LeavesAContainerPassedToAnOpaqueCallUnresolved()
    {
        using var source = new TestRepository();
        source.Write("task.go", """
            package records
            import "os/exec"
            type Task struct { child *exec.Cmd }
            func makeTask() *Task { return &Task{child: exec.Command("go", "version")} }
            """);
        source.Write("use.go", """
            package records
            func use(prepare func(any)) {
                task := makeTask()
                alias := task
                prepare(alias)
                task.child.Run()
            }
            """);

        Assert.DoesNotContain(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-process-execution");
    }
}
