using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonUploadTests
{
    [Fact]
    public void SeparatesUploadedNamesAndBytesAndIdentifiesSourceFileWrites()
    {
        using var source = new TestRepository();
        source.Write("portal.py", """
            from django.http import HttpRequest
            from fastapi import FastAPI, UploadFile
            import pickle
            import os

            app = FastAPI()

            def receive(incoming: HttpRequest):
                document = incoming.FILES.get("document")
                filename = document.name
                data = document.read()
                open(filename, "wb")
                pickle.loads(data)
                established = document.temporary_file_path()
                open(established, "rb")

            @app.post("/upload")
            async def receive_asgi(document: UploadFile):
                data = await document.read()
                generated = os.path.join("generated", "worker.py")
                with open(generated, "wb") as source:
                    source.write(data)
                with open("ordinary.txt", "wb") as output:
                    output.write(data)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToDictionary(row => row.Id);
        Assert.Equal(2, evidence.Values.Count(row => row.RuleId == "python-file-upload-source"));
        Assert.Single(evidence.Values, row => row.RuleId == "python-uploaded-file-path");
        Assert.Equal(2, evidence.Values.Count(row => row.RuleId == "python-uploaded-file-content"));
        Assert.Equal(3, report.SecurityPaths!.Length);
        var sourced = Assert.Single(report.SecurityPaths!, path => path.CweCandidates.SequenceEqual(["CWE-94"]));
        Assert.Equal("python-uploaded-file-content", evidence[sourced.SourceEvidenceId].RuleId);
        Assert.Equal("python-source-file-content-write", evidence[sourced.SinkEvidenceId].RuleId);
    }
}
