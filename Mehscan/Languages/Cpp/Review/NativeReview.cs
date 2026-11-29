using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static bool IsNativeRule(string? id) => id != null &&
        (id.StartsWith("c-", StringComparison.Ordinal) || id.StartsWith("cpp-", StringComparison.Ordinal) || id.StartsWith("native-", StringComparison.Ordinal));

    private static bool NativeInventoryOnly(JsonNode item, bool linkedPath)
    {
        string? rule = Str(item["rule_id"]);
        if (!IsNativeRule(rule)) return false;
        if (Str(item["context"]?["availability"]?["state"]) == "excluded" ||
            Str(item["context"]?["reachability"]?["state"]) == "unreachable") return true;
        if (linkedPath || Str(item["kind"]) != "sink") return false;
        return Str(item["capability"]) is "buffer_write" or "filesystem_read" or "filesystem_write" ||
            Tagged(item, NativeDocument.CompileTimeFormatTag);
    }

    private sealed partial class JobRenderer
    {
        private static string? NativeObservationQuestion(JsonObject item) => V(item, "rule_id") switch
        {
            NativeDocument.VectorBorrowRule or NativeDocument.VectorPublicationRule =>
                "Can any iteration or later operation invalidate the exact vector element whose address is published? Check the container that owns it, capacity changes, and how long the published reference is used.",
            NativeDocument.ExceptionCleanupRule =>
                "Which owner releases the previously inserted raw pointers if this loop throws? Check local cleanup, unwinding, and the caller's handler.",
            _ => null
        };

        private static string? NativePathQuestion(JsonObject candidate, JsonObject sink)
        {
            string? engine = Str(candidate["provenance"]?["engine"]);
            return engine switch
            {
                "mehscan c-family same-path check-use relationship 1" =>
                    "Can the filesystem object change between these operations? Check exclusive creation, symlink behavior, and whether an already-open directory/file descriptor anchors the operation.",
                "mehscan c-family libarchive extraction-options relationship 1" =>
                    "Which extraction flags apply to this exact write? Check traversals, absolute paths, symlink redirection, and whether the application restores privileged ownership or modes.",
                "mehscan c-family libxml2 parser-options relationship 1" =>
                    "Which flags and libxml2 version control external entities for this parse? Check how local resources and network access are restricted.",
                "mehscan c++ allocation-ownership relationship 1" =>
                    "Does the exact scalar or array allocation match the release or owner's destruction semantics, including the selected deleter?",
                "mehscan c-family local-heap-lifetime relationship 1" =>
                    "Who releases the exact allocated object on the captured branch? Check whether an early return bypasses cleanup or transfers ownership.",
                "mehscan c-family arithmetic relationship 1" =>
                    "Which source widths and range checks constrain the conversion, and does the same converted value remain nonzero at division?",
                "mehscan c-family signed-size relationship 1" =>
                    "Can the exact signed length be negative before the size_t conversion? Check the rejecting guard, reassignment, and effective integer types.",
                "mehscan c-family defined-copy subtraction relationship 1" =>
                    "Does rejection establish the lower bound on the same count before subtraction and conversion? Check the exact copy effect, its destination size, and side effects from evaluating the operands.",
                "mehscan c-family destination-region relationship 1" =>
                    "Do the guards and clamps keep both copy axes inside the destination before the write under the effective arithmetic widths?",
                "mehscan c-family remaining-input relationship 1" =>
                    "Does the same cursor stay within the available size, and does the decoded extent fit in the remaining bytes without overflow before the read?",
                "mehscan c-family domain-bound relationship 1" =>
                    "Does the effective rejecting branch constrain the same input quantity to the destination's state-derived limit before the memory operation?",
                "mehscan c-family documented-invalidation relationship 1" =>
                    "Does the caller handle the documented invalidating status on every branch before using the same pointer again?",
                "mehscan c-family ownership-contract relationship 1" =>
                    "Is the ownership flag set on the exact stored allocation before an exceptional exit can leave cleanup to the gated release?",
                "mehscan c-family callback-lifetime relationship 1" =>
                    "Does the callback restore the original state before returning, and can the wrapper dereference callback-local storage after the callback returns?",
                "mehscan c-family allocation-size relationship 1" =>
                    "Does the SIZE_MAX-derived bound actually govern this allocation extent after alignment, macro expansion, and the target's integer-width conversions?",
                "mehscan c-family exceptional-state relationship 1" =>
                    "Can a recoverable exceptional path leave this required member absent, and does a fatal invariant check run before the indexed dereference?",
                "mehscan bounded-drogon-request-identity 1" when V(sink, "capability") == "authentication" =>
                    "Which filter verifies the request's token before it continues to this route?",
                "mehscan bounded-drogon-request-identity 1" =>
                    "Does the authenticated principal own the exact resource selected by the route, and where is the owner check enforced?",
                "mehscan c-family serialized-blob extent relationship 1" =>
                    "Does the returned blob length match the same fixed-layout extent before allocation and copy, including all rejecting branches?",
                "mehscan c-family loaded-memory-extent relationship 1" =>
                    "Can the decoded quantity overflow the allocation and copy extent under the effective operand widths? Check zero handling and the range proof before multiplication.",
                "mehscan c-family multiplication relationship 1" =>
                    "Does the exact accumulator product fit its effective integer width before it becomes a memory extent?",
                _ when V(sink, "capability") == "buffer_write" && IsNativeRule(Str(sink["rule_id"])) =>
                    "Can the traced input exceed the exact destination capacity? Check the copy count, offset, and the terminator where the destination is used as a string.",
                _ => null
            };
        }

        private bool NativePathFacts(List<JsonObject> facts, JsonObject sink, JsonObject[] steps)
        {
            bool limited = false;
            string rule = V(sink, "rule_id");
            if (rule is not ("c-family-subtracted-copy-extent" or "c-family-post-invalidation-use")) return false;
            foreach (var step in steps)
            {
                if (Str(step["evidence_id"]) is not {} id || !input.Evidence.TryGetValue(id, out var evidence)) continue;
                if (evidence["captures"] is not JsonObject captures) continue;
                foreach (var (key, capture) in captures)
                {
                    if (capture == null || !(key is "definition" or "defined_copy" or "member_initializers" or "contract_definition" ||
                        key.StartsWith("rejecting_definition_", StringComparison.Ordinal)) || !input.Files.ContainsKey(EvidencePath(capture))) continue;
                    facts.Add(SourceFact("captured_definition_context", GroupSymbol(sink), capture["location"]!,
                        Start(capture), End(capture), V(sink, "id"), "mehscan source-owned native contract 1", ref limited, margin: 0));
                }
            }
            return limited;
        }
    }
}
