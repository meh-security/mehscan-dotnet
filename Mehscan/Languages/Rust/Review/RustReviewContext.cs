using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static string? RustBoundaryQuestion(JsonObject evidence) => V(evidence, "rule_id") switch
        {
            "rust-thread-safety-implementation-review" =>
                "Which exact bounds, storage invariants and synchronization establish that this owner may be sent or shared across threads? Include the captured trait and all relevant field types.",
            "rust-panic-cleanup-metadata-review" =>
                "If the captured element destructor unwinds, which elements will the owner still consider live? Verify metadata update order and the owner's cleanup behavior.",
            "rust-default-credential-header-review" =>
                "Which destinations, redirect policies and request overrides can receive the captured default credential header?",
            "rust-http-framing-forward-review" =>
                "Which framing decision and rejection checks apply before these bytes reach the next peer? Verify that the captured header reads describe the same request.",
            "rust-generated-credential-output-review" =>
                "Can this output expose an active credential to a different audience? Verify the output destination and whether it receives the complete generated token.",
            "rust-shared-state-limit-review-marker" =>
                "Can concurrent requests pass the captured limit check against the same state? Verify the exact conditional write, lock, or transaction that makes the check and update atomic.",
            "rust-credential-renewal-review-marker" =>
                "Which current account or session state constrains the captured credential renewal, and which accepting consumer verifies that state? Check revocation and the exact subject binding.",
            "rust-buffer-initialized-prefix-review-marker" =>
                "What initialized prefix does the captured producer establish before publishing the new length? Check the same allocation, element size, count, capacity and intervening mutation.",
            "rust-input-chain-growth-review" =>
                "Which input and cursor checks bound this traversal and its repeated growth? Verify termination, progress and the allocation budget.",
            "rust-jwt-verification-policy-review" =>
                "Which trust boundary authenticates the exact token before this decode uses the captured validation object? Inspect the effective signature verification, issuer and audience checks.",
            _ => V(evidence, "capability") switch
            {
                "rust_allocation_review" =>
                    "Can an external caller influence the captured extent, and what limit rejects oversized input before the allocation? Include conversion, arithmetic, and aggregate allocation costs.",
                "rust_archive_extraction_review" =>
                    "Which archive-controlled path or link can reach the captured destination, and which executable checks constrain it to the intended extraction root?",
                "rust_parser_resource_review" =>
                    "Which caller or local guard establishes the required input extent for this exact indexing or unwrap operation? Include truncated input and the process's panic behavior.",
                "rust_raw_memory_review" =>
                    "Which owner and caller invariants establish the exact operation's safety? Inspect the applicable layout, alignment, initialized extent, lifetime and aliasing requirements.",
                _ => null
            }
        };
    }
}
