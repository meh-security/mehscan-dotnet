namespace Mehscan;

internal static partial class Program
{
    private const string Help = """
        mehscan (.NET 11 port)

        mehscan --catalog PACK.zip COMMAND [ARGS]
        MEHSCAN_CATALOG=PACK.zip selects the catalog for a series of commands.

        mehscan report (--run DIR [--source-root ROOT] | --project-run FILE) [--responses DIR] [--reviewer NAME] [--allow-partial true|false]
                       [--include-dismissed true|false] [--format json|sarif|markdown|json-sarif] [--output FILE]
        mehscan report --close-receipt FILE [--format json|sarif|markdown|json-sarif] [--output FILE]
                       [--scope-label TEXT] [--project NAME] [--revision REF] [--sarif-category CATEGORY] [--sarif-run-id ID]

        mehscan catalog explain RULE_OR_RELATION_ID [--evidence SCAN_JSON]
        mehscan catalog list [--cwe CWE-ID] [--language LANGUAGE] [--capability CAPABILITY]
        mehscan catalog info|verify
        mehscan evaluate prepare|review-prepare [ROOT] [--manifest PATH]
        mehscan evaluate score|review-score [ROOT] [--manifest PATH] --responses PATH
        mehscan evaluate memory-prepare|memory-score [ROOT] --manifest PATH [--responses PATH]
        mehscan benchmark [ROOT] [--manifest PATH] [--include-optional] [--format text|json]
        mehscan scan [ROOT] [--format text|matches|matches-text|evidence|json|candidates|sarif-candidates] [--include-tests] [--jobs N] [--timings]
                     [--include-provenance (JSON only)]
                     [--changed-from REV | --files-from FILE] [--diff-mode full|impact|files]
                     [--target REV] [--merge-base]
        mehscan state claim --store DIR --stream NAME --inventory DIR --source-root ROOT --attempt-id ID --expected-generation N --operation-key KEY [--retry true]
        mehscan state record --store DIR --stream NAME --inventory DIR --source-root ROOT --run DIR --generation N --owner TOKEN --operation-key KEY
                             [--supersessions FILE] [--reviewer NAME] [--allow-partial true] [--memory-store FILE | --memory-mode temporary]
        mehscan state end --store DIR --stream NAME (--repository-key KEY | --inventory DIR --source-root ROOT) --generation N --owner TOKEN --operation-key KEY --status finished|incomplete|cancelled
                          [--memory-store FILE | --memory-mode temporary]
        mehscan state status|history --store DIR --stream NAME (--repository-key KEY | --inventory DIR)
        mehscan state claim --project-run FILE --attempt-id ID --expected-generation N --operation-key KEY
        mehscan state claim --close-receipt FILE [--policy comprehensive] --attempt-id ID --operation-key KEY
        mehscan state record --project-run FILE --run DIR --claim CLAIM_FILE --operation-key KEY
        mehscan state end --project-run ADMITTED_FILE --claim CLAIM_FILE --status finished|incomplete|cancelled --operation-key KEY
        mehscan state plan (--project-run FILE --claim FILE | --store DIR --stream NAME --inventory DIR --source-root ROOT --generation N --owner TOKEN)
                           --input DRAFT --operation-key KEY [--expected-plan-id ID] [--skill-root DIR] [--provider-contract FILE]
        mehscan state work --project-run FILE --claim CLAIM [--review-ids ID,ID] [--resume-only true] [--assignment ID]
        mehscan state allocate --project-run FILE --claim CLAIM --work-package FILE --worker LABEL --operation-key KEY [--reserve-calls N]
        mehscan state release --project-run FILE --claim CLAIM --assignment ID --operation-key KEY
        mehscan state pending|pending-batch|fact --project-run FILE --claim CLAIM --input FILE --operation-key KEY
        mehscan state model-checkpoint --project-run FILE --claim CLAIM --input FILE --operation-key KEY
        mehscan state plan-template (--inventory DIR --source-root ROOT | --project-run FILE) [--policy value|comprehensive] [--selection all|policy]
                                    [--skill-root DIR] [--provider-contract FILE] [--review-orchestration FILE]
        mehscan state runtime-template --skill-root DIR [--policy value|comprehensive] [--provider-contract FILE] [--review-orchestration FILE]
                                       [--research-rounds N] [--research-queries N] [--research-bytes N] [--timeout SECONDS]
        mehscan memory import-legacy --store FILE --legacy FILE --origin NAME [--legacy-objects FILE]
        mehscan memory legacy-history --store FILE --origin NAME [--assessment ID]
        mehscan memory shared-facts --source-root ROOT --inventory DIR [--store FILE] [--input PAGE]
        mehscan memory knowledge-put --source-root ROOT --inventory DIR --input FILE [--store FILE]
        mehscan memory knowledge-list --source-root ROOT --inventory DIR [--item ID] [--history true] [--store FILE]
        mehscan memory knowledge-withdraw --source-root ROOT --inventory DIR --item ID --author NAME --expected-revision ID [--store FILE]
        mehscan memory location --source-root ROOT --inventory DIR
        mehscan memory compare --source-root ROOT --inventory DIR --stream STREAM --batch ID [--store FILE]
        mehscan memory lead-import --source-root ROOT --inventory DIR --sarif FILE [--store FILE]
        mehscan memory lead-list --source-root ROOT --inventory DIR [--artifact SHA256] [--store FILE]
        mehscan memory lead-match --project-run FILE --artifact SHA256 [--input FILE [--output NEW_DIR]]
        mehscan memory detection-feedback --project-run FILE [--input FILE]
        mehscan memory lead-propose --project-run FILE --artifact SHA256 --origin ID [--threat-model ID] [--packet FILE --input FILE --model ID]
        mehscan memory model-import --source-root ROOT --inventory DIR --input FILE [--store FILE]
        mehscan memory model-work --project-run FILE [--model ID] [--history true]
        mehscan memory model-delta --project-run FILE [--baseline FILE]
        mehscan memory review-delta (--close-receipt FILE | --project-run FILE --baseline FILE)
        mehscan memory model-decide --project-run FILE --input FILE
        mehscan memory case-export --project-run FILE --output ARCHIVE
        mehscan memory case-restore --project-run FILE --input ARCHIVE
        mehscan memory case-history --project-run FILE
        mehscan memory case-open --project-run FILE --output DIR
        mehscan memory model-list --source-root ROOT --inventory DIR [--model ID [--revision REV]] [--store FILE]
        mehscan memory prepare --source-root ROOT --inventory DIR --state-store STATE --stream NAME --generation N --owner TOKEN --skill-root DIR
        mehscan memory reuse --source-root ROOT --inventory DIR --state-store STATE --stream NAME --owner TOKEN --work-package FILE --skill-root DIR --batch ID --operation-key KEY
        mehscan memory export (--close-receipt FILE [--source-root ROOT] | --source-root ROOT --inventory DIR --stream STREAM --batch ID [--store FILE])
        mehscan memory retain --source-root ROOT --inventory DIR --state-store DIR --stream STREAM --generation N [--store FILE]
        mehscan memory assessments --source-root ROOT --inventory DIR --stream STREAM [--store FILE]
        mehscan memory sync stage --replica FILE --remote URL --publisher-label LABEL --close-receipt FILE [--resolution FILE]
        mehscan memory sync stage --replica FILE --remote URL --publisher-label LABEL --source-root ROOT --repository-key KEY --inventory DIR --stream NAME --batch ID [--store FILE] [--resolution FILE]
        mehscan memory sync init|pull|push|status|checkpoint --replica FILE --remote URL --repository-key KEY --source-root ROOT
        mehscan memory sync context --replica FILE --remote URL --repository-key KEY --source-root ROOT --inventory DIR --stream NAME
        mehscan memory snapshot --source-root ROOT --inventory DIR [--store FILE] [--base SNAPSHOT]
        mehscan project prepare ROOT --config FILE --output NEW_DIR [--stream NAME] [--base SNAPSHOT [--base-inventory FINGERPRINT]] [--pull true|false] [--artifact LABEL] [--memory-mode persistent|temporary] [--syntax-cache DIR]
        mehscan project bind --source-root ROOT --inventory DIR --stream NAME [--store DIR] [--memory-store FILE | --memory-mode temporary]
        mehscan project resolve --project-run FILE
        mehscan investigate funnel [ROOT]
        mehscan investigate evidence [ROOT] [--kind KIND] [--capability NAME] [--language LANG] [--path FILE] [--limit N]
        mehscan investigate units [ROOT] [--kind KIND] [--capability NAME] [--language LANG] [--path FILE] [--limit N] [--context-lines N]
        mehscan investigate enclosing [ROOT] --evidence-id ID
        mehscan investigate structural [ROOT] --language LANG --pattern PATTERN [--path FILE] [--limit N]
        mehscan investigate outline [ROOT] --path FILE
        mehscan investigate import-targets [ROOT] --path FILE
        mehscan investigate export-target [ROOT] --path FILE --name NAME
        mehscan investigate native-call-sites [ROOT] --callee NAME [--path FILE] [--limit N]
        mehscan investigate enclosing-at [ROOT] --path FILE --line N
        mehscan investigate symbol [ROOT] --name NAME [--path FILE | --path-prefix DIR] [--limit N]
        mehscan investigate references [ROOT] --symbol NAME [--path FILE | --path-prefix DIR] [--limit N] [--summary true|false]
        mehscan investigate rust-advisories [ROOT] --database DIR [--include-informational true|false] [--output FILE]
        mehscan investigate provenance [ROOT] [--inventory DIR] [--path-prefix PATH] [--limit N]
        mehscan investigate paths [ROOT] --name TEXT [--limit N]
        mehscan investigate imports [ROOT] --name NAME [--limit N]
        mehscan investigate source [ROOT] --path FILE --start-line N --end-line N

        mehscan investigate source-review-admit [ROOT] --inventory DIR --input FILE --output NEW_DIR [--source-plan FILE]
        mehscan investigate source-review-check [ROOT] --inventory DIR --input FILE [--source-plan FILE]
        mehscan investigate source-review-plan --close-receipt FILE [--include-supporting-source true|false]
        mehscan investigate source-review-plan [ROOT] --inventory DIR [--review-ids ID,ID] [--include-supporting-source true|false]
        mehscan investigate review-facts [ROOT] --inventory DIR (--notes INPUT --output FILE | --runtime INPUT --output FILE | --facts FILE) [--contract KEY]
        mehscan investigate review-inventory [ROOT] --output DIR [--changed-from REF | --files-from FILE] [--diff-mode files|impact|full] [--syntax-cache DIR]
        mehscan investigate review-inventory [ROOT] --continue-from DIR --marker-page N --output DIR
        mehscan investigate review-bundles [ROOT] --output DIR [--max-bytes N] [--max-reviews N] [--max-total-reviews N]
        mehscan investigate review-jobs|review-tasks [ROOT] [--context-lines N] [--limit N] [--offset N]
                         [--include-review-material true|false] [--repository-key KEY] [--source-repository-key KEY]
        mehscan investigate review-ledger --inventory DIR --history RUN_ROOT[,RUN_ROOT] --output FILE
        mehscan investigate review-inventory-list --inventory DIR [--ledger FILE] [--selection all|value|deferred|comprehensive|excluded]
                         [--capability NAME] [--cwe CWE] [--path-prefix PATH] [--contract KEY] [--operand-kind KIND]
                         [--group-by contract|implementation] [--offset N] [--limit N]
        mehscan investigate review-card --bundle FILE --review-id ID
        mehscan investigate review-sweep --bundle FILE
        mehscan investigate review-bundle-list --bundle FILE
        mehscan investigate review-bundle-finalize --bundle FILE --draft FILE --journal-dir DIR --source-root ROOT --output FILE
        mehscan investigate review-bundle-summary --run DIR [--responses DIR] [--source-root ROOT] [--allow-partial true|false]
        mehscan investigate review-bundle-triage --bundle FILE --responses FILE [--source-root ROOT] [--summary true|false]
        mehscan investigate review-response-schema --bundle FILE [--output FILE]
        mehscan investigate review-bundle-diff --before DIR --after DIR

        Source queries accept --journal FILE.
        scan --format evidence emits C#, Razor, Web Forms, Go, Java, JavaScript, TypeScript, TSX, Ruby and C/C++ observations, bounded paths and per-file coverage.
        """;
}
