# Authoring and inspecting the .NET rule catalog

The .NET build compiles the YAML under `rules/` and the review-question contract into the CLI's default catalog ZIP. The scanner, review renderer and inspection commands can also load a separately built ZIP.

## Build and load a standalone catalog

Build the compiler once with the .NET 11 SDK. Run the same compiler again after YAML or review-question edits to produce a new catalog without rebuilding the scanner.

```sh
dotnet build tools/CatalogPack -c Release
dotnet tools/CatalogPack/bin/Release/net11.0/CatalogPack.dll \
  rules Mehscan/Contracts/review-questions.json rule-catalog.zip
mehscan --catalog ./rule-catalog.zip catalog verify
mehscan --catalog ./rule-catalog.zip catalog explain kotlin-jdbc-prepare-query
mehscan --catalog ./rule-catalog.zip scan ./project --format json
```

Set `MEHSCAN_CATALOG` to an absolute ZIP path for a workflow that invokes the scanner several times, including review workers. The global `--catalog` option overrides the environment for one invocation. Each process reads the selected ZIP once into memory and decompresses individual sections on demand. Use one versioned ZIP path throughout a review. Changing the catalog's semantic revision requires rebuilding the inventory, and the reviewer continues to use its pinned response schema.

The **Build standalone rule catalog** job publishes the ZIP and its SHA-256 file as the `mehscan-rule-catalog` artifact. Select **Build only the standalone rule catalog** when dispatching **Build and test** to run this job by itself.

`catalog info` reports the active source, catalog format version, semantic revision, rule count, and section count. `catalog verify` reads every declared section and checks JSON shape, checksums, and exact ZIP membership, including duplicate or missing entries. It also checks that manifest rule metadata and relationship sources match their sections. Ordinary scan commands continue to load sections on demand.

## Test the catalog transition

Run these checks against a built scanner and the standalone ZIP generated from the same checkout. Set `FIXTURES` to a directory containing fixture repositories. CI uses the fixture corpus from the pinned reviewer checkout.

```sh
python3 -B docs/catalog_pilot_checks.py external "$SCANNER" "$CATALOG" \
  --compiler tools/CatalogPack/bin/Release/net11.0/CatalogPack.dll
python3 -B docs/catalog_pilot_checks.py corpus "$SCANNER" "$CATALOG" --fixtures "$FIXTURES"
MEHSCAN_CATALOG="$CATALOG" python3 -B docs/catalog_adapter_checks.py "$REVIEWER" "$SCANNER"
```

The external check adds a rule using the standalone compiler, scans with the same binary, and exercises inventory rejection after upgrades and rollbacks. It compares file-list and Git scopes in files, full, and impact modes. It also changes a catalog question and checks that the compact review carries the new text once and the native response schema binds to the new bundle. The corpus check compares evidence, JSON reports, review jobs, and raw JavaScript and TypeScript matches. Each platform package runs the installed review workflow with the external catalog.

## Find the owning family

Group definitions by the operation a contributor is changing. Database queries and parameterization live in `rules/database/`. File access, archive entry paths, canonicalization and containment live in `rules/filesystem/`. Multipart and upload APIs, content, paths and filename validation live in `rules/upload/`. A small family can start with `rules.yml`. Split rule files when a contributor has a clear reason to open one over another, such as query execution, Kotlin database APIs or parameter binding. The build discovers YAML files automatically. Each family's `relations.yml` holds relationships owned by its sinks. Shared ordered source sets live in `rules/shared/source-sets.yml`.

```text
rules/
  database/
    queries.yml
    kotlin-queries.yml
    nosql-queries.yml
    parameterization.yml
    relations.yml
  filesystem/
    access.yml
    archive-entry-path.yml
    kotlin-files.yml
    path-canonicalization.yml
    path-containment.yml
    php-files.yml
    relations.yml
  shared/
    source-sets.yml
  upload/
    content.yml
    file-upload.yml
    filename-validation.yml
    kotlin-multipart.yml
    paths.yml
    relations.yml
    streaming.yml
```

The folder is an authoring convention. Global IDs, capabilities, operand roles, languages and CWE fields carry the meaning. Search by those fields when you start with a finding, language or CWE. A source used by several families has one definition. Each sink's relationship references that source by capability or source set.

Every authored rule and relationship uses this layout. Historical order files preserve the position of existing rule and relationship IDs across moves. New IDs sort after them. File paths live in the pack manifest so `catalog explain` can show where to edit while a source move preserves the semantic revision.

Follow the sink when ownership crosses families. Streamed content that reaches upload storage appears in the upload relationships. An uploaded path that feeds a filesystem write appears in the filesystem relationships. Each references the upload source by capability. Path canonicalization and containment have separate rule files because each produces different evidence about the operand.

## Choose where the change belongs

| Change | Edit | Verify |
| --- | --- | --- |
| Recognize syntax, capture an operand or bind a symbol | The owning rule's matcher, role map or symbol table. Native capture behavior belongs to its evidence pass. | Add a positive and a near-miss fixture in the corresponding language tests. Check emitted rule ID, span, operand and pass selection. |
| Connect an origin to an operation | A relationship in the sink family's `relations.yml` | Inspect the source capabilities, sink input roles, applicable protection, strategy and candidate CWEs. Test a matching and mismatched operand in a supporting pass. |
| Change what the reviewer asks for one operation | The rule's `ai` guidance or the capability's entry in `Mehscan/Contracts/review-questions.json` | Inspect the rendered review at its original evidence anchor. Share a question definition when the complete wording is identical. |
| Change review methodology or a detailed investigation guide | The trusted reviewer's `skills/mehscan-security/references/` and its existing guidance index in the reviewer repo | Exercise the applicable route, an unrelated task and a continuation. The offline adapter harness compares the actual launcher prompts and static response schema. |

## Retain detection feedback from a reviewed case

Use `memory detection-feedback` after finishing the review of an imported lead. It links an exact lead match and native decision to the first missed stage and a tested change. The record travels with the portable case for that stream and deployment.

```sh
mehscan memory detection-feedback --project-run ../inventory/project-run.json --input ../feedback.json
mehscan memory detection-feedback --project-run ../inventory/project-run.json
```

The JSON request supplies `schema_version` (1), `match_id`, `decision_id`, `reviewer`, `stage`, `target_id`, `proposal_revision`, `reason` and `verification`. Set `stage` to `operation`, `relationship` or `selection`. Give the associated rule, relationship or selected evidence or path ID as `target_id`. [Detection feedback schema](../Mehscan/Contracts/detection-feedback.schema.json)

Under `verification`, give `scanner_sha256`, `before_catalog_revision`, `after_catalog_revision` and `cases`. Use the baseline catalog to record feedback. Each case supplies an `id`, `role`, `source_fingerprint` and two observations under `before` and `after`. Each observation records `native_sha256`, `review_membership_sha256` and `signal_ids`. Retain the full scanner output, selected review IDs and exact source spans with the test run so the digest comparisons can be reproduced.

For an operation or relationship change, use one scanner binary and two catalog revisions. Include the reviewed `original`, a `fixed` case, a `near_miss` and an `unseen` equivalent. The original and unseen cases gain target signals while the controls preserve their native output and review membership. For a selection change, use the same scanner and catalog for the original case. Preserve the native output and signal IDs while changing the selected review membership.

## Express a matcher once

Use `typed_call` for a Kotlin instance method when the existing resolver can establish the receiver type. The model owns the receiver, permitted argument counts and captured roles. Argument positions start at zero. The compiler expands the methods in declaration order and validates that every captured position exists for every admitted count.

```yaml
match:
  typed_call:
    receiver: java.sql.Statement
    methods:
      executeQuery: [1]
      executeLargeUpdate: [1]
    captures:
      query: { argument: 0, reject_known_non_string: true }
```

Add an API or overload with the same role map in `methods`, then test the expected receiver and a same-name lookalike. A new typed rule ID runs through the same Kotlin resolver. The resolver handles the supported declared, inferred and inherited receivers. The argument counts describe positional call shapes.

A receiver can be a list when the same call shapes and capture roles apply to several qualified types. For example, the persistence model accepts both EntityManager packages. Spring also uses trailing lambdas. Declare those separately from the plain call shapes and count only the arguments inside the parentheses. In the example below, the second trailing-lambda form has two arguments before the callback.

```yaml
methods:
  execute:
    arguments: [1, 2, 3]
    trailing_lambda: [1, 2]
```

The prepared-statement model explicitly selects `after_match: jdbc_prepared_uses`. This calls `AddPreparedUses` in `KotlinOperands.cs` to track bindings, execution and lifecycle events on the same receiver. Change that implementation and its fixture when the lifecycle analysis changes. [Prepared-statement model](../rules/database/kotlin-queries.yml) · [Prepared-use analysis](../Mehscan/Languages/Kotlin/KotlinOperands.cs)

For a C# pattern rule, `csharp_passes` names the existing matcher consumers. For example, the database query declares `csharp_passes: [Database]`. The compiler checks the pass names and the scanner uses the same list to select its patterns. The consumer owns any SDK identity checks, flow tracing and application of controls. Purely procedural rules have their executable owner in the C# scanner's rule groups. [C# pattern consumers](../Mehscan/Languages/Dotnet/CsharpPatternPass.cs) · [C# detector ownership](../Mehscan/Languages/Dotnet/CsharpScanner.cs)

For other language passes, the rule's language selects its consumer. Python and PHP use the definitions and symbol information in their procedural scans. Use `evidence: metadata` for an authored pattern whose evidence is handled by a procedural detector or whose authored content is available for raw matching and guidance. Raw `scan --format matches` still uses its matcher.

Keep one explicit `pattern` for a unique shape. Use `patterns` for an ordered list with a common role map. Use `calls` when every listed method accepts every listed argument shape with the same roles. Method order is outermost, argument order innermost. A signature that binds a different operand gets a separate entry.

```yaml
match:
  any:
    - calls:
        receiver: $DATABASE
        methods: [raw, fromRaw, whereRaw]
        arguments: ['($QUERY)', '($QUERY, $$$ARGS)']
      captures: { database: DATABASE, query: QUERY }
```

Either group may specify a selector and its surrounding context. Put exactly one literal `{pattern}` in the context. Each expansion retains its standalone pattern, full context, selector and captures. Preserve a block scalar's trailing newline when converting an existing context.

When language entries have identical matchers, metadata, roles, symbols, guidance and provenance, declare their identities under the base rule. Each variant requires its own ID and language. Only title and tags can also be overridden. An edit to the base matcher reaches every variant. Give a language its own rule as soon as its behavior or guidance diverges.

```yaml
  variants:
    - id: cpp-native-buffer-write
      language: cpp
      title: C++ native buffer write
      tags: [native, memory, buffer-write, cpp]
```

## Author a relationship

Use a named source set for a recurring ordered list of eligible origins. Inline `capability` and `capabilities` are also supported. Declare the strategy alongside the sink and role binding. A document with `default_strategy` supplies it for rows in that document that omit a strategy. Share a YAML protection anchor within a file only when the full protection mapping matches. In particular, LDAP filter and distinguished-name checks have different operands and different controls.

## Inspect and verify

```sh
dotnet build Mehscan.Cli -c Release
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog list --cwe CWE-89 --language kotlin
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog list --capability sql_parameterization
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog list --cwe CWE-22 --capability filesystem_write
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog list --cwe CWE-434 --capability uploaded_file_content
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain javascript-extended-sql-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain kotlin-jdbc-prepare-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog list --language csharp
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain csharp-database-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain csharp-bounded-input-flow
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain cwe-89-remote-request-to-database-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain cwe-22-archive-entry-to-filesystem-write
```

`catalog list` returns rule and relationship IDs with their source paths. Combine filters to narrow the result. A language filter lists rules in that language. Lists without a CWE or capability filter also include rules from existing procedural registries. The C# list includes the native input-flow builder. With no language filter, authored relationships can match by candidate CWE or by a capability in any of their roles.

`catalog explain` shows a rule's source path, expanded definition, guidance and relationship IDs by matching capability and role. A registered language pass identifies the available implementation for that language. Individual rule selection and actual evidence depend on the pass and the scanned code. A null pass denotes a catalog-only language. For a relationship, the command shows its source file and complete expanded row, including its operand and protection bindings. The ZIP in `Mehscan/obj/catalog/Release/net11.0/` can also be inspected with ordinary ZIP and JSON tools.

For a typed Kotlin rule, `detector` names the executable pass and any selected C# analysis. `applicable_sink_relationships` shows the intersection of the rule's captured roles, the sink roles and the Kotlin path collector's input role. The listed pass can attempt path tracing through that operand. Protection bindings in the expanded relationship describe declared policy.

For C#, `detector` gives the pattern consumers or the procedural source. A `catalog_only` row supplies catalog metadata. `csharp-bounded-input-flow` names the C# path builder that connects observed operands and controls. Browse authored relationships by sink family for their cross-language declarations.

For an LDAP relationship, `csharp_protection` shows the operand, encoder capability, and value capture consumed by the C# path builder. A bounded local value transform protects a path when the encoded value reaches that LDAP operand. Rebuild saved inventories for the relationship revision that enables this binding.

For the archive-entry-to-filesystem-write relationship, `csharp_protection` shows the destination role, containment capability, and base capture. The catalog supplies the eligible source, sink operand, and candidate CWEs. The C# pass checks that the component-boundary guard governs the same destination at the write. A direct positive branch and a terminating negative guard are both supported. Rebuild saved inventories for this relationship revision.

For a rule ID supplied by a project-specific procedural analysis, pass the result of `mehscan scan ROOT --format evidence` to `catalog explain RULE_ID --evidence SCAN_JSON`. The explanation uses the actual observation's engine, language, and capture roles to identify the owning pass.

Run the solution tests after an edit. For a format-only migration, run the independent catalog, CLI and adapter comparisons against the pinned baseline. For an intentional behavior change, verify the expected expansion diff and exercise the emitting pass and any affected review outcomes. Saved inventories bind to the expanded catalog revision. [Test matrix, commands and compatibility record](rule-catalog-pilot.md)
