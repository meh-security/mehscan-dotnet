# Authoring and inspecting the .NET rule catalog

The .NET build compiles the YAML under `rules/` and the review-question contract into the CLI's embedded ZIP. The scanner, review renderer and inspection commands read the expanded pack.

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

Database, filesystem and upload are the first three migrations. Unmigrated definitions live in `rules/code/` and `rules/relations/security-paths.yml`. Historical order files preserve the position of existing rule and relationship IDs across moves. New IDs sort after them. File paths live in the pack manifest so `catalog explain` can show where to edit while a source move preserves the semantic revision.

Follow the sink when ownership crosses families. Streamed content that reaches upload storage appears in the upload relationships. An uploaded path that feeds a filesystem write appears in the filesystem relationships. Each references the upload source by capability. Path canonicalization and containment have separate rule files because each produces different evidence about the operand.

## Choose where the change belongs

| Change | Edit | Verify |
| --- | --- | --- |
| Recognize syntax, capture an operand or bind a symbol | The owning rule's matcher, role map or symbol table. Native capture behavior belongs to its evidence pass. | Add a positive and a near-miss fixture in the corresponding language tests. Check emitted rule ID, span, operand and pass selection. |
| Connect an origin to an operation | A relationship in the sink family's `relations.yml` or the legacy relationship file for an unmigrated family | Inspect the source capabilities, sink input roles, applicable protection, strategy and candidate CWEs. Test a matching and mismatched operand in a supporting pass. |
| Change what the reviewer asks for one operation | The rule's `ai` guidance or the capability's entry in `Mehscan/Contracts/review-questions.json` | Inspect the rendered review at its original evidence anchor. Share a question definition when the complete wording is identical. |
| Change review methodology or a detailed investigation guide | The trusted reviewer's `skills/mehscan-security/references/` and its existing guidance index in the reviewer repo | Exercise the applicable route, an unrelated task and a continuation. The offline adapter harness compares the actual launcher prompts and static response schema. |

## Express a matcher once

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
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain cwe-89-remote-request-to-database-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain cwe-22-archive-entry-to-filesystem-write
```

`catalog list` returns rule and relationship IDs with their source paths. Combine filters to narrow the result. A language filter lists rules in that language. With no language filter, relationships can match by candidate CWE or by a capability in any of their roles.

`catalog explain` shows a rule's source path, expanded definition, guidance and relationship IDs by matching capability and role. A registered language pass identifies the available implementation for that language. Individual rule selection and actual evidence depend on the pass and the scanned code. A null pass denotes a catalog-only language. For a relationship, the command shows its source file and complete expanded row, including its operand and protection bindings. The ZIP in `Mehscan/obj/catalog/Release/net11.0/` can also be inspected with ordinary ZIP and JSON tools.

Run the solution tests after an edit. For a format-only migration, run the independent catalog, CLI and adapter comparisons against the pinned baseline. For an intentional behavior change, verify the expected expansion diff and exercise the emitting pass and any affected review outcomes. Saved inventories bind to the expanded catalog revision. [Test matrix, commands and compatibility record](rule-catalog-pilot.md)
