# Authoring and inspecting the .NET rule catalog

The .NET build compiles the YAML in `rules/code/` and `rules/relations/`, plus the review-question contract, into the CLI's embedded ZIP. Authors edit the source. The scanner, review renderer and inspection command read the expanded pack. The historical membership file preserves report order for existing IDs. New IDs sort after them.

## Choose where the change belongs

| Change | Edit | Verify |
| --- | --- | --- |
| Recognize syntax, capture an operand or bind a symbol | The owning rule's matcher, role map or symbol table. Native capture behavior belongs to its evidence pass. | Add a positive and a near-miss fixture in the corresponding language tests. Check emitted rule ID, span, operand and pass selection. |
| Connect an origin to an operation | A relationship in `rules/relations/security-paths.yml` | Inspect the source capabilities, sink input roles, applicable protection, strategy and candidate CWEs. Test a matching and mismatched operand in a supporting pass. |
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

Use a named source set for a recurring ordered list of eligible origins. Inline `capability` and `capabilities` are also supported. The catalog's `default_strategy` applies to rows that omit a strategy. An explicit row strategy takes precedence. Each row retains its own ID, version, sink and role binding. Share a YAML protection anchor only when the full protection mapping matches. In particular, LDAP filter and distinguished-name checks have different operands and different controls.

## Inspect and verify

```sh
dotnet build Mehscan.Cli -c Release
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain javascript-extended-sql-query
dotnet run --no-build -c Release --project Mehscan.Cli -- catalog explain cwe-89-remote-request-to-database-query
```

For a rule, the JSON includes its source path, expanded definition, guidance and relationship IDs by matching capability and role. A registered language pass identifies the available implementation for that language. Individual rule selection and actual evidence depend on the pass and the scanned code. A null pass denotes a catalog-only language. For a relationship, the command prints its complete expanded row, including its operand and protection bindings. The ZIP in `Mehscan/obj/catalog/Release/net11.0/` can also be inspected with ordinary ZIP and JSON tools.

Run the solution tests after an edit. For a format-only migration, run the independent catalog, CLI and adapter comparisons against the pinned baseline. For an intentional behavior change, verify the expected expansion diff and exercise the emitting pass and any affected review outcomes. Saved inventories bind to the expanded catalog revision. [Test matrix, commands and compatibility record](rule-catalog-pilot.md)
