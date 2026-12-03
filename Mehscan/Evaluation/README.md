# Paired review-memory evaluation

Use a JSON manifest to freeze a panel, provider, model, review instructions and
per-trial allowance. Prepare one independent review with current evidence and
one with the same evidence plus remembered context.

```sh
mehscan evaluate memory-prepare . --manifest panel.json > pack.json
mehscan evaluate memory-score . --manifest panel.json --responses responses.json > scores.json
```

The manifest has `version` (1), `id`, `provider`, `model`, `repetitions`,
`instructions`, `allowance`, and `cases`. The allowance gives positive
`input_tokens`, `output_tokens` and `requests` limits. Each case names an
`id`, two JSON paths (`current` and `memory`) relative to the evaluation
root, and an `expected` object mapping each check ID to its adjudicated
decision. Keep the manifest and the oracle away from reviewers.

The current evidence file supplies `source` entries with `path` and `text`,
`leads` with `id`, `claim` and `citations`, and `checks` with `id` and
`question`. A check can come from a threat model even when there are zero
native leads. The memory file is an array of entries with `id`, `statement`,
`applicability` (`current`, `stale` or `unresolved`), and `citations`.
Curate remembered context independently of the adjudicated answers.

Send only the individual trial's `input` for each independent review. Use the
pack's provider, model and allowance settings for every trial. The response file
copies the pack's `schema_version`, `suite_id` and `pack_id`, includes the
recorded `provider` and `model`, and supplies a `responses` array. Each entry
has `trial_id`, `input_id`, measured `usage` using the three allowance fields,
and `decisions`. Record the provider's full input token count including
remembered context. Each decision gives a `check_id`, `decision` (`issue`,
`not_issue` or `needs_review`) and a `reason`. Preserve the raw provider
response and usage separately for audit.

The report contains exact and adjudicated decision counts, evidence for each
score, token and request usage, and the results for each repetition. The
quality threshold requires more correct adjudicated verdicts and zero added
false closures or missed obligations at the same allowance.
