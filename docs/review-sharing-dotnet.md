# Share and migrate review memory

Use a shared Turso database when multiple installations need to publish or read source-only review decisions. Use [case export](review-memory.md#retain-and-move-a-review-case) to move a complete local case including its threat model and deployment evidence.

## Read shared assessments

Set `remote` in the project config and add `--pull true` to `project prepare` to read published assessments, file dependencies, and resolutions. To compare a known baseline, also pass `--base SNAPSHOT --base-inventory FINGERPRINT`. HTTPS and `turso://` endpoints accept a token from `MEHSCAN_TURSO_AUTH_TOKEN`. A local Turso server can use HTTP on localhost. [Self-hosted Turso setup](https://github.com/meh-security/mehscan/blob/v0.20.0/docs/turso-sync-server.md)

The receipt records whether the view was pulled, cached, uninitialized, or unavailable. A busy replica or a failed request can use a previously fetched view for the same repository, snapshot, inventory, stream, and baseline. The .NET reader uses Turso's Hrana SQL API and records request and response sizes. Its read-only session reports zero WAL and pending changes. The revision comes from the server when available. The `changed` flag compares the view with the previous cached view for that scope.

## Publish retained reviews

```sh
mehscan memory sync init --replica FILE --remote URL --repository-key KEY --source-root ROOT
mehscan memory sync status --replica FILE --remote URL --repository-key KEY --source-root ROOT
```

Use the same replica arguments with `memory sync context` plus `--inventory DIR --stream NAME` to read published and locally staged context offline. On a full-page replica, use `memory sync stage --replica FILE --remote URL --publisher-label LABEL --close-receipt FILE` to stage a batch. You can also identify the source, inventory, stream, and batch explicitly or supply a shared resolution. `memory sync push` sends staged publications and records the acknowledgement. The .NET and compatible standalone CLI use the same publication change log.

Other writers can run `memory sync pull` with their own replica files. An existing full-page replica requests changed pages and reapplies unpublished reviews before installing the update. A fresh replica or a rejected page update uses a full snapshot. An unchanged revision uses a revision check. Use `memory sync checkpoint` to compact the local WAL offline while preserving page history for the next pull.

## Import an older archive

```sh
mehscan memory import-legacy --legacy ARCHIVE --store FILE --origin NAME
mehscan memory legacy-history --store FILE --origin NAME
```

The importer accepts legacy archive versions 1–7. It checks object digests and records historical decisions, questions, source ranges, and dependencies. Supply `--legacy-objects PACK` if the object database moved. Repeating an import with the same origin and content returns the existing digest. Add `--assessment ID` to the history command to see supporting records.
