# Research HTTP v1

All HTTP routes below are relative to `/api/research`. JSON keys are snake_case. Opaque IDs are strings. Numeric versions/revisions are u32; omit a version for latest. Operation IDs are 16 random bytes encoded as unpadded base64url. Browser GET may use `X-Irich-Session` to pin expected account context; browser writes use current session cookie, same origin, `X-Irich-Session`, and `X-CSRF-Token` per existing account workflows. CLI uses `Authorization: Bearer ...` with OAuth resource `{origin}/api/research`. Authenticate per request. Guest browser sends `X-Irich-Run-Proof` from the run receipt for run reads/cancel/export. Send the proof in that header. All responses have `Cache-Control: no-store`.

| Method and path | Input | Success |
| --- | --- | --- |
| GET /catalog | none | 200 ResearchCatalog |
| GET /usage | authenticated website session | 200 ResearchQuotaView |
| GET /whoami | Research CLI bearer | 200 ResearchCliIdentity |
| GET /schema | query `kind=builtin\|projection\|query\|dataset&id=...&version=...` | 200 ResearchSchemaView |
| GET /library | query `kind=query\|dataset&cursor=...` | 200 LibraryPage (same account library item/cursor semantics) |
| GET /queries | query `cursor=...` | 200 LibraryPage |
| POST /queries | SaveQuery, id omitted, revision 0 | 201 ResearchQueryView |
| GET /queries/{id} | query `version=...` | 200 ResearchQueryView |
| PUT /queries/{id} | SaveQuery, optional matching id, expected_revision required | 200 ResearchQueryView |
| POST /validate | QuerySpec | 200 Validation |
| POST /queries/{id}/fork | ResearchForkRequest {version?, operation_id} | 201 ResearchQueryView |
| GET /queries/{id}/versions | query `before=...` | 200 ResearchVersions |
| POST /queries/{id}/versions/{version}/restore | ResearchRestoreQuery {expected_revision, operation_id, confirm_publication?} | 200 ResearchQueryView |
| GET /queries/{id}/affected | none | 200 ResearchAffectedWork[] |
| POST /runs | RunRequest | 202 RunReceipt |
| GET /runs/{id} | proof header for guest | 200 RunPage (status, no rows) |
| GET /runs/{id}/rows | query `cursor=...`, proof header for guest | 200 RunPage |
| POST /runs/{id}/cancel | proof header for guest, no body | 204 |
| GET /datasets | query `cursor=...` | 200 LibraryPage |
| GET /datasets/{id} | query `version=...` | 200 ResearchDatasetView |
| GET /datasets/{id}/versions | query `before=...` | 200 ResearchVersions |
| GET /datasets/{id}/preview | query `version=...&cursor=...` | 200 ResearchDatasetPreview |
| GET /datasets/{id}/affected | none | 200 ResearchAffectedWork[] |
| PUT /datasets/{id}/versions/{version}/pin | ResearchPinVersion {expected_revision, pinned} | 200 ResearchHeadView |
| POST /datasets/{id}/restore | RestoreDatasetCommand (source must match id) | 200 DatasetReceipt |
| POST /datasets/{id}/copy | CopyDatasetCommand (source must match id) | 201 DatasetReceipt |
| DELETE /datasets/{id} | ResearchDeleteRequest {expected_revision, confirmed} | 204, browser owner only |
| POST /materialize | MaterializeRequest | 201 DatasetReceipt |
| POST /refresh | RefreshRequest | 200 DatasetReceipt |
| PUT /visibility | ResearchVisibilityRequest {reference, expected_revision, visibility, confirmed} | 200 ResearchHeadView |
| POST /imports | raw streamed bytes, query `format=csv\|jsonl\|parquet` and optional CSV `csv_dialect=standard\|irich`, `csv_null=...` or `csv_preserve_empty=true` | 201 ImportPreview |
| POST /imports/{id}/impact | ImportCommand, upload must match id | 200 ResearchImportImpact {incompatible, affected} |
| POST /imports/{id}/commit | ImportCommand, upload must match id | 200 DatasetReceipt |
| POST /exports | ResearchExportRequest, see below | 200 attachment stream |
| POST /history/preview | HistoryWindow | 200 HistoryBackfillPreview |
| POST /history | HistoryBackfillRequest | 202 HistoryBackfillStatus |
| GET /history/{id} | none | 200 HistoryBackfillStatus |
| POST /history/{id}/cancel | none | 200 HistoryBackfillStatus |

## Response fields

- ResearchHeadView has `reference, visibility, version, revision, title, owned, url`. It omits owner identity and internal access stamps. ResearchQueryView has `head, version, spec, schema, methodology, parameters`. The parameter map includes value_type, required, and default. A private delegated read exposes no default value. An optional parameter with a null value in this view retains its saved default for execution. The Rust `QuerySpec` is nullable when definition disclosure cannot be authorized. ResearchDatasetView includes `bytes, observed_at, source_query, parameters, author_supplied, editable` alongside its schema and coverage. `bytes` is available with whole-file Display authorization for browser callers. A CLI bearer also needs current export permission on the whole file. `observed_at` gives the observation or SQL calculation time when the browser can read provenance. `created_at` describes when that Dataset version was committed. An owning website session can see the exact saved source query and effective parameters while it can still resolve and execute that query version. For a static SQL result the owning website session can see its retained parameters. Other readers, delegated clients and independent copies receive no retained parameters. `editable` describes permission to change the current version by file import. Inline SQL materialization creates a static result with `refreshable: false` and `editable: false`. A permitted independent copy can be edited. `author_supplied` identifies author-declared provenance when rows are readable.
- ResearchSchemaView has `schema, source, head, version`, where non-applicable metadata is null. ResearchDatasetPreview has `dataset, rows, next_cursor, preview, preview_limited, restricted`. ResearchVersions has `versions, next_before`. ResearchAffectedWork has `kind, id, version, url`.
- ResearchQuotaView contains durable `current` usage and configured `limit` for datasets and storage bytes. ResearchCliIdentity contains the caller's opaque `user_id` and `connection_id`. A request without a valid CLI bearer receives a 401 Research OAuth challenge from `/whoami`.
- RunPage includes `preview` and `preview_limited`. CLI with no export grant and MCP model previews use model rights and the fixed first sample. A cursor is unavailable in preview even when page encoding limits reduce the returned sample. CLI pages use export rights only when the current grant and every contributing source allow export. Otherwise a model-permitted sample remains available. Browser results use display rights for pagination. Coverage delivered to connected clients omits raw subjects, private aliases, and bound request arguments.
- `ResearchExportRequest` uses a tagged object. Send `{"kind":"run","id":"...","format":"csv"}` or `{"kind":"dataset","reference":{...},"columns":["…"],"format":"parquet"}`. Omit or pass empty columns to select currently exportable schema columns. Export uses a fixed filename, `Content-Disposition: attachment`, appropriate content type, and `X-Content-Type-Options: nosniff`. If revocation interrupts the stream, clients discard partial files.
- Raw file content types are `text/csv`, `application/x-ndjson`, `application/vnd.apache.parquet`, or `application/octet-stream`. Stream the file directly. Ordinary CSV defaults to empty field as NULL; `csv_preserve_empty=true` means no NULL marker. The i.rich lossless CSV uses `csv_dialect=irich`. ImportCommand `csv_null` echoes the chosen rule (default and i.rich both use empty string); declared exports use `provenance.exports` with reference and columns.
- HTTP errors are `{code,message,retry_after_seconds}`, with nullable retry. A quota error also includes `quota: {current, limit}` with dataset counts and storage bytes. 400 malformed request, 401 invalid or expired supplied credentials, 403 denied, 404 unavailable object/version, 409 conflicts/schema confirmations, 410 expired run or unavailable upload, 413 upload or JSON too large, 415 content type, 422 invalid SQL/schema/data/request inputs, 429 queue/budget/quota, 503 worker/service unavailable, 504 operation timeout. Bearer authentication failure includes the Research OAuth challenge.
- The [JSON Schema files](schemas/) are Draft 2020-12 outputs from the same Rust types as `front/bindings/`. The [examples](examples.json) show request and response bodies without credentials. Resource IDs in examples stand for opaque strings returned by the service. Paths for the browser shell are `/research`, `/research/new`, `/research/import`, `/research/q/{id}`, `/research/q/{id}/edit`, `/research/d/{id}`.


## Client details

- Text, booleans, finite float values, nullable strings and null have their ordinary JSON representations. Dates use ISO dates and timestamps use RFC 3339. Integers and fixed-point decimals in rows are strings, preserving exact values.
- `ResearchRef.version` is either `"latest"` or `{"version":3}` in JSON bodies. When reading a Dataset's later page, send the actual `version` returned alongside the first page.
- An HTTP 200 run response can describe failed, partial, cancelled or running work. Inspect the `status`, `issue`, coverage and sample flags. Read rows via the rows route.
- Inspect an upload before committing it. The impact response includes a sample of up to 100 staged rows converted using the submitted schema, CSV dialect and NULL rule. It samples the uploaded file for every update mode. Commit still validates the complete file and any merge. The session or connection revision that staged the upload can review and commit it before expiry. An older staged upload without an initiator can still be committed by its owner and has an empty impact sample. Reuse an operation ID only for the same exact command.
- `ImportCommand`, `RestoreDatasetCommand` and `RefreshRequest` take an optional `confirm_publication` that defaults to false. A human website session must explicitly confirm updates to a shared Dataset with sensitivity restrictions. `confirm_schema` acknowledges a schema change and `confirm_partial` acknowledges incomplete coverage. Neither confirms publication. Delegated updates still require the applicable write and publication grants. A delegated request cannot supply human confirmation. Dataset schema responses report effective sensitivity for the requested version, including restrictions retained from other versions.
- Direct SQL runs and Board runs with Research widgets share foreground admission for the initiating account or the guest's trusted client IP. One Board run uses one admission even with multiple Research widgets. HTTP Board runs report 429 `research_queue_full` when admission is unavailable. Remote MCP reports retryable `queue_full`.
- The JSON control body limit is 2 MiB. The default upload file limit is 100 MiB. Set the proxy's import limit to match an adjusted backend limit. Upload bytes use the selected file format directly.
- Store bearer credentials outside URLs and request examples. Private result bodies and attachments use `Cache-Control: no-store`.

Run the schema contract test from `back/`.

```sh
cargo test --locked -p wallet-explorer --lib research::contract::schema_tests
```

Set `IRICH_WRITE_RESEARCH_SCHEMAS=1` for that command to regenerate the schema files after editing the Rust types. Run `just bindings` from the repository root for TypeScript.
