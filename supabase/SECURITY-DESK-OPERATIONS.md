# Koroma Leone Tech Security Desk — operations

Last updated: 16 December 2026.

## Deployed service components

- `security-desk-submit` — public, rate-limited report intake; issues a random tracking code and stores only its SHA-256 hash.
- `security-desk-admin` — manually authorises a signed-in user against the platform developer allowlist; manages cases, scans, approvals, downloads and retention.
- `security-desk-notify` — private server-to-server Gmail SMTP notice handler. A successful SMTP acceptance has not yet been verified through a real, authorised inbox test.
- `security-desk-track` — public POST lookup that requires a case reference and the one-time tracking code; returns only reporter-safe status details.

The source files in this folder mirror the deployed Supabase Edge Function source. The SQL migration mirrors the database additions applied to the live project.

## Reporter tracking

The report submission returns a random 32-byte code once. The initial reporter acknowledgement email includes it too. The database stores only a salted/purpose-separated SHA-256 hash. Reporters need both the case reference and the private code. The tracking endpoint is rate-limited and does not return contact data, report contents, attachments, internal notes or staff identities. Do not put the access code into a URL, browser storage, or a public message. If the code is lost, the current design does not expose a recovery path from the database.

## Evidence quarantine and scanning

Evidence objects remain private in the `security-desk-evidence` bucket. New and existing attachment records default to `scan_status=quarantined` and `review_status=pending_review`.

**No malware scanner is configured at this time.** Therefore, the scanner integration is deployed but inactive, and all uploaded attachments remain unavailable for download. A scanner must not be simulated or replaced by a filename/MIME check. The intake checks MIME and file signatures, but those checks are not malware detection.

To connect a genuine private scanner, set these Edge Function secrets in Supabase Dashboard:

- `KLT_MALWARE_SCANNER_URL` — an HTTPS endpoint controlled by the selected scanner service.
- `KLT_MALWARE_SCANNER_TOKEN` — the private bearer token for that scanner.

The scanner endpoint receives a POST request with raw file bytes as `application/octet-stream`, plus `X-File-SHA256`, `X-File-Name` and an Authorization Bearer token. It must return JSON like:

```json
{"verdict":"clean","engine":"scanner-name","signature":""}
```

or:

```json
{"verdict":"malicious","engine":"scanner-name","signature":"detection-name"}
```

Unknown/error outcomes keep the object quarantined. The function checks the stored SHA-256 before forwarding the bytes. After a clean scan, an authorised developer must separately approve the file in the private console. Only then can the server create a five-minute signed download URL. Check the scanner provider's data location, retention, confidentiality and deletion terms before selecting it. Never place either scanner secret in website JavaScript or GitHub.

## Retention

An authorised developer must manually confirm and run cleanup from the private console.

- Evidence for cases in `resolved`, `closed` or `rejected` becomes eligible for deletion 90 days after the last case update.
- Case records and related notes, status history and notification metadata become eligible after 24 months from the last case update.
- Active cases are not purged by this job.
- Storage object deletion is attempted before the attachment metadata is removed. Cases with a failed file deletion are excluded from case purge during that run.
- Each run records counts and errors in `public.security_desk_retention_runs`.

The job is manual, not scheduled. Run it only after checking the backup status and any legal/contractual retention hold. The logic batches work; run again if the remaining eligible queue exceeds a batch limit.

## Supabase Free backup and restore

Supabase Free does not include automatic daily database backups. Create a manual logical export weekly and before schema changes, and store it encrypted outside GitHub. With a current Supabase CLI v3 installation:

```sh
supabase login
mkdir -p backups
supabase db dump --remote=nclncqlgnxnijlumznnt -f backups/schema.sql
supabase db dump --remote=nclncqlgnxnijlumznnt --data-only --use-copy -f backups/data.sql
supabase db dump --remote=nclncqlgnxnijlumznnt --role-only -f backups/roles.sql
```

The CLI dump excludes Supabase-managed schemas such as Auth and Storage, and SQL dumps do not contain binary objects from the Storage API. Export private bucket objects separately through a trusted machine using server-side credentials, and encrypt them before off-site storage. Do not commit database dumps, storage exports, connection strings or secrets to this repository.

For a recovery exercise, restore into a separate project first (never overwrite production during a test): create required roles, restore schema, then data, reconfigure secrets separately, restore Storage objects separately, and verify RLS, grants, Edge Functions and private bucket settings. Do not call a backup verified until a restore test succeeds.

Official docs: [Supabase backups](https://supabase.com/docs/guides/platform/backups) · [Supabase CLI db dump](https://supabase.com/docs/reference/cli/supabase-db-dump).

## Required live acceptance test

A real end-to-end check still requires an explicitly authorised test report sent to an inbox you control. It should verify: the case is stored; the one-time code is displayed and emailed; the reporter page returns only safe status data; status changes trigger the reporter email; missing scanner secrets keep evidence quarantined; after scanner configuration a clean verdict still requires developer approval; approved downloads expire after five minutes. No synthetic cases or emails were generated while implementing this upgrade.
