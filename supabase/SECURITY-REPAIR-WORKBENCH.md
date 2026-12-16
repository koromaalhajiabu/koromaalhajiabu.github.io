# KLT Intelligent Code Repair Workbench

## Current release capabilities

- Developer-only workbench using the existing KLT Supabase authentication session and developer allowlist.
- Public GitHub repository metadata and recursive tree inspection.
- Individual source-file selection with a 150 KB download cap; files are not automatically bulk-downloaded.
- Local heuristic checks for selected JavaScript and web security patterns.
- Optional Groq-assisted review of one redacted code excerpt, capped at 6,000 characters.
- AI-generated unified-diff proposal and Markdown report export.
- GitHub CodeQL workflow for JavaScript/TypeScript on push to main, pull requests, manual runs and weekly schedule.

## Security controls

- No GitHub personal access token or write credential is embedded in GitHub Pages.
- The repair Edge Function validates the Supabase user and the private platform_developer_emails allowlist.
- The repair Edge Function has a five-request-per-user-per-hour limit via the existing private rate-limit RPC.
- Credential-like strings are rejected server-side before forwarding the sample to Groq.
- Source text is treated as untrusted data, not instructions.
- Source samples are not written to the KLT case database by this function.
- Proposed patches are never automatically applied, committed, merged or deployed.

## Supabase configuration

The function uses the existing private GROQ_API_KEY secret (or the legacy AI_API_KEY), along with the standard Supabase URL, publishable key and secret key environment values. Do not put credentials in GitHub Pages, the repository, browser storage or chat.

If online review reports that Groq is not configured, add GROQ_API_KEY in Supabase Dashboard > Edge Functions > Secrets. The offline browser checks and GitHub CodeQL workflow are separate from Groq.

## Limits and safe procedure

- Repository browsing in the page is for public GitHub repositories only. Private repository access requires a GitHub App/OAuth integration with server-side credentials, which is not part of this release.
- Browser checks are heuristic. They may produce false positives and miss defects.
- AI sees only the supplied excerpt. It cannot inspect unseen files, execute source code, run tests or verify a patch.
- CodeQL results are published to GitHub code scanning only after a successful workflow run. CodeQL is not an auto-repair engine.
- Branch creation, patch application, pull-request creation, merge and deployment remain explicit developer actions.
- Before a patch is merged: apply it on a separate branch, run the repository's tests, inspect the diff, resolve required code scanning alerts, then require human review.
