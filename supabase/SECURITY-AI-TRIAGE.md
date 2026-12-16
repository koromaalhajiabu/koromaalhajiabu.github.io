# Security Desk AI Triage

Updated: 16 December 2026. The finding lifecycle upgrade adds human verification, remediation evidence, retesting gates and downloadable provisional/final assessment records.

## How it works

The Security Desk now offers two code/log analysis modes on `security-desk.html#workbench`.

- **Offline local checks:** deterministic browser-side pattern checks. They run without a network connection and never transmit the code/log sample. They flag possible text patterns only; they are not a full static-analysis engine.
- **Online AI review:** the browser sends the selected sample to the `security-ai-triage` Supabase Edge Function only after the user confirms consent and clicks the online button. The function calls Groq's OpenAI-compatible Chat Completions API and returns a validated JSON result containing `title`, `cwe`, `severity`, `rootCause`, `proposedPatch`, and `customerSummary`.

## Required configuration before online use

The Edge Function is deployed, but the Groq API secret has not been configured by this deployment. Until it is set, the online action deliberately returns a setup message. Offline checks work without the secret.

In Supabase Dashboard for project `nclncqlgnxnijlumznnt`:

1. Open **Edge Functions → Secrets** (the project-level Edge Function secrets page).
2. Add `GROQ_API_KEY` with the API key generated in your Groq account.
3. Save it. Do not place this key in website HTML, JavaScript, GitHub, a form, or a chat message.
4. Optionally add `GROQ_MODEL` to override the model. The default is `openai/gpt-oss-20b`.
5. Retry an online review from the Security Desk.

For compatibility the function also accepts `AI_API_KEY`, but `GROQ_API_KEY` is preferred. This implementation calls Groq directly; an OpenRouter key is not interchangeable with a Groq key and will not authenticate against the Groq endpoint.

## Model and cost

The old example model `llama-3.3-70b-versatile` is retired. The implementation defaults to the currently listed Groq production model `openai/gpt-oss-20b`. Groq publishes token-based prices for this model on its pricing/model page. Access and usage limits depend on the Groq account tier; do not assume unlimited or permanently free usage. Check the Groq Console usage and pricing before inviting customers to use online mode.

Official references:
- [Groq Chat Completions API](https://console.groq.com/docs/api-reference)
- [Groq supported models](https://console.groq.com/docs/models)
- [Groq model deprecations](https://console.groq.com/docs/deprecations)
- [Groq billing FAQs](https://console.groq.com/docs/billing-faqs)

## Guardrails

- Maximum sample length: 6,000 characters.
- Online requests are rate-limited to five per source IP per UTC hour using the existing Security Desk rate-limit RPC.
- CORS allows only `https://koromaalhajiabu.github.io`.
- The function uses server-side `GROQ_API_KEY`/ `AI_API_KEY`; no provider key is present in browser code.
- The browser checks for common private keys, bearer tokens, provider tokens, cloud access keys and credential assignments before online submission. That detector is a convenience only and cannot identify every secret.
- Online requests require explicit consent. A snippet is sent to Groq, not stored in the KLT Security Desk case database. Groq's own service terms, privacy policy and account settings govern its processing.
- The optional asset reference is contextual only. The function removes URL query strings and fragments. It never fetches, crawls or probes the supplied asset.
- Requests are not stored as report cases. Server logs do not intentionally log the submitted snippet.
- Model output is treated as untrusted text and rendered with `textContent`; it is advisory and must be validated by a developer.
- The function does not execute code, test remote systems, calculate CVSS, prove exploitability or guarantee a secure patch.

## Human verification and assessment lifecycle

An AI or offline pattern result is always provisional. It is not automatically written into the case database. If a developer creates a case from a triage result, the developer must record the correct finding origin in the private console.

The private case console records these independent stages:

1. **AI-detected / provisional:** the model or local analyser reports a possible signal. Human verification remains pending.
2. **Human-verified:** an authorised developer records the evidence reviewed and the decision. A false-positive or unsupported report may instead be marked **not a finding**, with a written rationale.
3. **Remediation:** the developer records work as in progress or implemented, with a change reference or other evidence. An AI-suggested patch does not change this state.
4. **Retest:** an authorised developer records passed, failed or inconclusive, together with the method and observed result. Retesting is only available after remediation is recorded as implemented.
5. **Resolved / closed:** the server rejects a transition to Resolved until the finding is human-verified, remediation is implemented and the retest passed, or the finding is documented as not a finding. Closed requires the verified Resolved state.

Each action is restricted to a developer-authorised account and creates an event in the private case audit history. The private console provides a Markdown assessment export showing recorded states, reviewer notes and audit events. The public workbench provides a separate provisional triage export; it does not contain the submitted source code or mark the finding verified.

## Endpoint and source

- Edge Function: `security-ai-triage`
- Endpoint: `https://nclncqlgnxnijlumznnt.supabase.co/functions/v1/security-ai-triage`
- Source in this repository: `supabase/functions/security-ai-triage/index.ts`

## Manual acceptance test after setting the secret

1. Open the Security Desk online while connected.
2. Use a harmless non-sensitive sample such as a short snippet containing a deliberately unsafe `innerHTML` assignment.
3. Check the consent box and run online AI review.
4. Confirm the JSON result appears and no record is created in `security_desk_cases`.
5. Disconnect the device and run offline checks against the same harmless snippet; verify that the local result still appears.
6. Try a sample containing a fake bearer token and confirm the browser blocks online submission.
7. Confirm the Groq console shows usage for the selected model.

Use only dummy test code. Do not use real customer data, credentials or an asset you are not authorised to review.
