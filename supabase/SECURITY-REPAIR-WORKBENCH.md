# KLT Autonomous Software Quality & Safe Repair Pipeline

## Included controls

- No GitHub personal access token is embedded in the website or browser.
- The protected AI repair endpoint requires developer allowlist verification and enforces a five-request-per-user-per-hour limit.
- Proposed patches are never automatically applied, committed, merged or deployed.
- CodeQL advanced security analysis for JavaScript and TypeScript.
- Lightweight tracked-source review, credential-pattern checks and heuristic warnings.
- Regression tests for the HTML script tokenizer, source-pattern checks and safe file reads.
- Dependency Review for changed dependency manifests in pull requests.
- Dependabot update proposals for GitHub Actions and npm manifests.
- Manual patch intake that validates unified diffs, restricts changed paths, runs regression tests, commits to a dedicated branch and creates a draft pull request.
- No automatic merge or deployment.

## Repair proposal procedure
1. Inspect a repository file using the private KLT Code Repair Workbench.
2. Review the finding and proposed diff. AI output is a hypothesis, not proof.
3. Open the GitHub Actions workflow named KLT Prepare Repair Pull Request.
4. Select the base branch, provide a concise commit message and paste the reviewed unified diff into the patch input.
5. The workflow validates the patch, limits it to 10 application-source files and rejects workflow, Supabase and service-worker changes.
6. It applies the patch on a new klt-repair branch, runs regression checks, commits and opens a draft pull request.
7. Review the diff, reproduce the original issue, run the full application test suite and examine CodeQL/dependency results.
8. Mark the PR ready only after human review. Merge and deploy remain separate actions.

## First-use repository setting

For the workflow to create a draft pull request, open repository Settings > Actions > General and enable the option allowing GitHub Actions to create and approve pull requests. A PR created using GITHUB_TOKEN may place its pull-request workflows in an approval-required state; a repository writer must approve those runs before checks begin.

## Boundaries and limitations
- GitHub Actions uses its run-scoped GITHUB_TOKEN. No personal access token is embedded in the website.
- The patch workflow cannot modify .github/, supabase/ or service-worker.js. These areas need separate, explicitly reviewed maintenance.
- Only main or a release/* base branch is accepted.
- AI does not execute code, run tests or validate its own patch.
- Local pattern checks can produce false positives and miss defects.
- CodeQL and dependency checks run in CI; the workbench is not continuous runtime monitoring.
- Dependency Review evaluates dependency changes visible in pull requests. Dependabot can only update declared manifests.
- Repair proposals are never automatically merged or deployed.
