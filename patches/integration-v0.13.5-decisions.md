# Open WebUI v0.13.5 reconciliation — frozen refs and decision ledger

Status: v0.12.5 and v0.13.0 checkpoint integrations are recorded below. User go-ahead for
v0.13.4 remains required; no release or deployment is authorized by a checkpoint gate.

## Frozen references and ancestry

All commit IDs below are full SHA-1 object IDs. Upstream checkpoints were fetched from the
`upstream` remote into `refs/tags/upstream-v0.12.5`, `-v0.13.0`, `-v0.13.4` and `-v0.13.5`.
The pre-fetch check covered only the names `v0.12.5`, `v0.13.0`, `v0.13.4`, `v0.13.5` and
`upstream/v*` (all absent); it did **not** check the `upstream-v*` destination names, so their
prior absence is not established. The fetch reported 11 new refs; the plain `v*` tags now also
exist locally at the same SHAs (consistent with tag auto-following, not independently proven).
Post-fetch the `upstream-v*` refs resolve to the pinned commits listed in the approved plan.

Worktree: the controller's existing session checkpoint records: `Sono state caricate le skill
subagent-driven-development e using-git-worktrees; il worktree corrente è già isolato.` The app
environment identifies this as an existing app-managed worktree, and the round-1 git-dir/common-dir
check shows a linked worktree. That is the supplied evidence of reuse under the workflow's Step 0
(the full Step 0 transcript was not supplied to this task). No worktree was created, and no
unrecorded commands are claimed. Fix round 1 included a read-only status check in the main
checkout, in breach of the worktree-only restriction already in force. The check is disclosed in
[the Task 1 report](../.superpowers/sdd/2026-11-25-reconcile-v0.13.5/task-1-report.md) and
was previously reported to the coordinator; that message is not a permanent record. For this
fourth fix round and subsequent work, access remains limited to this worktree; the main
checkout must not be accessed.

### Comparison refs (upstream-only measurements; not merge inputs)

| Comparison | Base ref | Target ref | Merge base |
| --- | --- | --- | --- |
| `v0.12.4` → `v0.12.5` | `33c1978d5bad52a31df75ea55143025dfad18d16` (`v0.12.4`) | `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` | `33c1978d5bad52a31df75ea55143025dfad18d16` |
| `v0.12.5` → `v0.13.0` | `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` | `c38885a1a737da4968f157092f304f3b5481d0bf` | `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` |
| `v0.13.0` → `v0.13.4` | `c38885a1a737da4968f157092f304f3b5481d0bf` | `0666e59d26a4d056e0bacee41742486badd71cf8` | `c38885a1a737da4968f157092f304f3b5481d0bf` |
| `v0.13.4` → `v0.13.5` | `0666e59d26a4d056e0bacee41742486badd71cf8` | `926f826eaef6179c092a936eede6c7363e425975` | `0666e59d26a4d056e0bacee41742486badd71cf8` |

The fork candidate `9293b7b270cf891d28edc57c7062020b92628e6e` (`v0.12.4-261028`) and the
`v0.12.4` target have merge base `33c1978d5bad52a31df75ea55143025dfad18d16`; this is a
measurement, not an input.

### Actual merge inputs

| Checkpoint | Integration parent (merge parent 1) | Upstream parent (merge parent 2) | Merge SHA |
| --- | --- | --- | --- |
| `v0.12.5` | `24e2ed1f2baca5fe899b72585bb9c73dc0c95d21` (integration HEAD at merge start; candidate `9293…` is its ancestor). Merge base with upstream: `33c1978d5bad52a31df75ea55143025dfad18d16` | `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` | This merge commit. Same-tree checkpoint checks and independent review passed; advancement requires explicit user go-ahead. See checkpoint evidence below. |
| `v0.13.0` | `fa52338d1e8fc690402ae2e64b3e919d0b16d56a` | `c38885a1a737da4968f157092f304f3b5481d0bf` | This merge commit; see checkpoint evidence below. |
| `v0.13.4` | Merge SHA of the accepted `v0.13.0` checkpoint | `0666e59d26a4d056e0bacee41742486badd71cf8` | **Pending** |
| `v0.13.5` | Merge SHA of the accepted `v0.13.4` checkpoint | `926f826eaef6179c092a936eede6c7363e425975` | **Pending** |

The integration parent is not frozen: it is whatever the branch HEAD is when the merge starts.

The approved design commit is `f797423fb35f51c29b115ca61eafc881dc5f71dd`, on branch
`fparacchini-reconcile-v0-13-5-design`. It is a descendant of candidate
`9293b7b270cf891d28edc57c7062020b92628e6e`. Candidate `9293…` is tagged
`v0.12.4-261028` and is the `origin/main` tip in this worktree. Candidate and first target
`v0.12.5` are **not** in a parent/child relationship: their merge base is the `v0.12.4`
target, `33c1978d5bad52a31df75ea55143025dfad18d16`. This is the expected starting point for
an ancestry-preserving merge, not a completed merge.

The measured first upstream delta is `v0.12.4` → `v0.12.5`: 206 files, 18,368 insertions and
3,469 deletions. Subsequent upstream-only checkpoint deltas are:

| Upstream comparison | Files changed | Insertions | Deletions |
| --- | ---: | ---: | ---: |
| `v0.12.5` → `v0.13.0` | 551 | 45,349 | 16,562 |
| `v0.13.0` → `v0.13.4` | 619 | 101,888 | 35,735 |
| `v0.13.4` → `v0.13.5` | 786 | 66,322 | 31,988 |

These are scope measurements, not reviewed per-path inventories for future checkpoint merges.
Task 2 must inspect the exact `v0.12.5` delta, overlaps, merge-tree result, and runtime changes
before modifying code. Tasks 4 must repeat this for each next checkpoint; no equivalence or
preservation decision is inferred from these counts.

## Decision vocabulary and global rulings

- `preserve`: carry forward a non-analytics behavior or an immutable published migration.
- `adapt`: port the non-analytics behavior selectively onto the pinned upstream contracts.
- `upstream-standard`: use the exact pinned upstream behavior; do not restore custom analytics.
- `provenance`: retain for historical reference only; never apply archives or revive retired
  plans/specs as runtime input.
- Standard Open WebUI Analytics remains upstream. Prompt Insights, routing analytics,
  cross-filter/TTFT/token-rate/error analytics and their runtime/UI/API deltas are excluded.
  Published Prompt Insights migrations and existing data are not to be edited or dropped.
- Every check below is a **planned focused gate** owned by the named later task. Task 1 did
  not run application tests and does not claim a behavior is validated.
- All future application tests must use synthetic fixtures and disposable/temporary
  databases; disable external network access for test runs. Never use real services, production
  databases/data, uncommitted workspace content, or archived patch files as runtime input.
- This task authorizes this ledger only. Authority to start the `v0.12.5` merge rests on two cited instructions: the user's forwarded
  explicit text `implementa il piano con subagent, usa il modello adeguato per ciascun subagent`
  and the coordinator direction `Continue Open WebUI to the v0.12.5 gate.` These cover only
  `v0.12.5` up to its gate; no permission for any later checkpoint is implied. Accepting that checkpoint requires a further explicit approval after its review
  and gates. No release GO is implied.

## Candidate delta: per-path decisions

Scope is the exact two-tree comparison `33c1978d5bad52a31df75ea55143025dfad18d16` →
`9293b7b270cf891d28edc57c7062020b92628e6e`: **112 paths** (+256,182/−106, including
historical artifacts). The following 52 runtime, test, configuration, and workflow paths are
classified individually below; all remaining 60 paths are historical material catalogued in
the provenance section.

| Path(s) | Decision | Rationale / future focused gate | Owner |
| --- | --- | --- | --- |
| `.github/copilot-instructions.md` | `adapt` | Retain only applicable fork workflow conventions; review against the target repository and run `git diff --check`. | Task 4 final documentation review |
| `.gitignore` | `preserve` | Keep useful fork-specific generated/local artifact exclusions; review for accidental hiding of source/evidence and run `git diff --check`. | Task 4 |
| `CHANGELOG.md` | `adapt` | Preserve chronological historical release information without representing a new v0.13.5 release; review against the final source SHA. | Task 4 final documentation review |
| `docker-compose.yaml` | `adapt` | Preserve the NIS2 audit-logging and OIDC-cookie defaults only where compatible with target configuration; inspect exact environment names and defaults. | Task 4 configuration review |
| `open-webui.code-workspace` | `preserve` | IDE workspace convenience only; verify path/settings remain valid and do not treat as deployed configuration. | Task 4 configuration review |
| `backend/open_webui/main.py` | `adapt` | Preserve the audit middleware mount/order while adopting target route/lifespan contracts. Gate: real-app route coverage plus middleware tests. | Task 3 route inventory; Task 4 integration |
| `backend/open_webui/middleware/__init__.py`, `backend/open_webui/middleware/access_log.py`, `backend/open_webui/middleware/audit_routes.py` | `adapt` | Port NIS2 access/audit semantics and explicit route classification; sanitize actor/correlation identifiers and sensitive values. Gate: route coverage, runtime and redaction tests. | Task 3 NIS2 gate; Task 4 integration |
| `backend/open_webui/utils/audit.py`, `backend/open_webui/utils/auth.py`, `backend/open_webui/utils/logger.py`, `backend/open_webui/utils/middleware.py` | `adapt` | Preserve safe audit context, auth integration and sanitization without custom analytics fields or secrets. Gate: middleware, route-coverage, and automation-audit tests. | Task 3 NIS2 gate; Task 4 integration |
| `backend/open_webui/routers/apps.py`, `backend/open_webui/routers/channels.py` | `adapt` | Preserve non-analytics audit behavior and sensitive payload redaction against the target request/response contracts. Gate: mounted-route and audit-redaction tests. | Task 3 NIS2 gate; Task 4 integration |
| `backend/open_webui/routers/users.py`, `backend/open_webui/utils/oauth.py` | `adapt` | Preserve MFA/OAuth behavior and invalidate user context only after successful persistence; no cache invalidation on failed writes. Gate: mock-provider MFA/OAuth tests. | Task 3 auth gate; Task 4 integration |
| `backend/open_webui/routers/automations.py`, `backend/open_webui/utils/automations.py` | `adapt` | Preserve scheduler/manual audit outcomes and target automation interfaces; no analytics metadata. Gate: automation-audit tests. | Task 3 NIS2/auth gates; Task 4 integration |
| `backend/open_webui/utils/mcp/client.py` | `adapt` | Reconcile MCP transport, timeout, auth refresh and cleanup with the checkpoint SDK; test only with mocked providers and no outbound network. Gate: MCP focused tests. | Task 3 MCP gate; Task 4 integration |
| `backend/open_webui/retrieval/utils.py`, `backend/open_webui/retrieval/web/utils.py` | `adapt` | Preserve proxy `trust_env` behavior and close probe resources on success/failure while adopting target retrieval APIs. Gate: web-loader SSRF/TLS/cleanup and `trust_env` tests. | Task 3 retrieval gate; Task 4 integration |
| `backend/open_webui/routers/audio/__init__.py` | `preserve` | Preserve audio path validation/sanitization while adapting only target router interfaces. Gate: audio validation tests. | Task 3 audio gate; Task 4 integration |
| `backend/open_webui/utils/chat.py` | `adapt` | Preserve non-analytics Ollama header stripping; shared-chat behavior must use upstream token/ownership contracts. Gate: focused shared-chat regression and target chat tests. | Task 3 chat gate; Task 4 integration |
| `backend/open_webui/migrations/versions/28f62ff35ad1_merge_v0_11_3_integration_heads.py` | `preserve` | Existing published merge revision is immutable; retain its revision ID and parents. Gate: migration ancestry/fixture upgrade. | Task 3 migration gate; Task 4 integration |
| `backend/open_webui/migrations/versions/3a9d5e7c1b42_merge_v0_12_4_integration_heads.py` | `preserve` | Immutable published revision; never edit. Any needed graph merge is a new revision tracked separately below. Verify single intentional Alembic head and sentinel data preservation. | Task 3 migration gate; Task 4 integration |
| `backend/open_webui/migrations/versions/6c7d8e9f0a1b_add_prompt_insights_active_claim.py`, `backend/open_webui/migrations/versions/f8a9b0c1d2e3_add_prompt_insights_tables.py` | `preserve` | Published custom migrations and their existing schema/data history are immutable; no drop, rewrite, or destructive cleanup. Gate: synthetic migration fixture/sentinel check only. | Task 3 migration gate; Task 4 integration |
| `backend/open_webui/migrations/versions/e304e2e7c45a_merge_v0_12_0_fork_heads.py` | `preserve` | Immutable published revision; never edit or replay. Any reconciliation is a new non-destructive revision tracked separately below. Gate: migration graph and fixture upgrade. | Task 3 migration gate; Task 4 integration |
| `backend/open_webui/test/middleware/__init__.py`, `backend/open_webui/test/middleware/access_log_route_coverage.py` | `preserve` | Keep test package/helper support for exact route inventory checks; no runtime effect. Gate: run with the route-coverage test. | Task 3 NIS2 gate |
| `backend/open_webui/test/middleware/test_access_log.py`, `backend/open_webui/test/middleware/test_access_log_route_coverage.py`, `backend/open_webui/test/middleware/test_access_log_runtime.py` | `preserve` | Retain regression coverage for route policy, success/failure audit events and privacy/redaction. Gate: execute focused suite with external network disabled. | Task 3 NIS2 gate |
| `backend/open_webui/test/utils/test_automations_audit.py` | `preserve` | Regression coverage for automation audit outcomes. Gate: focused pytest with synthetic users/fixtures. | Task 3 NIS2 gate |
| `backend/open_webui/test/models/test_migration_v0120_reconciliation.py`, `backend/open_webui/test/models/test_migration_v0124_reconciliation.py` | `preserve` | Preserve migration ancestry/data sentinels, repeat-upgrade and disposable DB coverage; add checkpoint cases only as required. Gate: temporary SQLite fixtures; other engines remain unverified unless separately isolated. | Task 3 migration gate |
| `backend/open_webui/test/routers/test_v0114_admin_guards.py`, `backend/open_webui/test/routers/test_v0120_mfa_oauth.py` | `preserve` | Retain admin authorization and mocked MFA/OIDC/OAuth/SCIM regression coverage. Gate: focused tests with synthetic identities and provider mocks. | Task 3 auth gate |
| `backend/open_webui/test/routers/test_v0120_audio_validation.py` | `preserve` | Regression coverage for audio input/path validation. Gate: focused pytest; no external service. | Task 3 audio gate |
| `backend/open_webui/test/routers/test_v0120_shared_chat_analytics.py` | `adapt` | Despite its filename, retain only shared-chat ownership, actor/message attribution, standard token accounting and audit behavior; remove custom routing usage interfaces. Gate: shared-chat suite against target behavior. | Task 3 chat/analytics gate |
| `backend/open_webui/test/routers/test_v0124_analytics_surface.py` | `adapt` | Retained fork test; adapt to the target as a parity/retirement guard: standard analytics endpoints remain; removed Prompt Insights/routing endpoints stay absent. Gate: focused analytics-surface pytest. | Task 3 analytics gate |
| `backend/open_webui/test/retrieval/test_web_loader_safety.py` | `preserve` | Keep SSRF, TLS, redirects, proxy and cleanup regression checks. Gate: focused tests with outbound network disabled and mocks. | Task 3 retrieval gate |
| `backend/open_webui/test/utils/test_mcp_v0120.py` | `adapt` | Preserve timeout/refresh/cleanup assertions but update to pinned MCP SDK and mock-only provider contracts. Gate: focused MCP pytest with sockets/network denied. | Task 3 MCP gate |
| `backend/open_webui/test/utils/test_changelog_env.py` | `preserve` | Guard changelog parsing compatibility and backend import behavior. Gate: focused test plus backend import check. | Task 3 smoke gate |
| `src/lib/apis/openai/index.ts`, `src/lib/apis/openai/index.test.ts` | `adapt` | Preserve fallback for non-JSON HTTP error responses; update to the target API contract. Gate: `rtk npm run test:frontend -- --run src/lib/apis/openai/index.test.ts`. | Task 3 frontend gate |
| `src/lib/components/admin/Settings/Connections.svelte`, `src/lib/components/admin/Settings/Connections/OllamaConnection.svelte`, `src/lib/components/admin/Settings/Connections/OpenAIConnection.svelte`, `src/lib/components/admin/Settings/connections-save.ts`, `src/lib/components/admin/Settings/Connections.save.test.ts` | `adapt` | Await submit/refresh persistence; emit save only after successful persistence and preserve rejection behavior. Gate: `rtk npm run test:frontend -- --run src/lib/components/admin/Settings/Connections.save.test.ts`. | Task 3 frontend gate |

### New migration revisions (tracked separately)

None created in Task 1. Any new Alembic revision needed by a checkpoint is recorded here by
Task 3/4 with its own revision ID, parents and gate; published revisions above stay unchanged.

- `v0.12.5`: none needed. Upstream adds no Alembic revision; the single head remains the published
  `3a9d5e7c1b42`. Gate: `test_migration_v0124_reconciliation.py` (graph without missing parents or
  cycles, single head, empty DB, `e304e2e7c45a` and `3a9d5e7c1b42` fixtures upgraded twice with
  auth/chat/Prompt Insights sentinels unchanged) passed on SQLite; the three PostgreSQL cases
  passed separately on a disposable container for the same tested tree. See checkpoint evidence below.
- `v0.13.0`: new no-op merge revision `5b7c9e2f4a61` has parents `3a9d5e7c1b42` and
  `e42c8f710a36`, preserving published revisions; graph and synthetic upgrade tests passed.

### Historical documentation and patch archives: `provenance`

The following **60 paths** are historical records, prior decision inventories, specs/plans,
patch archives, or patch documentation. Retain them as provenance only. Do not `git apply`
them, restore archived custom analytics, or use them as runtime input. For each path the
focused check is that it remains archival and is not included in an integration patch/build;
owner: Task 2 (patch scope review), with later checkpoint owners repeating the check as needed.

Historical reports:

- `.superpowers/sdd/2026-09-08-integration-v0.11.3/final-fix-report.md`
- `docs/reconciliation/2026-10-28-reconcile-v0.12.4.md`

Historical plans:

- `docs/superpowers/plans/2026-06-22-analytics-cross-filter-routing-implementation-plan.md`
- `docs/superpowers/plans/2026-06-24-routing-cross-filter.md`
- `docs/superpowers/plans/2026-07-31-analytics-model-usage-ux.md`
- `docs/superpowers/plans/2026-09-08-integration-v0.11.3.md`
- `docs/superpowers/plans/2026-09-09-sonarqube-high-critical-security.md`
- `docs/superpowers/plans/2026-10-12-reconcile-v0.12.0.md`
- `docs/superpowers/plans/2026-10-27-reconcile-v0.12.4.md`

Historical specs:

- `docs/superpowers/specs/2026-06-22-analytics-cross-filter-routing-design.md`
- `docs/superpowers/specs/2026-06-24-routing-cross-filter-design.md`
- `docs/superpowers/specs/2026-07-31-analytics-model-usage-ux-design.md`
- `docs/superpowers/specs/2026-10-12-reconcile-v0.12.0-design.md`

Historical patch files and patch documentation:

- `patches/0001-chore-reconcile-fork-customizations-onto-v0.10.2-bas.patch`
- `patches/0001-chore-reconcile-fork-customizations-onto-v0.11.3-base.patch`
- `patches/0001-chore-reconcile-fork-customizations-onto-v0.12.0-base.patch`
- `patches/0001-feat-analytics-add-TTFT-Token-s-and-error-metrics-as.patch`
- `patches/0002-chore-bump-version-to-0.10.2-260701.patch`
- `patches/0002-chore-bump-version-to-0.11.3-260909.patch`
- `patches/0002-feat-analytics-add-TTFT-Token-s-and-error-metrics-as.patch`
- `patches/0002-feat-analytics-add-TTFT-error-UI-1h-filter-cross-fil.patch`
- `patches/0003-fix-analytics-restore-userId-modelId-cross-filter-pa.patch`
- `patches/0003-fix-await-save-handlers-before-dispatching-save-even.patch`
- `patches/0004-feat-custom-access-log-NIS2-compliant.patch`
- `patches/0004-fix-await-save-handlers-before-dispatching-save-even.patch`
- `patches/0004-fix-enhance-path-validation-and-sanitization-for-fil.patch`
- `patches/0005-feat-Enhance-NIS2-compliance-in-access-logging-and-a.patch`
- `patches/0005-feat-custom-access-log-NIS2-compliant.patch`
- `patches/0006-feat-Enhance-NIS2-compliance-in-access-logging-and-a.patch`
- `patches/0006-feat-apply-patches-0007-NIS2-access_log-full-impl-oa.patch`
- `patches/0007-feat-Implement-thread-safe-caching-for-user-context-.patch`
- `patches/0007-feat-apply-patches-0007-NIS2-access_log-full-impl-oa.patch`
- `patches/0007-feat-nis2-add-NIS2-rules-for-6-new-v0.9.6-endpoints-.patch`
- `patches/0008-chore-bump-version-to-0.9.6-040626.patch`
- `patches/0008-feat-Invalidate-access-log-cache-on-OAuth-session-up.patch`
- `patches/0008-feat-add-routing-analytics-endpoints-RoutingUsage-co.patch`
- `patches/0009-feat-Enhance-NIS2-compliance-in-access-logging-middl.patch`
- `patches/0009-fix-analytics-add-merge_routing_usage-helper-for-rou.patch`
- `patches/0010-Enhance-access-log-middleware-with-additional-regex-.patch`
- `patches/0010-chore-bump-version-to-0.10.1-260630.patch`
- `patches/0011-feat-audit-OIDC-OAuth2-callback-track-AUTH_OIDC_LOGI.patch`
- `patches/0012-feat-extract-OIDC-claims-from-response-Set-Cookie-in.patch`
- `patches/0013-feat-log-OIDC-claims-on-both-success-and-failed-logi.patch`
- `patches/0014-feat-log-full-OIDC-token-claims-in-AUTH_OIDC_LOGIN-a.patch`
- `patches/0015-feat-nis2-add-NIS2-rules-for-v0.9.x-new-endpoints-au.patch`
- `patches/0016-docs-nis2-update-access_log.py-module-docstring-for-.patch`
- `patches/0017-feat-nis2-update-access-log-for-v0.9.5-fix-signout-P.patch`
- `patches/0018-feat-nis2-add-task-calendar-scheduled-automation-log.patch`
- `patches/0019-test-nis2-add-128-tests-for-NIS2-access-log-middlewa.patch`
- `patches/2026-06-21-routing-analytics-open-webui.patch`
- `patches/README.md`
- `patches/integration-v0.11.3-customizations-files.txt`
- `patches/integration-v0.11.3-customizations-from-main.patch`
- `patches/integration-v0.11.4-customizations-files.txt`
- `patches/integration-v0.11.4-customizations-from-main.patch`
- `patches/integration-v0.12.0-customizations-files.txt`
- `patches/integration-v0.12.0-decisions.md`
- `patches/integration-v0.12.4-customizations-files.txt`
- `patches/integration-v0.12.4-customizations-from-main.patch`
- `patches/integration-v0.12.4-decisions.md`

## Evidence, isolation, and open concerns

- Comparison source is the clean pinned candidate/target tree diff only. No uncommitted files,
  session archives, patch archives, or primary-checkout content were used as runtime input.
- Candidate comparison evidence: `rtk git diff --stat
  33c1978d5bad52a31df75ea55143025dfad18d16
  9293b7b270cf891d28edc57c7062020b92628e6e` reports 112 paths,
  256,182 insertions and 106 deletions. Those totals are dominated by archival plans/patches;
  they are not a runtime-code delta estimate.
- Future application-test isolation: fixture/synthetic data, temporary SQLite or other
  explicitly disposable test databases, mocked providers, sockets and external network
  disabled. The backend baseline was **not run** because network isolation was not established.
- Frontend baseline is **unverified / not passing evidence**: Node reports `v26.13.1` (outside
  the repository's supported Node 18.13–22 range), `node_modules` is absent, and Vitest is
  unavailable. No frontend test command was run in Task 1.
- Historical v0.12.4 report/test results are prior-run evidence only, not a verification of
  this worktree or any v0.13.x checkpoint. That report also records an unresolved shared-chat
  authorization expectation that failed on its unchanged upstream baseline; Task 3 must
  reproduce/resolve and document it before treating that test as a gate.
- No checkpoint merge SHA, test pass, release approval, CISO GO, push, tag, or deployment is
  claimed. The only required Task 1 validation is this inventory/ref review and a clean
  `rtk git diff --check`.

## v0.12.5 checkpoint evidence (Task 2/3) — gate passed

Merge `git merge --no-ff --no-commit f7ac7ee…` onto `24e2ed1f2…` is recorded by this merge
commit. Command log: `.superpowers/sdd/2026-11-25-reconcile-v0.13.5/task-2-report.md`.

User-directed update (2026-11-25): the release GO is generated automatically only after all
gates pass and is bound to the evidence manifest hash and gate results. No human CISO approval
is implied. This does not authorize proceeding beyond the v0.12.5 checkpoint, nor does it
relax any release threshold.

| Path | Decision | Detail |
| --- | --- | --- |
| `CHANGELOG.md` | `adapt` | Upstream `0.12.5` block followed by the fork `0.12.4-261028` block, both verbatim. |
| `backend/open_webui/utils/mcp/client.py` | `adopt` + `preserve` | Upstream `run_session` task model supersedes the fork `BaseException` cleanup (equivalent upstream `connect()`/`finally`); fork elicitation URL hardening preserved. `test_mcp_v0120.py` adapted to the upstream cancellation contract. |
| Auto-merged overlaps (`main.py`, `retrieval/utils.py`, `retrieval/web/utils.py`, `routers/users.py`, `routers/automations.py`, `utils/audit.py`, `utils/middleware.py`, `utils/oauth.py`, `src/lib/apis/openai/index.ts`) | `preserve` | Every fork line delta versus the merge base is present unchanged against upstream (scripted line-set check over all 48 custom paths). |
| Analytics (`routers/analytics.py`, `models/analytics_sessions.py`, frontend analytics API/UI) | `adopt` | Byte-identical to `f7ac7ee`; surface test now expects the upstream session explorer and `total`. |
| `middleware/audit_routes.py`, `middleware/access_log.py`, `utils/audit.py` | `adapt` | NIS2 rows for the 8 routes new in v0.12.5; structured audit body exclusion for analytics sessions, note page updates and API-key rotation/deletion. Independent review of the correction remains pending. |
| `test/retrieval/test_web_loader_safety.py` | `adapt` | Fake response now carries raw headers required by upstream compressed-body refusal (`a4247cfde`). |

Historical direct controller verification (synthetic data and isolated networking), before
the audit correction. These results must not be attributed to the corrected source tree:

- Backend `pytest open_webui/test -rs`: **773 passed, 3 skipped** on SQLite. The three skipped
  PostgreSQL cases were separately run against a disposable, internally networked PostgreSQL 18
  container: **3 passed** (`fork`, `upstream`, `empty`). The container and network were removed.
- Frontend Vitest: **2 files, 14 passed**, excluding the scratch build copy.
  `npm run crypto:verify`: **passed**.
- `npm run check -- --output machine` exits 1 on both trees: merge 5597 errors/188 warnings;
  upstream 5631 errors/188 warnings. A multiset comparison of relative file, severity, emitted
  rule and full message, normalized for workspace paths and ignoring line/column, finds **zero
  additions and 34 removals**. TypeScript rule codes are not emitted by this output.
- `npm run build`: **passed** on clean staged source tree
  `c0a867249ac3450f1a4525552a6e1421751376b2` using Node 22.23.5. Network was restricted to
  `pypi.org` and `cdn.jsdelivr.net`; downloaded response URLs and SHA-256 are in
  `docs/reconciliation/evidence/2026-11-25-v0.12.5-pyodide-downloads.jsonl`. Ten previously
  cached PyPI wheels were verified against fresh PyPI metadata and reused locally; their source
  and hashes are in `docs/reconciliation/evidence/2026-11-25-v0.12.5-pyodide-cache.jsonl`.
  The earlier unrestricted-proxy attempt remains a disclosed violation, not evidence.
- At the time of those historical runs, the integration remained staged and subject to review.
  Passing test results do not authorize advancement to the next checkpoint.

Subsequent review blocked the gate: structured audit could capture sensitive bodies, enabled
SCIM lifecycle was unverified, and GO wording and ledger status were inconsistent. The
controller corrected the audit body policy after a regression failed and aligned GO wording.
The final backend run passed 818 tests with four skips; the three PostgreSQL cases and enabled
SCIM lifecycle passed separately using disposable databases. The SCIM test guards its database
before importing the app and drains its own event tasks. A final-tree build, frontend tests and
normalized diagnostic comparison passed their checkpoint criteria; `npm run check` itself still
exits 1 for both trees. The build and tests used the same frozen tree
`799d53e236b3882d2538609c73be7c7d7df0bc4e`. Crypto verification passed in its prebuild hook.

The [checkpoint evidence manifest](../docs/reconciliation/evidence/2026-11-25-v0.12.5-checkpoint-manifest.json)
has SHA-256 `5376d50c2d80f2139644d0233495818a859bf97ddbb13ec050e19e8478cb50db` and binds
commands, source trees, and retained compressed outputs. The final build downloaded only from
the authorized hosts; `files.pythonhosted.org` URLs in the fetch evidence are verified local
cache reads, not network requests. This is checkpoint evidence, not release scan evidence or GO.
The independent re-review passed. The previous manifest hash
`c79e2604de23e93583f60defa66abb9d3c66d333fdf568ad5376d134c67bac9f` remains recorded in
checkpoint commit `a8537344eb8de378f6385b78151c6379e85aeaf7`; the updated manifest adds only
the local evidence ref `refs/evidence/v0.12.5-validated-tree`.

User go-ahead for v0.13.0 was received on 2026-11-25 via the coordinator, after checkpoint
`a8537344eb8de378f6385b78151c6379e85aeaf7`. It does not authorize v0.13.4, publication or deployment.

## v0.13.0 checkpoint evidence — gate passed, awaiting go-ahead

The merge uses parent `fa52338d1e8fc690402ae2e64b3e919d0b16d56a` and upstream
`c38885a1a737da4968f157092f304f3b5481d0bf`. The validated test and build tree is
`36df32f5bcec520255c3b36e57675fda713aa275`, retained locally at
`refs/evidence/v0.13.0-validated-tree`; only this ledger and checkpoint evidence were added
after validation. Standard analytics runtime and UI match the upstream target byte for byte.

The controller ran the backend suite (942 passed, four skips covered by separate SCIM and
disposable PostgreSQL runs), enabled SCIM (one passed), PostgreSQL migration cases (three
passed), frontend tests (14 passed), and build with crypto verification. Normalized Svelte
diagnostics show zero additions and 36 removals; `npm run check` exits 1 on both upstream and
the merged candidate. The real Uvicorn loopback check passed for HTTP/WebSocket log privacy.
All tests used synthetic data; the PostgreSQL container and network were removed.

The [checkpoint evidence manifest](../docs/reconciliation/evidence/2026-11-25-v0.13.0-checkpoint-manifest.json)
has SHA-256 `7aab3d4fed4f493adc84baddfef8eeb4589c022ca87daf79b043ac11a3a27946`.
Build network responses were limited to `pypi.org` and `cdn.jsdelivr.net`; URLs for
`files.pythonhosted.org` in the evidence refer to verified local cache reads. This is
checkpoint evidence, not release scans or release GO. Independent review covered overlapping
customizations, audit privacy, and the final automation persistence/cancellation fixes.
The conflict resolver used non-`rtk` commands and abbreviated part of its command log;
this is a recorded command-convention/evidence deviation, with no reported network or
main-checkout access. No v0.13.4 work, publication or deployment is authorized by this gate.

On 2026-11-26, the coordinator relayed explicit user go-ahead for v0.13.4 following merge
`f6d77b3b6c24a814e419bfe9d9f2ced0aa937a13`. This does not authorize v0.13.5, publication,
or deployment.

### User decisions for the v0.13.4 gate

On 2026-11-26 the user chose fail-closed preview access for JWTs without `sid`
when Redis is unavailable, rather than a new persistent revocation table.
The same constraint applies at issuance and subsequent use. An issuer without
the `jti` or expiry needed by logout revocation is also rejected.

The user accepted reduced OIDC/MFA audit continuity: verified provider
assurance is recorded on the login callback only, not copied into subsequent
events; no session-claim transport and no arbitrary OAuth-session fallback.
Subsequent events are to be correlated by user identity and time. Structured
audit entries contain user IDs where an actor was established; correlation
depends on structured audit being enabled and on those entries being present.
The access log uses email, not user ID, so it alone does not provide that
ID-based correlation. This is a documented limitation, not a NIS2 compliance
certification.
