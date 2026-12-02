# DevPulse roadmap

- [x] Define initial scope, public GitHub metadata with provenance and unknown values.
- [x] Create responsive local dashboard and minimal scan endpoint.
- [x] Add mocked tests, input validation, request timeout and response size limit.
- [x] Create dedicated GitHub repository.
- [x] Land baseline pull request and verify CI (PR #1, run 46050193986).
- [x] Verify live GitHub metadata/language/tree API paths from application runtime (PR #12, run 46052873282).
- [x] Implement GitHub language byte breakdown with source and explicit unavailable state (PR #2, CI run 46050493201).
- [x] Implement bounded tree inventory, manifest and workflow file discovery, and JSON export (PR #3, CI run 46050891136).
- [x] Implement latest public default-branch Actions run metadata (PR #4, CI run 46051011803).
- [x] Implement root npm dependency declarations from an immutable manifest blob (PR #5, CI run 46051141619).
- [x] Implement narrow root Python requirements declaration analysis (PR #6, CI run 46051342329).
- [x] Implement bounded npm package-lock v2/v3 version evidence (PR #9, CI run 46052131387).
- [x] Integrate supported npm lockfile assertions into opt-in advisory lookup (PR #10, CI run 46052360218).
- [ ] Additional Python formats and CI aggregation.
- [x] Implement opt-in OSV advisory ID lookup for supported exact declarations (PR #7, CI run 46051470056).
- [x] Verify live OSV fixture lookup (PR #12, run 46052873282).
- [x] Implement opt-in bounded Python AST heuristics (PR #13, runs 46053279036 and 46053279043).
- [x] Implement engineering practice evidence checklist (PR #14, runs 46053482042 and 46053482105).
- [ ] Expand static analysis coverage and live integration paths.
- [x] Implement local scan concurrency, rate limits and bounded TTL cache (PR #11, CI run 46052649601).
- [x] Add non-root local Docker packaging and container smoke workflow (PR #18, runs 46054515103, 46054514960, 46054514903 and 46054515000).
- [ ] Harden production server and ingress, authorization if needed, deployment and performance testing.
- [x] Implement grouped responsive dashboard with separate assets and stricter CSP (PR #15, runs 46053714299 and 46053714303).
- [x] Implement deterministic evidence-grounded next-step recommendations (PR #16, runs 46054013320 and 46054013342).
- [x] Add real Chromium dashboard regression workflow (PR #17, runs 46054255524 and 46054255445).
- [x] Offline report comparison CLI (merged PR #19).
- [x] Browser-local report comparison (merged PR #20).
- [ ] Add optional evidence-grounded AI explanations, adversarial tests and broader accessibility/cross-browser review.
- [ ] Recruiter case study, architecture diagram, real benchmarks and authorized demo deployment.

## Progress
Local prototype created; eight local unit tests passed on mocked inputs. Public repository created by owner. Baseline PR #1 merged after successful GitHub Actions run 46050193986. Language breakdown merged after successful CI run 46050493201. Repository inventory and JSON export merged after successful CI run 46050891136. Latest Actions metadata and HTTP integration tests merged after successful CI run 46051011803. Root npm declarations merged after successful CI run 46051141619 (41 tests). Root Python requirements merged after successful CI run 46051342329 (48 tests). Opt-in OSV lookup merged after successful CI run 46051470056. Advisory coverage accuracy merged after successful CI run 46051939364 (61 tests on branch). Root npm lockfile evidence merged after successful CI run 46052131387 (69 tests on branch). Lockfile advisory integration merged after successful CI run 46052360218 (74 tests on branch). Local scan limits and cache merged after successful CI run 46052649601 (82 tests on branch). Live GitHub and OSV smoke checks passed in PR #12 (run 46052873282; 84 unit tests in run 46052873217). Python static review merged after successful unit and live workflows (94 tests). Engineering practice checklist merged after successful unit and live workflows (101 tests). Dashboard navigation and CSP improvements merged after successful unit and live workflows (105 tests). Deterministic evidence-based recommendations merged after successful unit and live workflows (113 tests). Chromium dashboard regression workflow merged after 4 browser tests and 113 Python tests passed. Local Docker packaging merged after all four workflows passed (116 Python tests and 4 browser tests). Offline comparison CLI merged in PR #19. Browser-local comparison merged in PR #20. No deployed service verified.

Implemented provider-neutral explanation selection boundary: only locally authored catalog labels are exposed; model output must be a complete permutation of IDs, with deterministic fallback. No provider integration or external data transfer yet. Regression tests exist in main; fresh CI verification pending.

Optional trusted callable provider adapter proposed: explicit opt-in, bounded catalog request and deterministic fallback. Transport timeout and response limits are the adapter author's responsibility; no live provider or dashboard integration yet. CI pending.

PR #22 merged: trusted callable adapter; all four CI workflows passed. Proposed local Ollama transport uses numeric IPv4 loopback, no redirects or proxies, bounded response reads and socket inactivity timeout. Total wall-clock deadline, live model validation and UI integration remain outstanding. Mocked transport tests added; CI pending.

PR #23 follow-up: monotonic HTTP deadline with socket shutdown and real loopback slow-body regression test committed. Exact-head CI and live model validation remain pending.

PR #23 merged; local transport deadline regression landed. Offline explanation CLI proposed with explicit model opt-in, deterministic default, bounded report loading and CLI tests. Exact-head CI and live inference pending; dashboard integration remains outstanding.

PR #24 merged after four successful workflows. Proposed local HTTP connection hardening: 16 handler slots, 10-second socket inactivity timeout, referrer and frame protection headers, and three regression tests. This is not a total request deadline or production ingress protection. CI pending.

PR #25 merged. Follow-up: reject malformed or absolute HTTP targets, unknown scan parameters and invalid query encoding before upstream scans. Real loopback HTTP regression coverage added; CI pending. Public ingress and live AI inference remain unverified.

PR #26 merged. Proposed browser Fetch Metadata guard rejects cross-origin scan requests before upstream work, including duplicate or unrecognized site headers. Legacy clients remain supported; this is not authentication or complete CSRF/DNS rebinding protection. Loopback regression tests added; CI pending.

Follow-up: explicitly reject malformed percent escapes before query parsing; loopback regression covers four malformed forms and verifies no scan occurs. CI pending.

PR #29 merged after all four workflows passed on f79b43060f17d4580f1bd38d049f7f74bc1fb868. Local AI dashboard, HTTP and Chromium regression tests and startup documentation landed. Live model inference and broader accessibility remain unverified. Follow-up: enforce the actual IPv4 loopback listener for AI requests even when a caller supplies a loopback Host header; wildcard listener regression added. CI pending.

PR #30 merged after four successful workflows. Proposed PEP 621 root pyproject dependency evidence: bounded parser, immutable blob discovery, scanner and dashboard integration, parser tests. Python 3.11+ only for TOML; OSV integration and broader dependency syntax remain outstanding. CI pending.

- PR #31 and #32 merged after four successful CI workflows: bounded PEP 621 evidence and opt-in OSV exact pins. CI smoke uses a scoped ephemeral GitHub token.
- Correct dashboard recommendation scope for validated local AI ordering; pending CI. Live model inference remains unverified.

- PR #33 merged after four successful workflows: corrected local AI ordering disclosure.
- PR #34: expand Python AST review from four to seven direct syntactic patterns, with positive and negative regression tests; CI pending.

- PR #34 and #35 merged with four passing workflows each: seven Python heuristics and conservative module aliases.
- Exclude aliases rebound by structural pattern matching; regression tests pending CI.

- PR #36 merged after four passing workflows: pattern capture alias shadowing.
- PR #37 adds reproducible offline AST benchmark and CI execution; measured results pending.

- PR #37 merged after four passing workflows. Recorded offline benchmark baseline: median 54.76 ms, maximum 58.92 ms, 8,826,695 peak traced bytes, 20 iterations; run 46609863549. End-to-end load testing remains outstanding.

- PR #39 merged after four successful workflows: cache eligibility includes pyproject evidence.
- HTTP benchmark run 46612729177: 50 sequential and 40 concurrent cache hits, four workers, one mocked upstream call; sequential median 0.502 ms, concurrent median 1.890 ms, concurrent maximum 3.993 ms. Local fixture only; production load unverified.

- PR #41 merged after five successful workflows; integrated HTTP benchmark supersedes #40.
- PR #42 adds loopback scan Host validation, including missing and duplicate header regression cases. Not production authentication; wildcard listener unchanged.

- PR #42 merged after five successful workflows.
- Static review bounds: independent five-file limit and partial evidence preservation; fresh CI required.

- PR #44 merged after five passing workflows; static review bounds integrated.
- PR #45 introduces optional shared access authentication and validates local authority before challenges. TLS and multi-user authorization remain separate requirements.

- PR #45 merged after five successful workflows.
- Printable report integration replaces #46 after roadmap conflict; fresh CI required.

- PR #47 merged after five successful workflows; printable reports integrated.
- JavaScript source inventory adds bounded regular .js/.mjs/.cjs/.jsx candidates; no JavaScript parsing or security findings yet.

- PR #48 merged after five successful workflows.
- Dashboard exposes JavaScript inventory coverage explicitly without claiming code analysis; saved report comparison includes pyproject status.

- JARVIS real-world scan exposed 23 unsupported requirement lines and 5/178 Python source coverage. Recognize bounded ranges and simple platform markers, display constraints, retain exact-only OSV queries. Broader source scanning remains a priority.

- Connect bounded Python review budgets (5/50/200) to local dashboard and API; stop upstream source requests after denial. Expanded audits are not comprehensive security certification. Verify real-world coverage and latency before raising budgets.

- Optional loopback-only GitHub authentication with fixed API destination and redirects refused; retain public-only repository scope. Local checkout scanning and persistent resume remain pending.
