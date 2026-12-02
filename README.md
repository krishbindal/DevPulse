# DevPulse
A local-first, evidence-based GitHub repository intelligence prototype.

## Run
Requires Python 3.10+; no third-party packages for this milestone.

```sh
python -m devpulse.server
```
Open http://127.0.0.1:8000 and enter a public GitHub repository.

## Test
```sh
python -m unittest discover -s tests -v
```
Tests use mocked GitHub responses; they do not verify live API availability. The application makes unauthenticated requests to the official public GitHub API and may encounter rate limits. The open issue metric includes pull requests. Unknown analysis fields remain null instead of being guessed. The dashboard also requests GitHub's `/languages` endpoint; percentages use reported bytes, not line counts. A failed language request leaves metadata available and marks language data unavailable.

## Repository inventory and report export
The dashboard requests the default branch's recursive Git tree. It reports observed regular files, directories, symbolic links and submodules separately; it discovers dependency manifests, workflow definitions, documentation and test candidates using file names only. Truncated trees have lower-bound counts; examples are capped at 50 per category. No files are executed or cloned, no dependency versions or vulnerability findings are inferred. A failed inventory does not erase metadata. Download JSON to preserve raw results and source URLs. Metadata, languages and tree are separate requests, not a single atomic snapshot.

## CI evidence
The dashboard requests the latest public GitHub Actions run for the repository's default branch (one result, as returned by GitHub). It shows workflow name, status, conclusion, event, commit SHA, time and source. A successful run does not establish that every workflow passed or that the current branch head was tested. No runs is distinct from unavailable data. The overall CI health and test coverage fields remain unknown. GitHub may restrict Actions data or rate-limit unauthenticated scans.

## npm declaration evidence
If a regular root package.json is present in the tree, the scanner retrieves its immutable Git blob by SHA (up to 256 KB). It counts and lists up to 200 declarations across dependencies, devDependencies, optionalDependencies and peerDependencies. Non-version specifications are omitted from output; no package installation, execution, resolution, vulnerability scanning or monorepo enumeration occurs. A missing manifest in a truncated tree is unknown, not absent. Counts are declarations across sections, not unique or installed packages.

## Python requirement evidence
Reads a regular root requirements.txt by immutable Git blob SHA, within the same 256 KB limit. Recognizes a narrow subset: bare package names and simple exact pins (name==version). Unsupported lines, including ranges, markers, extras, URLs, includes, hashes and options, are counted without echoing their contents. No pip execution, include resolution, installed version inference or vulnerability claims. Partial status indicates unsupported lines or capped output (200 entries). Other Python manifest formats are not yet parsed.

## Optional OSV advisory lookup
The opt-in dashboard checkbox (or API query parameter advisories=1) sends only supported exact declared and locked package names, ecosystems and versions to https://api.osv.dev/v1/querybatch. It uses the documented batch API (https://google.github.io/osv.dev/post-v1-querybatch/) and reports returned advisory IDs for at most 50 unique simple numeric PyPI pins or exact npm major.minor.patch declarations and supported npm lockfile pairs. Duplicate queries are combined; results identify declaration and/or lockfile evidence. If capped, lockfile pairs are prioritized. It does not resolve ranges or verify installed dependencies. Lockfile records may include nested packages, but are not a verified dependency graph. Paginated results, caps, unsupported or ineligible declarations and unavailable/incomplete manifests are marked partial when some evidence can be reported. Per-ecosystem coverage identifies excluded observed declarations, unsupported lines and manifest availability. If neither source provides evidence, the lookup is unavailable, not a clean result. An empty response for a queried version is not proof of security. No repository URL, source code, credentials or manifest contents are sent. Live OSV fixture connectivity is verified by the separate smoke workflow; ordinary unit tests mock responses.

## npm lockfile evidence
Reads a regular root package-lock.json v2 or v3 by immutable blob SHA, limited to 1 MB. Recognizes standard numeric versions from node_modules package records, including nested locations; combines identical name/version pairs and reports occurrence counts. Root project, workspace-only paths, links, unsupported versions and invalid records are excluded or reported separately. Output is capped at 300 distinct pairs; no resolved URL, integrity string or raw source is displayed. This is lockfile metadata, not proof of installed packages, registry provenance or a complete dependency graph. Supported lockfile pairs are included in the optional OSV lookup, with explicit lockfile provenance and coverage limitations. Version 1 and alternative lockfiles remain unsupported.

## Local scan limits and cache
The loopback server allows at most two simultaneous upstream scans and eight new scan starts in a rolling 60-second window. Duplicate in-flight requests and exhausted capacity return HTTP 429 and Retry-After. Successful complete reports may be reused for 120 seconds, with at most 32 entries and 512 KiB per entry; incomplete/failed reports are not cached. Cache keys separate OSV opt-in from ordinary requests and normalize GitHub repository case. The X-DevPulse-Cache response header indicates HIT or MISS, and original scan timestamps are preserved. Limits are process-local and shared by all callers; they do not replace production ingress limits, authentication or a hardened server.

## Live API smoke verification
Run `python -m scripts.live_smoke` from the repository root. The separate Live API smoke GitHub Actions workflow uses fixed public fixtures to test a real unauthenticated GitHub metadata/language/tree scan and a real OSV lookup for a known historical lodash version. It never installs the fixture package or sends repository content. Network failures, rate limits, missing expected advisory evidence and unexpected responses cause a failing run rather than a synthetic success. The ordinary unit and HTTP tests remain deterministic and offline. Passing the smoke checks establishes only those exercised API paths at the run time, not full production readiness.

## Optional Python static review
Enable the dashboard checkbox or API parameter static=1. From the observed Git tree, up to five regular Python files of at most 64 KB each are selected lexicographically by path, retrieved by immutable blob SHA and parsed using Python's AST without executing the source. Four simple syntactic rules flag direct eval/exec calls, literal subprocess shell=True, direct pickle load/loads, and bare except clauses. Results show paths, line numbers, rule IDs and blob SHAs, not source excerpts. Alias tracking, taint analysis and exploitability verification are not supported; matches can be false positives, and absence of matches is not proof of safety. Excluded, failed and capped files are tracked, with at most 100 matches displayed. Static-enabled requests use a separate cache key.

## Engineering practice evidence
The dashboard evaluates eight indicators from observed tree and latest Actions metadata: README, license file, security policy, contribution guide, test candidates, workflow files, dependency manifests and latest workflow run. Recognized document locations are root, .github and docs; recognized names are exact common document names and extensions. Each indicator reports observed, not observed (within a complete returned tree or run response) or unknown, with up to five example paths. File presence is not evidence of content quality, successful CI, test coverage, valid licensing or security. No synthetic repository quality score is assigned. The JSON report includes the same checklist and source identifiers.

## Dashboard layout and assets
The dashboard groups evidence into overview, security, dependencies, engineering and inventory sections with keyboard-accessible anchor navigation, language meters and preserved report timestamps. CSS and JavaScript are served as fixed same-origin assets under a CSP that disallows inline script/style. The unit suite checks asset routes and markup targets; CI checks JavaScript syntax. Full browser and accessibility testing remain separate milestones.

## Evidence-based next steps
The report includes a deterministic recommendation engine, with no external AI service. It suggests reviewing reported advisory IDs, unsuccessful latest workflow conclusions, observed Python heuristic matches, unobserved engineering practices and coverage limitations. Each task contains structured evidence referencing the original report section. The review order is not a severity rating or a proof of exploitability. Output is capped at 40 tasks; the total generated count is preserved. Optional analysis is not enabled automatically. An empty recommendation list does not establish repository health.

## Real browser regression checks
The Browser dashboard workflow installs a pinned test-only Playwright dependency and runs Chromium against the actual loopback server with deterministic mocked scan responses. It covers rendering, unknown/partial states, safe literal rendering of untrusted repository text, optional analysis flags, report downloads, retry after errors, keyboard focus and a 375px mobile viewport. Run locally with `python -m pip install -r requirements-browser.txt`, `python -m playwright install chromium`, then `python -m unittest discover -s browser_tests -v`. These tests do not require real GitHub or OSV requests; those are checked by the separate live smoke workflow. This is not a complete accessibility audit or cross-browser certification.

## Local Docker quickstart
Build and start a non-root container locally (Docker required):

```sh
docker build -t devpulse:local .
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --memory=256m --pids-limit=64 -p 127.0.0.1:8000:8000 devpulse:local
```

Open http://127.0.0.1:8000. The container binds internally to all interfaces; the host port is deliberately loopback-only. The image contains only the application and Python runtime, with no browser test dependencies. The Container smoke CI builds and starts the image, checks health, UID, static assets and input rejection. The base image tag is not digest-pinned; this is local packaging, not a production security guarantee or a public deployment. Do not publish the port to the internet.

## Offline repository comparison
Download two JSON scan reports and run `python -m devpulse.compare left.json right.json`. The CLI compares observed stars, forks and open issue/PR counts, preserves scan provenance and lists analysis coverage side by side. Missing or invalid counts remain null; no quality or security ranking is produced. Input files are limited to 2 MiB each. No network calls or external AI services are used. Snapshots may have different scan times and optional analysis settings.

## Scope
This is a local prototype, not a production server. Do not expose it publicly before implementing rate limiting, stronger server infrastructure and production security controls. No account tokens are accepted. The architecture deliberately avoids databases and frameworks until needed. See ROADMAP.md.

## Browser-local comparison
Choose two exported JSON reports in the dashboard comparison panel. Each file is limited to 2 MiB; no upload or API request is made. The table compares nonnegative safe integer counts and recognized analysis statuses, preserving source and timestamp strings. Unknown values are not treated as zero. The browser uses JavaScript safe integers; larger integers are unknown rather than rounded into a comparison. Separate snapshots do not establish quality or security rankings.

## Explain an exported report
Run `python -m devpulse.explain_cli report.json` for deterministic evidence-based review suggestions. To explicitly allow a trusted local Ollama model to reorder suggestions, add `--ollama-model MODEL` (optional `--port` and `--timeout`). Only locally authored catalog labels are sent to IPv4 loopback; the model cannot add or remove findings. Invalid responses or transport failures fall back to deterministic ordering. Output is JSON; validated_selection means a valid ordering, not verified model accuracy. No model is installed or downloaded automatically. Live inference has not been verified.

## Optional local AI dashboard
With an already installed and running trusted Ollama instance and an available local model, start:

```sh
python -m devpulse.server --ollama-model MODEL --ollama-port 11434
```

Replace MODEL with an installed model name. Open http://127.0.0.1:8000 (use the numeric address, not localhost), enable the local AI checkbox and analyze a public repository. The checkbox is off by default. AI requests require the numeric loopback Host and same-origin Fetch Metadata; non-browser clients without that header are rejected. The server refuses an Ollama configuration on an all-interface listener. Only locally authored recommendation catalog labels are sent to Ollama; output can reorder existing entries only. Invalid output, unavailable model or busy provider falls back to deterministic ordering. AI-enabled scans are not cached and remain subject to scan limits. Do not expose this server or Ollama publicly. Live model inference is not yet verified.

## Python pyproject.toml evidence
On Python 3.11+, scans inspect a regular root pyproject.toml using its immutable blob SHA and the existing 256 KB manifest limit. Only PEP 621 project.dependencies bare names and simple exact pins are displayed (maximum 200). Ranges, extras, URLs and other unsupported declarations are counted without echoing raw input. Dynamic dependencies, optional groups, Poetry and dependency groups are not resolved. Python 3.10 reports this analysis unavailable. Eligible numeric exact pins contribute to opt-in OSV lookup, deduplicated across manifests under the existing 50-query cap. They do not establish installed dependencies. No build scripts are executed.

### Python static review coverage

The opt-in AST review recognizes seven direct syntactic patterns: eval/exec, subprocess shell=True, pickle load/loads, bare except, requests calls with verify=False, os.system and tempfile.mktemp. It samples at most five eligible files and recognizes selected top-level module aliases conservatively, but does not perform full name resolution, track data flow, execute code or establish exploitability. Absence of matches is not a security guarantee.

### Offline performance benchmark

Run `python -m scripts.benchmark_static` to measure 20 iterations of a synthetic bounded Python AST review. Output includes median and maximum latency and a separately measured peak traced Python allocation. This excludes network, dashboard and production load; results depend on hardware.

Recorded baseline (2026-12-01, [CI run 46609863549](https://github.com/krishbindal/DevPulse/actions/runs/46609863549), Python 3.12.16, Linux x86_64): 52,023 source bytes, 2,000 synthetic matches per iteration, 20 iterations, median 54.76 ms, maximum 58.92 ms, peak traced allocation 8,826,695 bytes. This is one synthetic run, not an end-to-end SLA or total process memory measurement.

Run `python -m scripts.benchmark_http` for one cold request, 50 sequential cache hits and 40 cache hits across four workers. The real loopback server uses a mocked upstream scanner; this measures local HTTP/cache behavior, not external API or production latency.

### Optional access gate

Set `DEVPULSE_ACCESS_PASSWORD` in the server environment to a randomly generated 24–256 printable ASCII character secret. Restart the server and authenticate as `devpulse` with that password. Dashboard, assets and scan API require HTTP Basic authentication; `/health` remains public. Unset the variable for the original local-only behavior. Never commit the secret. Basic authentication is not encrypted by HTTP: use loopback or a trusted TLS reverse proxy, never expose this prototype directly to the internet. This is a shared access gate, not multi-user identity or authorization.

### Printable audit reports

After scanning, select **Print / Save PDF** and choose your browser's PDF destination. The print layout retains evidence and provenance while hiding interactive controls. JSON export remains available.

### Optional authenticated public scans
Set `DEVPULSE_GITHUB_TOKEN` in the server process environment using a least-privilege token for public repository reads. Restart the loopback server. Never paste the token into the dashboard, repository, or report. Redirects are refused; private/internal repositories are rejected. GitHub quotas still apply. Unset the variable to return to anonymous scans.

### Local committed Python audit

Run `python -m devpulse.local_scan PATH --limit 200` from DevPulse with Git installed. Use a trusted local checkout and Git installation. Redirect stdout to a JSON file if desired. Only committed HEAD Python, supported JavaScript/TypeScript, and recognized configuration blobs are reviewed; no untracked or working-tree changes or dependency checks. Missing blobs in partial clones may fail. This is a bounded heuristic review, not a full security audit.

Offline credential review covers selected committed Python and JavaScript/TypeScript sources plus up to 50 size-eligible configuration files (.json, .yaml, .yml, .toml, .ini, .properties, .env and .env.*). It uses four token/key patterns and one heuristic for long credential-like assignments. Source values and matching lines are omitted from reports; only rule IDs, locations and Git blob hashes are returned. These are possible matches, **not verified credentials**; placeholders, variable names and unsupported formats can cause false positives or false negatives. The browser-only offline viewer displays coverage and candidate locations. Git history, untracked/working-tree files and oversized files are not scanned. The per-language source limit is up to 200 Python + 200 JavaScript-family files; credential checks can additionally select up to 50 configuration files.

Offline reports include syntactic function complexity estimates, line spans and control nesting for selected Python files, with the top 100 functions retained by complexity. The browser-only viewer displays these metrics. They are not standardized maintainability scores.

Offline JavaScript-family review includes .js, .jsx, .mjs, .cjs, .ts, .tsx, .mts and .cts. The limit applies separately to Python and JavaScript-family files (up to 200 each). Three line-based rules are used; this is not a language parser. Complexity checks remain Python-only; credential pattern checks also cover selected JavaScript/TypeScript and supported configuration files.

### Root Pipfile.lock evidence

The public GitHub scanner now recognizes a regular root `Pipfile.lock` v6 blob (maximum 1 MiB). Without executing or installing dependencies it extracts conservative `==X.Y`/`==X.Y.Z` numeric PyPI assertions from `default` and `develop`, deduplicates by normalized package name and exact version, and caps displayed pairs at 200. Only versions tied to an explicit, SSL-verified official PyPI lockfile source are eligible; arbitrary/custom registries and ambiguous sources are excluded. VCS, URL, local path, editable, unsupported and truncated records are excluded or marked partial; hidden fields and credential-like data are not returned. Exact asserted versions can contribute to opt-in bounded OSV checks (maximum 50 queries), with `pipfile_lock` evidence clearly distinguished from installed versions. `requirements.txt` ranges are never turned into guessed versions. Other Python lock formats are not supported by this parser.

### Offline review prompts and complexity triage

The trusted-checkout CLI now includes an `offline_triage` JSON section alongside the existing static review results. It orders candidate credential patterns first, then Python and JavaScript textual/AST findings, followed by up to five functions with a syntactic complexity estimate of 20 or more. Recommendations use a fixed catalog of suggested human review actions; they are **not vulnerability findings, exploitability verdicts, confidence grades, or a security/quality score**. Up to 20 locations are displayed with truncation stated explicitly. Missing or partial source evidence remains partial rather than being shown as clean.

The offline dashboard importer independently derives fixed review prompts from validated evidence, so previously generated reports also gain these suggestions. User-supplied action text inside an imported report is not executed or displayed. The browser import remains local only (2 MiB maximum); neither matched credential values nor source excerpts appear in generated advice. Validate potential credentials privately before any revocation or rotation.


### Compare two offline audit snapshots

Use the **Compare offline audits** panel to select two locally generated committed Git snapshot reports (up to 2 MiB each). No files are uploaded and no GitHub API access is needed. The viewer displays commit identifiers, per-category file coverage and exact changes in recorded heuristic `rule + path + line` locations. It reports newly observed and no-longer-reported matches only for categories where *both* selected snapshots have complete, untruncated evidence and different commit hashes; otherwise it displays **Not comparable** rather than implying remediation. Moved lines, changed heuristics or code and different scope can alter locations, so disappearance is **not** proof of a fix. Legacy reports with no optional section remain usable, but that section cannot be compared. Counts and inputs are bounded; the reports are user-provided evidence rather than authenticated Git data.
