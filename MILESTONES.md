# MILESTONES.md — ILIP Build Plan

**Status:** Approved. **M1, M2, M3, M4 and M5 complete**; M6 not started.
**Companion to:** [SPEC.md](./SPEC.md) (this is the expanded form of SPEC.md §13)
**Version:** 0.1.0
**Date:** 2026-08-12

---

## How this plan works

- Milestones are built **in order**. Nothing from a later milestone is scaffolded early.
- A milestone is **done** only when its acceptance tests pass *and* you have reviewed it.
- Each milestone maps to requirement IDs in [SPEC.md §9](./SPEC.md#9-security-requirements-implementable-component-tied-testable). Those requirements *are* the acceptance tests — the plan does not invent new criteria.
- Every milestone is **independently testable**: it can be reviewed and signed off without the next one existing.
- **Milestones 1–13 are Stage 1 (Docker Compose)** and deliver a complete, independently demoable system. Kubernetes does not appear until M14.
- **Tests are written with the code, never after** ([SPEC.md §15.2](./SPEC.md#152-d-08--tests-are-written-with-the-code-mapped-to-sr-ids)). Each test maps to the SR-* verification method in that milestone's "done when" column, and **CI-green is the definition of milestone-done**. Every security gate is tested in both directions: a clean case it must pass, and a planted case it must reject — a gate nothing has made fire is not yet a gate.

Phase overview:

| Phase | Milestones | Theme |
|---|---|---|
| A | M1–M3 | Foundations that cannot be retrofitted |
| B | M4–M5 | Containment proven *before* hostile code runs |
| C | M6–M9 | Turning hostile input into decisions and safe presentation |
| D | M10–M13 | Publication, endpoints, detection, Stage-1 close-out |
| E | M14–M15 | Scale (Kubernetes) and distribution (air-gapped/OT) |

---

## Phase A — Foundations (nothing hostile runs yet)

### M1 — Foundations & security rails ✅ complete, awaiting review

**Delivers**
- Repo layout, module boundaries, coding standards.
- Dependencies fully pinned **with hashes**; base images pinned by digest.
- CI pipeline: lint, type-check, unit tests, secret scanning (gitleaks), image/vuln scanning (Trivy or Grype), SBOM generation (Syft).
- Configuration loader in which **every** secret is optional, with explicit degraded-mode reporting.
- Structured logging with trace IDs from the first line of code.
- Compose skeleton: Postgres, Redis, MinIO, health checks.

**Done when**
- CI blocks a deliberately planted secret. — met (`tests/security/test_sr_sc_06_secret_scanning.py`, plus the CI self-test step)
- CI blocks an unpinned or hash-less dependency. — met (`tests/security/test_sr_sc_01_dependency_pinning.py`)
- The application boots and serves health checks with an entirely empty secret store. — met (unit, plus a real-process check in CI)

**Carried forward, not silently dropped**
- **Base images are version-tagged, not digest-pinned.** Resolving digests needs registry access the build host does not have, and fabricating them would be worse than the gap. `make pin-images` resolves them and `scripts/check_images.py --require-digest` enforces the target state; the `xfail` in `tests/security/test_sr_sc_02_image_pinning.py` becomes a pass at that point. Same cause and same remediation for GitHub Actions pinned to tags rather than commit SHAs.
- **The integration suite has not been executed** — the Docker daemon is unreachable for the development user. The suite and its Compose stack are written; running them is the first thing to do once Docker access exists.

**Requirements covered:** SR-SC-01, SR-SC-03…10, SR-OBS-01. **SR-SC-02 partial** (tags, not digests).

---

### M2 — Identity, RBAC, attribution, audit ✅ complete

**Delivers**
- OIDC (Authorization Code + PKCE) for humans; analyst-mode local auth (Argon2id), clearly marked non-enterprise.
- Machine tokens: hashed at rest, immutable scopes, mandatory expiry, instant revocation, optional IP allowlist.
- RBAC matrix (`user` / `analyst` / `admin` / `integration`) enforced in a single data-access layer.
- Device enrollment and **durable device identity** (enrollment ID → machine SID → hardware UUID; hostname is display-only).
- `device_session` model — the device-usage timeline.
- Hash-chained, append-only audit log.
- ECS and OCSF event shapes for auth and identity events.

**Done when**
- The full authorisation matrix suite, **including negative tests per endpoint per role**, is green.
- Audit tamper-detection is demonstrated (modifying a row breaks the chain).
- A host rename does not change device identity.

**Requirements covered:** SR-ID-01…08, SR-ATTR-01…04, SR-AUD-01…04

---

### M3 — Intake API, queue, abuse controls ✅ complete

**Delivers**
- `POST /v1/submissions` with authentication mandatory on every path.
- URL canonicalisation, scheme allowlist (`http`/`https` only), length caps.
- Dedup + result cache.
- Per-user, per-device, and per-tenant rate limits; global detonation concurrency cap.
- Queue-depth backpressure (`429` + `Retry-After`) instead of unbounded queuing.
- Idempotency keys for client retries.
- Redis Streams job enqueue carrying **no identity data**; trace-ID propagation.

**Done when**
- Each limit is demonstrably enforced under load test.
- The malformed-URL corpus is handled without crashes or bypasses.
- The enqueued job payload is asserted to contain no user, device, tenant, or session fields.

**Requirements covered:** SR-API-01…10

---

## Phase B — Containment proven before detonation

### M4 — Egress gateway & network boundary ✅ complete

**Delivers**
- Purpose-built egress gateway: gateway-side DNS resolution, IP policy applied **after** resolution to every answer, **pinned-IP connect**.
- Policy re-evaluation on every redirect and every new host; non-`http(s)` schemes refused.
- Outbound fingerprint control (UA, languages, timezone, viewport); no user-identifying data leaves.
- Per-job byte budgets, connection timeouts, decompression-ratio caps.
- Compose network topology: `control` / `detonation` / `egress` / `edge`, with no control-plane member on the detonation network.
- Connection logging shipped **outside** the detonation zone.
- Fail-closed behaviour when the gateway or policy engine is unavailable.

**Done when**
- The full SSRF/rebinding corpus is blocked: IPv4 and IPv6, loopback, RFC1918, link-local, CGNAT, `169.254.169.254`, IPv4-mapped, NAT64, decimal/octal/hex-encoded IPv4, split-horizon DNS answers, TTL-0 rebinding between resolution and connect, redirect chains terminating at loopback, `file://` and `gopher://` redirects. — met (`tests/unit/egress/test_sr_egw_02_ip_policy.py`, `test_sr_egw_03_04_resolution_and_pinning.py`, `test_sr_egw_05_redirects.py`, and the same corpus through the running gateway in `tests/integration/test_m4_egress.py`)
- A probe run **from inside the detonation network** cannot reach any control-plane service (API, Postgres, Redis, MinIO, metadata endpoint). — met (`tests/integration/test_m4_egress.py::TestTheDetonationNetworkIsIsolated`, executed inside the `probe` container; `tests/security/test_sr_egw_01_topology.py` is the fast-loop gate beside it)
- Killing the gateway stops detonation entirely — no traffic reaches the fixture site by any fallback path. — met (`TestKillingTheGatewayStopsEverything`)

**Carried forward, not silently dropped**
- **Redirects inside a CONNECT tunnel are not individually screened.** The gateway cannot read a TLS stream. For `https://` the per-redirect re-check is carried by the fact that a redirect to a new host forces a new `CONNECT`, which is screened like any other; a same-host redirect reaches an address already screened; a cross-scheme redirect never reaches the proxy at all and is refused browser-side in M5. Closing the remainder would mean terminating TLS in the egress path — a CA private key in the component that talks to attacker-controlled servers — and that trade is not worth making.
- **`ILIP_EGRESS_ALLOW_NETWORKS` exists** so the offline fixture sites SPEC.md §12.1 requires can be reached on an RFC1918 bridge. It relaxes exactly one objection ("this address is RFC1918") for addresses inside the listed networks, is refused outright in staging and production, and cannot reach loopback, link-local, the metadata addresses, CGNAT, multicast or any embedded IPv4 form even when set to `0.0.0.0/0`.

**Requirements covered:** SR-EGW-01…11

---

### M5 — Hardened detonation sandbox + supervisor contract

**Delivers**
- One-shot detonation worker: fresh container and fresh browser profile per submission, destroyed after.
- Full hardening: non-root, read-only rootfs, `--cap-drop=ALL`, `no-new-privileges`, seccomp, tmpfs-only writes, no Docker socket, no host namespaces, memory/CPU/PID limits.
- **Zero secrets** in the detonation zone, asserted by test.
- Isolation-class detection and recording (`standard-hardened` / `gvisor` / `microvm`); `min_isolation_class` fail-closed policy knob.
- Hard wall-clock timeout enforced **from outside** the sandbox.
- Supervisor (SUP-1): job-file materialisation, container lifecycle, strict result-schema validation, path confinement, size/count caps checked before reading, artifact keys generated supervisor-side, results bound to the launched job by construction.

**Done when**
- Escape-surface assertions pass when executed **from inside** the sandbox: no secret-shaped env values, no `/var/run/secrets/**`, metadata IP unreachable, `capsh --print` shows no capabilities, rootfs writes fail.
- The fuzzed and deliberately malicious result corpus (symlinks, `..`, absolute paths, NUL bytes, 10⁶ files, oversized files, deeply nested JSON, forged `submission_id`) is rejected without crashing the supervisor, and raises a **security** alert rather than a routine error.
- A page that blocks its event loop forever is killed within timeout + grace, and the container is destroyed.
- Cookie/localStorage planted in one detonation is absent from the next.
- Setting `min_isolation_class: gvisor` on a runc-only host rejects jobs with a clear error rather than silently downgrading.

**Requirements covered:** SR-DET-01…16, SR-SUP-01…11

**Delivered, with four things stated rather than hidden:**

1. **Chromium's own sandbox is off.** SR-DET-04 requires every Linux capability
   dropped and none added back. Chromium's zygote sandbox needs `CLONE_NEWUSER`,
   which the default seccomp profile blocks and which would otherwise want
   `SYS_ADMIN` handed back. Re-arming the browser's internal sandbox by weakening
   the container's is the wrong trade, so the container *is* the sandbox: no
   capabilities, read-only rootfs, non-root, seccomp filtering, no route to
   anything that matters. One layer where a reader might expect two.

2. **The supervisor holds the Docker socket.** SR-DET-11 forbids it in the
   *detonation* container, where it is absent and asserted absent from inside.
   The supervisor needs it because in Compose there is no other way to launch a
   sibling container. The socket is root-equivalent on the host, so SUP-1 is a
   control-plane component holding a host-level credential. Stage 2 replaces it
   with a namespaced Kubernetes API client.

3. **The courier channel is a host bind mount**, which is the one deliberate
   exception to SR-DET-08's "no host path". SPEC.md §3.2 replaces the network
   path with a shared directory, so a shared directory there must be. It is
   per-job, never reused, removed in a `finally`, mounted `noexec,nosuid,nodev`,
   and size-checked before a byte is read. The sandbox's *general* writable
   space — which is what SR-DET-08 is about — is a size-limited tmpfs.
   Consequence worth knowing: the daemon must share the host's filesystem, so
   the acceptance suite skips with a clear message under Docker Desktop, whose
   daemon runs in a VM.

4. **The sandbox image's one dependency is not hash-pinned.** `playwright` is
   installed by exact version in `detonation.Dockerfile` rather than from the
   hash-pinned `requirements/base.txt`, because that file is the *control
   plane's* and Playwright is deliberately absent from it. Closing this properly
   means a second hash-pinned requirements file for the sandbox. It is a real
   inconsistency with SR-SC-01, recorded rather than papered over.

**Not in M5, by scope:** the artifact upload and the evidence-bundle DB write are
M6's, where the evidence tables are defined. The supervisor ends at a validated,
bound `DetonationRecord` handed to an `EvidenceSink`. The seam is deliberate —
everything hostile has been through the strict parser by the time the sink is
called, so M6 wires MinIO and Postgres to an input that is already trustworthy.
SR-DET-16 (dedicated tainted node pool) is Stage 2 and is untouched here.

---

## Phase C — Turning hostile input into decisions

### M6 — Evidence capture & behavioural analysis

**Delivers**
- Capture: full redirect chain with status codes, network log (bodies capped), console output, dialogs, downloads (saved to tmpfs, SHA-256 hashed, **never executed**), DOM snapshots, screenshots, JS-behaviour trace.
- Detectors: credential harvesting on non-matching origins, clickjacking (overlay, fullscreen, pointer-lock), auto-download, pop-under / tab-under / adware behaviour, obfuscation and `eval`/`Function` usage, clipboard hijack.
- MITRE ATT&CK technique mapping per signal.
- Offline fixture site reproducing each behaviour safely — tests never depend on live malicious sites.
- AN-1 isolated: non-root, read-only rootfs, **no network egress at all**, resource-capped.

**Done when**
- The offline fixture corpus produces the expected signal set deterministically across repeated runs.
- ReDoS corpus and oversized-input tests pass within budget.
- A deliberately hung analyser fails the job as `unknown` without blocking the pipeline.

**Requirements covered:** SR-AN-01…05

---

### M7 — Static + reputation enrichment, verdict engine

**Delivers**
- Static/lexical analysers: URL structure, punycode/homoglyph, brand keywords, TLD and infrastructure signals, certificate attributes.
- Threat-intel connectors (VirusTotal, Google Safe Browsing, PhishTank, urlscan) with per-provider timeouts, circuit breakers, caching, and **graceful absence** — a missing key is recorded as `unavailable: no_credential`, not an error.
- Policy control on full-URL submission to third parties; lookup-only by default.
- Deterministic, versioned ensemble: static + behavioural + reputation → `{label, confidence, evidence[], engine_version, degraded_sources[], isolation_class}`.
- Per-source weight caps; confidence ceiling on degraded runs; `unknown` for partial/timeout/invalid evidence.

**Done when**
- A zero-keys end-to-end run completes and produces a correct degraded verdict with `degraded_sources` populated and the confidence ceiling applied.
- Golden-verdict replay from a stored evidence bundle is bit-identical at the same engine version.
- No single reputation source can alone produce `malicious` (single-source-hot fixture).
- A timed-out detonation yields `unknown`, never `likely_benign`.

**Requirements covered:** SR-VE-01…05, SR-TI-01…04

---

### M8 — Safe preview & artifact serving

**Delivers**
- Allowlist-based server-side sanitisation producing an **inert** DOM: scripts, event handlers, `<base>`, form actions, external references and dangerous schemes removed.
- Screenshots re-encoded; raw DOM retained but **download-only**.
- Separate artifact origin, opaque UUIDv4 keys, authorisation check before URL signing, short-lived signed URLs.
- `Content-Disposition: attachment` + `nosniff` for non-images; artifact-origin CSP `default-src 'none'; sandbox`.
- Artifact access audit logging.

**Done when**
- The XSS/mXSS corpus cannot execute in the preview.
- An exfil-attempt fixture (preview trying to make an outbound request) is blocked by CSP.
- Enumeration attempts fail to reach another identity's artifacts.
- Preview frames are asserted to carry `sandbox` **without** `allow-same-origin` and without `allow-scripts`.

**Requirements covered:** SR-ART-01…05, SR-PREV-01…04

---

### M9 — Dashboard, analyst workflow, optional LLM

**Delivers**
- Server-rendered UI (Jinja2 + htmx), autoescape on, CSP with nonces and no `unsafe-inline`/`unsafe-eval`.
- Submission list, evidence view, verdict detail showing **isolation class** and **degraded sources**, review queue.
- Untrusted-content regions visually marked; URLs rendered as inert text with a defang option.
- Optional LLM explanation layer: off without a key, plain-text rendering with no active links, never influences label or confidence.

**Done when**
- The UI escaping corpus is green; no attacker string reaches an `href`, `src`, `style`, or event-handler position.
- Verdicts are byte-identical with the LLM enabled and disabled.
- The prompt-injection corpus produces no live links and no altered verdict.

**Requirements covered:** SR-UI-01…04, SR-LLM-01…02

---

## Phase D — Publication, endpoints, detection, close-out

### M10 — IOC feed & the gate

**Delivers**
- Candidate → allowlist screen → review → publish pipeline; URL-granular indicators by default.
- Org allowlist and popularity allowlist screening; public-suffix/shared-hosting awareness.
- Auto-promotion **off by default**; enabling it is an audited admin action limited to configured decisive signal sets; four-eyes option for domain-level promotion.
- Confidence, `valid_from`/`valid_until`, provenance, `verdict_id`, `engine_version` on every published indicator.
- Channels: STIX 2.1 over TAXII 2.1, CEF/syslog, read-only blocklist API.
- Revocation and expiry propagation; per-token rate limits; watermarked incremental pulls; full pull auditing.

**Done when**
- The gate cannot be bypassed by any route (route inventory shows no write path on the consumer-facing service; its DB role holds `SELECT`-only).
- Allowlisted domains never publish, in any signal combination.
- Expiry and revocation propagate on **all three** channels within one polling interval.
- A schema scan confirms feed objects contain **no user or device identity fields**.
- Cross-tenant reads fail.

**Requirements covered:** SR-FEED-01…12

---

### M11 — Endpoint interceptor & extension

Development is on Linux; the protected endpoints are Windows. EP-1 therefore ships as **two profiles behind one identical JSON-over-HTTPS contract to API-1** ([SPEC.md §15.1](./SPEC.md#151-d-07--ep-1-splits-into-two-profiles-sharing-one-contract)). M1–M10 are developed and tested on Linux against that contract; all Windows-specific work is isolated here. The requirement split (which SR-EP-* rows are EP-1b-only, and what documented weaker equivalent EP-1a reports instead) is written **before this milestone starts**.

**Delivers**
- **The contract first.** A versioned, strictly-typed JSON-over-HTTPS submission schema, with a conformance test suite that either profile must pass. Neither profile is "the" definition.
- **EP-1a — cross-platform reference agent** (Python or Go): captures and forwards the URL, attaches device identity, runs on Linux. The demo and development profile.
- **EP-1b — Windows-native production profile:** Windows service (identity + network only) plus user-session helper (parsing + UI); small, strictly-typed named-pipe IPC; logon-session and user-SID capture; TPM-backed non-exportable device key where available, DPAPI machine scope otherwise; Intune/GPO packaging. Validated in a Windows VM.
- MV3 extension for Chrome, Edge, Firefox: pre-commit navigation interception, policy modes (`observe` / `warn` / `hold` / `enforce-known-bad`).
- Enrollment requiring an admin/MDM-issued credential.
- Policy-delivered, integrity-checked configuration with drift reporting; pinned control-plane CA.
- Bounded wait in `hold` mode with an explicit, logged fail-open/fail-closed outcome (fail-open by default, D-06); bounded offline retry queue.

**Done when**
- Both profiles pass the same contract conformance suite; the backend cannot tell them apart except by the posture each reports.
- A real click flows end-to-end on **each** profile: intercept → submit → detonate → verdict → safe preview. EP-1a on Linux in CI; EP-1b in a Windows VM.
- EP-1a **reports its weaker key protection honestly** — a test asserts it never claims TPM/DPAPI backing it does not have.
- A MITM proxy fails to intercept (CA pinning cannot be disabled by local config).
- IPC fuzzing is clean.
- An unenrolled device is rejected; a renamed host retains identity.
- A field-inventory test confirms only policy-matching URLs are transmitted — no full browsing history.

**Requirements covered:** SR-EP-01…11

---

### M12 — Runtime monitoring & anomaly detection

**Delivers**
- Falco/eBPF ruleset for the detonation profile: unexpected process spawns, outbound connections bypassing the gateway, writes outside tmpfs, suspicious syscalls (ptrace, mount).
- Monitoring configuration selected per isolation class (gVisor exposes a different trace path than runc).
- Alert routing that distinguishes **security** alerts from operational errors.
- Anomaly detection: submission-rate outliers, high-entropy/long-URL patterns (exfil signal), unusual user↔device associations, feed-pull anomalies (new source IP, unusual volume).

**Done when**
- Deliberate rule triggers fire and route as security alerts — **verified under each supported isolation class**, not just runc.
- Synthetic anomalies (burst submissions, impossible device switch, anomalous feed pull) are detected.
- A log-scrubbing test confirms no secrets or credential material in logs.

**Requirements covered:** SR-OBS-01…05

---

### M13 — Stage-1 hardening, purple-team pass, docs

**Delivers**
- Full end-to-end test suite across all Stage-1 components.
- Abuse and load testing against the §7 misuse cases.
- Backup and restore; retention enforcement jobs.
- Operator documentation; honest-limitations page **inside the product**, not just in the repo.
- A self-directed attack pass against ILIP itself, with findings written down.

**Done when**
- Each of the five assume-breach claims in [SPEC.md §1.3](./SPEC.md#13-the-security-thesis) — no secrets, no cluster access, no other users' data, no write path to the blocklist, no route to production — is backed by a specific passing test.
- Remaining gaps are documented rather than closed silently.
- **Stage 1 is independently demoable end-to-end without any Kubernetes.**

---

## Phase E — Scale and distribution

### M14 — Kubernetes

**Delivers**
- Helm chart with `local` and `enterprise` profiles (enterprise defaults to `min_isolation_class: gvisor`, external secrets, stricter quotas).
- Isolated tainted node pool for detonation; `automountServiceAccountToken: false`; no co-tenant workloads.
- NetworkPolicies reproducing the Stage-1 boundary: default-deny in the detonation namespace, egress only to the gateway, no path to the control-plane namespace or metadata endpoint.
- KEDA scaling detonation capacity on Redis Streams queue depth, with a **warm-pool floor** preserving pre-warmed one-shot semantics.
- Stateless API scaling independently on CPU/RPS.
- gVisor `RuntimeClass` where supported; PodSecurity `restricted`; signed-image admission; resource quotas; PDBs.

**Done when**
- Policy tests prove the same boundary K8s-side that M4 proved in Compose (probe from a detonation pod reaches nothing internal).
- A scale test shows API and detonation scaling independently under divergent load shapes.
- An unsigned image is rejected by admission policy.
- One-shot semantics are preserved: no pod handles two submissions.

---

### M15 — Air-gapped / OT profile & distribution

**Delivers**
- Offline profile: zero outbound intel calls, no telemetry, no LLM; fully functional on static + behavioural signals with explicit degradation reporting.
- Internal registry mirror with digest-pinned, signed images; offline SBOM and vulnerability data.
- Endpoint distribution: MSI + ADMX templates + managed extension policy for Intune / GPO / SCCM; enrollment tokens issued by the on-prem control plane.
- Documented DMZ topology for the detonation zone's required internet egress, with one-way data flow into the OT-side control plane.

**Done when**
- A fully offline install passes the end-to-end suite minus optional intel.
- No outbound connection is observed from any component other than the detonation zone's gateway.

---

## Why this order

**Foundations first, because they cannot be retrofitted.** Identity, audit, and supply-chain discipline (M1–M2) must exist before any hostile code runs. Bolting an audit trail onto a system that already detonates malware leaves a window with no attribution for exactly the events that matter most.

**M3 sits before detonation** so intake is authenticated, validated, and rate-limited before anything can be enqueued at volume.

**M4 precedes M5 deliberately — the most important ordering decision here.** The containment boundary is built and proven *before* the first hostile page is ever loaded. Building the sandbox first would mean running attacker-controlled code against an unproven network boundary, which is precisely the failure mode the entire design exists to prevent.

**M5 establishes the assume-breach core.** Only once the sandbox is proven secret-free, one-shot, externally time-boxed, and unable to reach the control plane does M6 begin feeding it genuinely hostile input.

**M6–M9 turn evidence into decisions and safe presentation**, in that order: capture before scoring, scoring before display, display before publication.

**M10 is late on purpose.** Publishing indicators is the highest-blast-radius capability in the system — via [SPEC.md §7.3](./SPEC.md#7-abuse-and-misuse-cases) false-positive weaponisation it can cause a real outage at a real organisation. It must sit on a verdict engine already proven deterministic (M7) and a gate already proven unbypassable.

**M11 follows a working backend**, because an interceptor with nothing to call cannot be meaningfully tested — you would be writing mocks instead of proving the flow.

**M12–M13 close Stage 1** with detection and an honest self-attack, so "it is secure" becomes a tested claim rather than a design intention.

**Kubernetes is second-to-last on purpose.** It is a deployment concern. Letting it precede a working system would be exactly the mistake of letting orchestration block the core. By M14 the same containers are simply lifted — no re-architecture.

**M15 last**, because the air-gapped profile is a constrained variant of a system that must first exist and work in its unconstrained form.

---

## Decisions taken at spec approval

All six questions that were blocking M1 have been answered. Full context in [SPEC.md §15](./SPEC.md#15-resolved-decisions).

| # | Decision |
|---|---|
| D-01 | Single-tenant per deployment, `tenant_id` present throughout for future use. |
| D-02 | Chromium only for detonation in v1; the engine interface is built so a second engine is additive. |
| D-03 | `source=email_gw` exists as an API submission type; no connector is built in v1. |
| D-04 | Auto-promotion **off by default**, URL-granular indicators only. Enabling it is an audited admin action. |
| D-05 | Retention defaults stand: 90d evidence/artifacts, 1y verdicts, 365d audit, 30d raw DOM. |
| D-06 | Endpoint `hold` mode is fail-open by default, configurable, prominently logged. |
| D-07 | EP-1 splits into a cross-platform reference agent and a Windows-native profile sharing one JSON-over-HTTPS contract (see M11). |
| D-08 | Tests are written with the code and mapped to SR-* IDs; CI-green is the definition of milestone-done. |
