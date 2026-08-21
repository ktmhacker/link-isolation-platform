# ILIP — Industrial Link-Isolation & Threat-Intelligence Platform

ILIP intercepts suspicious link clicks on managed endpoints, detonates the URL in
an isolated hardened sandbox, analyses the resulting behaviour, and returns a
verdict with a safe preview. Links judged malicious are published as IOCs for the
organisation's existing SIEM, EDR and firewalls to enforce.

**ILIP does not block traffic itself.** It decides and it publishes; enforcement
stays with the controls that already own it. See `SPEC.md` §1.2 for the full
non-goals list.

- `SPEC.md` — architecture, threat model, abuse cases, and the numbered `SR-*`
  security requirements. It is the source of truth; code cites it.
- `MILESTONES.md` — the build plan. Milestones ship in order, each independently
  testable, each gated on CI-green.

---

## Status

**Milestones 1 to 5 — foundations, identity, intake, containment, detonation.**
What exists today:

| Delivered | Where |
|---|---|
| Config loader where every secret is optional | `src/ilip/core/config.py` |
| Structured logging with trace IDs and a secret scrubber | `src/ilip/core/logging.py`, `src/ilip/core/trace.py` |
| Health / readiness / version endpoints | `src/ilip/api/routes/health.py` |
| OIDC + PKCE, Argon2id local auth, server-side sessions | `src/ilip/identity/` |
| RBAC matrix, machine tokens, durable device identity | `src/ilip/identity/rbac.py`, `tokens.py`, `devices.py` |
| Hash-chained, append-only audit log | `src/ilip/audit/`, `deploy/sql/001_audit_append_only.sql` |
| Persistence: the single data-access layer and the schema | `src/ilip/db/`, `deploy/sql/002_core_schema.sql` |
| Submission intake, canonicalisation, dedup, idempotency | `src/ilip/api/routes/submissions.py`, `src/ilip/intake/` |
| Rate limits, concurrency cap, queue-depth backpressure | `src/ilip/intake/limits.py`, `queue.py` |
| Egress gateway: post-DNS IP policy, pinned-IP connect, per-redirect re-check | `src/ilip/egress/` |
| Outbound fingerprint control and header hygiene | `src/ilip/egress/fingerprint.py` |
| Per-job byte budgets, decompression caps, slowloris timeouts | `src/ilip/egress/budgets.py` |
| One-shot detonation sandbox: non-root, no caps, read-only rootfs, seccomp | `deploy/images/detonation.Dockerfile`, `src/ilip/detonation/` |
| Supervisor/courier: strict result schema, path confinement, external kill | `src/ilip/supervisor/` |
| Isolation class detected, recorded, and fail-closed on a configured minimum | `src/ilip/supervisor/isolation.py` |
| Compose stack and the four-network boundary | `deploy/compose/docker-compose.yml` |
| Hash-pinned dependencies + supply-chain gates | `requirements/`, `scripts/` |
| CI: lint, types, tests, secret scan, SBOM, image scan, integration | `.github/workflows/ci.yml` |

`POST /v1/submissions` is the **only** intake path, and authentication is mandatory
on it in every profile (SR-API-01). Nothing detonates yet: the job is enqueued and
waits for the supervisor, which arrives in M5 — deliberately after the egress
boundary it will run behind. Building the sandbox first would mean running
attacker-controlled code against an unproven network boundary, which is the exact
failure mode the design exists to prevent.

**The containment boundary is now the topology, not a policy.** There are four
networks and no service is on both `control` and `detonation`. The detonation
network is `internal: true`, so it has no default route at all: nothing on it can
address the internet, the host, or `169.254.169.254`, and the only way out is the
gateway. `tests/integration/test_m4_egress.py` proves that from inside a container
attached to that network, which is the only place the claim means anything.

The gateway resolves DNS itself, applies IP policy to **every** address in the
answer set, connects to the address it screened, and re-checks on every redirect
and every new host. It refuses loopback, RFC1918, link-local, CGNAT, multicast,
reserved and cloud-metadata ranges in IPv4 and IPv6, including the IPv4-mapped,
NAT64, Teredo and 6to4 forms and the decimal, octal and hex spellings a browser
accepts but `ipaddress.ip_address` does not. With no signing key it makes no
connections at all — the fail-closed branch of SR-EGW-11.

The API connects to Postgres as `ilip_app`, a role that holds no `CREATE` and no
`DELETE`. That is what makes the append-only audit log a control rather than a
convention; see `deploy/sql/000_app_role.sql`. Schema is applied by `make migrate`
as the database owner — deliberately not by the image's initdb hook, which needs a
bind mount whose readability depends on the umask of whoever cloned the repo.

Known gaps are listed at the bottom of this file rather than left implicit.

---

## Quick start

```bash
make install          # venv + hash-verified dependencies
make test             # the fast gate: lint, types, unit+security, secrets, pins, sql
make dev-env          # generate .env with randomised local credentials
make compose-up       # bring the Stage-1 stack up
make migrate          # apply deploy/sql — the only path schema reaches the DB
curl -s localhost:8000/readyz | jq
make test-integration # Compose-backed end-to-end + hardening assertions
```

`make help` lists every target.

Running the API directly, with no configuration at all:

```bash
.venv/bin/uvicorn --factory ilip.api.app:create_app
```

This is not a demo shortcut — booting with an empty secret store is a
requirement (`SPEC.md` §9), and CI asserts it against a real process.

---

## The empty secret store

Every external credential is optional. With none configured, the platform boots,
serves traffic, and reports precisely what it lost:

```
{"event": "capability_degraded", "capability": "intel.virustotal",
 "missing": ["virustotal_api_key"],
 "behaviour": "VirusTotal reputation signal omitted; verdict weights are
               renormalised over the remaining sources and a confidence ceiling
               is applied.",
 "spec_ref": "SR-TI-01, SR-VE-05"}
```

Three consequences, all deliberate:

- **Absence degrades, it never crashes.** `_enforce_production_safety` in
  `config.py` refuses *insecure* settings (`ILIP_DEBUG=true` in production) and
  never refuses *absent* ones.
- **Degradation is visible.** It is logged at startup, counted on `/readyz`, and
  from M7 stamped onto the verdict as a degraded source with a confidence
  ceiling. A missing feed must never look like a clean result.
- **`/readyz` reports a count, not an inventory.** The endpoint is
  unauthenticated; "which intel providers are switched off" is attacker-useful,
  so the names stay in the log where they belong.

An empty string counts as absent. Secrets managers routinely inject `""` for a
key they do not hold, and a half-enabled connector fails at analysis time
instead of degrading honestly at startup.

Configuration reference: `.env.example`. It contains no values and must never
contain any; `make dev-env` generates the real `.env`, which is gitignored.

---

## Testing

Two loops, because they have different costs:

```
make test              no Docker, seconds     — the pre-commit gate
make test-integration  Docker, minutes        — asserts the deployment itself
```

Tests are written alongside the code they cover, and the security tests are named
for the requirement they enforce:

| Test | Proves |
|---|---|
| `tests/security/test_sr_sc_01_dependency_pinning.py` | CI blocks an unpinned dependency |
| `tests/security/test_sr_sc_06_secret_scanning.py` | CI blocks a planted secret |
| `tests/security/test_sr_sc_02_image_pinning.py` | No floating base-image tags |
| `tests/security/test_no_secrets_in_repo.py` | No credential can become a committed default |

Every gate is tested in both directions. Asserting that the repository is clean
proves only that it is clean today; each control is also given something it must
reject. A gate that never fires is not a gate — so the secret-scan test plants a
credential (assembled from fragments at runtime, into a temp directory, so the
literal never enters the repository) and requires a non-zero exit.

Install the pre-commit hook with `make hooks` (requires `git init` first).

---

## Supply chain

| Control | Mechanism | Requirement |
|---|---|---|
| Dependency pinning | `pip-compile --generate-hashes`, installed with `--require-hashes` | SR-SC-01 |
| Base-image pinning | `scripts/check_images.py` rejects floating tags | SR-SC-02 |
| SBOM | Syft, per image, in CI | SR-SC-03 |
| Vulnerability scanning | Trivy (blocking, fixable HIGH/CRITICAL) + Grype (advisory) | SR-SC-04 |
| Secret scanning | gitleaks, with detect-secrets as the always-available fallback | SR-SC-06 |

`scripts/secret_scan.sh` exits `2` — a hard failure — when no engine is
available, rather than passing. A control that disappears along with its tool is
worse than no control, because it still reports success.

---

## Known gaps (M1)

Recorded here rather than discovered later:

1. **Base images are pinned to exact version tags, not digests.** Tags are
   mutable. Resolving digests requires registry access, which the build host
   currently lacks, and fabricating them would be worse than the gap. Remediation
   is written and waiting: `make pin-images` resolves them, and
   `scripts/check_images.py --require-digest` enforces the target state. The
   `xfail` in `test_sr_sc_02_image_pinning.py` flips to a pass at that point.
2. **GitHub Actions are pinned to release tags, not commit SHAs** — same cause,
   same remediation, noted at the top of `.github/workflows/ci.yml`.
3. **`make test-integration` needs Docker access.** If the daemon is
   unreachable, `sudo usermod -aG docker "$(id -un)" && newgrp docker`.
4. **Fixture test-sites**: the M4 slice exists (`deploy/fixtures/`) — redirect
   chains, cross-scheme redirects, a decompression bomb, a slowloris responder.
   The behavioural slice (fake login page, auto-download, clickjacking overlay)
   lands with M6, alongside the analysis that reads it; building it now would
   leave fixtures nothing exercises.
5. **HTTPS redirects inside a CONNECT tunnel are not individually screened.**
   The gateway cannot read a TLS stream, so for `https://` the per-redirect
   re-check is carried by the fact that a redirect to a new host forces a new
   `CONNECT`, which is screened like any other. A same-host redirect reaches an
   address already screened. A redirect to a non-`http(s)` scheme never reaches
   the proxy at all and is refused browser-side in M5. Closing the remaining gap
   would mean terminating TLS in the egress path — a CA private key in the one
   component that talks to attacker-controlled servers — and that trade is not
   worth making. Stated rather than papered over.
6. **The kernel-level egress rules need `iptables` on the host kernel.**
   `EGRESS_FIREWALL_MODE=enforce` (the default) refuses to start the gateway
   without them, because one control instead of two should be a refusal rather
   than a log line. On a host whose kernel cannot, `warn` starts with the
   application-layer policy alone — as an explicit decision, never a silent
   downgrade.
