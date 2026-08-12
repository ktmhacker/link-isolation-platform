# CHANGELOG

A readable, per-session, file-level record of the build. **Git is the source of truth**; this file
is the summary. Each entry lists only the paths that changed in that session.

Entries are appended at the end of every session and at every milestone completion.

---

## 2026-08-12 — History purge: the leaked PAT removed from every commit

`git filter-repo --path TXT.txt --invert-paths` over the whole history. The token had been revoked
already; this closes the residual exposure and unblocks CI, which scans full history and had been
failing on every push.

- **`ae870ef` no longer exists.** Its entire content was the one-line `TXT.txt` (verified against a
  pre-purge bundle: 1 file changed, 1 insertion), so removing that path left it empty and filter-repo
  pruned it. No other change was lost.
- **The tree is byte-for-byte unchanged.** HEAD's tree hash is `d2a5022…` before and after. Only
  history differs; no file content was rewritten.
- Verified three ways: no reachable blob contains the token, `TXT.txt` appears nowhere in any
  commit, and a full-history gitleaks scan is clean.
- Backup of the pre-purge history kept at `~/ilip-backup-pre-purge.bundle` (all refs).

Purging the token alone did **not** make the history scan pass. Eight further findings surfaced in
`945321c`, the initial M1 commit — the same test fixtures triaged in the previous entry, in the
versions that predate their inline `gitleaks:allow` markers. Annotations fix the present and cannot
reach backwards. These are pinned in a new `.gitleaksignore` by exact commit + file + rule + line,
which is the narrowest instrument available: a `paths` allowlist would blind the scanner to those
files permanently, and a `commits` allowlist would exempt the whole M1 codebase. A fingerprint stops
matching the moment the line moves, so it cannot silently widen.

Committing that ran the pre-commit gate, which **blocked the commit** on three failures — the
control working as intended. Two further causes, both fixed here:

- **A 217 MB copy of the old drive_d checkout had been nested inside the repo** as untracked
  `IND_LINK_CHECK/`, so the working-tree scan was reading a stale duplicate of every test file and
  reporting 9 findings. It was also one `git add -A` away from being committed — precisely how the
  PAT got in. Moved to `~/IND_LINK_CHECK_stale_copy_DELETE_ME` rather than deleted, for review.
- **gitleaks does not detect AWS access key IDs at all.** Recorded as an xfail in the previous
  commit; once Docker could mount `/tmp`, gitleaks became the engine for the planted-secret tests
  too and the gap turned into three real failures. Closed with an explicit
  `ilip-aws-access-key-id` rule rather than by weakening the assertions, and the xfail is now a
  plain passing test — it survived exactly one commit.

Also fixed: the first draft of `.gitleaksignore` quoted a postgres DSN verbatim in a comment and
tripped the rule it was documenting. It describes the fixture now instead.

Full-history scan after all steps: **0 findings, exit 0** — the CI `secret-scan` job would pass.
Fast gate: 166 passed, 1 xfailed (only the SR-SC-02 digest gap remains).

**Created**

- `.gitleaksignore`

**Updated**

- `.gitleaks.toml`
- `CHANGELOG.md`
- `tests/security/test_sr_sc_06_secret_scanning.py`

**Deleted**

- *(none in the working tree; `TXT.txt` removed from all history, and commit `ae870ef` pruned)*

---

## 2026-08-12 — Secret-scan false positives, and a gate testing the wrong engine

The project moved to `~/IND_LINK_CHECK`, off the NTFS drive. Docker can now bind-mount the working
tree, so `secret_scan.sh` reaches **gitleaks** instead of falling back to detect-secrets — and the
whole-tree scan reported 17 findings, all false positives. Every one is fixed at its cause rather
than allowlisted by path.

- **7 were `.pyc` files.** `scripts/secret_scan.sh` excluded `__pycache__` for detect-secrets but
  `.gitleaks.toml` did not, so gitleaks re-reported every test-file finding from its compiled copy.
  The two engines must not disagree about scope; they now don't.
- **5 came from one stray capture group.** `postgres(ql)?://` made gitleaks report `ql` as the
  matched secret, and gitleaks tests allowlist regexes *against the reported secret* — so the
  existing `CHANGE_ME` entry could never suppress a placeholder DSN. Now `(?:ql)?`.
- **`docker-compose.yml` was flagged for writing `${POSTGRES_PASSWORD}`** — the correct pattern.
  Allowlisted `${NAME}` interpolation, narrowly, so a literal `pa$$w0rd@host` is still caught.
- **The remaining fixtures got line-scoped `gitleaks:allow` markers**, not path allowlists.
  Allowlisting `tests/unit/test_config.py` wholesale would blind the scanner to a real credential
  pasted there later; `.gitleaks.toml` already argues against exactly that.

Verified by planting live-shaped credentials in `src/` and confirming the scan still fails — which
surfaced two things worth more than the false positives:

- **The planted-secret tests were never exercising gitleaks.** They plant under `tmp_path` (`/tmp`),
  which Docker will not mount, so they all fell through to detect-secrets while the repository scan
  and CI used gitleaks. The suite could be fully green without the real gate being asked anything.
  New `TestEnginesAgree` plants inside the repo, on a path Docker can mount, and calls gitleaks
  directly.
- **gitleaks v8.30.1 does not flag an AWS access key ID at all** — checked against the AWS
  documentation example key and a randomised one, with and without `aws_access_key_id =` context.
  Recorded as an xfail with remediation rather than papered over.

Also corrected: the GitHub-PAT regression fixture added earlier was 38 characters, not 36, so
gitleaks' `github-pat` rule would never have matched it. It passed only because detect-secrets
scores on entropy.

This commit also carries the previous entry's work, which was committed as `243220a` in the old
`/mnt/drive_d` checkout; that copy is now stale and should not be used.

Fast gate green: 165 passed, 2 xfailed. Not pushed — pushing is manual.

**Created**

- *(none)*

**Updated**

- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `scripts/secret_scan.sh`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`
- `tests/unit/test_api_health.py`
- `tests/unit/test_config.py`
- `tests/unit/test_logging.py`

**Deleted**

- `TXT.txt` (also removed in `243220a`; still present in history at `ae870ef`)

---

## 2026-08-12 — Incident: committed GitHub PAT, and the gate failures that let it through

A GitHub personal access token was committed as `TXT.txt` in `ae870ef` and pushed to `origin/main`
(private repository). The user was told to revoke it at source; the file is now untracked and moved
out of the tree. **The blob remains in history at `ae870ef` — purging was deliberately deferred.**

Investigating why SR-SC-06 did not stop it surfaced three defects, all fixed here. The ruleset was
never at fault: detect-secrets flags the token correctly as "GitHub Token".

1. `secret_scan.sh` chose the docker engine whenever `docker info` succeeded, but a reachable daemon
   is not a usable one — Docker Desktop refuses bind-mounts outside its file-sharing roots and exits
   125, which was passed through as the scan's exit code. Callers read that as neither clean nor
   found. Engines now return 2 for "could not run" and the script falls through to the next.
2. The working-tree scan covered `.env`, which holds real generated credentials by design and is
   gitignored. The scan failed for anyone who had run `make dev-env`. `.env` is now excluded, with
   paired tests asserting `.env.example` stays in scope and `.env` stays gitignored.
3. `test_dotenv_is_not_committed` asserted `.env` did not *exist* rather than was not *tracked*, so
   it fired on the ordinary setup path.

Fast gate green: 164 passed, 1 xfailed (was 160).

**Created**

- *(none)*

**Updated**

- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `scripts/secret_scan.sh`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`

**Deleted**

- `TXT.txt` (untracked and removed from the working tree; still present in history at `ae870ef`)

---

## 2026-08-12 — Milestone 1: Foundations & security rails

Spec approved with decisions D-01…D-08 recorded; Milestone 1 implemented in full. Fast gate green
(lint, types, 160 unit + security tests, secret scan, dependency-pin gate, image-pin gate). The
integration suite is written but unexecuted — the Docker daemon is unreachable for this user.
`SPEC.md` and `MILESTONES.md` were authored earlier in the same session and revised at M1 completion;
this is the repository's initial commit, so git records them as created.

**Created**

- `.env.example`
- `.github/workflows/ci.yml`
- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `MILESTONES.md`
- `Makefile`
- `README.md`
- `SPEC.md`
- `deploy/compose/docker-compose.yml`
- `deploy/images/api.Dockerfile`
- `prompt.txt.txt` (the governing project brief; predates the build, committed for the record)
- `pyproject.toml`
- `requirements/base.in`
- `requirements/base.txt`
- `requirements/dev.in`
- `requirements/dev.txt`
- `scripts/__init__.py`
- `scripts/check_images.py`
- `scripts/check_pinned.py`
- `scripts/detect_secrets_verdict.py`
- `scripts/gen_dev_env.py`
- `scripts/pin_images.sh`
- `scripts/pre-commit.sh`
- `scripts/secret_scan.sh`
- `src/ilip/__about__.py`
- `src/ilip/__init__.py`
- `src/ilip/api/__init__.py`
- `src/ilip/api/app.py`
- `src/ilip/api/middleware.py`
- `src/ilip/api/routes/__init__.py`
- `src/ilip/api/routes/health.py`
- `src/ilip/core/__init__.py`
- `src/ilip/core/config.py`
- `src/ilip/core/logging.py`
- `src/ilip/core/trace.py`
- `src/ilip/infra/__init__.py`
- `src/ilip/infra/health.py`
- `tests/__init__.py`
- `tests/conftest.py`
- `tests/integration/__init__.py`
- `tests/integration/conftest.py`
- `tests/integration/test_stage1_stack.py`
- `tests/security/__init__.py`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_01_dependency_pinning.py`
- `tests/security/test_sr_sc_02_image_pinning.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`
- `tests/unit/__init__.py`
- `tests/unit/test_api_health.py`
- `tests/unit/test_config.py`
- `tests/unit/test_dev_env_generator.py`
- `tests/unit/test_infra_health.py`
- `tests/unit/test_logging.py`
- `tests/unit/test_trace.py`

**Updated**

- *(none — initial commit)*

**Deleted**

- *(none)*
