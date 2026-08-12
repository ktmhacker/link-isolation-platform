# CHANGELOG

A readable, per-session, file-level record of the build. **Git is the source of truth**; this file
is the summary. Each entry lists only the paths that changed in that session.

Entries are appended at the end of every session and at every milestone completion.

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
