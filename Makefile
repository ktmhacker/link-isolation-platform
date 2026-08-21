# ILIP developer entry points.
#
# Two loops, by design:
#   make test              fast, no Docker  — lint, types, unit + security tests,
#                                             secret scan, dependency pinning.
#                                             This is the pre-commit gate.
#   make test-integration  slow, Docker     — brings the Compose stack up and
#                                             asserts against the real services.
#
# CI runs both. CI-green is the definition of milestone-done.

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

VENV        := .venv
PY          := $(VENV)/bin/python
PIP         := $(VENV)/bin/pip
PYTEST      := $(VENV)/bin/pytest
RUFF        := $(VENV)/bin/ruff
MYPY        := $(VENV)/bin/mypy
PIP_COMPILE := $(VENV)/bin/pip-compile

COMPOSE_FILE := deploy/compose/docker-compose.yml
COMPOSE      := docker compose -f $(COMPOSE_FILE)

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
	  | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

$(VENV)/bin/activate:
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip

.PHONY: install
install: $(VENV)/bin/activate ## Install pinned dev + runtime dependencies (hash-verified)
	$(PIP) install --quiet --require-hashes -r requirements/base.txt
	$(PIP) install --quiet --require-hashes -r requirements/dev.txt
	$(PIP) install --quiet --no-deps -e .
	@echo "installed (hash-verified)"

.PHONY: deps
deps: $(VENV)/bin/activate ## Recompile requirements/*.txt with hashes from *.in
	$(PIP) install --quiet pip-tools
	$(PIP_COMPILE) --quiet --generate-hashes --strip-extras \
	  --output-file requirements/base.txt requirements/base.in
	$(PIP_COMPILE) --quiet --generate-hashes --strip-extras \
	  --output-file requirements/dev.txt requirements/dev.in
	@$(MAKE) --no-print-directory pins

.PHONY: dev-env
dev-env: ## Generate .env with random local credentials (never overwrites)
	@if [ -f .env ]; then \
	  echo ".env already exists — refusing to overwrite. Delete it first if you mean to rotate."; \
	else \
	  python3 scripts/gen_dev_env.py > .env && chmod 600 .env && \
	  echo "wrote .env (mode 600) with freshly generated local credentials"; \
	fi

.PHONY: hooks
hooks: ## Install the pre-commit hook (runs 'make test')
	@test -d .git || { echo "not a git repository — run 'git init' first"; exit 1; }
	@cp scripts/pre-commit.sh .git/hooks/pre-commit
	@# Mounted filesystems (NTFS/exFAT) reject chmod but already expose the exec
	@# bit, so a failure here is not fatal — the check below is what matters.
	@chmod 0755 .git/hooks/pre-commit 2>/dev/null || true
	@test -x .git/hooks/pre-commit || { \
	  echo "ERROR: .git/hooks/pre-commit is not executable and chmod was refused."; \
	  echo "git will silently skip it, so the gate would exist without running."; \
	  exit 1; }
	@echo "installed .git/hooks/pre-commit"

# ---------------------------------------------------------------------------
# The fast loop
# ---------------------------------------------------------------------------

.PHONY: lint
lint: ## ruff check + format check
	$(RUFF) check src tests scripts deploy
	$(RUFF) format --check src tests scripts deploy

.PHONY: format
format: ## Apply ruff formatting
	$(RUFF) format src tests scripts deploy
	$(RUFF) check --fix src tests scripts deploy

.PHONY: types
types: ## mypy --strict
	$(MYPY)

.PHONY: unit
unit: ## Unit + security tests (no Docker)
	$(PYTEST) -m "not integration" --cov --cov-report=term-missing

.PHONY: secrets
secrets: ## Secret scan the working tree (SR-SC-06)
	./scripts/secret_scan.sh .

.PHONY: pins
pins: ## Verify every dependency is pinned with hashes (SR-SC-01)
	$(PY) scripts/check_pinned.py requirements/base.txt requirements/dev.txt

.PHONY: sql
sql: ## Verify no SQL is built from strings (SR-API-02)
	$(PY) scripts/check_sql.py src scripts deploy

.PHONY: check-images
check-images: ## Verify container base images carry no floating tags (SR-SC-02)
	$(PY) scripts/check_images.py

.PHONY: test
test: lint types unit secrets pins sql check-images ## Fast local gate (pre-commit)
	@echo ""
	@echo "  fast gate passed — lint, types, unit+security, secrets, pins, sql, images"

# ---------------------------------------------------------------------------
# The Docker loop
# ---------------------------------------------------------------------------

.PHONY: compose-up
compose-up: ## Bring the Stage-1 stack up
	@test -f .env || { echo "no .env — run 'make dev-env' first"; exit 1; }
	$(COMPOSE) --env-file .env up -d --build --wait

.PHONY: build-detonation
build-detonation: ## Build the sandbox image the supervisor launches (M5)
	@test -f .env || { echo "no .env — run 'make dev-env' first"; exit 1; }
	@# In the `build-only` profile, so `up` never starts it: every detonation
	@# container is created by the supervisor, one per job, and destroyed after.
	@# It still has to exist before a job arrives, hence a target of its own.
	$(COMPOSE) --env-file .env --profile build-only build detonation-image
	@mkdir -p "$${COMPOSE_JOB_ROOT_HOST:-/tmp/ilip-jobs}"

.PHONY: compose-down
compose-down: ## Tear the stack down, including volumes
	-$(COMPOSE) --env-file .env down -v --remove-orphans

.PHONY: compose-logs
compose-logs: ## Follow stack logs
	$(COMPOSE) --env-file .env logs -f

.PHONY: migrate
migrate: ## Apply deploy/sql to a running stack, as the database owner
	@# The only path by which schema reaches the database. Deliberately not the
	@# image's initdb hook: that needs a bind mount, a bind mount carries the
	@# host's file modes, and git does not track read bits — so whether Postgres
	@# starts at all would depend on the umask of whoever cloned the repository.
	@#
	@# Run as the owner. `ilip_app`, which the API connects as, holds no CREATE
	@# and could not apply these even if it were asked to. Every value psql
	@# needs is read from the container's own environment, so no credential
	@# appears in an argv that `ps` can read.
	@for file in deploy/sql/*.sql; do \
	  echo "applying $$file"; \
	  $(COMPOSE) --env-file .env exec -T postgres sh -c \
	    'PGPASSWORD="$$POSTGRES_PASSWORD" psql -v ON_ERROR_STOP=1 \
	       -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" \
	       -v app_password="$$POSTGRES_APP_PASSWORD" -v db_name="$$POSTGRES_DB"' \
	    < "$$file" >/dev/null || exit 1; \
	done
	@echo "schema applied"

.PHONY: test-integration
test-integration: ## Compose-backed end-to-end tests
	@docker info >/dev/null 2>&1 || { \
	  echo "Docker is not reachable for user $$(id -un)."; \
	  echo "Either add yourself to the docker group:"; \
	  echo "    sudo usermod -aG docker $$(id -un) && newgrp docker"; \
	  echo "or run this target with sudo -E."; \
	  exit 1; }
	@$(MAKE) --no-print-directory dev-env || true
	$(MAKE) compose-up
	$(MAKE) build-detonation
	$(MAKE) migrate
	-$(PYTEST) -m integration -v
	@status=$$?; $(MAKE) compose-down; exit $$status

# ---------------------------------------------------------------------------
# Supply chain
# ---------------------------------------------------------------------------

.PHONY: sbom
sbom: ## Generate an SBOM for the API image (requires syft)
	@command -v syft >/dev/null 2>&1 || { echo "syft not installed — CI generates the SBOM"; exit 1; }
	syft ilip-api:local -o spdx-json=sbom-api.spdx.json
	@echo "wrote sbom-api.spdx.json"

.PHONY: pin-images
pin-images: ## Resolve base-image tags to digests (needs registry access)
	./scripts/pin_images.sh

.PHONY: clean
clean: ## Remove caches and build artefacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage build dist *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
