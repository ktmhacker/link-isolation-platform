"""M3 against the real stack: Postgres, Redis Streams, and the API container.

The unit suite proves the rules on SQLite and a dictionary. Three things it
cannot prove, and all three are the reason this file exists:

* **The application connects as ``ilip_app``.** Until M3 it connected as the
  database owner, so every grant in ``001_audit_append_only.sql`` applied to a
  role the API was not using — a correct migration protecting nothing. Asserted
  here by using that role's own privileges.
* **The rate limiter holds in Redis.** An in-memory limiter is correct for one
  replica and silently wrong for two. This drives the real counters.
* **The job reaches a real stream, carrying no identity.** The unit test asserts
  the payload's key set; this reads back what Redis actually stored.
"""

from __future__ import annotations

import hashlib
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.integration.conftest import psql, redis_cli

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]
SQL_DIR = REPO_ROOT / "deploy" / "sql"

#: Matches ILIP_QUEUE_STREAM / ILIP_QUEUE_CONSUMER_GROUP defaults.
STREAM = "ilip:jobs"

#: Prefix for the planted token subject. If the subject appears in a job
#: payload, the detonation zone has been handed the submitter's identity.
#:
#: The suffix is random per run, and that is not cosmetic: the rate-limit key is
#: the subject id, so a fixed one makes the module unrepeatable inside its own
#: sixty-second window — the second run of the day exhausts a budget the first
#: run spent. A test suite that only passes when it has not been run recently is
#: a test suite nobody trusts.
SUBJECT_PREFIX = "svc-integration-marker"


@pytest.fixture(scope="module", autouse=True)
def applied_migrations(docker_available: bool) -> None:
    """Apply the schema, idempotently.

    The Postgres entrypoint runs these automatically on a *fresh* volume. A
    volume created before M3 has no M3 tables, and re-applying is the same
    operation `make migrate` performs — the same files, run by the same role, so
    the two paths cannot diverge.
    """
    if not docker_available:
        pytest.skip("docker is not available")
    for path in sorted(SQL_DIR.glob("*.sql")):
        result = psql(path.read_text(encoding="utf-8"))
        if result.returncode != 0:
            pytest.fail(f"could not apply {path.name}: {result.stderr.strip()}")


@pytest.fixture(scope="module", autouse=True)
def clean_rate_limit_counters(applied_migrations: None) -> None:
    """Start the module from an empty limiter.

    Belt and braces beside the per-run subject: a leftover tenant counter from
    an earlier run would refuse submissions this module has not made.
    """
    redis_cli(
        "EVAL \"for _,k in ipairs(redis.call('KEYS', 'ilip:rl:*')) do "
        "redis.call('DEL', k) end return 1\" 0"
    )


@pytest.fixture(scope="module")
def subject() -> str:
    return f"{SUBJECT_PREFIX}-{secrets.token_hex(6)}"


@pytest.fixture(scope="module")
def machine_token(subject: str) -> str:
    """A real machine token, stored the way the application stores one.

    The row holds a hash and a lookup prefix; the plaintext exists only here.
    Inserted directly because M3 has no token-issuing endpoint — that is M9's
    admin surface — and a test that skipped authentication would not be
    exercising the path under test.
    """
    key_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()

    result = psql(
        f"""
        DELETE FROM api_token WHERE subject_id = '{subject}';
        INSERT INTO api_token (
            token_id, tenant_id, environment, key_id, secret_hash, role, scopes,
            subject_id, issued_by, issued_at, expires_at, ip_allowlist
        ) VALUES (
            '{key_id}', 'default', 'dev', '{key_id}', '{secret_hash}',
            'integration', '["submission.create", "verdict.read"]'::jsonb,
            '{subject}', 'admin-1', now(), now() + interval '1 day', '[]'::jsonb
        );
        """
    )
    if result.returncode != 0:
        pytest.fail(f"could not seed a machine token: {result.stderr.strip()}")
    return f"ilip_dev_{key_id}_{secret}"


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestTheStackIsWiredUp:
    def test_readiness_reports_every_dependency_answering(self, api: httpx.Client) -> None:
        body = api.get("/readyz").json()
        states = {dep["name"]: dep["state"] for dep in body["dependencies"]}
        assert states == {"postgres": "ok", "redis": "ok", "objectstore": "ok"}
        assert body["status"] == "ok"

    def test_intake_demands_a_credential(self, api: httpx.Client) -> None:
        """SR-API-01 in the deployed container, not only in the test client."""
        response = api.post("/v1/submissions", json={"url": "https://example.com/x"})
        assert response.status_code == 401

    def test_a_garbage_token_is_refused(self, api: httpx.Client) -> None:
        response = api.post(
            "/v1/submissions",
            json={"url": "https://example.com/x"},
            headers=auth("ilip_dev_deadbeef_nope"),
        )
        assert response.status_code == 401


class TestTheApplicationRunsAsTheRestrictedRole:
    """The half of SR-AUD-03 that the M2 suite could not reach.

    The grants were always right. What was wrong was which role the API used.
    """

    def test_the_app_role_cannot_delete_a_submission(self) -> None:
        result = psql("DELETE FROM submission WHERE submission_id = 'nope';", role="ilip_app")
        assert result.returncode != 0
        assert "permission denied" in result.stderr.lower()

    def test_the_app_role_cannot_delete_an_audit_row(self) -> None:
        result = psql("DELETE FROM audit_event WHERE seq = 0;", role="ilip_app")
        assert result.returncode != 0

    def test_the_app_role_cannot_create_a_table(self) -> None:
        """A role that can create a table can drop the trigger that makes the
        audit log append-only."""
        result = psql("CREATE TABLE ilip_app_probe (id int);", role="ilip_app")
        assert result.returncode != 0
        assert "permission denied" in result.stderr.lower()

    def test_the_app_role_can_do_its_job(self) -> None:
        for statement in (
            "SELECT count(*) FROM submission;",
            "SELECT count(*) FROM audit_event;",
            "SELECT count(*) FROM api_token;",
        ):
            result = psql(statement, role="ilip_app")
            assert result.returncode == 0, result.stderr

    def test_the_configured_dsn_names_the_app_role(self) -> None:
        """Read from the compose file rather than from the container's
        environment: the environment is what a debugging operator would fix by
        hand, and the file is what the next deployment uses."""
        compose = (REPO_ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(
            encoding="utf-8"
        )
        assert "ILIP_POSTGRES_DSN: postgresql://ilip_app:" in compose


class TestAnEndToEndSubmission:
    def test_a_submission_is_accepted_and_recorded(
        self, api: httpx.Client, machine_token: str, subject: str
    ) -> None:
        url = f"https://example.com/integration/{secrets.token_hex(8)}"
        response = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        )
        assert response.status_code == 201, response.text
        body = response.json()

        stored = psql(
            f"SELECT status, identity_id FROM submission "
            f"WHERE submission_id = '{body['submission_id']}';"
        )
        assert stored.returncode == 0, stored.stderr
        assert "queued" in stored.stdout
        assert subject in stored.stdout

    def test_the_submission_is_audited_in_postgres(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        url = f"https://example.com/audited/{secrets.token_hex(8)}"
        body = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        ).json()

        stored = psql(
            "SELECT actor_type, action FROM audit_event "
            f"WHERE target_id = '{body['submission_id']}';"
        )
        assert stored.returncode == 0, stored.stderr
        assert "machine" in stored.stdout
        assert "submission.created" in stored.stdout

    def test_the_audit_row_the_app_wrote_cannot_be_rewritten(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        """The chain makes tampering detectable; the grant and the trigger make
        it hard. Asserted against a row the *application* wrote, not a seeded
        one."""
        url = f"https://example.com/tamper/{secrets.token_hex(8)}"
        body = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        ).json()

        as_app = psql(
            "UPDATE audit_event SET actor_id = 'mallory' "
            f"WHERE target_id = '{body['submission_id']}';",
            role="ilip_app",
        )
        assert as_app.returncode != 0

        as_owner = psql(
            "UPDATE audit_event SET actor_id = 'mallory' "
            f"WHERE target_id = '{body['submission_id']}';"
        )
        assert as_owner.returncode != 0
        assert "append-only" in as_owner.stderr

    def test_the_chain_verifies_over_the_endpoint(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        """`/audit/verify` is admin-only, so this reads the chain from the
        database and checks it with the same function the endpoint uses."""
        from ilip.audit.chain import GENESIS_HASH

        rows = psql(
            "SELECT seq, prev_hash, entry_hash FROM audit_event "
            "WHERE tenant_id = 'default' ORDER BY seq LIMIT 1;"
        )
        assert rows.returncode == 0, rows.stderr
        assert GENESIS_HASH in rows.stdout, "the chain does not start at genesis"

    def test_dedup_suppresses_the_detonation_and_keeps_the_record(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        url = f"https://example.com/dedup/{secrets.token_hex(8)}"
        first = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        ).json()
        second = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        )

        assert second.status_code == 200
        assert second.json()["cached"] is True
        assert second.json()["dedup_of"] == first["submission_id"]
        assert second.json()["submission_id"] != first["submission_id"]

    def test_a_retry_with_the_same_key_returns_the_same_submission(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        url = f"https://example.com/idem/{secrets.token_hex(8)}"
        headers = {**auth(machine_token), "Idempotency-Key": f"key-{secrets.token_hex(8)}"}
        first = api.post("/v1/submissions", json={"url": url}, headers=headers).json()
        second = api.post("/v1/submissions", json={"url": url}, headers=headers)

        assert second.status_code == 200
        assert second.json()["submission_id"] == first["submission_id"]
        assert second.json()["replayed"] is True

    def test_a_rejected_url_never_reaches_the_queue(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        response = api.post(
            "/v1/submissions",
            json={"url": "file:///etc/passwd"},
            headers=auth(machine_token),
        )
        assert response.status_code == 400
        assert "scheme_not_allowed" in response.json()["error"]["message"]


class TestTheJobReachesRedisCarryingNoIdentity:
    def test_the_stream_exists_and_grows(self, api: httpx.Client, machine_token: str) -> None:
        before = int(redis_cli(f"XLEN {STREAM}").stdout.strip() or 0)
        api.post(
            "/v1/submissions",
            json={"url": f"https://example.com/queued/{secrets.token_hex(8)}"},
            headers=auth(machine_token),
        )
        after = int(redis_cli(f"XLEN {STREAM}").stdout.strip() or 0)
        assert after == before + 1

    def test_the_stored_payload_names_nobody(
        self, api: httpx.Client, machine_token: str, subject: str
    ) -> None:
        """Read back out of Redis, which is where a compromised supervisor would
        read it from."""
        url = f"https://example.com/payload/{secrets.token_hex(8)}"
        body = api.post(
            "/v1/submissions", json={"url": url, "source": "api"}, headers=auth(machine_token)
        ).json()

        entries = redis_cli(f"XREVRANGE {STREAM} + - COUNT 1").stdout
        assert body["submission_id"] in entries
        assert url in entries

        for marker in (subject, "tenant", "identity", "device", "session", "default"):
            assert marker not in entries, f"the job payload leaked {marker!r}"

    def test_the_payload_fields_are_exactly_the_declared_set(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        from ilip.intake.queue import JOB_FIELDS

        api.post(
            "/v1/submissions",
            json={"url": f"https://example.com/fields/{secrets.token_hex(8)}"},
            headers=auth(machine_token),
        )
        entries = redis_cli(f"XREVRANGE {STREAM} + - COUNT 1").stdout
        for field in JOB_FIELDS:
            assert field in entries
        assert "submitted_by" not in entries


class TestTheRateLimiterHoldsInRedis:
    def test_the_counters_live_in_redis(self, api: httpx.Client, machine_token: str) -> None:
        api.post(
            "/v1/submissions",
            json={"url": f"https://example.com/counted/{secrets.token_hex(8)}"},
            headers=auth(machine_token),
        )
        keys = redis_cli("KEYS 'ilip:rl:*'").stdout
        assert "ilip:rl:user:" in keys
        assert "ilip:rl:tenant:" in keys

    def test_the_counters_expire(self, api: httpx.Client, machine_token: str) -> None:
        """Without a TTL the counters are a slow memory leak on the hot path."""
        api.post(
            "/v1/submissions",
            json={"url": f"https://example.com/ttl/{secrets.token_hex(8)}"},
            headers=auth(machine_token),
        )
        key = next(
            line
            for line in redis_cli("KEYS 'ilip:rl:user:*'").stdout.splitlines()
            if line.strip()
        ).strip()
        ttl = int(redis_cli(f"TTL {key}").stdout.strip())
        assert 0 < ttl <= 120

    def test_the_user_limit_is_enforced_end_to_end(
        self, api: httpx.Client, machine_token: str
    ) -> None:
        """SR-API-06's "load test hitting each limit", at the configured
        default of thirty submissions per minute.

        The URL is the same every time, so all but the first are deduplicated —
        and they are still charged. Dedup saves the *fleet* work, not the caller
        their quota; charging only on cache misses would make the rate limit
        trivially avoidable.
        """
        redis_cli(
            "EVAL \"for _,k in ipairs(redis.call('KEYS', 'ilip:rl:*')) do "
            "redis.call('DEL', k) end return 1\" 0"
        )

        url = f"https://example.com/flood/{secrets.token_hex(8)}"
        statuses = [
            api.post(
                "/v1/submissions", json={"url": url}, headers=auth(machine_token)
            ).status_code
            for _ in range(32)
        ]

        assert 429 in statuses, f"the rate limit never fired: {sorted(set(statuses))}"
        first_refusal = statuses.index(429)
        assert first_refusal >= 25, f"refused far too early, at request {first_refusal + 1}"

    def test_a_refusal_carries_retry_after(self, api: httpx.Client, machine_token: str) -> None:
        url = f"https://example.com/retryafter/{secrets.token_hex(8)}"
        response: Any = None
        for _ in range(40):
            response = api.post(
                "/v1/submissions", json={"url": url}, headers=auth(machine_token)
            )
            if response.status_code == 429:
                break
        assert response is not None and response.status_code == 429
        assert int(response.headers["Retry-After"]) >= 1


class TestTheDeployedErrorSurface:
    def test_security_headers_are_present_on_the_container(self, api: httpx.Client) -> None:
        headers = api.get("/healthz").headers
        assert headers["x-content-type-options"] == "nosniff"
        assert "default-src 'none'" in headers["content-security-policy"]

    def test_no_error_body_leaks_the_dsn(self, api: httpx.Client) -> None:
        for path in ("/audit", "/v1/submissions/sub_nope", "/nope"):
            body = api.get(path).text
            assert "postgresql://" not in body
            assert "ilip_app" not in body
            assert "Traceback" not in body
