"""Submission intake over HTTP — SR-API-01, 03, 06, 07, 09.

The algorithms are unit-tested in ``tests/unit/intake/``. What is asserted here
is that the endpoint actually *asks* them, in the right order, and answers with
the status and headers a client can act on. A correct limiter that no route
consults is the failure mode this file exists to catch.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ilip.api.deps import SESSION_COOKIE
from ilip.identity.rbac import Permission, Role
from tests.conftest import (
    audit_events,
    make_settings,
    seed_device,
    seed_device_session,
    seed_machine_token,
    seed_user_session,
)

pytestmark = pytest.mark.security

DEVICE_ID = "dev-1"
LOGON = "logon-0x3e7"


@pytest.fixture
def client(api_app: Any) -> Iterator[TestClient]:
    with TestClient(api_app) as test_client:
        yield test_client


def login(
    client: TestClient,
    app: Any,
    *,
    role: Role = Role.user,
    subject_id: str = "alice",
    device_id: str | None = None,
    logon_session_id: str | None = None,
) -> None:
    session_id = seed_user_session(
        app,
        role=role,
        subject_id=subject_id,
        device_id=device_id,
        logon_session_id=logon_session_id,
    )
    client.cookies.set(SESSION_COOKIE, session_id)


def submit(client: TestClient, url: str, **kwargs: Any) -> Any:
    return client.post("/v1/submissions", json={"url": url}, **kwargs)


class TestAuthenticationIsMandatory:
    """SR-API-01: there is no anonymous submission path in any profile."""

    def test_an_unauthenticated_submission_is_401(self, client: TestClient) -> None:
        assert submit(client, "https://example.com/").status_code == 401

    def test_nothing_is_enqueued_by_a_refused_submission(
        self, client: TestClient, api_app: Any
    ) -> None:
        submit(client, "https://example.com/")
        assert api_app.state.queue.jobs == []


class TestTheHappyPath:
    def test_a_submission_is_accepted_recorded_and_enqueued(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app)
        response = submit(client, "https://Example.com/a/./b?x=1#frag")

        assert response.status_code == 201
        body = response.json()
        assert body["status"] == "queued"
        assert body["cached"] is False
        # The canonical form, not what was typed.
        assert body["url"] == "https://example.com/a/b?x=1"

        job = api_app.state.queue.jobs[-1]
        assert job.submission_id == body["submission_id"]
        assert job.url == body["url"]
        assert job.trace_id == body["trace_id"]

    def test_the_submission_is_attributed_to_the_credential(
        self, client: TestClient, api_app: Any
    ) -> None:
        """Not to anything in the body. The endpoint has no field for it."""
        seed_device(api_app, device_id=DEVICE_ID)
        seed_device_session(
            api_app, device_id=DEVICE_ID, identity_id="alice", logon_session_id=LOGON
        )
        login(client, api_app, device_id=DEVICE_ID, logon_session_id=LOGON)

        submission_id = submit(client, "https://example.com/x").json()["submission_id"]
        stored = _submission(api_app, submission_id)

        assert stored.identity_id == "alice"
        assert stored.device_id == DEVICE_ID
        # The interval of device use, not merely the device: who was at the
        # machine at that moment is what an investigation needs.
        assert stored.device_session_id is not None

    def test_the_client_trace_id_is_recorded_but_not_adopted(
        self, client: TestClient, api_app: Any
    ) -> None:
        """A submitter who chose our correlation id could file their traffic
        inside somebody else's investigation."""
        login(client, api_app)
        response = client.post(
            "/v1/submissions",
            json={"url": "https://example.com/x", "client_trace_id": "attacker-chosen"},
        )
        body = response.json()
        assert body["trace_id"] != "attacker-chosen"

        stored = _submission(api_app, body["submission_id"])
        assert stored.client_trace_id == "attacker-chosen"
        assert stored.trace_id != "attacker-chosen"

    def test_a_stripped_credential_never_reaches_storage_or_the_queue(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app)
        body = submit(client, "https://admin:hunter2@intranet.example/x").json()
        stored = _submission(api_app, body["submission_id"])

        assert "hunter2" not in stored.url_raw
        assert "hunter2" not in stored.url_canonical
        assert "hunter2" not in api_app.state.queue.jobs[-1].url


class TestDedup:
    """Dedup suppresses the detonation, never the attribution record."""

    def test_a_repeat_url_is_answered_from_the_first(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app)
        first = submit(client, "https://example.com/phish").json()
        second = submit(client, "https://example.com/phish")

        assert second.status_code == 200
        body = second.json()
        assert body["cached"] is True
        assert body["dedup_of"] == first["submission_id"]
        assert body["analysed_at"] == first["created_at"]

    def test_only_one_detonation_is_enqueued(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app)
        for _ in range(5):
            submit(client, "https://example.com/phish")
        assert len(api_app.state.queue.jobs) == 1

    def test_every_click_still_produces_its_own_submission(
        self, client: TestClient, api_app: Any
    ) -> None:
        """Twenty people click one phishing mail. Collapsing them would lose the
        answer to "who else clicked this", which is the first question an
        incident responder asks.
        """
        ids = set()
        for name in ("alice", "bob", "carol", "dave"):
            login(client, api_app, subject_id=name)
            ids.add(submit(client, "https://example.com/phish").json()["submission_id"])

        assert len(ids) == 4
        assert len(api_app.state.queue.jobs) == 1

        attributed = {_submission(api_app, sid).identity_id for sid in ids}
        assert attributed == {"alice", "bob", "carol", "dave"}

    def test_a_differently_spelled_url_still_deduplicates(
        self, client: TestClient, api_app: Any
    ) -> None:
        """Otherwise re-encoding one character buys a fresh detonation."""
        login(client, api_app)
        submit(client, "https://example.com/~a")
        second = submit(client, "https://EXAMPLE.com:443/%7Ea")
        assert second.json()["cached"] is True
        assert len(api_app.state.queue.jobs) == 1

    def test_a_disabled_window_deduplicates_nothing(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, dedup_window_seconds=0))
        with TestClient(app) as test_client:
            login(test_client, app)
            submit(test_client, "https://example.com/a")
            assert submit(test_client, "https://example.com/a").json()["cached"] is False
            assert len(app.state.queue.jobs) == 2


class TestIdempotency:
    """SR-API-09: a client retry must not become a second detonation."""

    KEY = "client-retry-0001"

    def test_a_retry_returns_the_first_answer(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app)
        headers = {"Idempotency-Key": self.KEY}
        first = submit(client, "https://example.com/a", headers=headers).json()
        second = client.post(
            "/v1/submissions", json={"url": "https://example.com/a"}, headers=headers
        )

        assert second.status_code == 200
        assert second.json()["submission_id"] == first["submission_id"]
        assert second.json()["replayed"] is True

    def test_a_retry_does_not_enqueue_a_second_job(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app)
        headers = {"Idempotency-Key": self.KEY}
        for _ in range(4):
            submit(client, "https://example.com/a", headers=headers)
        assert len(api_app.state.queue.jobs) == 1

    def test_the_same_key_with_a_different_url_is_a_conflict(
        self, client: TestClient, api_app: Any
    ) -> None:
        """Answering it from the first would make the key an alias between two
        different submissions, which is worse than refusing."""
        login(client, api_app)
        headers = {"Idempotency-Key": self.KEY}
        submit(client, "https://example.com/a", headers=headers)
        response = submit(client, "https://example.com/b", headers=headers)
        assert response.status_code == 409

    def test_a_key_is_scoped_to_its_caller(self, client: TestClient, api_app: Any) -> None:
        """A shared key namespace would let one caller's key shadow another's."""
        headers = {"Idempotency-Key": self.KEY}
        login(client, api_app, subject_id="alice")
        alice = submit(client, "https://example.com/a", headers=headers).json()

        login(client, api_app, subject_id="bob")
        bob = submit(client, "https://example.com/b", headers=headers)
        assert bob.status_code == 201
        assert bob.json()["submission_id"] != alice["submission_id"]

    def test_a_retry_does_not_consume_rate_limit(self, db_url: str) -> None:
        """A network blip must not turn into a lockout precisely when the client
        is already struggling."""
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, rate_limit_user_per_minute=2))
        with TestClient(app) as test_client:
            login(test_client, app)
            headers = {"Idempotency-Key": self.KEY}
            for _ in range(10):
                response = submit(test_client, "https://example.com/a", headers=headers)
                assert response.status_code in (200, 201)

    @pytest.mark.parametrize("key", ["short", "x" * 200, "has spaces", "has/slash"])
    def test_a_malformed_key_is_refused(
        self, client: TestClient, api_app: Any, key: str
    ) -> None:
        login(client, api_app)
        response = submit(client, "https://example.com/a", headers={"Idempotency-Key": key})
        assert response.status_code == 400


class TestRateLimitsOverHttp:
    """SR-API-06 at the endpoint, with the response a client has to act on."""

    def test_the_user_limit_returns_429_with_retry_after(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, rate_limit_user_per_minute=3))
        with TestClient(app) as client:
            login(client, app)
            for index in range(3):
                assert submit(client, f"https://example.com/{index}").status_code == 201

            response = submit(client, "https://example.com/over")
            assert response.status_code == 429
            assert int(response.headers["Retry-After"]) >= 1
            assert "user" in response.json()["error"]["message"]

    def test_the_tenant_limit_catches_what_per_user_limits_miss(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(
            make_settings(
                postgres_dsn=db_url,
                rate_limit_user_per_minute=100,
                rate_limit_tenant_per_minute=4,
            )
        )
        with TestClient(app) as client:
            for index in range(4):
                login(client, app, subject_id=f"user-{index}")
                assert submit(client, f"https://example.com/{index}").status_code == 201

            login(client, app, subject_id="user-last")
            response = submit(client, "https://example.com/last")
            assert response.status_code == 429
            assert "tenant" in response.json()["error"]["message"]

    def test_a_rate_limited_submission_enqueues_nothing(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, rate_limit_user_per_minute=1))
        with TestClient(app) as client:
            login(client, app)
            submit(client, "https://example.com/a")
            submit(client, "https://example.com/b")
            assert len(app.state.queue.jobs) == 1

    def test_a_rate_limited_submission_is_audited(self, db_url: str) -> None:
        """A flood is a security event, not merely a rejected request."""
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, rate_limit_user_per_minute=1))
        with TestClient(app) as client:
            login(client, app)
            submit(client, "https://example.com/a")
            submit(client, "https://example.com/b")

        entry = audit_events(app)[-1]
        assert entry.outcome.value == "failure"
        assert entry.target_type == "rate_limit"


class TestBackpressure:
    """SR-API-07: 429 with Retry-After, never an unbounded queue."""

    def test_a_full_queue_is_refused_with_retry_after(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, queue_max_depth=3))
        with TestClient(app) as client:
            login(client, app)
            for index in range(3):
                assert submit(client, f"https://example.com/{index}").status_code == 201

            response = submit(client, "https://example.com/over")
            assert response.status_code == 429
            assert int(response.headers["Retry-After"]) >= 1
            assert "queue" in response.json()["error"]["message"]

    def test_the_retry_delay_grows_with_the_overflow(self, db_url: str) -> None:
        """A fixed delay makes every rejected client return at the same moment,
        which is the thundering herd backpressure was avoiding."""
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, queue_max_depth=1))
        with TestClient(app) as client:
            login(client, app)
            submit(client, "https://example.com/0")
            first = submit(client, "https://example.com/1")
            # Deepen the backlog behind the cap, then ask again.
            app.state.queue.jobs.extend(app.state.queue.jobs * 6)
            second = submit(client, "https://example.com/2")

            assert int(second.headers["Retry-After"]) > int(first.headers["Retry-After"])

    def test_a_saturated_fleet_is_refused(self, db_url: str) -> None:
        """The concurrency cap. Derived from what the queue has leased, so there
        is no slot to leak and no release step to forget."""
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, detonation_concurrency_cap=2))
        with TestClient(app) as client:
            login(client, app)
            app.state.queue.leased = 2
            response = submit(client, "https://example.com/a")
            assert response.status_code == 429
            assert "saturated" in response.json()["error"]["message"]

    def test_backpressure_enqueues_nothing(self, db_url: str) -> None:
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url, queue_max_depth=2))
        with TestClient(app) as client:
            login(client, app)
            for index in range(5):
                submit(client, f"https://example.com/{index}")
            assert len(app.state.queue.jobs) == 2


class TestIdentityIsolationOnReads:
    """SR-API-03's identity half: the IDOR in SPEC.md §6.3."""

    def test_a_user_cannot_read_another_users_submission(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app, subject_id="alice")
        alice = submit(client, "https://example.com/alice").json()["submission_id"]

        login(client, api_app, subject_id="bob")
        assert client.get(f"/v1/submissions/{alice}").status_code == 404

    def test_the_refusal_is_404_not_403(self, client: TestClient, api_app: Any) -> None:
        """403 confirms the id exists, which is most of what an enumerator
        wanted."""
        login(client, api_app, subject_id="alice")
        alice = submit(client, "https://example.com/alice").json()["submission_id"]

        login(client, api_app, subject_id="bob")
        absent = client.get("/v1/submissions/sub_definitely_not_real")
        present = client.get(f"/v1/submissions/{alice}")
        assert absent.status_code == present.status_code == 404
        assert absent.json()["error"]["message"] == present.json()["error"]["message"]

    def test_a_user_can_read_their_own(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, subject_id="alice")
        alice = submit(client, "https://example.com/alice").json()["submission_id"]
        assert client.get(f"/v1/submissions/{alice}").status_code == 200

    def test_an_analyst_can_read_anyones(self, client: TestClient, api_app: Any) -> None:
        """Which is the entire point of the role."""
        login(client, api_app, subject_id="alice")
        alice = submit(client, "https://example.com/alice").json()["submission_id"]

        login(client, api_app, subject_id="mallory-the-analyst", role=Role.analyst)
        assert client.get(f"/v1/submissions/{alice}").status_code == 200


class TestIntakeFailsClosed:
    def test_no_database_means_503_not_an_accepted_submission(self) -> None:
        """The process still boots and serves /healthz — that is M1's standing
        requirement. What it must not do is accept work it cannot record."""
        from ilip.api.app import create_app

        app = create_app(make_settings())
        with TestClient(app) as client:
            assert client.get("/healthz").status_code == 200
            assert submit(client, "https://example.com/").status_code in (401, 503)

    def test_production_without_redis_refuses_to_limit_in_process(self) -> None:
        """An in-memory limiter is correct for one replica and silently wrong
        for two. Absent Redis, production disables intake rather than pretending
        to limit it."""
        from ilip.api.app import create_app

        app = create_app(
            make_settings(environment="production", log_format="json", debug=False)
        )
        assert app.state.queue is None
        assert app.state.rate_limiter is None

    def test_dev_is_allowed_the_single_process_backends(self, api_app: Any) -> None:
        assert api_app.state.queue is not None
        assert api_app.state.rate_limiter is not None


class TestTheAuditRecordOfASubmission:
    def test_a_submission_is_audited_with_its_url_hash_not_its_url(
        self, client: TestClient, api_app: Any
    ) -> None:
        """The hash correlates submissions of one URL without putting
        attacker-controlled text into the log."""
        login(client, api_app)
        body = submit(client, "https://example.com/phish?token=abc").json()

        entry = audit_events(api_app)[-1]
        assert entry.action.value == "submission.created"
        assert entry.target_id == body["submission_id"]
        assert entry.metadata["url_sha256"]
        assert "phish" not in str(entry.metadata)

    def test_a_deduplicated_submission_says_so(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app)
        submit(client, "https://example.com/a")
        submit(client, "https://example.com/a")
        assert audit_events(api_app)[-1].metadata["deduplicated"] == "true"

    def test_a_machine_token_is_recorded_as_a_machine(
        self, client: TestClient, api_app: Any
    ) -> None:
        token = seed_machine_token(api_app, scopes=frozenset({Permission.submission_create}))
        client.post(
            "/v1/submissions",
            json={"url": "https://example.com/a", "source": "api"},
            headers={"Authorization": f"Bearer {token}"},
        )
        entry = audit_events(api_app)[-1]
        assert entry.actor_type.value == "machine"
        assert entry.actor_id == "integration-1"


def _submission(app: Any, submission_id: str) -> Any:
    from tests.conftest import run_with_repositories

    return run_with_repositories(app, lambda r: r.get_submission(submission_id))
