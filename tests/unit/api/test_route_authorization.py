"""Per-endpoint, per-role authorisation over HTTP — SPEC.md §8.2, SR-ID-07, SR-API-01.

M2's done-when calls for *an authorisation test per endpoint per role, including
negative tests*, as a merge gate. This file is that gate at the HTTP layer: the
matrix suite proves the decision function is right, and this proves every route
actually asks it.

The sweep is exhaustive rather than sampled. For each protected endpoint, every
role is driven against it and the result is compared to the RBAC matrix — so a
route that forgets its dependency fails here even though the matrix is correct,
which is precisely the failure a matrix-only test cannot see.

M3 rewrote this against the database. The store the routes used is gone; what
they read and write now is :class:`ilip.db.repositories.Repositories`, and the
audit assertions below read the chain back out of the table rather than out of a
list — which is the difference between "the code appended to something" and "the
record survived the transaction".
"""

from __future__ import annotations

import dataclasses
import datetime as dt
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ilip.api.deps import SESSION_COOKIE
from ilip.audit.chain import verify_chain
from ilip.identity.rbac import Permission, Role, permissions_for_role
from tests.conftest import (
    audit_events,
    seed_device,
    seed_device_session,
    seed_enrollment_credential,
    seed_machine_token,
    seed_user_session,
)

pytestmark = pytest.mark.security

DEVICE_ID = "dev-fixed-1"
FINGERPRINT = "f" * 64
SUBMISSION_ID = "sub_absent"


@dataclass(frozen=True)
class Endpoint:
    """One protected route and the permission it must require."""

    method: str
    path: str
    permission: Permission
    body: dict[str, object] | None = None

    def call(self, client: TestClient, **kwargs: Any) -> Any:
        return client.request(self.method, self.path, json=self.body, **kwargs)


#: Every authenticated endpoint the API exposes. A route added without a line
#: here is caught by `test_every_protected_route_is_covered` below.
ENDPOINTS = [
    Endpoint("GET", "/session", Permission.session_read_self),
    Endpoint("POST", "/session/logout", Permission.session_logout),
    Endpoint(
        "POST",
        "/devices/enroll",
        Permission.device_enroll,
        {
            "credential_id": "cred-1",
            "secret": "wrong",  # pragma: allowlist secret - a deliberately wrong one
            "pubkey_fingerprint": "a" * 64,
            "machine_sid": "S-1",
        },
    ),
    Endpoint("GET", f"/devices/{DEVICE_ID}", Permission.device_read),
    Endpoint("GET", f"/devices/{DEVICE_ID}/timeline", Permission.device_timeline_read),
    Endpoint(
        "POST",
        f"/devices/{DEVICE_ID}/sessions",
        Permission.device_enroll,
        {"identity_id": "u", "logon_session_id": "l", "logon_type": "interactive"},
    ),
    Endpoint("GET", "/audit", Permission.audit_read),
    Endpoint("GET", "/audit/verify", Permission.audit_read),
    Endpoint(
        "POST",
        "/allowlist/proposals",
        Permission.allowlist_propose,
        {"value": "example.com", "reason": "vendor portal"},
    ),
    Endpoint(
        "POST",
        "/allowlist",
        Permission.allowlist_change,
        {"value": "example.com", "reason": "vendor portal"},
    ),
    Endpoint(
        "POST",
        "/v1/submissions",
        Permission.submission_create,
        {"url": "https://example.com/one"},
    ),
    Endpoint("GET", f"/v1/submissions/{SUBMISSION_ID}", Permission.verdict_read),
]

PUBLIC_PATHS = {
    "/healthz",
    "/readyz",
    "/version",
    "/openapi.json",
    "/docs",
    "/docs/oauth2-redirect",
}


@pytest.fixture
def app_client(api_app: Any) -> Iterator[tuple[TestClient, Any]]:
    seed_enrollment_credential(api_app, credential_id="cred-1")
    seed_device(api_app, device_id=DEVICE_ID, fingerprint=FINGERPRINT)
    seed_device_session(
        api_app, device_id=DEVICE_ID, identity_id="user-analyst", logon_session_id="logon-1"
    )
    with TestClient(api_app) as client:
        yield client, api_app


def login(client: TestClient, app: Any, role: Role) -> None:
    """Give the client a real session cookie for a role."""
    session_id = seed_user_session(
        app,
        role=role,
        subject_id=f"user-{role.value}",
        device_id=DEVICE_ID,
        logon_session_id="logon-1",
    )
    client.cookies.set(SESSION_COOKIE, session_id)


class TestUnauthenticatedAccess:
    """Nothing protected answers without a credential (SR-API-01)."""

    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_no_credential_is_401(
        self, app_client: tuple[TestClient, Any], endpoint: Endpoint
    ) -> None:
        client, _ = app_client
        response = endpoint.call(client)
        assert response.status_code == 401, (
            f"{endpoint.method} {endpoint.path} answered without authentication"
        )

    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_a_garbage_bearer_token_is_401(
        self, app_client: tuple[TestClient, Any], endpoint: Endpoint
    ) -> None:
        client, _ = app_client
        response = endpoint.call(
            client, headers={"Authorization": "Bearer ilip_dev_deadbeef_nope"}
        )
        assert response.status_code == 401

    def test_health_endpoints_stay_public(self, app_client: tuple[TestClient, Any]) -> None:
        """Probes run before authentication exists; breaking that turns a
        readiness check into an outage."""
        client, _ = app_client
        for path in ("/healthz", "/readyz", "/version"):
            assert client.get(path).status_code in (200, 503)

    def test_two_credentials_are_refused_rather_than_ranked(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        """A request carrying both a cookie and a bearer token is either a
        confused client or an attempt to authenticate with one and authorise
        with the other."""
        client, app = app_client
        login(client, app, Role.admin)
        response = client.get("/session", headers={"Authorization": "Bearer ilip_dev_a_b"})
        assert response.status_code == 400


class TestEveryEndpointAgainstEveryRole:
    """The exhaustive per-endpoint, per-role sweep, both directions."""

    @pytest.mark.parametrize("role", list(Role))
    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_matches_the_matrix(
        self, app_client: tuple[TestClient, Any], endpoint: Endpoint, role: Role
    ) -> None:
        if role is Role.integration:
            pytest.skip("machine identities do not hold sessions; covered separately")

        client, app = app_client
        login(client, app, role)
        response = endpoint.call(client)
        status = response.status_code

        should_hold = endpoint.permission in permissions_for_role(role)
        if should_hold:
            assert status != 403, (
                f"{role.value} holds {endpoint.permission.value} but "
                f"{endpoint.method} {endpoint.path} returned 403"
            )
        else:
            assert status == 403, (
                f"{role.value} does NOT hold {endpoint.permission.value} but "
                f"{endpoint.method} {endpoint.path} returned {status}"
            )

    def test_a_user_cannot_read_the_audit_log(self, app_client: tuple[TestClient, Any]) -> None:
        client, app = app_client
        login(client, app, Role.user)
        assert client.get("/audit").status_code == 403

    def test_an_analyst_cannot_read_the_audit_log(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        """Audit read is admin-only: an analyst who can read the audit trail can
        see exactly what their own actions have been attributed to."""
        client, app = app_client
        login(client, app, Role.analyst)
        assert client.get("/audit").status_code == 403

    def test_an_analyst_may_propose_but_not_change_the_allowlist(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        """§8.2 over HTTP, end to end."""
        client, app = app_client
        login(client, app, Role.analyst)
        body = {"value": "a.example", "reason": "vendor portal"}
        assert client.post("/allowlist/proposals", json=body).status_code == 201
        assert client.post("/allowlist", json=body).status_code == 403

    def test_an_admin_may_change_the_allowlist(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        client, app = app_client
        login(client, app, Role.admin)
        body = {"value": "a.example", "reason": "vendor portal"}
        assert client.post("/allowlist", json=body).status_code == 201

    def test_a_user_cannot_enrol_a_device(self, app_client: tuple[TestClient, Any]) -> None:
        client, app = app_client
        login(client, app, Role.user)
        response = client.post(
            "/devices/enroll",
            json={"credential_id": "cred-1", "secret": "x", "pubkey_fingerprint": "b" * 64},
        )
        assert response.status_code == 403


class TestMachineTokensOverHttp:
    """SR-ID-04/08 at the wire, not only at issuance."""

    def test_a_valid_token_authenticates(self, app_client: tuple[TestClient, Any]) -> None:
        client, app = app_client
        token = seed_machine_token(app, scopes=frozenset({Permission.session_read_self}))
        response = client.get("/session", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert response.json()["kind"] == "machine_token"

    def test_a_token_cannot_reach_an_admin_endpoint(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        client, app = app_client
        token = seed_machine_token(app, scopes=frozenset({Permission.session_read_self}))
        response = client.get("/audit", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 403

    def test_a_revoked_token_is_401(self, app_client: tuple[TestClient, Any]) -> None:
        """Revocation takes effect on the next request, not on the next cache
        expiry (SR-ID-03)."""
        client, app = app_client
        token = seed_machine_token(
            app, scopes=frozenset({Permission.session_read_self}), revoked=True
        )
        response = client.get("/session", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401

    def test_an_expired_token_is_401(self, app_client: tuple[TestClient, Any]) -> None:
        client, app = app_client
        issued = dt.datetime.now(dt.UTC) - dt.timedelta(days=2)
        token = seed_machine_token(
            app,
            scopes=frozenset({Permission.session_read_self}),
            issued_at=issued,
            expires_at=issued + dt.timedelta(hours=1),
        )
        response = client.get("/session", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401

    def test_a_token_may_submit(self, app_client: tuple[TestClient, Any]) -> None:
        """The integration role exists to do exactly this: submit work, read the
        answer, and nothing else."""
        client, app = app_client
        token = seed_machine_token(app, scopes=frozenset({Permission.submission_create}))
        response = client.post(
            "/v1/submissions",
            json={"url": "https://example.com/a", "source": "api"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 201


class TestEveryStateChangeIsAudited:
    """SR-AUD-01 through the routes, and SR-AUD-02 over what they wrote."""

    def test_a_successful_change_is_audited(self, app_client: tuple[TestClient, Any]) -> None:
        client, app = app_client
        login(client, app, Role.admin)
        before = len(audit_events(app))
        client.post("/allowlist", json={"value": "a.example", "reason": "r"})
        after = audit_events(app)
        assert len(after) == before + 1
        assert after[-1].action.value == "allowlist.changed"

    def test_a_denied_request_is_also_audited(self, app_client: tuple[TestClient, Any]) -> None:
        """Auditing only successes leaves a probing insider invisible.

        This is also the test that a refusal's audit entry *survives*: the
        request that produced it ended in a rollback, and reading the row back
        from the table is what distinguishes a committed record from an appended
        one.
        """
        client, app = app_client
        login(client, app, Role.user)
        before = len(audit_events(app))
        client.get("/audit")
        after = audit_events(app)
        assert len(after) == before + 1
        assert after[-1].outcome.value == "failure"

    def test_a_rejected_url_is_audited_without_quoting_it(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        """The reason, never the input. An audit log that echoes attacker text
        becomes a delivery mechanism for it."""
        client, app = app_client
        login(client, app, Role.user)
        client.post("/v1/submissions", json={"url": "javascript:alert(document.cookie)"})
        entry = audit_events(app)[-1]
        assert entry.outcome.value == "failure"
        assert entry.target_id == "scheme_not_allowed"
        assert "javascript" not in entry.target_id

    def test_the_audit_written_by_the_routes_verifies(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        client, app = app_client
        login(client, app, Role.admin)
        for value in ("a.example", "b.example", "c.example"):
            client.post("/allowlist", json={"value": value, "reason": "r"})
        client.post("/session/logout")
        verify_chain(audit_events(app))

    def test_the_chain_survives_interleaved_success_and_refusal(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        """The refusal path commits mid-request. If that left the chain forked —
        two entries claiming the same sequence, or a prev_hash pointing at an
        entry that rolled back — verification is where it shows.
        """
        client, app = app_client
        login(client, app, Role.admin)
        client.post("/allowlist", json={"value": "a.example", "reason": "r"})
        client.post("/v1/submissions", json={"url": "file:///etc/passwd"})
        client.post("/allowlist", json={"value": "b.example", "reason": "r"})
        client.post("/v1/submissions", json={"url": "https://example.com/ok"})
        verify_chain(audit_events(app))

    def test_the_verify_endpoint_reports_a_break(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        client, app = app_client
        login(client, app, Role.admin)
        client.post("/allowlist", json={"value": "a.example", "reason": "r"})
        client.post("/allowlist", json={"value": "b.example", "reason": "r"})

        stored = audit_events(app)
        _rewrite_audit_row(app, dataclasses.replace(stored[0], actor_id="someone-else"))

        body = client.get("/audit/verify").json()
        assert body["intact"] is False
        assert body["broken_at"] == 0

    def test_the_verify_endpoint_reports_an_intact_chain(
        self, app_client: tuple[TestClient, Any]
    ) -> None:
        client, app = app_client
        login(client, app, Role.admin)
        client.post("/allowlist", json={"value": "a.example", "reason": "r"})
        assert client.get("/audit/verify").json()["intact"] is True


def _rewrite_audit_row(app: Any, event: Any) -> None:
    """Tamper with a stored audit row.

    Done with a direct UPDATE because there is deliberately no application code
    that can do this — that is SR-AUD-03. On Postgres this statement is refused
    by both the grant and the trigger, which the integration suite asserts;
    SQLite has neither, which is exactly why it can play the attacker here.
    """
    import asyncio

    from sqlalchemy import update

    from ilip.db.tables import audit_event

    async def _run() -> None:
        async with app.state.engine.begin() as conn:
            await conn.execute(
                update(audit_event)
                .where(audit_event.c.seq == event.seq)
                .values(actor_id=event.actor_id)
            )

    asyncio.run(_run())


class TestRouteCoverage:
    def test_every_protected_route_is_covered(self, api_app: Any) -> None:
        """A new authenticated route must arrive with a line in ENDPOINTS.

        Without this, adding a route and forgetting its authorisation dependency
        would be invisible: the sweep above only checks the routes it is told
        about.

        The enumeration walks into included routers. It did not, until M3 —
        this FastAPI version wraps `include_router` in an `_IncludedRouter` that
        has no `path`, so the loop saw three opaque objects, collected nothing,
        and passed. A coverage gate that enumerates an empty set passes forever.
        """
        declared = {(e.method, e.path) for e in ENDPOINTS}

        actual: set[tuple[str, str]] = set()
        for route in _iter_routes(api_app.router):
            path = getattr(route, "path", None)
            methods = getattr(route, "methods", None) or set()
            if path is None or path in PUBLIC_PATHS:
                continue
            for method in methods - {"HEAD", "OPTIONS"}:
                actual.add((method, path))

        assert actual, "no routes were enumerated — the walk is not finding them"

        # Paths are declared with concrete ids in ENDPOINTS and templates in the
        # app; compare on the template form.
        normalised = {
            (m, p.replace(DEVICE_ID, "{device_id}").replace(SUBMISSION_ID, "{submission_id}"))
            for m, p in declared
        }
        missing = actual - normalised
        assert not missing, f"routes with no authorisation test: {sorted(missing)}"


def _iter_routes(router: Any) -> Iterator[Any]:
    """Every concrete route, descending through included routers."""
    for route in router.routes:
        original = getattr(route, "original_router", None)
        if original is not None:
            yield from _iter_routes(original)
        else:
            yield route
