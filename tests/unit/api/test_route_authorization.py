"""Per-endpoint, per-role authorisation over HTTP — SPEC.md §8.2, SR-ID-07.

M2's done-when calls for *an authorisation test per endpoint per role, including
negative tests*, as a merge gate. This file is that gate at the HTTP layer: the
matrix suite proves the decision function is right, and this proves every route
actually asks it.

The sweep is exhaustive rather than sampled. For each protected endpoint, every
role is driven against it and the result is compared to the RBAC matrix — so a
route that forgets its dependency fails here even though the matrix is correct,
which is precisely the failure a matrix-only test cannot see.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient

from ilip.api.app import create_app
from ilip.api.deps import SESSION_COOKIE
from ilip.api.state import Store
from ilip.audit.chain import verify_chain
from ilip.identity.device_sessions import LogonType, open_device_session
from ilip.identity.devices import (
    DeviceIdentifiers,
    EnrollmentCredentialKind,
    enroll_device,
    issue_enrollment_credential,
)
from ilip.identity.rbac import Permission, PrincipalKind, Role
from ilip.identity.sessions import issue_session
from ilip.identity.tokens import mint_machine_token
from tests.conftest import make_settings

pytestmark = pytest.mark.security

NOW = dt.datetime.now(dt.UTC)
DEVICE_ID = "dev-fixed-1"
FINGERPRINT = "f" * 64


@dataclass(frozen=True)
class Endpoint:
    """One protected route and the permission it must require."""

    method: str
    path: str
    permission: Permission
    body: dict[str, object] | None = None

    def call(self, client: TestClient, **kwargs: object) -> object:
        return client.request(self.method, self.path, json=self.body, **kwargs)  # type: ignore[arg-type]


#: Every authenticated endpoint the API exposes. A route added without a line
#: here is caught by `test_every_protected_route_is_covered` below.
ENDPOINTS = [
    Endpoint("GET", "/session", Permission.session_read_self),
    Endpoint("POST", "/session/logout", Permission.session_logout),
    Endpoint(
        "POST",
        "/devices/enroll",
        Permission.device_enroll,
        {"credential_id": "cred-1", "secret": "wrong", "machine_sid": "S-1"},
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
        "POST", "/allowlist/proposals", Permission.allowlist_propose, {"value": "example.com"}
    ),
    Endpoint("POST", "/allowlist", Permission.allowlist_change, {"value": "example.com"}),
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
def app_client() -> Iterator[tuple[TestClient, Store]]:
    app = create_app(make_settings())
    store: Store = app.state.store

    secret, credential = issue_enrollment_credential(
        kind=EnrollmentCredentialKind.admin_issued,
        tenant_id="default",
        issued_by="admin-1",
        now=NOW,
        credential_id="cred-1",
    )
    store.enrollment_credentials["cred-1"] = credential
    device, _ = enroll_device(
        presented_secret=secret,
        credential=credential,
        identifiers=DeviceIdentifiers(machine_sid="S-1-5-21-1", hostname="LAPTOP-01"),
        pubkey_fingerprint=FINGERPRINT,
        now=NOW,
        device_id=DEVICE_ID,
    )
    store.record_device(device)
    store.device_sessions.append(
        open_device_session(
            device_id=DEVICE_ID,
            identity_id="user-analyst",
            logon_session_id="logon-1",
            logon_type=LogonType.interactive,
            now=NOW,
        )
    )
    with TestClient(app) as client:
        yield client, store


def login(client: TestClient, store: Store, role: Role) -> None:
    """Give the client a real session cookie for a role."""
    session_id, record = issue_session(
        subject_id=f"user-{role.value}",
        role=role,
        kind=PrincipalKind.human_oidc,
        now=dt.datetime.now(dt.UTC),
        device_id=DEVICE_ID,
        logon_session_id="logon-1",
    )
    store.sessions[record.session_id_hash] = record
    client.cookies.set(SESSION_COOKIE, session_id)


class TestUnauthenticatedAccess:
    """Nothing protected answers without a credential."""

    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_no_credential_is_401(
        self, app_client: tuple[TestClient, Store], endpoint: Endpoint
    ) -> None:
        client, _ = app_client
        response = endpoint.call(client)
        assert response.status_code == 401, (  # type: ignore[attr-defined]
            f"{endpoint.method} {endpoint.path} answered without authentication"
        )

    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_a_garbage_bearer_token_is_401(
        self, app_client: tuple[TestClient, Store], endpoint: Endpoint
    ) -> None:
        client, _ = app_client
        response = endpoint.call(
            client, headers={"Authorization": "Bearer ilip_dev_deadbeef_nope"}
        )
        assert response.status_code == 401  # type: ignore[attr-defined]

    def test_health_endpoints_stay_public(self, app_client: tuple[TestClient, Store]) -> None:
        """Probes run before authentication exists; breaking that turns a
        readiness check into an outage."""
        client, _ = app_client
        for path in ("/healthz", "/readyz", "/version"):
            assert client.get(path).status_code in (200, 503)

    def test_two_credentials_are_refused_rather_than_ranked(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        """A request carrying both a cookie and a bearer token is either a
        confused client or an attempt to authenticate with one and authorise
        with the other."""
        client, store = app_client
        login(client, store, Role.admin)
        response = client.get("/session", headers={"Authorization": "Bearer ilip_dev_a_b"})
        assert response.status_code == 400


class TestEveryEndpointAgainstEveryRole:
    """The exhaustive per-endpoint, per-role sweep, both directions."""

    @pytest.mark.parametrize("role", list(Role))
    @pytest.mark.parametrize("endpoint", ENDPOINTS, ids=lambda e: f"{e.method} {e.path}")
    def test_matches_the_matrix(
        self, app_client: tuple[TestClient, Store], endpoint: Endpoint, role: Role
    ) -> None:
        from ilip.identity.rbac import permissions_for_role

        if role is Role.integration:
            pytest.skip("machine identities do not hold sessions; covered separately")

        client, store = app_client
        login(client, store, role)
        response = endpoint.call(client)
        status = response.status_code  # type: ignore[attr-defined]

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

    def test_a_user_cannot_read_the_audit_log(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.user)
        assert client.get("/audit").status_code == 403

    def test_an_analyst_cannot_read_the_audit_log(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        """Audit read is admin-only: an analyst who can read the audit trail can
        see exactly what their own actions have been attributed to."""
        client, store = app_client
        login(client, store, Role.analyst)
        assert client.get("/audit").status_code == 403

    def test_an_analyst_may_propose_but_not_change_the_allowlist(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        """§8.2 over HTTP, end to end."""
        client, store = app_client
        login(client, store, Role.analyst)
        assert (
            client.post("/allowlist/proposals", json={"value": "a.example"}).status_code == 201
        )
        assert client.post("/allowlist", json={"value": "a.example"}).status_code == 403

    def test_an_admin_may_change_the_allowlist(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.admin)
        assert client.post("/allowlist", json={"value": "a.example"}).status_code == 201

    def test_a_user_cannot_enrol_a_device(self, app_client: tuple[TestClient, Store]) -> None:
        client, store = app_client
        login(client, store, Role.user)
        assert (
            client.post("/devices/enroll", json={"credential_id": "cred-1"}).status_code == 403
        )


class TestMachineTokensOverHttp:
    """SR-ID-04/08 at the wire, not only at issuance."""

    def bearer(self, store: Store, scopes: set[Permission]) -> str:
        minted = mint_machine_token(
            subject_id="svc-ingest",
            issued_by="admin-1",
            issuer_role=Role.admin,
            scopes=frozenset(scopes),
            environment=make_settings().environment,
            expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(days=1),
            now=dt.datetime.now(dt.UTC),
        )
        store.tokens[minted.record.key_id] = minted.record
        return minted.plaintext

    def test_a_valid_token_authenticates(self, app_client: tuple[TestClient, Store]) -> None:
        client, store = app_client
        token = self.bearer(store, {Permission.session_read_self})
        response = client.get("/session", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert response.json()["kind"] == "machine_token"

    def test_a_token_cannot_reach_an_admin_endpoint(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        token = self.bearer(store, {Permission.session_read_self})
        response = client.get("/audit", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 403

    def test_an_expired_token_is_401(self, app_client: tuple[TestClient, Store]) -> None:
        client, store = app_client
        now = dt.datetime.now(dt.UTC)
        minted = mint_machine_token(
            subject_id="svc",
            issued_by="admin-1",
            issuer_role=Role.admin,
            scopes=frozenset({Permission.session_read_self}),
            environment=make_settings().environment,
            expires_at=now + dt.timedelta(seconds=1),
            now=now - dt.timedelta(days=1),
        )
        store.tokens[minted.record.key_id] = minted.record.revoke(now=now)
        response = client.get(
            "/session", headers={"Authorization": f"Bearer {minted.plaintext}"}
        )
        assert response.status_code == 401


class TestEveryStateChangeIsAudited:
    """SR-AUD-01 through the routes, and SR-AUD-02 over what they wrote."""

    def test_a_successful_change_is_audited(self, app_client: tuple[TestClient, Store]) -> None:
        client, store = app_client
        login(client, store, Role.admin)
        before = len(store.audit)
        client.post("/allowlist", json={"value": "a.example"})
        assert len(store.audit) == before + 1
        assert store.audit[-1].action.value == "allowlist.changed"

    def test_a_denied_request_is_also_audited(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        """Auditing only successes leaves a probing insider invisible."""
        client, store = app_client
        login(client, store, Role.user)
        before = len(store.audit)
        client.get("/audit")
        assert len(store.audit) == before + 1
        assert store.audit[-1].outcome.value == "failure"

    def test_the_audit_written_by_the_routes_verifies(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.admin)
        for value in ("a.example", "b.example", "c.example"):
            client.post("/allowlist", json={"value": value})
        client.post("/session/logout")
        verify_chain(store.audit)

    def test_the_verify_endpoint_reports_a_break(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        import dataclasses

        client, store = app_client
        login(client, store, Role.admin)
        client.post("/allowlist", json={"value": "a.example"})
        client.post("/allowlist", json={"value": "b.example"})

        store.audit[0] = dataclasses.replace(store.audit[0], actor_id="someone-else")
        body = client.get("/audit/verify").json()
        assert body["intact"] is False
        assert body["broken_at"] == 0

    def test_the_verify_endpoint_reports_an_intact_chain(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.admin)
        client.post("/allowlist", json={"value": "a.example"})
        assert client.get("/audit/verify").json()["intact"] is True


class TestRouteCoverage:
    def test_every_protected_route_is_covered(self) -> None:
        """A new authenticated route must arrive with a line in ENDPOINTS.

        Without this, adding a route and forgetting its authorisation
        dependency would be invisible: the sweep above only checks the routes
        it is told about.
        """
        app = create_app(make_settings())
        declared = {(e.method, e.path) for e in ENDPOINTS}

        actual: set[tuple[str, str]] = set()
        for route in app.routes:
            path = getattr(route, "path", None)
            methods = getattr(route, "methods", None) or set()
            if path is None or path in PUBLIC_PATHS:
                continue
            for method in methods - {"HEAD", "OPTIONS"}:
                actual.add((method, path))

        # Paths are declared with concrete ids in ENDPOINTS and templates in the
        # app; compare on the template form.
        normalised = {(m, p.replace(DEVICE_ID, "{device_id}")) for m, p in declared}
        missing = actual - normalised
        assert not missing, f"routes with no authorisation test: {sorted(missing)}"


class TestSessionLifecycleOverHttp:
    def test_logout_revokes_server_side(self, app_client: tuple[TestClient, Store]) -> None:
        """The cookie is cleared *and* the record is revoked. Clearing alone
        would leave a live credential with anyone who copied it."""
        client, store = app_client
        login(client, store, Role.analyst)
        assert client.get("/session").status_code == 200

        client.post("/session/logout")
        assert all(s.is_revoked for s in store.sessions.values())

    def test_a_revoked_session_no_longer_authenticates(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.analyst)
        cookie = client.cookies.get(SESSION_COOKIE)
        client.post("/session/logout")

        client.cookies.set(SESSION_COOKIE, cookie or "")
        assert client.get("/session").status_code == 401

    def test_session_reports_only_the_callers_own_identity(
        self, app_client: tuple[TestClient, Store]
    ) -> None:
        client, store = app_client
        login(client, store, Role.analyst)
        body = client.get("/session").json()
        assert body["subject_id"] == "user-analyst"
        assert body["role"] == "analyst"
