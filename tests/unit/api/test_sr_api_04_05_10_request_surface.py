"""The request surface: explicit models, uniform errors, security headers.

Three requirements that share a subject — what the API accepts and what it says
back — and one property each:

* **SR-API-04**: every request body is a declared model with unknown fields
  rejected, and none of them lets a client set a field the server owns.
* **SR-API-05**: no error response carries a stack trace, a SQL fragment, an
  internal hostname, or the submitted value echoed back.
* **SR-API-10**: the security headers are on *every* response, including the
  ones produced before a route is reached.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ilip.api.deps import SESSION_COOKIE
from ilip.api.schemas import (
    DECLARED_EXEMPTIONS,
    SERVER_OWNED_FIELDS,
    StrictModel,
    request_models,
)
from ilip.identity.rbac import Role
from tests.conftest import make_settings, seed_user_session

pytestmark = pytest.mark.security


@pytest.fixture
def client(api_app: Any) -> Iterator[TestClient]:
    with TestClient(api_app) as test_client:
        yield test_client


def login(client: TestClient, app: Any, role: Role = Role.admin) -> None:
    client.cookies.set(
        SESSION_COOKIE, seed_user_session(app, role=role, subject_id=f"user-{role.value}")
    )


# ---------------------------------------------------------------------------
# SR-API-04 — explicit request models
# ---------------------------------------------------------------------------


class TestEveryRequestModelIsStrict:
    def test_the_suite_found_some_models(self) -> None:
        """A structural test that enumerates nothing passes forever."""
        assert len(request_models()) >= 5

    @pytest.mark.parametrize("model", request_models(), ids=lambda m: m.__name__)
    def test_unknown_fields_are_rejected(self, model: type[StrictModel]) -> None:
        assert model.model_config.get("extra") == "forbid"

    @pytest.mark.parametrize("model", request_models(), ids=lambda m: m.__name__)
    def test_no_model_declares_a_server_owned_field(self, model: type[StrictModel]) -> None:
        """Mass assignment, closed structurally.

        A model that accepted `tenant_id` or `role` would let a submitter set
        their own authorisation scope or attribution — and the handler that
        forwards it is the one written next year, not the one under review now.
        """
        exempt = DECLARED_EXEMPTIONS.get(model.__name__, frozenset())
        overlap = (set(model.model_fields) & SERVER_OWNED_FIELDS) - exempt
        assert not overlap, f"{model.__name__} lets a client set {sorted(overlap)}"

    def test_every_exemption_is_still_needed(self) -> None:
        """An exemption for a field a model no longer declares is a hole left
        open for the next model that happens to share the name."""
        by_name = {model.__name__: model for model in request_models()}
        for name, fields in DECLARED_EXEMPTIONS.items():
            assert name in by_name, f"{name} is exempted but no longer exists"
            assert fields <= set(by_name[name].model_fields)

    @pytest.mark.parametrize("model", request_models(), ids=lambda m: m.__name__)
    def test_every_string_field_is_bounded(self, model: type[StrictModel]) -> None:
        """An unbounded string in a request model is an unbounded row in the
        database and an unbounded line in the log."""
        for name, field in model.model_fields.items():
            annotation = str(field.annotation)
            if "str" not in annotation:
                continue
            bounded = any(
                getattr(item, "max_length", None) is not None for item in field.metadata
            )
            assert bounded, f"{model.__name__}.{name} has no maximum length"


class TestMassAssignmentOverHttp:
    def test_a_client_cannot_set_its_own_tenant(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        response = client.post(
            "/v1/submissions",
            json={"url": "https://example.com/a", "tenant_id": "someone-else"},
        )
        assert response.status_code == 422

    def test_a_client_cannot_set_its_own_submission_id(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app, Role.user)
        response = client.post(
            "/v1/submissions",
            json={"url": "https://example.com/a", "submission_id": "sub_chosen"},
        )
        assert response.status_code == 422

    def test_a_misspelled_field_is_reported_rather_than_ignored(
        self, client: TestClient, api_app: Any
    ) -> None:
        """A permissive parser turns a client bug — `idempotency_key` in the
        body instead of the header — into a silent loss of retry protection."""
        login(client, api_app, Role.user)
        response = client.post(
            "/v1/submissions",
            json={"url": "https://example.com/a", "idempotencykey": "abc12345"},
        )
        assert response.status_code == 422
        assert "idempotencykey" in str(response.json()["error"]["fields"])


# ---------------------------------------------------------------------------
# SR-API-05 — error responses
# ---------------------------------------------------------------------------


class TestErrorsAreUniformAndSayNothingExtra:
    def test_every_error_has_the_same_shape(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        responses = [
            client.get("/session", headers={"Authorization": "Bearer x"}),
            client.get("/audit"),
            client.get("/devices/nope"),
            client.post("/v1/submissions", json={}),
            client.post("/v1/submissions", json={"url": "file:///etc/passwd"}),
            client.get("/v1/submissions/sub_nope"),
        ]
        for response in responses:
            assert response.status_code >= 400
            body = response.json()
            assert set(body) == {"error"}
            assert {"code", "message", "trace_id"} <= set(body["error"])

    def test_the_trace_id_is_returned_and_matches_the_header(
        self, client: TestClient, api_app: Any
    ) -> None:
        """The one piece of internal state that is safe to hand out, and the
        only one that makes a support conversation possible."""
        response = client.get("/audit")
        assert response.json()["error"]["trace_id"] == response.headers["x-trace-id"]

    def test_a_validation_error_does_not_echo_the_submitted_value(
        self, client: TestClient, api_app: Any
    ) -> None:
        """Pydantic's default body includes `input`, which turns a 422 into a
        reflection of attacker-controlled content."""
        login(client, api_app, Role.user)
        payload = "<script>alert(document.domain)</script>"
        response = client.post("/v1/submissions", json={"url": "", "note": payload})
        assert response.status_code == 422
        assert payload not in response.text
        assert "pydantic" not in response.text.lower()

    def test_a_rejected_url_is_not_echoed_back(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        response = client.post(
            "/v1/submissions", json={"url": "javascript:alert(document.cookie)"}
        )
        assert response.status_code == 400
        assert "document.cookie" not in response.text

    def test_no_error_body_leaks_infrastructure(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        forbidden = ("sqlite", "postgres", "Traceback", "sqlalchemy", "/home/", "SELECT ")
        for response in (
            client.get("/audit"),
            client.get("/v1/submissions/'; DROP TABLE submission; --"),
            client.post("/v1/submissions", json={"url": "https://example.com/'--"}),
        ):
            for marker in forbidden:
                assert marker not in response.text

    def test_an_unhandled_exception_returns_a_fixed_sentence(self, db_url: str) -> None:
        """The 500 handler never sees a message it did not write."""
        from ilip.api.app import create_app

        app = create_app(make_settings(postgres_dsn=db_url))

        @app.get("/boom")
        async def boom() -> None:
            raise RuntimeError("connection to postgres-primary.internal:5432 refused")

        with TestClient(app, raise_server_exceptions=False) as test_client:
            response = test_client.get("/boom")

        assert response.status_code == 500
        assert response.json()["error"]["message"] == "the request could not be completed"
        assert "postgres-primary.internal" not in response.text
        assert "RuntimeError" not in response.text


# ---------------------------------------------------------------------------
# SR-API-08 — request caps at the ASGI layer
# ---------------------------------------------------------------------------


class TestRequestCaps:
    def test_an_oversized_declared_body_is_refused_with_413(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app, Role.user)
        response = client.post("/v1/submissions", content=b"x" * 200_000)
        assert response.status_code == 413
        assert response.json()["error"]["code"] == "payload_too_large"

    def test_an_oversized_chunked_body_is_refused(
        self, client: TestClient, api_app: Any
    ) -> None:
        """A chunked request declares no length, so a Content-Length check alone
        is a control an attacker skips by omitting a header."""
        login(client, api_app, Role.user)

        def chunks() -> Iterator[bytes]:
            for _ in range(40):
                yield b"x" * 8192

        response = client.post("/v1/submissions", content=chunks())
        assert response.status_code == 413

    def test_a_body_inside_the_cap_still_works(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        response = client.post("/v1/submissions", json={"url": "https://example.com/ok"})
        assert response.status_code == 201

    def test_an_over_long_request_target_is_refused_with_414(
        self, client: TestClient, api_app: Any
    ) -> None:
        login(client, api_app, Role.user)
        response = client.get("/v1/submissions/" + "a" * 8000)
        assert response.status_code == 414

    def test_the_asgi_refusal_uses_the_same_error_shape(
        self, client: TestClient, api_app: Any
    ) -> None:
        """These refusals happen before the application is entered, where no
        exception handler exists — so the shape is built twice and has to
        agree."""
        login(client, api_app, Role.user)
        early = client.post("/v1/submissions", content=b"x" * 200_000).json()
        late = client.get("/audit").json()
        assert set(early["error"]) >= {"code", "message", "trace_id"}
        assert set(early["error"]) - {"fields"} == set(late["error"]) - {"fields"}


# ---------------------------------------------------------------------------
# SR-API-10 — security headers
# ---------------------------------------------------------------------------


REQUIRED_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
}


class TestSecurityHeadersOnEveryResponse:
    def test_they_are_present_on_a_success(self, client: TestClient, api_app: Any) -> None:
        login(client, api_app, Role.user)
        response = client.post("/v1/submissions", json={"url": "https://example.com/a"})
        for header, value in REQUIRED_HEADERS.items():
            assert response.headers[header] == value

    @pytest.mark.parametrize(
        "make_request",
        [
            lambda c: c.get("/healthz"),
            lambda c: c.get("/audit"),
            lambda c: c.get("/nope"),
            lambda c: c.post("/v1/submissions", json={}),
            lambda c: c.post("/v1/submissions", content=b"x" * 200_000),
        ],
        ids=["200", "401", "404", "422", "413"],
    )
    def test_they_are_present_on_every_error_path(
        self, client: TestClient, make_request: Any
    ) -> None:
        """Including the 413, which is emitted from the ASGI layer before the
        application is entered — the response most likely to miss them."""
        response = make_request(client)
        for header, value in REQUIRED_HEADERS.items():
            assert response.headers[header] == value, f"missing on {response.status_code}"

    def test_the_csp_denies_everything(self, client: TestClient) -> None:
        """This API returns JSON and needs no source of anything. The response
        an attacker wants rendered is the one served with the wrong content
        type and opened directly in a browser."""
        policy = client.get("/healthz").headers["content-security-policy"]
        assert "default-src 'none'" in policy
        assert "frame-ancestors 'none'" in policy
        assert "base-uri 'none'" in policy

    def test_hsts_is_absent_in_dev_and_present_otherwise(self, db_url: str) -> None:
        """Asserting HSTS on a plaintext dev listener would be theatre; omitting
        it in production would be a downgrade waiting to happen."""
        from ilip.api.app import create_app

        with TestClient(create_app(make_settings(postgres_dsn=db_url))) as dev:
            assert "strict-transport-security" not in dev.get("/healthz").headers

        # No DSN: a SQLite URL is refused outside dev/test, and these two
        # assertions are about headers rather than about storage.
        staging = create_app(make_settings(environment="staging", log_format="json"))
        with TestClient(staging) as client:
            header = client.get("/healthz").headers["strict-transport-security"]
            assert "max-age=31536000" in header
            assert "includeSubDomains" in header

    def test_the_interactive_docs_are_absent_outside_dev(self) -> None:
        """The docs render a schema derived from user-supplied models, and a
        schema is a map of the attack surface."""
        from ilip.api.app import create_app

        staging = create_app(make_settings(environment="staging", log_format="json"))
        with TestClient(staging) as client:
            assert client.get("/docs").status_code == 404
            assert client.get("/openapi.json").status_code == 404
