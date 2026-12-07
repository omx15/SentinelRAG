import base64
import hashlib
import hmac
import json
import logging
import io
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.api.health import health_check
from app.core.config import Settings
from app.core.errors import internal_server_error, logger as error_logger
from app.core.logging import RequestIdLogFilter
from app.main import app, root
from app.security import auth

_TEST_SECRET = "synthetic-test-key-with-32-bytes-minimum"


def _segment(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _token(**overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": "sentinelrag",
        "aud": "sentinelrag-api",
        "iat": now - 1,
        "exp": now + 300,
        "sub": "user-123",
        "tenant_id": "tenant-456",
        "roles": ["analyst"],
    }
    claims.update(overrides)
    header = _segment({"alg": "HS256", "typ": "JWT"})
    payload = _segment(claims)
    signature = hmac.new(
        _TEST_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256
    ).digest()
    return f"{header}.{payload}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


class SettingsTests(unittest.TestCase):
    def test_prefix_is_normalized(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_API_PREFIX": "api/v2/"}):
            self.assertEqual(Settings.from_env().api_prefix, "/api/v2")

    def test_invalid_log_level_is_rejected(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_LOG_LEVEL": "TRACE"}):
            with self.assertRaises(ValueError):
                Settings.from_env()

    def test_short_jwt_secret_is_rejected(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_JWT_SECRET": "short"}):
            with self.assertRaises(ValueError):
                Settings.from_env()

    def test_log_filter_adds_request_id_for_service_logs(self) -> None:
        record = logging.LogRecord("test", logging.INFO, "test.py", 1, "message", (), None)
        RequestIdLogFilter().filter(record)
        self.assertEqual(record.request_id, "-")


class ApplicationTests(unittest.TestCase):
    def test_root_metadata(self) -> None:
        self.assertEqual(
            root(),
            {"name": "SentinelRAG", "status": "operational", "version": "0.1.0"},
        )

    def test_health_payload(self) -> None:
        self.assertEqual(
            health_check(),
            {"status": "healthy", "service": "SentinelRAG API"},
        )

    def test_openapi_documents_health_and_authenticated_identity(self) -> None:
        schema = app.openapi()
        self.assertIn("/api/v1/health", schema["paths"])
        self.assertIn("/api/v1/auth/whoami", schema["paths"])
        self.assertIn("/api/v1/documents", schema["paths"])
        self.assertIn("JWT Bearer", schema["components"]["securitySchemes"])

    def test_server_error_does_not_expose_or_log_exception_message(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        error_logger.addHandler(handler)
        try:
            request = SimpleNamespace(state=SimpleNamespace(request_id="request-123"))
            response = internal_server_error(request, ValueError("synthetic-secret-value"))
        finally:
            error_logger.removeHandler(handler)
            handler.close()
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(b"synthetic-secret-value", response.body)
        self.assertNotIn("synthetic-secret-value", stream.getvalue())


class AuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = SimpleNamespace(
            jwt_secret=_TEST_SECRET,
            jwt_issuer="sentinelrag",
            jwt_audience="sentinelrag-api",
        )
        self.settings_patch = patch("app.security.auth.settings", self.settings)
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)

    def _authenticate(self, token: str):
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
        return auth.get_current_principal(credentials)

    def test_valid_token_returns_tenant_and_roles(self) -> None:
        principal = self._authenticate(_token())
        self.assertEqual(principal.subject, "user-123")
        self.assertEqual(principal.tenant_id, "tenant-456")
        self.assertEqual(principal.roles, frozenset({"analyst"}))

    def test_bad_signature_is_rejected(self) -> None:
        token = _token()[:-1] + ("A" if _token()[-1] != "A" else "B")
        with self.assertRaises(HTTPException) as error:
            self._authenticate(token)
        self.assertEqual(error.exception.status_code, 401)

    def test_expired_token_is_rejected(self) -> None:
        token = _token(exp=int(time.time()) - 5)
        with self.assertRaises(HTTPException) as error:
            self._authenticate(token)
        self.assertEqual(error.exception.status_code, 401)

    def test_not_before_claim_is_enforced(self) -> None:
        with self.assertRaises(HTTPException) as error:
            self._authenticate(_token(nbf=int(time.time()) + 3600))
        self.assertEqual(error.exception.status_code, 401)

    def test_wrong_audience_is_rejected(self) -> None:
        with self.assertRaises(HTTPException) as error:
            self._authenticate(_token(aud="another-service"))
        self.assertEqual(error.exception.status_code, 401)

    def test_unknown_role_is_rejected(self) -> None:
        with self.assertRaises(HTTPException) as error:
            self._authenticate(_token(roles=["superuser"]))
        self.assertEqual(error.exception.status_code, 401)

    def test_authentication_fails_closed_without_secret(self) -> None:
        self.settings.jwt_secret = None
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=_token())
        with self.assertRaises(HTTPException) as error:
            auth.get_current_principal(credentials)
        self.assertEqual(error.exception.status_code, 503)

    def test_role_dependency_enforces_server_side_role(self) -> None:
        principal = self._authenticate(_token())
        allowed = auth.require_roles("analyst")(principal)
        self.assertIs(allowed, principal)
        with self.assertRaises(HTTPException) as error:
            auth.require_roles("admin")(principal)
        self.assertEqual(error.exception.status_code, 403)


class DocumentSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool

        from app.core.database import Base
        import app.models.document  # register tables

        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine, expire_on_commit=False)()
        self.addCleanup(self.engine.dispose)
        self.addCleanup(self.session.close)
        from app.api.documents import DocumentCreate
        self.DocumentCreate = DocumentCreate

    @staticmethod
    def principal(subject: str, tenant: str, *roles: str):
        return auth.Principal(subject, tenant, frozenset(roles))

    def test_ingestion_derives_tenant_from_principal_and_is_private_by_default(self) -> None:
        from app.api.documents import ingest_document, search_documents

        owner = self.principal("uploader", "tenant-a", "ingestor")
        receipt = ingest_document(
            self.DocumentCreate(title="Ops note", content="synthetic budget review"),
            principal=owner,
            db=self.session,
        )
        self.assertEqual(receipt.classification, "internal")
        self.assertEqual(receipt.access_roles, [])
        self.assertEqual(len(search_documents(q="budget", limit=10, principal=owner, db=self.session)), 1)

        other_user = self.principal("another-user", "tenant-a", "analyst")
        self.assertEqual(search_documents(q="budget", limit=10, principal=other_user, db=self.session), [])

    def test_admin_grant_is_role_and_tenant_scoped(self) -> None:
        from app.api.documents import DocumentCreate, get_document, ingest_document

        admin = self.principal("tenant-admin", "tenant-a", "admin")
        receipt = ingest_document(
            DocumentCreate(
                title="Team policy",
                content="synthetic access policy",
                classification="confidential",
                access_roles=["analyst"],
            ),
            principal=admin,
            db=self.session,
        )
        analyst = self.principal("analyst-1", "tenant-a", "analyst")
        self.assertEqual(get_document(receipt.id, principal=analyst, db=self.session).content, "synthetic access policy")

        viewer = self.principal("viewer-1", "tenant-a", "viewer")
        with self.assertRaises(HTTPException) as denied_role:
            get_document(receipt.id, principal=viewer, db=self.session)
        self.assertEqual(denied_role.exception.status_code, 404)

        cross_tenant = self.principal("analyst-1", "tenant-b", "analyst")
        with self.assertRaises(HTTPException) as denied_tenant:
            get_document(receipt.id, principal=cross_tenant, db=self.session)
        self.assertEqual(denied_tenant.exception.status_code, 404)

    def test_non_admin_cannot_grant_access_roles(self) -> None:
        from app.api.documents import ingest_document

        with self.assertRaises(HTTPException) as error:
            ingest_document(
                self.DocumentCreate(title="Private", content="synthetic text", access_roles=["viewer"]),
                principal=self.principal("uploader", "tenant-a", "ingestor"),
                db=self.session,
            )
        self.assertEqual(error.exception.status_code, 403)

    def test_pii_is_redacted_and_forces_restricted_classification(self) -> None:
        from app.api.documents import DocumentCreate, get_document, ingest_document

        admin = self.principal("tenant-admin", "tenant-a", "admin")
        receipt = ingest_document(
            DocumentCreate(
                title="Contact data",
                content="Email alice@example.test; SSN 123-45-6789; phone (212) 555-0142",
                classification="internal",
                access_roles=["viewer"],
            ),
            principal=admin,
            db=self.session,
        )
        self.assertEqual(receipt.classification, "restricted")
        self.assertEqual(set(receipt.pii_findings), {"email", "us_phone", "us_ssn"})
        owner_read = get_document(receipt.id, principal=admin, db=self.session)
        self.assertNotIn("alice@example.test", owner_read.content)
        self.assertNotIn("123-45-6789", owner_read.content)
        self.assertNotIn("(212) 555-0142", owner_read.content)
        viewer = self.principal("viewer-1", "tenant-a", "viewer")
        with self.assertRaises(HTTPException):
            get_document(receipt.id, principal=viewer, db=self.session)

if __name__ == "__main__":
    unittest.main()
