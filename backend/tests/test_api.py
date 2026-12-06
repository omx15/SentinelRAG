import io
import logging
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.api.health import health_check
from app.core.config import Settings
from app.core.errors import internal_server_error, logger as error_logger
from app.core.logging import RequestIdLogFilter
from app.main import app, root


class SettingsTests(unittest.TestCase):
    def test_prefix_is_normalized(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_API_PREFIX": "api/v2/"}):
            self.assertEqual(Settings.from_env().api_prefix, "/api/v2")

    def test_invalid_log_level_is_rejected(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_LOG_LEVEL": "TRACE"}):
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

    def test_openapi_documents_health_route(self) -> None:
        schema = app.openapi()
        self.assertIn("/api/v1/health", schema["paths"])
        self.assertEqual(schema["info"]["title"], "SentinelRAG")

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
        self.assertEqual(
            response.body,
            b'{"detail":"Internal server error","request_id":"request-123"}',
        )
        self.assertNotIn(b"synthetic-secret-value", response.body)
        self.assertNotIn("synthetic-secret-value", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
