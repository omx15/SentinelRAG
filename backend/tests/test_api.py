import unittest
from unittest.mock import patch

from app.api.health import health_check
from app.core.config import Settings
from app.main import app, root


class SettingsTests(unittest.TestCase):
    def test_prefix_is_normalized(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_API_PREFIX": "api/v2/"}):
            self.assertEqual(Settings.from_env().api_prefix, "/api/v2")

    def test_invalid_log_level_is_rejected(self) -> None:
        with patch.dict("os.environ", {"SENTINELRAG_LOG_LEVEL": "TRACE"}):
            with self.assertRaises(ValueError):
                Settings.from_env()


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


if __name__ == "__main__":
    unittest.main()
