import json
import unittest
from unittest.mock import Mock, patch
from devpulse.explanation_provider import explain


class ProviderTests(unittest.TestCase):
    def test_disabled_never_calls_provider(self):
        provider = Mock()
        self.assertEqual(explain({}, provider)["mode"], "deterministic")
        provider.assert_not_called()

    @patch("devpulse.explanation_provider.evidence_catalog")
    def test_provider_failure_falls_back(self, catalog):
        catalog.return_value = [{"id": 0, "title": "Review", "action": "Check", "priority": "low"}]
        provider = Mock(side_effect=TimeoutError)
        self.assertEqual(explain({}, provider, enabled=True)["mode"], "deterministic")
        provider.assert_called_once()

    @patch("devpulse.explanation_provider.evidence_catalog")
    def test_only_catalog_sent(self, catalog):
        catalog.return_value = [{"id": 0, "title": "Review"}]
        provider = Mock(return_value="invalid")
        result = explain({"secret": "never-send"}, provider, enabled=True)
        payload = json.loads(provider.call_args.args[0])
        self.assertEqual(payload["catalog"], catalog.return_value)
        self.assertNotIn("never-send", str(payload))
        self.assertEqual(result["mode"], "deterministic")

    @patch("devpulse.explanation_provider.evidence_catalog")
    def test_oversized_catalog_not_sent(self, catalog):
        catalog.return_value = [{"id": 0, "title": "x" * 9000}]
        provider = Mock()
        explain({}, provider, enabled=True)
        provider.assert_not_called()
