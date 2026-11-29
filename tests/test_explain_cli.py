import contextlib
import io
import json
import unittest
from unittest.mock import patch

from devpulse.explain_cli import main


class ExplainCLITests(unittest.TestCase):
    @patch("devpulse.explain_cli.ollama_provider")
    @patch("devpulse.explain_cli.read_report", return_value={"full_name": "owner/repo"})
    def test_default_is_offline(self, read, provider):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["report.json"])
        provider.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["mode"], "deterministic")

    @patch("devpulse.explain_cli.explain", return_value={"mode": "deterministic"})
    @patch("devpulse.explain_cli.ollama_provider")
    @patch("devpulse.explain_cli.read_report", return_value={"full_name": "owner/repo"})
    def test_explicit_opt_in(self, read, provider, explain):
        with contextlib.redirect_stdout(io.StringIO()):
            main(["report.json", "--ollama-model", "model", "--port", "1234", "--timeout", "2"])
        provider.assert_called_once_with("model", port=1234, timeout=2)
        explain.assert_called_once_with(read.return_value, provider.return_value, enabled=True)

    @patch("devpulse.explain_cli.ollama_provider")
    @patch("devpulse.explain_cli.read_report", return_value=[])
    def test_invalid_report(self, read, provider):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(["report.json", "--ollama-model", "model"])
        self.assertEqual(exc.exception.code, 2)
        provider.assert_not_called()
