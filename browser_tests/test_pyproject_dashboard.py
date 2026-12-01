import threading
import unittest
from unittest.mock import patch

from playwright.sync_api import sync_playwright, expect
from devpulse.server import DevPulseServer, Handler


class PyprojectDashboardTests(unittest.TestCase):
    def test_partial_evidence(self):
        report = {'full_name': 'owner/repo', 'pyproject_dependencies': {
            'status': 'partial', 'total_declarations': 2,
            'unsupported_declarations': 1, 'entries_truncated': False,
            'entries': [{'name': 'example', 'declared_version': '1.2'}],
            'source': 'https://api.github.com/repos/owner/repo/git/blobs/' + 'a' * 40}}
        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan', return_value=report), sync_playwright() as p:
                    browser = p.chromium.launch()
                    try:
                        page = browser.new_page()
                        page.goto(f'http://127.0.0.1:{server.server_port}')
                        page.locator('#repo').fill('owner/repo')
                        page.locator('#submit').click()
                        expect(page.locator('#results')).to_be_visible()
                        expect(page.locator('#pyproject-status')).to_contain_text('Partial coverage')
                        expect(page.locator('#pyproject-status')).to_contain_text('1 unsupported')
                        expect(page.locator('#pyproject-entries li')).to_have_text('example · 1.2')
                        expect(page.locator('#pyproject-source')).to_contain_text('/git/blobs/')
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                worker.join()
