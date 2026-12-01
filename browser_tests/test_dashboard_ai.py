import threading
import unittest
from unittest.mock import Mock, patch

from playwright.sync_api import sync_playwright, expect
from devpulse.server import DevPulseServer, Handler
from devpulse.recommendations import recommend


class DashboardAIBrowserTests(unittest.TestCase):
    def test_opt_in_order_and_fallback(self):
        def scan(*args, **kwargs):
            report = {'full_name': 'owner/repo',
                      'languages': {'status': 'unavailable'},
                      'inventory': {'status': 'unavailable'}}
            report['recommendations'] = recommend(report)
            return report

        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            provider = Mock(side_effect=['[1,0]', '[0,0]'])
            server.ai_provider = provider
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan', side_effect=scan), sync_playwright() as p:
                    browser = p.chromium.launch()
                    try:
                        page = browser.new_page()
                        page.goto(f'http://127.0.0.1:{server.server_port}')
                        page.locator('#repo').fill('owner/repo')
                        opt = page.locator('#ai-opt')
                        expect(opt).not_to_be_checked()
                        page.locator('#submit').click()
                        expect(page.locator('#results')).to_be_visible()
                        provider.assert_not_called()
                        opt.check()
                        page.locator('#submit').click()
                        expect(page.locator('#ai-status')).to_contain_text('validated')
                        first = page.locator('#recommendations-list li').first
                        expect(first).to_contain_text('inventory')
                        page.locator('#submit').click()
                        expect(page.locator('#ai-status')).to_contain_text('Deterministic ordering')
                        expect(first).to_contain_text('language metadata')
                        opt.uncheck()
                        page.locator('#submit').click()
                        expect(page.locator('#results')).to_be_visible()
                        expect(page.locator('#ai-status')).to_have_text('')
                        self.assertEqual(provider.call_count, 2)
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                worker.join()
