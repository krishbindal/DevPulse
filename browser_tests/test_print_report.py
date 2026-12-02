import threading
import unittest
from unittest.mock import patch
from playwright.sync_api import sync_playwright, expect
from devpulse.server import DevPulseServer, Handler


class PrintReportTests(unittest.TestCase):
    def test_print_report(self):
        report = {'full_name':'owner/repo','source':'GitHub API','scanned_at':'2026-12-01T00:00:00Z'}
        with DevPulseServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan',return_value=report), sync_playwright() as p:
                    browser=p.chromium.launch()
                    try:
                        page=browser.new_page()
                        page.add_init_script("window.printCalls=0; window.print=()=>{window.printCalls++}")
                        page.goto(f'http://127.0.0.1:{server.server_port}')
                        page.locator('#repo').fill('owner/repo')
                        page.locator('#submit').click()
                        expect(page.locator('#results')).to_be_visible()
                        page.locator('#print-report').click()
                        self.assertEqual(page.evaluate('window.printCalls'),1)
                        page.emulate_media(media='print')
                        expect(page.locator('#name')).to_have_text('owner/repo')
                        expect(page.locator('#provenance')).to_contain_text(report['scanned_at'])
                        expect(page.locator('#security')).to_be_visible()
                        expect(page.locator('#print-report')).to_be_hidden()
                        expect(page.locator('#compare-form')).to_be_hidden()
                        expect(page.locator('#form')).to_be_hidden()
                        pdf=page.pdf()
                        self.assertTrue(pdf.startswith(b'%PDF-'))
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                worker.join(3)
