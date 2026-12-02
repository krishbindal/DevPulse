import threading
import unittest
from unittest.mock import patch
from playwright.sync_api import sync_playwright, expect
from devpulse.server import DevPulseServer, Handler
from devpulse.inventory import summarize_tree


class JavaScriptInventoryDashboardTests(unittest.TestCase):
    def test_inventory_scope(self):
        inv=summarize_tree({'sha':'a'*40,'truncated':False,'tree':[
            {'path':'app.js','type':'blob','mode':'100644','sha':'b'*40,'size':12}]})
        with DevPulseServer(('127.0.0.1',0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan',return_value={'full_name':'owner/repo','inventory':inv}), sync_playwright() as p:
                    browser=p.chromium.launch()
                    try:
                        page=browser.new_page()
                        page.goto(f'http://127.0.0.1:{server.server_port}')
                        page.locator('#repo').fill('owner/repo')
                        page.locator('#submit').click()
                        expect(page.locator('#inventory-evidence')).to_contain_text('1 observed · 1 size-eligible · 1 sampled candidates')
                        expect(page.locator('#inventory-evidence')).to_contain_text('JavaScript code has not been analyzed')
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                worker.join(3)
