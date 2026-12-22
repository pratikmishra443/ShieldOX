import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
from dashboard import DashboardHandler, DashboardState, start_dashboard


class SecurityHardeningTests(unittest.TestCase):
    def test_ip_validation_and_argument_only_firewall_execution(self):
        state = DashboardState.__new__(DashboardState)
        state.lock = threading.RLock()
        state.blocked_ips = []
        state.block_ip_callback = None
        state.firewall_system = "iptables"
        state.firewall_collector = Mock()
        state.suspicious_detector = Mock()
        state.timeline = Mock()

        with patch("dashboard.subprocess.run") as run:
            self.assertTrue(state.block_ip("198.51.100.8"))
            command = run.call_args.args[0]
            self.assertEqual(
                command,
                ["iptables", "-A", "INPUT", "-s", "198.51.100.8", "-j", "DROP"],
            )
            self.assertFalse(run.call_args.kwargs.get("shell", False))
            run.reset_mock()
            with self.assertRaises(ValueError):
                state.block_ip("198.51.100.8; whoami")
            run.assert_not_called()

    def test_dashboard_startup_rejects_weak_credentials_and_plain_network_bind(self):
        with self.assertRaises(ValueError):
            start_dashboard(
                auth_username="admin",
                auth_password="short",
            )
        with self.assertRaises(ValueError):
            start_dashboard(
                host="0.0.0.0",
                auth_username="admin",
                auth_password="a-strong-test-password",
            )

    def test_config_api_redacts_secrets_and_rejects_secret_updates(self):
        class CaptureHandler:
            def _serve_json(self, payload, status=200):
                self.payload = payload
                self.status = status

        with tempfile.TemporaryDirectory() as directory:
            config_path = os.path.join(directory, "settings.ini")
            with open(config_path, "w", encoding="utf-8") as config_file:
                config_file.write(
                    "[notification]\nwebhook_url = fake-webhook-secret\n"
                    "[external_firewall]\nauth_token = fake-firewall-secret\n"
                    "[dashboard]\nauth_password = fake-dashboard-secret\nport = 8080\n"
                )
            fake_module_path = os.path.join(directory, "dashboard.py")
            with patch.object(dashboard, "__file__", fake_module_path):
                handler = CaptureHandler()
                DashboardHandler._handle_get_config(handler)

            serialized = json.dumps(handler.payload)
            self.assertNotIn("fake-webhook-secret", serialized)
            self.assertNotIn("fake-firewall-secret", serialized)
            self.assertNotIn("fake-dashboard-secret", serialized)
            self.assertEqual(handler.payload["config"]["dashboard"]["port"], "8080")

        handler = CaptureHandler()
        handler._read_json_body = lambda: {
            "config": {"notification": {"webhook_url": "must-not-be-saved"}}
        }
        DashboardHandler._handle_post_config(handler)
        self.assertEqual(handler.status, 400)
        self.assertIn("environment variables", handler.payload["error"])

    def test_block_api_rejects_invalid_ip_and_cross_origin_posts(self):
        state = Mock()
        server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        server.state = state
        server.auth_enabled = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/api/action/block_ip"
        try:
            invalid_request = Request(
                url,
                data=json.dumps({"ip": "192.0.2.1; whoami"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as invalid:
                urlopen(invalid_request)
            self.assertEqual(invalid.exception.code, 400)

            cross_origin_request = Request(
                url,
                data=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "Origin": "http://attacker.example",
                },
                method="POST",
            )
            with self.assertRaises(HTTPError) as cross_origin:
                urlopen(cross_origin_request)
            self.assertEqual(cross_origin.exception.code, 403)
            state.block_ip.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
