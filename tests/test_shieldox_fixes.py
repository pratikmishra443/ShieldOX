import configparser
import json
import os
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
import shieldox
import security_monitor
from dashboard import DashboardHandler, DashboardState


class ShieldOXFixesTests(unittest.TestCase):
    def test_settings_ini_valid_and_no_plaintext_dashboard_password(self):
        cfg = configparser.ConfigParser()
        cfg.read("settings.ini", encoding="utf-8")
        self.assertIn("external_firewall", cfg)
        headers_obj = json.loads(cfg["external_firewall"]["additional_headers"])
        self.assertEqual(headers_obj, {"Content-Type": "application/json"})
        body_tpl = cfg["external_firewall"]["request_body_template"]
        rendered_tpl = body_tpl.replace("{{TIMESTAMP}}", "now").replace("{{IP_LIST}}", '["198.51.100.1"]')
        self.assertEqual(json.loads(rendered_tpl)["ips"], ["198.51.100.1"])
        self.assertNotIn("auth_password", cfg["dashboard"])

    def test_system_health_survives_psutil_runtime_errors(self):
        monitor = security_monitor.SystemHealthMonitor()
        with patch("security_monitor.psutil.swap_memory", side_effect=RuntimeError("PDH disabled")), \
             patch("security_monitor.psutil.cpu_freq", side_effect=RuntimeError("no freq")), \
             patch("security_monitor.psutil.net_connections", side_effect=RuntimeError("blocked")):
            specs = monitor.get_system_specs()
            live = monitor.get_live_metrics()
        self.assertEqual(specs["cpu_freq_mhz"], 0.0)
        self.assertEqual(live["swap_total_gb"], 0.0)
        self.assertIn("ram_cached_gb", live)
        self.assertEqual(live["total_connections"], 0)

    def test_https_engine_contract_and_log_tailing(self):
        timeline = security_monitor.EventTimeline(persistence_path=os.path.join(tempfile.gettempdir(), "shieldox_test_evt.json"))
        detector = security_monitor.SuspiciousIPDetector(timeline=timeline)
        blocked = []
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "access.log")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("")

            engine = security_monitor.HTTPSMitigationEngine(
                timeline=timeline,
                suspicious_detector=detector,
                block_callback=lambda ip: blocked.append(ip) or True,
                https_ports=[443, 8443],
                max_conns_per_ip=50,
                rate_limit_req_per_sec=3,
                auto_block=True,
                web_server_log_path=log_path,
            )
            with patch("security_monitor.psutil.net_connections", side_effect=RuntimeError("GetExtendedTcpTable failed")):
                self.assertEqual(engine.sample_connections(), 0)

            # Initialize log position then append burst of 5 requests from one IP
            with open(log_path, "a", encoding="utf-8") as f:
                for _ in range(5):
                    f.write('198.51.100.77 - - [22/Dec/2026:20:00:00 +0000] "GET / HTTP/2.0" 200 123\n')
            with patch("security_monitor.psutil.net_connections", return_value=[]):
                engine.sample_connections()

            self.assertIn("198.51.100.77", blocked)
            summary = engine.get_summary()
            self.assertEqual(summary["status"], "UNDER_ATTACK")
            for key in (
                "total_connections", "total_https_connections",
                "max_conns_per_ip", "max_concurrent_connections_per_ip",
                "syn_protection_active", "syn_protection_applied",
                "recent_events", "mitigation_events",
                "top_clients", "mitigation_rules",
                "mitigated_ips", "detected_attacks", "request_rate",
            ):
                self.assertIn(key, summary)
            self.assertTrue(len(summary["top_clients"]) == 0 or isinstance(summary["top_clients"], list))
            self.assertGreater(len(summary["mitigation_rules"]), 0)

            # Simulation allows repeated triggers and populates top_clients
            sim = engine.simulate_https_attack("tls_flood", "203.0.113.150", conns=85)
            self.assertTrue(sim["success"])
            sim2 = engine.simulate_https_attack("l7_flood", "203.0.113.150", conns=90)
            self.assertTrue(sim2["success"])
            summary2 = engine.get_summary()
            self.assertTrue(any(c["ip"] == "203.0.113.150" for c in summary2["top_clients"]))
            self.assertEqual(summary2["recent_events"][0]["metric_value"], 90)
            self.assertEqual(summary2["recent_events"][0]["action"], "BLOCKED")

            engine.remove_rule("203.0.113.150")
            self.assertFalse(any(r["ip"] == "203.0.113.150" for r in engine.active_rules))

    def test_whitelist_prevents_blocking_and_clears_blocked_list(self):
        state = DashboardState(
            pps_threshold=1500,
            mbps_threshold=0,
            block_ip_callback=lambda _ip: True,
        )
        state.whitelist_ip("198.51.100.50")
        state.ssh_monitor.record_failed_attempt("198.51.100.50", username="root")
        self.assertNotIn("198.51.100.50", state.suspicious_detector.tracked_ips)

        # Block an IP with callback-only state (no unblock_ip_callback), then whitelist it
        self.assertTrue(state.block_ip("198.51.100.51", reason="Test"))
        self.assertTrue(any(b["ip"] == "198.51.100.51" for b in state.blocked_ips))
        self.assertTrue(state.whitelist_ip("198.51.100.51"))
        self.assertFalse(any(b["ip"] == "198.51.100.51" for b in state.blocked_ips))

    def test_firewall_collector_counts_block_drop_unblock_accurately(self):
        fc = security_monitor.FirewallCollector(backend="blackhole")
        fc.record_action("BLOCK", "198.51.100.10")
        fc.record_action("BLOCK", "198.51.100.10")  # same IP should not inflate active rules
        fc.record_action("DROP", "198.51.100.11")
        summary = fc.get_summary()
        self.assertEqual(summary["active_rule_count"], 1)
        self.assertEqual(summary["total_drops_24h"], 1)
        fc.record_action("UNBLOCK", "198.51.100.10")
        self.assertEqual(fc.get_summary()["active_rule_count"], 0)

    def test_api_validation_rejects_malformed_inputs_cleanly(self):
        state = DashboardState(block_ip_callback=lambda _ip: True, unblock_ip_callback=lambda _ip: True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        server.state = state
        server.auth_enabled = False
        server.fleet_monitor = Mock()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            for url in (
                f"{base}/api/timeline?limit=notanint",
                f"{base}/api/suspicious_ips?min_score=abc",
                f"{base}/api/checkhost/ping?ip=1.1.1.1&max_nodes=xyz",
                f"{base}/api/checkhost/result?request_id=../bad",
            ):
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(url)
                self.assertEqual(ctx.exception.code, 400)

            for path, raw in (
                ("/api/action/block_ip", b"{invalid"),
                ("/api/action/block_ip", b"[]"),
                ("/api/action/dismiss_suspicious", json.dumps({"ip": "not-an-ip"}).encode()),
                ("/api/action/simulate_event", json.dumps({"category": "https", "ip": "bad-ip"}).encode()),
                ("/api/action/https_mitigate", json.dumps({"action": "set_limits", "max_conns": -5}).encode()),
                ("/api/action/https_mitigate", json.dumps({"action": "toggle_auto_block", "enabled": "maybe"}).encode()),
                ("/api/config", json.dumps({"config": {"server:evil": {"url": "http://127.0.0.1:8080"}}}).encode()),
                ("/api/config", json.dumps({"config": {"triggers": {"pps_threshold": "100\n[bad]"}}}).encode()),
            ):
                req = Request(
                    f"{base}{path}",
                    data=raw,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(req)
                self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_shieldox_core_helpers(self):
        # Verify version parsing
        self.assertGreater(shieldox._parse_version_tuple("2.10"), shieldox._parse_version_tuple("2.2"))

        # Verify threshold helpers with mbps_threshold=0
        with patch.object(shieldox, "trigger_mode", "MP"), \
             patch.object(shieldox, "pps_threshold", 1500), \
             patch.object(shieldox, "mbps_threshold", 0):
            self.assertTrue(shieldox.is_under_attack(2000, 0))
            self.assertFalse(shieldox.is_under_attack(1000, 50))
            self.assertEqual(shieldox.evaluate_mitigation(500, 1), "Decreased (mitigated)")
            self.assertEqual(shieldox.evaluate_mitigation(2000, 0), "Ongoing Attack")

        # Verify analyze_attack_type formatting has no stray ']'
        shieldox.AttackVectors.spoofed_ip_attacks = {}
        shieldox.AttackVectors.valid_ip_attacks = {"TLS ClientHello Flood": "1603\t\t443"}
        shieldox.AttackVectors.other_attacks = {}
        with patch.object(shieldox, "detection_threshold", 1), \
             patch.object(shieldox, "packet_count", 100):
            sample = "1603\t\t443\n" * 5
            atk_type, readable, cats, matched = shieldox.analyze_attack_type_detailed(sample)
        self.assertIn("[TLS ClientHello Flood (valid, 5.00%)]", atk_type)
        self.assertEqual(readable, "TLS ClientHello Flood")
        self.assertEqual(cats, {"valid"})
        self.assertEqual(matched, ["TLS ClientHello Flood"])

        # Verify find_attack_source_ips handles DTLS 3-part pattern and long hex pattern safely
        fake_proc = Mock(returncode=0, stdout="198.51.100.9\t160303aabb\n")
        with patch("shieldox.subprocess.run", return_value=fake_proc) as mock_run:
            ips = shieldox.find_attack_source_ips("fake.pcap", "DTLS Reflection", "17\t\t443\t\t40")
            self.assertEqual(ips, ["198.51.100.9"])
            cmd_dtls = mock_run.call_args.args[0]
            self.assertIn("ip.proto == 17 and (tcp.port == 443 or udp.port == 443)", cmd_dtls)

            mock_run.reset_mock()
            fake_proc2 = Mock(returncode=0, stdout="198.51.100.10\t0002000005b40200000005b4\n")
            mock_run.return_value = fake_proc2
            ips2 = shieldox.find_attack_source_ips("fake.pcap", "TCP SYN Flood/Custom-MSS", "0x0200000005b4")
            self.assertEqual(ips2, ["198.51.100.10"])
            cmd_hex = mock_run.call_args.args[0]
            self.assertNotIn("-Y", cmd_hex)

        # Verify send_notification JSON-escapes quotes and backslashes
        with patch.object(shieldox, "webhook_url", "https://discord.com/api/webhooks/test"), \
             patch("shieldox.requests.post") as mock_post:
            ok = shieldox.send_notification(
                {"text": "{{attack_vector}} | {{report_file}}"},
                1, 100, 1.5, "10%", "Mitigated", 1,
                'Attack "Quoted" \\ Vector', {"valid"},
            )
            self.assertTrue(ok)
            sent_payload = json.loads(mock_post.call_args.args[1])
            self.assertIn('Attack "Quoted" \\ Vector', sent_payload["text"])

    def test_dashboard_html_integrity(self):
        with open("dashboard.html", encoding="utf-8") as f:
            html = f.read()
        script_match = re.search(r"<script>(.*)</script>", html, re.S)
        self.assertIsNotNone(script_match)
        body_part = html[:script_match.start()]
        script_part = script_match.group(1)

        ids = re.findall(r'\bid=["\']([^"\']+)["\']', body_part)
        self.assertEqual(len(ids), len(set(ids)), "Duplicate HTML IDs found")
        js_refs = set(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', script_part))
        missing = js_refs - set(ids) - {"checkhost-ping-results"}
        self.assertEqual(missing, set())

    def test_resolve_cli_dashboard_credentials_auto_generates_and_respects_env(self):
        env_keys = (
            "SHIELDOX_DASHBOARD_USERNAME",
            "SHIELDOX_DASHBOARD_PASSWORD",
        )
        backup = {k: os.environ.get(k) for k in env_keys}
        try:
            for k in env_keys:
                os.environ.pop(k, None)

            with tempfile.TemporaryDirectory() as tmpdir:
                user1, pw1, src1 = dashboard.resolve_cli_dashboard_credentials(
                    cfg_username="", auth_enabled=True, base_dir=tmpdir
                )
                self.assertEqual(user1, "admin")
                self.assertGreaterEqual(len(pw1), 16)
                self.assertTrue(src1.startswith("generated:"))

                # Subsequent call reuses persisted strong password
                user2, pw2, src2 = dashboard.resolve_cli_dashboard_credentials(
                    cfg_username="ops-admin", auth_enabled=True, base_dir=tmpdir
                )
                self.assertEqual(user2, "ops-admin")
                self.assertEqual(pw2, pw1)
                self.assertTrue(src2.startswith("file:"))

                # Explicit weak env var is NOT silently overridden (start_dashboard still enforces policy)
                os.environ["SHIELDOX_DASHBOARD_PASSWORD"] = "short"
                _, pw3, src3 = dashboard.resolve_cli_dashboard_credentials(
                    cfg_username="admin", auth_enabled=True, base_dir=tmpdir
                )
                self.assertEqual(pw3, "short")
                self.assertEqual(src3, "environment")
                with self.assertRaises(ValueError):
                    dashboard.start_dashboard(auth_username="admin", auth_password=pw3)
        finally:
            for k, v in backup.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_resolve_cli_dashboard_tls_auto_provisions_and_starts_https(self):
        import base64
        import ssl

        with tempfile.TemporaryDirectory() as tmpdir:
            # Loopback stays plain HTTP unless certs are explicitly supplied
            c_loop, k_loop, s_loop = dashboard.resolve_cli_dashboard_tls("127.0.0.1", base_dir=tmpdir)
            self.assertIsNone(c_loop)
            self.assertIsNone(k_loop)
            self.assertEqual(s_loop, "none")

            # Partial cert/key config is preserved so start_dashboard rejects it cleanly
            c_part, k_part, s_part = dashboard.resolve_cli_dashboard_tls(
                "0.0.0.0", tls_certfile="only.crt", tls_keyfile=None, base_dir=tmpdir
            )
            self.assertEqual((c_part, k_part, s_part), ("only.crt", None, "partial"))

            # Non-loopback auto-generates and reuses a self-signed TLS certificate
            cert1, key1, src1 = dashboard.resolve_cli_dashboard_tls(
                "0.0.0.0", base_dir=tmpdir, extra_san_ips=["192.0.2.50"]
            )
            self.assertTrue(src1.startswith("generated:"))
            self.assertTrue(os.path.exists(cert1))
            self.assertTrue(os.path.exists(key1))

            cert2, key2, src2 = dashboard.resolve_cli_dashboard_tls("0.0.0.0", base_dir=tmpdir)
            self.assertTrue(src2.startswith("file:"))
            self.assertEqual((cert2, key2), (cert1, key1))

            # Start real HTTPS server bound on non-loopback 0.0.0.0 and probe via HTTPS
            srv, _, stop_ev = dashboard.start_dashboard(
                host="0.0.0.0",
                port=0,
                auth_enabled=True,
                auth_username="admin",
                auth_password="StrongTestPassword!2026",
                tls_certfile=cert1,
                tls_keyfile=key1,
            )
            try:
                self.assertTrue(srv.tls_enabled)
                token = base64.b64encode(b"admin:StrongTestPassword!2026").decode("ascii")
                req = Request(
                    f"https://127.0.0.1:{srv.server_port}/api/stats",
                    headers={"Authorization": f"Basic {token}"},
                )
                ctx = ssl._create_unverified_context()
                with urlopen(req, timeout=5, context=ctx) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("status", data)
            finally:
                stop_ev.set()
                srv.shutdown()
                srv.server_close()

    def test_web_login_form_session_cookie_and_logout(self):
        srv, _, stop_ev = dashboard.start_dashboard(
            host="127.0.0.1",
            port=0,
            auth_enabled=True,
            auth_username="admin",
            auth_password="StrongLoginTestPass!2026",
        )
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            # 1. Unauthenticated GET / returns 401 with WWW-Authenticate AND interactive login form
            with self.assertRaises(HTTPError) as unauth_ctx:
                urlopen(f"{base}/", timeout=5)
            self.assertEqual(unauth_ctx.exception.code, 401)
            self.assertIn("Basic", unauth_ctx.exception.headers.get("WWW-Authenticate", ""))
            body_html = unauth_ctx.exception.read().decode("utf-8")
            self.assertIn('id="login-form"', body_html)
            self.assertIn("/api/login", body_html)

            # 2. Cross-origin POST /api/login is rejected
            bad_origin_req = Request(
                f"{base}/api/login",
                data=json.dumps({"username": "admin", "password": "StrongLoginTestPass!2026"}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as cors_ctx:
                urlopen(bad_origin_req, timeout=5)
            self.assertEqual(cors_ctx.exception.code, 403)

            # 3. Wrong password returns 401 JSON without logging in
            bad_login = Request(
                f"{base}/api/login",
                data=json.dumps({"username": "admin", "password": "wrong"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as fail_ctx:
                urlopen(bad_login, timeout=5)
            self.assertEqual(fail_ctx.exception.code, 401)

            # 4. Valid login sets HttpOnly session cookie
            ok_login = Request(
                f"{base}/api/login",
                data=json.dumps({"username": "admin", "password": "StrongLoginTestPass!2026"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(ok_login, timeout=5) as login_resp:
                self.assertEqual(login_resp.status, 200)
                set_cookie = login_resp.headers.get("Set-Cookie", "")
                self.assertIn("shieldox_session=", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
                cookie_pair = set_cookie.split(";", 1)[0]

            # 5. Session cookie authenticates /api/stats even if stale Basic Auth header is present
            stats_req = Request(
                f"{base}/api/stats",
                headers={"Cookie": cookie_pair, "Authorization": "Basic d3Jvbmc6d3Jvbmc="},
            )
            with urlopen(stats_req, timeout=5) as stats_resp:
                self.assertEqual(stats_resp.status, 200)
                self.assertIn("status", json.loads(stats_resp.read().decode("utf-8")))

            # 6. Logout revokes session
            logout_req = Request(
                f"{base}/api/logout",
                data=b"{}",
                headers={"Content-Type": "application/json", "Cookie": cookie_pair},
                method="POST",
            )
            with urlopen(logout_req, timeout=5) as logout_resp:
                self.assertEqual(logout_resp.status, 200)

            with self.assertRaises(HTTPError) as revoked_ctx:
                urlopen(Request(f"{base}/api/stats", headers={"Cookie": cookie_pair}), timeout=5)
            self.assertEqual(revoked_ctx.exception.code, 401)

            # 7. set_cli_dashboard_credentials enforces strength and stores custom credentials
            with tempfile.TemporaryDirectory() as tmpdir:
                with self.assertRaises(ValueError):
                    dashboard.set_cli_dashboard_credentials("admin", "too-short", base_dir=tmpdir)
                path = dashboard.set_cli_dashboard_credentials("secops", "CustomStrongPass!2026", base_dir=tmpdir)
                self.assertTrue(os.path.exists(path))
                u, p, s = dashboard.resolve_cli_dashboard_credentials(cfg_username="admin", base_dir=tmpdir)
                self.assertEqual((u, p), ("admin", "CustomStrongPass!2026"))
                self.assertTrue(s.startswith("file:"))
        finally:
            stop_ev.set()
            srv.shutdown()
            srv.server_close()

    def test_pcap_capture_safe_filename_and_command_execution(self):
        # Filename timestamp must be OS-safe (no colons on Windows)
        fname_ts = shieldox.get_filename_timestamp()
        self.assertNotIn(":", fname_ts)
        self.assertRegex(fname_ts, r"^\d{2}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")

        # Verify _build_capture_command does not wrap in failing ionice/nice/timeout and includes -U
        with patch("shieldox.shutil.which", side_effect=lambda name: "/usr/bin/tcpdump" if name == "tcpdump" else None):
            cmd = shieldox._build_capture_command("traffic.pcap", 500, "ens3")
            self.assertEqual(cmd[0], "/usr/bin/tcpdump")
            self.assertIn("-U", cmd)
            self.assertNotIn("ionice", cmd)
            self.assertNotIn("nice", cmd)

        # Fallback to tshark if tcpdump is absent
        with patch("shieldox.shutil.which", side_effect=lambda name: "/usr/bin/tshark" if name == "tshark" else None):
            cmd_t = shieldox._build_capture_command("traffic.pcap", 500, "ens3")
            self.assertEqual(cmd_t[0], "/usr/bin/tshark")

        # End-to-end capture_and_analyze_traffic in temp working directory creates valid .pcap and analysis
        prev_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                os.chdir(tmpdir)
                created_files = []

                class _FakePopen:
                    def __init__(self, args, **kwargs):
                        self.args = args
                        self.returncode = 0
                        # Write non-empty pcap bytes to the -w path
                        w_idx = args.index("-w") + 1
                        pcap_path = args[w_idx]
                        os.makedirs(os.path.dirname(pcap_path), exist_ok=True)
                        with open(pcap_path, "wb") as f:
                            f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 40)
                        created_files.append(pcap_path)

                    def communicate(self, timeout=None):
                        return (b"", b"")

                tshark_fields = Mock(returncode=0, stdout="ip.proto\ttcp.flags\tudp.srcport\ttcp.srcport\tdata\n6\t0x0002\t\t12345\t\n")
                tshark_ports = Mock(returncode=0, stdout="tcp.dstport\tudp.dstport\n443\t\n")

                with patch("shieldox.shutil.which", return_value="/usr/sbin/tcpdump"), \
                     patch("shieldox.subprocess.Popen", side_effect=_FakePopen), \
                     patch("shieldox.subprocess.run", side_effect=[tshark_fields, tshark_ports]), \
                     patch("shieldox.network_interface", "eth0"):
                    shieldox.AttackVectors.spoofed_ip_attacks = {}
                    shieldox.AttackVectors.valid_ip_attacks = {}
                    shieldox.AttackVectors.other_attacks = {}
                    cap_file, ip_file, atk_data, t_port, *_ = shieldox.capture_and_analyze_traffic()

                self.assertTrue(os.path.exists(cap_file))
                self.assertNotIn(":", os.path.basename(cap_file))
                self.assertGreater(os.path.getsize(cap_file), 0)
                self.assertTrue(os.path.exists(ip_file))
                self.assertEqual(t_port, "443")
            finally:
                os.chdir(prev_cwd)


if __name__ == "__main__":
    unittest.main()
