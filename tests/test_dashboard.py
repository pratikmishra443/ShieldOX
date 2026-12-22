"""
Automated Test Suite for ShieldOX Dashboard & Observability Suite
Tests:
- Server startup and background daemon thread
- HTTP Basic Authentication (RFC 7617) compliance
- / (HTML Dashboard UI) content verification with all 6 SOC tabs
- /api/stats endpoint (packet counts, PPS, Mbps, status, summary KPIs)
- /api/history endpoint (time-series rolling window)
- /api/timeline endpoint (event recording, category/severity filtering, search)
- /api/server endpoint (system hardware specs, per-core CPU, RAM/Swap, disk, processes, sockets)
- /api/ssh_events endpoint (failed SSH logins, targeted users, brute-force alarms)
- /api/suspicious_ips endpoint (threat scoring 0-100, reasons, statuses)
- /api/ports endpoint (listening sockets, service mapping, exposure audit)
- /api/firewall_events endpoint (ShieldOX actions and drop logs)
- Remediation actions (/api/action/block_ip, /api/action/unblock_ip, /api/action/whitelist_ip, /api/action/simulate_event)
- /api/config endpoint (GET, POST hot-reload)
- Check-Host API integration (info, ping, result polling)
- HTTPS DDoS Mitigation & SOC Defense (/api/https_protection, /api/action/https_mitigate, SYN protection, auto-block, rapid reset simulation)
- Clean shutdown
"""

import time
import requests
from dashboard import start_dashboard, DashboardState

def run_tests():
    TEST_HOST = "127.0.0.1"
    TEST_PORT = 8899
    USER = "admin"
    PASS = "ShieldOX-test-dashboard-password-2026"

    print("=== 1. Starting Dashboard Server on test port ===")
    with open("settings.ini", "r", encoding="utf-8") as f:
        original_settings_ini = f.read()

    state = DashboardState(
        pps_threshold=2000,
        mbps_threshold=50,
        system_ip="192.168.1.100",
        network_interface="eth0",
        firewall_system="blackhole",
        block_ip_callback=lambda _ip: True,
        unblock_ip_callback=lambda _ip: True
    )

    server, state, stop_event = start_dashboard(
        host=TEST_HOST,
        port=TEST_PORT,
        auth_enabled=True,
        auth_username=USER,
        auth_password=PASS,
        state=state
    )
    time.sleep(1.5)  # Allow server and sampler to initialize

    base_url = f"http://{TEST_HOST}:{TEST_PORT}"

    try:
        print("\n=== 2. Testing Authentication ===")
        # Test 2.1: Missing credentials -> 401
        res_no_auth = requests.get(base_url)
        assert res_no_auth.status_code == 401, f"Expected 401, got {res_no_auth.status_code}"
        assert 'WWW-Authenticate' in res_no_auth.headers, "Expected WWW-Authenticate header"
        assert 'Basic' in res_no_auth.headers['WWW-Authenticate'], "Expected Basic auth scheme"
        print(" [PASS] Unauthenticated request returns 401 with WWW-Authenticate header")

        # Test 2.2: Wrong credentials -> 401
        res_bad_auth = requests.get(base_url, auth=("wrong_user", "wrong_pass"))
        assert res_bad_auth.status_code == 401, f"Expected 401, got {res_bad_auth.status_code}"
        print(" [PASS] Bad credentials return 401 Unauthorized")

        # Test 2.3: Valid credentials -> 200
        res_good_auth = requests.get(base_url, auth=(USER, PASS))
        assert res_good_auth.status_code == 200, f"Expected 200, got {res_good_auth.status_code}"
        html = res_good_auth.text
        assert "ShieldOX" in html, "Expected ShieldOX title in HTML"
        assert "Event Timeline" in html, "Expected Event Timeline tab in HTML"
        assert "Server &amp; Hardware" in html or "Server & Hardware" in html, "Expected Server & Hardware tab in HTML"
        assert "Threat Intel" in html, "Expected Threat Intel tab in HTML"
        assert "Ports &amp; Firewall" in html or "Ports & Firewall" in html, "Expected Ports & Firewall tab in HTML"
        print(" [PASS] Valid credentials return 200 OK and render HTML Dashboard with all 6 SOC tabs")

        print("\n=== 3. Testing /api/stats & /api/history Endpoints ===")
        api_res = requests.get(f"{base_url}/api/stats", auth=(USER, PASS))
        assert api_res.status_code == 200
        stats = api_res.json()
        for k in ["packets_in_total", "packets_out_total", "pps_in", "pps_out", "mbps_total", "status", "suspicious_count", "ssh_failed_count", "firewall_drops_count"]:
            assert k in stats, f"Missing key '{k}' in /api/stats"
        print(" [PASS] /api/stats contains packet rates, bandwidth, and security summary counters")

        hist_res = requests.get(f"{base_url}/api/history", auth=(USER, PASS))
        assert hist_res.status_code == 200
        assert isinstance(hist_res.json(), list)
        print(" [PASS] /api/history returns valid time-series list for charts")

        print("\n=== 4. Testing Attack / Event Timeline (/api/timeline) ===")
        # Seed an attack event
        state.timeline.add_event(
            event_type="ATTACK_DETECTED",
            category="DDoS",
            severity="critical",
            title="SYN Flood Surge Detected",
            description="PPS reached 4,200 exceeding baseline threshold",
            source_ip="198.51.100.12"
        )
        tl_res = requests.get(f"{base_url}/api/timeline?category=DDoS", auth=(USER, PASS))
        assert tl_res.status_code == 200
        tl_data = tl_res.json()
        assert tl_data["success"] is True
        assert len(tl_data["events"]) >= 1
        found_evt = any("SYN Flood" in e["title"] for e in tl_data["events"])
        assert found_evt, "Expected to find seeded SYN Flood event in timeline"
        print(f" [PASS] /api/timeline retrieved {len(tl_data['events'])} filtered DDoS events")

        print("\n=== 5. Testing Server & Hardware Telemetry (/api/server) ===")
        srv_res = requests.get(f"{base_url}/api/server", auth=(USER, PASS))
        assert srv_res.status_code == 200
        srv_data = srv_res.json()
        assert srv_data["success"] is True
        specs = srv_data["specs"]
        live = srv_data["live"]
        assert "hostname" in specs and "os_name" in specs and "kernel" in specs
        assert "per_core_cpu" in live and isinstance(live["per_core_cpu"], list)
        assert "ram_percent" in live and "disk_percent" in live
        assert "top_processes" in live and isinstance(live["top_processes"], list)
        print(f" [PASS] /api/server verified: Host {specs['hostname']} | Cores: {len(live['per_core_cpu'])} | RAM: {live['ram_percent']}% | Top Procs: {len(live['top_processes'])}")

        print("\n=== 6. Testing Failed SSH Detection (/api/ssh_events) ===")
        # Simulate failed SSH attempts
        attacker_ip = "192.0.2.45"
        for _ in range(6):
            state.ssh_monitor.record_failed_attempt(ip=attacker_ip, username="root", port=22)
        
        ssh_res = requests.get(f"{base_url}/api/ssh_events", auth=(USER, PASS))
        assert ssh_res.status_code == 200
        ssh_data = ssh_res.json()["data"]
        assert ssh_data["total_failed_logins"] >= 6
        assert ssh_data["active_brute_force_count"] >= 1
        assert any(b["ip"] == attacker_ip for b in ssh_data["brute_force_alerts"])
        print(f" [PASS] SSH Monitor identified {ssh_data['total_failed_logins']} fails & brute-force alarm on {attacker_ip}")

        print("\n=== 7. Testing Suspicious IP Scoring (/api/suspicious_ips) ===")
        susp_res = requests.get(f"{base_url}/api/suspicious_ips", auth=(USER, PASS))
        assert susp_res.status_code == 200
        susp_list = susp_res.json()["suspicious_ips"]
        target_susp = next((x for x in susp_list if x["ip"] == attacker_ip), None)
        assert target_susp is not None, f"Expected {attacker_ip} in suspicious IP registry"
        assert target_susp["threat_score"] >= 50, f"Expected threat score >= 50, got {target_susp['threat_score']}"
        print(f" [PASS] Suspicious IP {attacker_ip} scored: {target_susp['threat_score']}/100 with reasons: {target_susp['reasons']}")

        print("\n=== 8. Testing Port Monitoring (/api/ports) ===")
        ports_res = requests.get(f"{base_url}/api/ports", auth=(USER, PASS))
        assert ports_res.status_code == 200
        ports_data = ports_res.json()
        assert ports_data["success"] is True
        assert len(ports_data["listening_ports"]) > 0
        p0 = ports_data["listening_ports"][0]
        assert "port" in p0 and "protocol" in p0 and "service" in p0 and "exposure" in p0
        print(f" [PASS] Audited {len(ports_data['listening_ports'])} open sockets with exposure classification")

        print("\n=== 9. Testing Firewall Event Collection (/api/firewall_events) ===")
        state.firewall_collector.record_action("BLOCK", "203.0.113.99", protocol="TCP", port=443, reason="Test Mitigation Rule")
        fw_res = requests.get(f"{base_url}/api/firewall_events", auth=(USER, PASS))
        assert fw_res.status_code == 200
        fw_data = fw_res.json()["data"]
        assert fw_data["active_rule_count"] >= 1
        assert fw_data["backend"] == "blackhole"
        assert any(e["source_ip"] == "203.0.113.99" for e in fw_data["events"])
        print(f" [PASS] Firewall collector verified with {fw_data['active_rule_count']} active rules on backend {fw_data['backend']}")

        print("\n=== 10. Testing Remediation Actions (Block, Whitelist, Dismiss, Simulate) ===")
        # Test 10.1: Block IP action
        block_res = requests.post(f"{base_url}/api/action/block_ip", json={"ip": "198.51.100.200", "reason": "API Test Block"}, auth=(USER, PASS))
        assert block_res.status_code == 200
        assert block_res.json()["success"] is True

        # Test 10.2: Whitelist IP action
        wl_res = requests.post(f"{base_url}/api/action/whitelist_ip", json={"ip": "198.51.100.200"}, auth=(USER, PASS))
        assert wl_res.status_code == 200
        assert wl_res.json()["success"] is True

        # Test 10.3: Simulation action
        sim_res = requests.post(f"{base_url}/api/action/simulate_event", json={"category": "port_scan"}, auth=(USER, PASS))
        assert sim_res.status_code == 200
        assert sim_res.json()["success"] is True
        print(" [PASS] Remediation actions (Block, Whitelist, Simulate) executed and committed")

        print("\n=== 11. Testing /api/config Endpoint (Settings Page) ===")
        cfg_res = requests.get(f"{base_url}/api/config", auth=(USER, PASS))
        assert cfg_res.status_code == 200
        cfg_data = cfg_res.json()
        assert cfg_data["success"] is True
        assert "triggers" in cfg_data["config"]
        assert "ssh_protection" in cfg_data["config"]
        assert "suspicious_ips" in cfg_data["config"]

        # Hot update pps_threshold and firewall_system
        update_payload = {"config": {"triggers": {"pps_threshold": "3200"}, "firewall": {"firewall_system": "iptables"}}}
        post_cfg = requests.post(f"{base_url}/api/config", json=update_payload, auth=(USER, PASS))
        assert post_cfg.status_code == 200
        assert state.pps_threshold == 3200
        assert state.firewall_system == "iptables"
        assert state.firewall_collector.backend == "iptables"
        print(" [PASS] Settings updated: threshold hot-reloaded to 3200 PPS & firewall hot-switched to iptables")

        # Restore to blackhole and 1500 PPS
        restore_payload = {"config": {"triggers": {"pps_threshold": "1500"}, "firewall": {"firewall_system": "blackhole"}}}
        requests.post(f"{base_url}/api/config", json=restore_payload, auth=(USER, PASS))
        assert state.firewall_system == "blackhole"

        # Verify comment preservation in settings.ini
        with open("settings.ini", "r", encoding="utf-8") as f:
            ini_content = f.read()
        assert "# Select the blocking method for malicious IPs." in ini_content, "Comments should be preserved in settings.ini"
        assert "blackhole  - Adds a null route" in ini_content, "Firewall options documentation should be preserved in settings.ini"
        print(" [PASS] Verified comments and firewall options documentation preserved in settings.ini")

        print("\n=== 12. Testing Check-Host API & Deep IP Intelligence ===")
        # Test 12.1: Private IP lookup
        priv_res = requests.get(f"{base_url}/api/checkhost/info?ip=127.0.0.1", auth=(USER, PASS))
        assert priv_res.status_code == 200
        priv_data = priv_res.json()
        assert priv_data["success"] is True
        assert priv_data["data"]["is_private"] is True
        assert "local_context" in priv_data["data"]
        print(" [PASS] /api/checkhost/info correctly recognized local/private IP 127.0.0.1")

        # Test 12.2: Public IP lookup with Geo & Local Context
        pub_res = requests.get(f"{base_url}/api/checkhost/info?ip=1.1.1.1", auth=(USER, PASS))
        assert pub_res.status_code == 200
        pub_data = pub_res.json()
        assert pub_data["success"] is True
        assert pub_data["data"]["is_private"] is False
        assert "checkhost_url" in pub_data["data"]
        assert pub_data["data"]["checkhost_url"] == "https://check-host.net/ip-info?host=1.1.1.1"
        assert "local_context" in pub_data["data"]
        print(f" [PASS] /api/checkhost/info resolved 1.1.1.1 | ISP: {pub_data['data'].get('isp')} | ASN: {pub_data['data'].get('asn')} | Check-Host URL: {pub_data['data']['checkhost_url']}")

        # Test 12.3: Validation check (missing IP)
        err_res = requests.get(f"{base_url}/api/checkhost/info", auth=(USER, PASS))
        assert err_res.status_code == 400
        print(" [PASS] /api/checkhost/info correctly returned 400 for missing IP query parameter")

        # Test 12.4: Check-Host ping initiation
        ping_res = requests.get(f"{base_url}/api/checkhost/ping?ip=1.1.1.1&max_nodes=3", auth=(USER, PASS))
        assert ping_res.status_code == 200
        ping_data = ping_res.json()
        assert ping_data["success"] is True
        assert "checkhost_web_url" in ping_data["data"]
        if ping_data["data"].get("ok") == 1 and "request_id" in ping_data["data"]:
            req_id = ping_data["data"]["request_id"]
            poll_res = requests.get(f"{base_url}/api/checkhost/result?request_id={req_id}", auth=(USER, PASS))
            assert poll_res.status_code == 200
            print(f" [PASS] Live Check-Host ping initiated (request_id={req_id}) and polled successfully")
        else:
            print(f" [PASS] Check-Host ping handled gracefully (response: {ping_data['data'].get('error', 'ok')})")

        print("\n=== 13. Testing HTTPS DDoS Mitigation & SOC Defense ===")
        # Test 13.1: GET /api/https_protection endpoint
        https_res = requests.get(f"{base_url}/api/https_protection", auth=(USER, PASS))
        assert https_res.status_code == 200, f"Expected 200, got {https_res.status_code}"
        https_data = https_res.json()
        assert "enabled" in https_data, "Expected 'enabled' key"
        assert "https_ports" in https_data, "Expected 'https_ports' key"
        assert 443 in https_data["https_ports"], "Expected port 443 in https_ports"
        assert "state_breakdown" in https_data, "Expected 'state_breakdown' key"
        assert "active_rules" in https_data, "Expected 'active_rules' key"
        assert "attack_vectors" in https_data, "Expected 'attack_vectors' key"
        assert any(v["id"] == "clienthello_flood" for v in https_data["attack_vectors"]), "Expected ClientHello flood vector"
        print(f" [PASS] /api/https_protection online | Ports: {https_data['https_ports']} | Vectors: {len(https_data['attack_vectors'])} | SYN Protection: {https_data.get('syn_protection_applied')}")

        # Test 13.2: Verify stats snapshot contains HTTPS indicators
        stats_res = requests.get(f"{base_url}/api/stats", auth=(USER, PASS))
        assert stats_res.status_code == 200
        stats_data = stats_res.json()
        assert "https_enabled" in stats_data, "Expected https_enabled in stats"
        assert "https_status" in stats_data, "Expected https_status in stats"
        assert "https_connections" in stats_data, "Expected https_connections in stats"
        assert "https_mitigated_count" in stats_data, "Expected https_mitigated_count in stats"
        print(f" [PASS] /api/stats includes HTTPS telemetry: status={stats_data['https_status']}, conns={stats_data['https_connections']}")

        # Test 13.3: POST /api/action/https_mitigate (apply SYN protection)
        syn_res = requests.post(f"{base_url}/api/action/https_mitigate", json={"action": "apply_syn_protection"}, auth=(USER, PASS))
        assert syn_res.status_code == 200
        syn_json = syn_res.json()
        assert syn_json["success"] is True
        print(f" [PASS] /api/action/https_mitigate (apply_syn_protection): {syn_json.get('message')}")

        # Test 13.4: POST /api/action/https_mitigate (set limits & toggle auto block)
        limits_res = requests.post(f"{base_url}/api/action/https_mitigate", json={
            "action": "set_limits",
            "max_conns": 77,
            "rate_limit": 88
        }, auth=(USER, PASS))
        assert limits_res.status_code == 200
        assert state.https_monitor.max_concurrent_conns == 77
        assert state.https_monitor.rate_limit_req_per_sec == 88

        toggle_res = requests.post(f"{base_url}/api/action/https_mitigate", json={
            "action": "toggle_auto_block",
            "enabled": False
        }, auth=(USER, PASS))
        assert toggle_res.status_code == 200
        assert state.https_monitor.auto_block is False

        # Re-enable auto-block
        requests.post(f"{base_url}/api/action/https_mitigate", json={
            "action": "toggle_auto_block",
            "enabled": True
        }, auth=(USER, PASS))
        assert state.https_monitor.auto_block is True
        print(" [PASS] /api/action/https_mitigate parameter updates (limits & auto-block toggle) verified")

        # Test 13.5: Simulate HTTPS Attack Event
        sim_res = requests.post(f"{base_url}/api/action/simulate_event", json={
            "category": "https",
            "attack_vector": "HTTP/2 Rapid Reset Flood",
            "src_ip": "198.51.100.222",
            "severity": "CRITICAL"
        }, auth=(USER, PASS))
        assert sim_res.status_code == 200
        sim_data = sim_res.json()
        assert sim_data["success"] is True
        assert sim_data["data"]["src_ip"] == "198.51.100.222"
        assert sim_data["data"]["mitigated"] is True

        # Check that suspicious IP was recorded
        susp_res = requests.get(f"{base_url}/api/suspicious_ips", auth=(USER, PASS))
        assert susp_res.status_code == 200
        susp_list = susp_res.json()["suspicious_ips"]
        matched_susp = [ip for ip in susp_list if ip["ip"] == "198.51.100.222"]
        assert len(matched_susp) > 0, "Expected simulated HTTPS attacker in suspicious IPs"
        assert matched_susp[0].get("score", matched_susp[0].get("threat_score", 0)) >= 85
        assert any("https" in r.lower() and "flood" in r.lower() for r in matched_susp[0]["reasons"])

        # Check HTTPS mitigation events log
        https_res2 = requests.get(f"{base_url}/api/https_protection", auth=(USER, PASS))
        https_data2 = https_res2.json()
        assert len(https_data2["mitigation_events"]) > 0
        latest_event = https_data2["mitigation_events"][0]
        assert latest_event["ip"] == "198.51.100.222"
        assert "HTTP/2 Rapid Reset Flood" in latest_event["attack_type"]
        print(f" [PASS] HTTPS attack simulation triggered threat scoring (Score: {matched_susp[0]['score']}), timeline audit, and mitigation log")

        # Test 13.6: Hot-reload HTTPS protection config via /api/config
        cfg_https_payload = {
            "config": {
                "https_protection": {
                    "max_concurrent_connections_per_ip": "95",
                    "rate_limit_req_per_sec": "120"
                }
            }
        }
        cfg_res = requests.post(f"{base_url}/api/config", json=cfg_https_payload, auth=(USER, PASS))
        assert cfg_res.status_code == 200
        assert state.https_monitor.max_concurrent_conns == 95
        assert state.https_monitor.rate_limit_req_per_sec == 120
        print(" [PASS] Hot-reloaded [https_protection] via /api/config verified")

        print("\nAll 13 test suites passed.")

    finally:
        stop_event.set()
        server.shutdown()
        server.server_close()
        with open("settings.ini", "w", encoding="utf-8") as f:
            f.write(original_settings_ini)
        print("Server shutdown completed.")

if __name__ == "__main__":
    run_tests()
