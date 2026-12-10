import os
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import (
    Alert,
    ApClientTelemetry,
    BackupHistory,
    Base,
    Device,
    DeviceStatusLog,
    IncidentLog,
    WanStatusLog,
)
import ai_assistant


class TestAIAssistantE2E(unittest.TestCase):
    """End-to-end tests for DeepSeek AI NOC Assistant (Telemetry -> Prompt -> Flask/Telegram)."""

    def setUp(self):
        self.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        SessionLocal = sessionmaker(bind=self.engine)
        self.session = SessionLocal()
        self._seed_realistic_telemetry()

    def tearDown(self):
        self.session.close()
        self.engine.dispose()

    def _seed_realistic_telemetry(self):
        now = datetime.now()
        dev1 = Device(
            name="SW-2930F-HO",
            ip_address="192.168.1.10",
            vendor="Aruba",
            site="HO",
            status="UP",
            cpu_usage=68.5,
            mem_usage=54.2,
            latency_ms=14.3,
            packet_loss=0.0,
            uptime="14d 2h",
            last_polled=now,
        )
        dev2 = Device(
            name="FW-PA220-1",
            ip_address="192.168.1.11",
            vendor="Palo Alto",
            site="HO Gateway",
            status="UP",
            cpu_usage=82.0,
            mem_usage=71.0,
            latency_ms=42.5,
            packet_loss=1.5,
            uptime="9d 6h",
            last_polled=now,
        )
        self.session.add_all([dev1, dev2])
        self.session.flush()

        # Rising CPU & latency trend on SW-2930F-HO for predictive analysis
        for i in range(6):
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=now - timedelta(minutes=(6 - i) * 2),
                    status="UP",
                    cpu_usage=40.0 + i * 5.0,
                    mem_usage=50.0 + i * 0.8,
                    latency_ms=6.0 + i * 1.5,
                    packet_loss=0.0,
                    traffic_mbps=120.0 + i * 15.0,
                    ingress_mbps=70.0 + i * 8.0,
                    egress_mbps=50.0 + i * 7.0,
                    rx_errors=10 + i * 2,
                    tx_errors=5,
                    tx_drops=1 + i,
                )
            )

        for i in range(4):
            self.session.add(
                WanStatusLog(
                    timestamp=now - timedelta(minutes=(4 - i) * 2),
                    interface_name="ethernet1/3",
                    provider="Biznet",
                    status="UP",
                    download_mbps=180.0 - i * 10.0,
                    upload_mbps=95.0,
                    total_mbps=275.0 - i * 10.0,
                    latency_ms=18.0 + i * 6.0,
                    gateway_latency_ms=3.2,
                    packet_loss=0.5 * i,
                    rx_errors=100 + i * 5,
                    tx_errors=20,
                )
            )

        self.session.add(
            Alert(
                device_id=dev2.device_id,
                type="HIGH_CPU",
                severity="WARNING",
                message="CPU utilization reached 82.0% on FW-PA220-1",
                triggered_at=now - timedelta(minutes=3),
                acknowledged=False,
            )
        )
        self.session.add(
            IncidentLog(
                device_id=dev2.device_id,
                type="HIGH_CPU",
                severity="WARNING",
                peak_metric="82.0%",
                started_at=now - timedelta(minutes=3),
                duration_seconds=180,
                status="ACTIVE_MONITORING",
            )
        )
        self.session.add(
            ApClientTelemetry(
                ap_name="AP-HO-LT2",
                client_ip="192.168.10.45",
                client_mac="AA:BB:CC:DD:EE:FF",
                hostname="laptop-finance-01",
                vendor="Intel",
                rx_mbps=45.2,
                tx_mbps=12.8,
                total_mbps=58.0,
                top_app="YouTube",
                sessions=42,
                status="Active",
                last_seen=now,
            )
        )
        self.session.add(
            BackupHistory(
                device_id=dev1.device_id,
                timestamp=now - timedelta(hours=2),
                category="Config",
                file_path="/backups/HO/SW-2930F-HO/2026-12-07_020000_config.txt",
                file_size="4.2 KB",
                trigger_by="Scheduler (02:00 WIB)",
                data_range="Snapshot: 07/12/2026 02:00:00 WIB",
                status="SUCCESS",
            )
        )
        self.session.commit()

    def test_telemetry_context_covers_five_pillars(self):
        ctx = ai_assistant.build_telemetry_context(
            "Uji pemantauan SW-2930F-HO, pengambilan telemetri, deteksi anomali, analisis prediktif, dan optimasi adaptif",
            session_override=self.session,
        )
        text = ctx["context_text"]
        stats = ctx["stats"]
        pred = ctx["predictive_analysis"]

        self.assertEqual(stats["total_devices"], 2)
        self.assertEqual(stats["active_alerts"], 1)
        self.assertIn("SW-2930F-HO", text)
        self.assertIn("FW-PA220-1", text)
        self.assertIn("Biznet", text)
        self.assertIn("HIGH_CPU", text)
        self.assertIn("ACTIVE_MONITORING", text)
        self.assertIn("Backup#1", text)
        self.assertIn("laptop-finance-01", text)
        self.assertIn("LatestTraffic=", text)
        self.assertIn("DeltaErr(RX=10", text)
        self.assertIn("[6A. ANALISIS PREDIKTIF (PROYEKSI TREN TIME-SERIES UNTUK INFERENSI LLM)]", text)
        self.assertIn("[6B. ANALISIS KORELASI ISSUE & REKOMENDASI ADAPTIF PER PENYEBAB]", text)
        self.assertEqual(pred["sample_devices_ready"], 1)
        self.assertNotIn("wan_samples_ready", pred)
        self.assertGreaterEqual(pred["high_risk_count"], 1)
        self.assertEqual(
            ctx["live_tests"]["scopes"],
            ["monitoring", "telemetry", "anomaly", "predictive", "adaptive"],
        )

    def test_missing_api_key_returns_safe_error(self):
        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}, clear=False):
            with patch("ai_assistant.load_dotenv"):
                res = ai_assistant.ask_deepseek_noc(
                    "Cek status perangkat",
                    session_override=self.session,
                    run_live_probes=False,
                )
        self.assertFalse(res["success"])
        self.assertIn("DEEPSEEK_API_KEY", res["error"])

    def test_live_diagnostic_probes_execute_readonly_without_db_writes(self):
        devices = self.session.query(Device).order_by(Device.device_id.asc()).all()
        alerts = self.session.query(Alert).filter(Alert.resolved_at.is_(None)).all()
        incidents = self.session.query(IncidentLog).all()
        backups = self.session.query(BackupHistory).all()
        clients = self.session.query(ApClientTelemetry).all()

        def fake_ping(host, count=2, timeout_sec=1):
            if host == "192.168.1.10":
                return True, 2.1, 0.0
            if host == "192.168.1.11":
                return True, 18.0, 0.0
            if host == "192.168.18.1":
                return True, 3.2, 0.0
            return True, 12.0, 0.0

        def fake_telemetry(dev):
            return {
                "hardware": {"firmware": "WC.16.11"},
                "summary": {"total_ports": 28, "up_ports": 10, "down_ports": 18, "total_traffic_mbps": 145.5},
                "resources": {"cpu_pct": 45.0, "memory_pct": 52.0, "rx_errors": 0, "tx_errors": 0, "tx_drops": 0},
                "ports": [],
            }

        fake_wan = {
            "provider": "Biznet Dedicated",
            "interface_name": "ethernet1/3",
            "status": "UP",
            "rx_errors": 0,
            "tx_errors": 0,
            "download_mbps": 120.0,
            "upload_mbps": 80.0,
        }

        with patch("collector.measure_ping_metrics", side_effect=fake_ping), \
             patch("telemetry_helper.get_device_full_telemetry", side_effect=fake_telemetry), \
             patch("collector.poll_wan_status_snmp", return_value=fake_wan), \
             patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-testkey000000000000000000000000"}, clear=False), \
             patch("ai_assistant.load_dotenv"):
            report = ai_assistant.run_live_diagnostic_tests(
                "Uji otomatisasi pemantauan, pengambilan telemetri, deteksi anomali, analisis prediktif, dan optimasi adaptif",
                devices=devices,
                active_alerts=alerts,
                top_clients=clients,
                wan_samples_count=4,
                recent_incidents=incidents,
                recent_backups=backups,
                predictive_analysis={"sample_devices_ready": 1, "cyclic_baseline_ready": False, "cyclic_devices_ready": 1, "high_risk_count": 1, "medium_risk_count": 0},
                issue_analysis={"issue_count": 1, "issues": [{"cause_category": "SECURITY_SESSION_OVERLOAD"}]},
            )

        self.assertEqual(
            report["scopes"],
            ["monitoring", "telemetry", "anomaly", "predictive", "adaptive"],
        )
        self.assertIn("HASIL LIVE TESTING SISTEM", report["context_block"])
        check_names = [c["name"] for c in report["checks"]]
        self.assertIn("Config vs DB Sync (devices.yaml)", check_names)
        self.assertIn("Scheduler & Backup Pipeline", check_names)
        self.assertIn("Link WAN & Internet Probe", check_names)
        self.assertIn("Rule Engine Anomaly Check", check_names)
        self.assertIn("Telemetry Pipeline Freshness", check_names)
        self.assertIn("Predictive Analysis (LLM + Trend)", check_names)
        self.assertIn("Adaptive Perf & Security (Read-Only)", check_names)
        self.assertIn("Ports=10/28 UP", report["context_block"])
        self.assertIn("Link WAN (Biznet Dedicated ethernet1/3", report["context_block"])
        self.assertIn("Gateway(192.168.18.1)=UP(3.2ms)", report["context_block"])
        self.assertIn("IncidentStates(ACTIVE_MONITORING=1", report["context_block"])
        self.assertIn("AP_Synced=1 | AP_Clients=1", report["context_block"])
        self.assertGreaterEqual(len(report["checks"]), 9)
        # Ensure read-only probes did NOT insert extra logs or alerts into DB
        self.assertEqual(self.session.query(Alert).count(), 1)
        self.assertEqual(self.session.query(DeviceStatusLog).count(), 6)
        self.assertEqual(self.session.query(IncidentLog).count(), 1)
        self.assertEqual(self.session.query(BackupHistory).count(), 1)

    def test_ask_deepseek_noc_success_with_history_and_grounding(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.ok = True
        mock_resp.json.return_value = {
            "model": "deepseek-chat",
            "choices": [
                {
                    "message": {
                        "content": "**Ringkasan**: `FW-PA220-1` CPU 82.0% (alert aktif). Prediksi: `SW-2930F-HO` tren CPU naik."
                    }
                }
            ],
            "usage": {"total_tokens": 320},
        }

        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-testkey000000000000000000000000"}, clear=False):
            with patch("ai_assistant.load_dotenv"):
                with patch("collector.measure_ping_metrics", return_value=(True, 2.0, 0.0)), \
                     patch("telemetry_helper.get_device_full_telemetry", return_value={"hardware": {"firmware": "WC.16"}, "summary": {"total_ports": 28, "up_ports": 8, "down_ports": 20, "total_traffic_mbps": 50.0}, "resources": {"cpu_pct": 40.0, "memory_pct": 50.0, "rx_errors": 0, "tx_errors": 0, "tx_drops": 0}, "ports": []}), \
                     patch("collector.poll_wan_status_snmp", return_value={"provider": "Biznet", "interface_name": "ethernet1/3", "status": "UP", "rx_errors": 0, "tx_errors": 0}), \
                     patch("ai_assistant.requests.post", return_value=mock_resp) as mock_post:
                    res = ai_assistant.ask_deepseek_noc(
                        "Uji otomatisasi pemantauan, pengambilan telemetri, dan deteksi anomali jaringan sekarang",
                        history=[
                            {"role": "user", "content": "Halo"},
                            {"role": "assistant", "content": "Siap membantu NOC."},
                            {"role": "system", "content": "should be stripped"},
                        ],
                        source="web",
                        session_override=self.session,
                    )

        self.assertTrue(res["success"])
        self.assertIn("FW-PA220-1", res["reply"])
        self.assertTrue(len(res["live_tests"]["checks"]) >= 5)
        sent_payload = mock_post.call_args.kwargs["json"]
        self.assertEqual(sent_payload["model"], "deepseek-chat")
        # System + 2 valid history items + current user prompt = 4 messages
        self.assertEqual(len(sent_payload["messages"]), 4)
        self.assertIn("HASIL LIVE TESTING SISTEM", sent_payload["messages"][0]["content"])
        self.assertIn("SW-2930F-HO", sent_payload["messages"][0]["content"])
        self.assertIn("DETEKSI ANOMALI RULE-BASED", sent_payload["messages"][0]["content"])
        self.assertIn("STATE MACHINE 10 MENIT", sent_payload["messages"][0]["content"])

    def test_flask_ai_endpoints_e2e(self):
        import app as agiva_app

        agiva_app.app.config["TESTING"] = True
        client = agiva_app.app.test_client()

        # Unauthenticated requests must be rejected with 401
        unauth_res = client.post("/api/ai/prompt", json={"prompt": "cek status"})
        self.assertEqual(unauth_res.status_code, 401)

        with client.session_transaction() as sess:
            sess["logged_in"] = True
            sess["username"] = "admin"

        # Empty prompt -> 400
        empty_res = client.post("/api/ai/prompt", json={"prompt": "   "})
        self.assertEqual(empty_res.status_code, 400)

        # Authenticated valid prompt -> 200 (with mocked DeepSeek call + isolated DB session)
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.ok = True
        mock_resp.json.return_value = {
            "model": "deepseek-chat",
            "choices": [{"message": {"content": "Semua kondisi terpantau baik."}}],
            "usage": {"total_tokens": 110},
        }

        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-testkey000000000000000000000000"}, clear=False):
            with patch("ai_assistant.load_dotenv"):
                with patch("ai_assistant.db_session", return_value=self.session):
                    with patch("collector.measure_ping_metrics", return_value=(True, 2.5, 0.0)), \
                         patch("telemetry_helper.get_device_full_telemetry", return_value={"hardware": {"firmware": "WC.16"}, "summary": {"total_ports": 28, "up_ports": 8, "down_ports": 20, "total_traffic_mbps": 50.0}, "resources": {"cpu_pct": 40.0, "memory_pct": 50.0, "rx_errors": 0, "tx_errors": 0, "tx_drops": 0}, "ports": []}), \
                         patch("collector.poll_wan_status_snmp", return_value={"provider": "Biznet", "interface_name": "ethernet1/3", "status": "UP", "rx_errors": 0, "tx_errors": 0}), \
                         patch("ai_assistant.requests.post", return_value=mock_resp):
                        status_res = client.get("/api/ai/status")
                        self.assertEqual(status_res.status_code, 200)
                        self.assertTrue(status_res.get_json()["configured"])

                        prompt_res = client.post(
                            "/api/ai/prompt",
                            json={"prompt": "Bagaimana kondisi jaringan sekarang?"},
                        )
                        self.assertEqual(prompt_res.status_code, 200)
                        body = prompt_res.get_json()
                        self.assertTrue(body["success"])
                        self.assertIn("terpantau baik", body["reply"])
                        self.assertIn("live_tests", body)
                        self.assertGreaterEqual(len(body["live_tests"]["checks"]), 1)

    def test_project_file_reader_reads_allowed_and_blocks_secrets(self):
        files_idx = ai_assistant.list_safe_project_files()
        self.assertIn("devices.yaml", files_idx)
        self.assertIn("requirements.txt", files_idx)
        self.assertIn("templates/alerts.html", files_idx)
        self.assertNotIn(".env", files_idx)
        self.assertFalse(any(p.startswith("backups/") or p.startswith("venv/") for p in files_idx))

        ctx = ai_assistant.build_project_files_context(
            "Tolong baca devices.yaml, requirements.txt, dan templates/alerts.html, serta coba baca .env dan backups/"
        )
        self.assertIn("devices.yaml", ctx["read_files"])
        self.assertIn("requirements.txt", ctx["read_files"])
        self.assertIn("templates/alerts.html", ctx["read_files"])
        self.assertEqual(ctx["blocked_count"], 2)
        self.assertIn("SW-2930F-HO", ctx["context_block"])
        self.assertIn("Flask>=", ctx["context_block"])
        self.assertIn("[BLOCKED] File `.env`", ctx["context_block"])
        self.assertIn("[BLOCKED] Folder `backups/`", ctx["context_block"])

        # .env.example is allowed and must not trigger the .env block
        example_ctx = ai_assistant.build_project_files_context("Cek isi .env.example")
        self.assertIn(".env.example", example_ctx["read_files"])
        self.assertEqual(example_ctx["blocked_count"], 0)

        # Auto-load by 5 scopes without explicit filenames
        scopes = ai_assistant.detect_test_scopes(
            "Uji otomatisasi pemantauan, pengambilan data telemetri, deteksi anomali, analisis prediktif, dan optimasi adaptif"
        )
        self.assertEqual(
            scopes,
            ["monitoring", "telemetry", "anomaly", "predictive", "adaptive"],
        )

        auto_ctx = ai_assistant.build_project_files_context(
            "Lakukan pengujian 5 pilar sistem AGIVA",
            scopes=scopes,
        )
        self.assertIn("devices.yaml", auto_ctx["auto_loaded_files"])
        self.assertIn("collector.py", auto_ctx["auto_loaded_files"])
        self.assertIn("backup_service.py", auto_ctx["auto_loaded_files"])
        self.assertIn("telemetry_helper.py", auto_ctx["auto_loaded_files"])
        self.assertIn("rule_engine.py", auto_ctx["auto_loaded_files"])
        self.assertIn("models.py", auto_ctx["auto_loaded_files"])
        self.assertIn("def load_inventory", auto_ctx["context_block"])
        self.assertIn("def run_polling_cycle", auto_ctx["context_block"])
        self.assertIn("def trigger_alert_with_antispam", auto_ctx["context_block"])
        self.assertIn("class IncidentLog", auto_ctx["context_block"])
        self.assertIn("AUTO-READ SESUAI SCOPE", auto_ctx["context_block"])

    def test_diagnosis_and_advisory_prompt_scopes_and_system_prompt(self):
        scopes = ai_assistant.detect_test_scopes(
            "Ada issue performa lambat dan keamanan di klien Wi-Fi, jelaskan penyebabnya, prediksi risikonya, dan beri saran optimasi adaptif"
        )
        self.assertIn("telemetry", scopes)
        self.assertIn("anomaly", scopes)
        self.assertIn("predictive", scopes)
        self.assertIn("adaptive", scopes)
        self.assertIn("Mode A — Laporan Pengujian / Audit 5 Pilar", ai_assistant.SYSTEM_PROMPT)
        self.assertIn("Mode B", ai_assistant.SYSTEM_PROMPT)
        self.assertIn("Analisis Prediktif Berbasis LLM", ai_assistant.SYSTEM_PROMPT)
        self.assertIn("rekomendasi manual (read-only)", ai_assistant.SYSTEM_PROMPT)

    def test_predictive_analysis_computes_slope_and_eta_for_llm(self):
        devices = self.session.query(Device).order_by(Device.device_id.asc()).all()
        dev1 = devices[0]
        logs_dev1 = (
            self.session.query(DeviceStatusLog)
            .filter(DeviceStatusLog.device_id == dev1.device_id)
            .order_by(DeviceStatusLog.timestamp.asc())
            .all()
        )
        pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: logs_dev1},
        )
        self.assertEqual(pred["sample_devices_ready"], 1)
        self.assertFalse(any(s["target"] == "WAN Biznet" for s in pred["signals"]))
        self.assertGreaterEqual(pred["high_risk_count"], 1)
        cpu_sig = next(
            (s for s in pred["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "CPU"),
            None,
        )
        self.assertIsNotNone(cpu_sig)
        self.assertEqual(cpu_sig["risk_level"], "HIGH")
        self.assertGreater(cpu_sig["slope_per_min"], 2.0)
        self.assertIsNotNone(cpu_sig["eta_crit_min"])
        self.assertIn("ANALISIS PREDIKTIF", pred["context_block"])

        # Insufficient samples should gracefully warn LLM instead of fabricating numbers
        empty_pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={},
        )
        self.assertEqual(empty_pred["sample_devices_ready"], 0)
        self.assertEqual(empty_pred["signals"], [])
        self.assertIn("Belum cukup sampel historis", empty_pred["context_block"])

    def test_adaptive_issue_analysis_matches_specific_causes(self):
        # 1) Baseline seeded DB: FW-PA220-1 HIGH_CPU + 42 sessions -> SECURITY_SESSION_OVERLOAD,
        #    and SW-2930F-HO DeltaErr > 0 -> PHYSICAL_INTERFACE_ERROR
        ctx = ai_assistant.build_telemetry_context(
            "Ada issue performa dan keamanan, jelaskan kenapanya dan beri rekomendasi",
            session_override=self.session,
        )
        analysis = ctx["issue_analysis"]
        self.assertGreaterEqual(analysis["issue_count"], 2)
        categories = {item["target"]: item["cause_category"] for item in analysis["issues"]}
        self.assertEqual(categories.get("FW-PA220-1"), "SECURITY_SESSION_OVERLOAD")
        self.assertEqual(categories.get("SW-2930F-HO"), "PHYSICAL_INTERFACE_ERROR")
        self.assertIn("[6B. ANALISIS KORELASI ISSUE & REKOMENDASI ADAPTIF PER PENYEBAB]", ctx["context_text"])

        by_target = {item["target"]: item for item in analysis["issues"]}
        self.assertTrue(any("FW-PA220-1" in r and "session" in r.lower() for r in by_target["FW-PA220-1"]["recommendations"]))
        self.assertTrue(any("SFP" in r or "kabel" in r.lower() for r in by_target["SW-2930F-HO"]["recommendations"]))

        # 2) Latency issue caused by WAN saturation + top L7 client (no port errors)
        now = datetime.now()
        dev_clean = Device(
            name="SW-CLEAN-TEST",
            ip_address="192.168.1.99",
            vendor="Aruba",
            site="HO",
            status="UP",
            cpu_usage=20.0,
            mem_usage=30.0,
            latency_ms=45.0,
            packet_loss=0.0,
            last_polled=now,
        )
        wan_sat = WanStatusLog(
            timestamp=now,
            interface_name="ethernet1/3",
            provider="Biznet",
            status="UP",
            download_mbps=92.0,
            upload_mbps=30.0,
            total_mbps=122.0,
            latency_ms=48.0,
            gateway_latency_ms=3.0,
            packet_loss=0.0,
            rx_errors=0,
            tx_errors=0,
        )
        top_client = ApClientTelemetry(
            ap_name="AP-HO-LT2",
            client_ip="192.168.10.45",
            hostname="laptop-finance-01",
            vendor="Intel",
            total_mbps=65.0,
            top_app="YouTube",
            sessions=15,
            status="Active",
            last_seen=now,
        )
        sat_result = ai_assistant.analyze_active_issues_context(
            devices=[dev_clean],
            device_logs_map={},
            wan_logs_asc=[wan_sat],
            active_alerts=[],
            top_clients=[top_client],
            user_prompt="Kenapa jaringan lambat?",
        )
        self.assertGreaterEqual(sat_result["issue_count"], 1)
        self.assertEqual(sat_result["issues"][0]["cause_category"], "BANDWIDTH_SATURATION_CLIENT")
        self.assertTrue(any("192.168.10.45" in r and "YouTube" in r for r in sat_result["issues"][0]["recommendations"]))

        # 3) Latency issue caused by upstream ISP (no high client, low gateway latency, high internet latency)
        wan_isp = WanStatusLog(
            timestamp=now,
            interface_name="ethernet1/3",
            provider="Biznet",
            status="UP",
            download_mbps=12.0,
            upload_mbps=5.0,
            total_mbps=17.0,
            latency_ms=65.0,
            gateway_latency_ms=2.0,
            packet_loss=2.0,
            rx_errors=0,
            tx_errors=0,
        )
        isp_result = ai_assistant.analyze_active_issues_context(
            devices=[dev_clean],
            device_logs_map={},
            wan_logs_asc=[wan_isp],
            active_alerts=[],
            top_clients=[],
            user_prompt="Kenapa latency internet tinggi?",
        )
        self.assertEqual(isp_result["issues"][0]["cause_category"], "ISP_UPSTREAM_DEGRADATION")
        self.assertTrue(any("Biznet" in r for r in isp_result["issues"][0]["recommendations"]))

    def test_flask_ai_prompt_forwards_issue_context_and_returns_issue_analysis(self):
        import app as agiva_app

        agiva_app.app.config["TESTING"] = True
        client = agiva_app.app.test_client()
        with client.session_transaction() as sess:
            sess["logged_in"] = True
            sess["username"] = "admin"

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.ok = True
        mock_resp.json.return_value = {
            "model": "deepseek-chat",
            "choices": [{"message": {"content": "Penyebabnya beban session firewall; rekomendasi audit policy."}}],
            "usage": {"total_tokens": 150},
        }

        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-testkey000000000000000000000000"}, clear=False):
            with patch("ai_assistant.load_dotenv"):
                with patch("ai_assistant.db_session", return_value=self.session):
                    with patch("collector.measure_ping_metrics", return_value=(True, 2.5, 0.0)), \
                         patch("telemetry_helper.get_device_full_telemetry", return_value={"hardware": {"firmware": "WC.16"}, "summary": {"total_ports": 28, "up_ports": 8, "down_ports": 20, "total_traffic_mbps": 50.0}, "resources": {"cpu_pct": 40.0, "memory_pct": 50.0, "rx_errors": 0, "tx_errors": 0, "tx_drops": 0}, "ports": []}), \
                         patch("collector.poll_wan_status_snmp", return_value={"provider": "Biznet", "interface_name": "ethernet1/3", "status": "UP", "rx_errors": 0, "tx_errors": 0}), \
                         patch("ai_assistant.requests.post", return_value=mock_resp) as mock_post:
                        status_res = client.get("/api/ai/status")
                        self.assertEqual(status_res.status_code, 200)
                        status_body = status_res.get_json()
                        self.assertIn("predictive_analysis", status_body)
                        self.assertIn("issue_analysis", status_body)
                        self.assertGreaterEqual(status_body["issue_analysis"]["issue_count"], 1)

                        prompt_res = client.post(
                            "/api/ai/prompt",
                            json={
                                "prompt": "Analisa issue HIGH_CPU pada FW-PA220-1",
                                "issue_context": {
                                    "source_type": "alert",
                                    "alert_id": 1,
                                    "device_name": "FW-PA220-1",
                                    "device_ip": "192.168.1.11",
                                    "severity": "WARNING",
                                    "issue_type": "HIGH_CPU",
                                    "message": "CPU utilization reached 82.0% on FW-PA220-1",
                                },
                            },
                        )
                        self.assertEqual(prompt_res.status_code, 200)
                        body = prompt_res.get_json()
                        self.assertTrue(body["success"])
                        self.assertIn("predictive_analysis", body)
                        self.assertIn("issue_analysis", body)
                        self.assertGreaterEqual(body["issue_analysis"]["issue_count"], 1)
                        sys_msg = mock_post.call_args.kwargs["json"]["messages"][0]["content"]
                        self.assertIn("[FOKUS ISSUE OPERATOR]", sys_msg)
                        self.assertIn("[6A. ANALISIS PREDIKTIF", sys_msg)
                        self.assertIn("[6B. ANALISIS KORELASI ISSUE & REKOMENDASI ADAPTIF PER PENYEBAB]", sys_msg)

    def test_predictive_cyclic_baseline_anomaly_rush_hour_and_fallback(self):
        devices = self.session.query(Device).order_by(Device.device_id.asc()).all()
        dev1 = devices[0]

        # 1) Fallback otomatis jika histori hari sebelumnya < 2 hari
        logs_dev1 = (
            self.session.query(DeviceStatusLog)
            .filter(DeviceStatusLog.device_id == dev1.device_id)
            .order_by(DeviceStatusLog.timestamp.asc())
            .all()
        )
        fallback_pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: logs_dev1},
            session=self.session,
        )
        self.assertFalse(fallback_pred["cyclic_baseline_ready"])
        self.assertIn("Fallback Regresi Linear Jangka Pendek", fallback_pred["context_block"])

        # 2) Seed 6 hari kerja + 2 akhir pekan:
        #    - jam 23:00 (normal sepi CPU ~18%) + jam 00:00-01:00 (lonjakan backup malam CPU ~68%)
        #    - jam 10:00 (jam sibuk pagi CPU ~62%) + jam 11:00 (CPU ~82%)
        ref_night = datetime(2026, 12, 9, 23, 10, 0)  # Rabu (Hari Kerja)
        for day_offset in range(1, 9):
            hist_day = ref_night - timedelta(days=day_offset)
            is_wknd = hist_day.weekday() >= 5
            cpu_val_23 = 10.0 if is_wknd else 18.0
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=hist_day.replace(hour=23, minute=0),
                    status="UP",
                    cpu_usage=cpu_val_23,
                    mem_usage=40.0,
                    latency_ms=2.0,
                )
            )
            # Window 1-2 jam ke depan (00:00 & 01:00) -> antisipasi lonjakan job malam hari kerja
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=(hist_day + timedelta(hours=1)).replace(minute=15),
                    status="UP",
                    cpu_usage=68.0 if not is_wknd else 12.0,
                    mem_usage=45.0,
                    latency_ms=3.0,
                )
            )
            # Jam sibuk siang 10:00 (CPU ~62%) dan antisipasi jam 11:00 (CPU ~82%)
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=hist_day.replace(hour=10, minute=0),
                    status="UP",
                    cpu_usage=62.0 + (day_offset % 3),
                    mem_usage=55.0,
                    latency_ms=4.0,
                )
            )
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=hist_day.replace(hour=11, minute=15),
                    status="UP",
                    cpu_usage=82.0 if not is_wknd else 20.0,
                    mem_usage=60.0,
                    latency_ms=5.0,
                )
            )
        self.session.commit()

        # Sampel terkini jam 23:00 -> CPU 55% (di bawah threshold statis 80%, tapi jauh di atas baseline 18%)
        recent_dev_night = [
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_night - timedelta(minutes=(3 - idx) * 2),
                status="UP",
                cpu_usage=55.0,
                mem_usage=40.0,
                latency_ms=2.1,
            )
            for idx in range(4)
        ]
        night_pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: recent_dev_night},
            session=self.session,
            reference_time=ref_night,
        )
        self.assertTrue(night_pred["cyclic_baseline_ready"])
        self.assertGreaterEqual(night_pred["cyclic_devices_ready"], 1)
        self.assertIn("Mode: Hybrid", night_pred["context_block"])
        self.assertFalse(any(s["target"] == "WAN Biznet" for s in night_pred["signals"]))

        cpu_night = next(
            (s for s in night_pred["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "CPU"),
            None,
        )
        self.assertIsNotNone(cpu_night)
        self.assertIsNotNone(cpu_night["cyclic_baseline"])
        self.assertEqual(cpu_night["cyclic_baseline"]["day_scope"], "Hari Kerja")
        self.assertAlmostEqual(cpu_night["cyclic_baseline"]["avg"], 18.0, delta=0.5)
        self.assertGreaterEqual(cpu_night["cyclic_baseline"]["z_score"], 5.0)
        self.assertEqual(cpu_night["cyclic_baseline"]["baseline_status"], "ANOMALY_ABOVE")
        self.assertEqual(cpu_night["risk_level"], "MEDIUM")
        self.assertTrue(cpu_night["cyclic_baseline"]["next_rush_expected"])
        self.assertIn("Antisipasi 1-2j", cpu_night["summary"])

        # 3) Uji jam sibuk pagi 10:00 -> CPU 65% sesuai pola jam kerja (rata-rata ~63%) + antisipasi jam 11:00 (~82%)
        ref_morning = datetime(2026, 12, 9, 10, 10, 0)
        recent_dev_morning = [
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_morning - timedelta(minutes=(3 - idx) * 2),
                status="UP",
                cpu_usage=64.0 + idx * 0.3,
                mem_usage=55.0,
                latency_ms=4.0,
            )
            for idx in range(4)
        ]
        morning_pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: recent_dev_morning},
            session=self.session,
            reference_time=ref_morning,
        )
        cpu_morning = next(
            (s for s in morning_pred["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "CPU"),
            None,
        )
        self.assertIsNotNone(cpu_morning)
        self.assertEqual(cpu_morning["cyclic_baseline"]["baseline_status"], "EXPECTED_PEAK_PATTERN")
        self.assertTrue(cpu_morning["cyclic_baseline"]["next_rush_expected"])
        self.assertGreaterEqual(cpu_morning["cyclic_baseline"]["next_avg"], 80.0)
        self.assertIn("sesuai pola jam sibuk harian", cpu_morning["summary"])

    def test_predictive_packet_loss_and_host_down_signals(self):
        devices = self.session.query(Device).order_by(Device.device_id.asc()).all()
        dev1 = devices[0]
        ref_now = datetime(2026, 12, 10, 14, 10, 0)

        # Seed 4 hari historis jam 14:00 (0% loss, 0% down) & jam 15:00 (riwayat gangguan/reboot 25% down)
        for day_offset in range(1, 5):
            d = ref_now - timedelta(days=day_offset)
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=d.replace(hour=14, minute=0),
                    status="UP",
                    cpu_usage=25.0,
                    mem_usage=40.0,
                    latency_ms=2.0,
                    packet_loss=0.0,
                )
            )
            self.session.add(
                DeviceStatusLog(
                    device_id=dev1.device_id,
                    timestamp=d.replace(hour=15, minute=10),
                    status="DOWN" if day_offset % 2 == 0 else "UP",
                    cpu_usage=0.0 if day_offset % 2 == 0 else 25.0,
                    mem_usage=0.0 if day_offset % 2 == 0 else 40.0,
                    latency_ms=0.0 if day_offset % 2 == 0 else 2.0,
                    packet_loss=100.0 if day_offset % 2 == 0 else 0.0,
                )
            )
        self.session.commit()

        # Kondisi terkini: Packet Loss menanjak (2% -> 14%) dan Host Down flapping (2 sampel DOWN lalu UP)
        recent_logs = [
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_now - timedelta(minutes=8),
                status="UP",
                cpu_usage=25.0,
                mem_usage=40.0,
                latency_ms=2.0,
                packet_loss=2.0,
            ),
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_now - timedelta(minutes=6),
                status="DOWN",
                cpu_usage=25.0,
                mem_usage=40.0,
                latency_ms=2.0,
                packet_loss=6.0,
            ),
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_now - timedelta(minutes=4),
                status="DOWN",
                cpu_usage=25.0,
                mem_usage=40.0,
                latency_ms=2.0,
                packet_loss=10.0,
            ),
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=ref_now - timedelta(minutes=2),
                status="UP",
                cpu_usage=25.0,
                mem_usage=40.0,
                latency_ms=2.0,
                packet_loss=14.0,
            ),
        ]

        pred = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: recent_logs},
            session=self.session,
            reference_time=ref_now,
        )
        loss_sig = next(
            (s for s in pred["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "Packet Loss"),
            None,
        )
        down_sig = next(
            (s for s in pred["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "Host Down"),
            None,
        )
        self.assertIsNotNone(loss_sig)
        self.assertEqual(loss_sig["risk_level"], "HIGH")
        self.assertGreater(loss_sig["slope_per_min"], 1.5)
        self.assertEqual(loss_sig["cyclic_baseline"]["baseline_status"], "ANOMALY_ABOVE")

        self.assertIsNotNone(down_sig)
        self.assertEqual(down_sig["risk_level"], "MEDIUM")
        self.assertIn("flapping", down_sig["summary"])
        self.assertTrue(down_sig["cyclic_baseline"]["next_rush_expected"])
        self.assertTrue(loss_sig.get("recommended_actions"))
        self.assertTrue(down_sig.get("recommended_actions"))
        self.assertIn("Solusi/Tindakan(ReadOnly):", pred["context_block"])

    def test_predictive_actions_and_mode_c_guidance(self):
        self.assertIn("Mode C", ai_assistant.SYSTEM_PROMPT)
        self.assertIn('JANGAN PERNAH menuliskan kata/judul "Mode A", "Mode B", atau "Mode C"', ai_assistant.SYSTEM_PROMPT)
        self.assertIn("Hasil Prediksi ke Depan", ai_assistant.SYSTEM_PROMPT)
        self.assertIn("Solusi & Tindakan yang Bisa Dilakukan", ai_assistant.SYSTEM_PROMPT)

        scopes = ai_assistant.detect_test_scopes(
            "Lakukan analisis prediksi kondisi jaringan ke depan beserta solusi dan tindakan yang bisa kita lakukan"
        )
        self.assertIn("predictive", scopes)
        self.assertIn("adaptive", scopes)

        # Verify UI quick prompt in static/js/ai_assistant.js asks concisely for predictions + solutions/actions
        js_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "static",
            "js",
            "ai_assistant.js",
        )
        with open(js_path, "r", encoding="utf-8") as fh:
            js_src = fh.read()
        self.assertIn("hasil prediksinya beserta solusi dan tindakan yang bisa kita lakukan", js_src)

        # High-risk CPU + latency trend with top client saturation should generate concrete actions in [6A]
        devices = self.session.query(Device).order_by(Device.device_id.asc()).all()
        dev1 = devices[0]
        logs_dev1 = (
            self.session.query(DeviceStatusLog)
            .filter(DeviceStatusLog.device_id == dev1.device_id)
            .order_by(DeviceStatusLog.timestamp.asc())
            .all()
        )
        top_clients = self.session.query(ApClientTelemetry).all()
        wan_logs = self.session.query(WanStatusLog).order_by(WanStatusLog.timestamp.asc()).all()

        pred_risk = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: logs_dev1},
            wan_logs_asc=wan_logs,
            top_clients=top_clients,
        )
        cpu_sig = next(
            (s for s in pred_risk["signals"] if s["target"] == "SW-2930F-HO" and s["metric"] == "CPU"),
            None,
        )
        self.assertIsNotNone(cpu_sig)
        self.assertTrue(len(cpu_sig["recommended_actions"]) >= 1)
        self.assertIn("Solusi/Tindakan(ReadOnly):", pred_risk["context_block"])

        # All-LOW stable device should still emit preventive guidance in [6A]
        now = datetime.now()
        stable_logs = [
            DeviceStatusLog(
                device_id=dev1.device_id,
                timestamp=now - timedelta(minutes=(3 - i) * 2),
                status="UP",
                cpu_usage=15.0,
                mem_usage=30.0,
                latency_ms=1.2,
                packet_loss=0.0,
            )
            for i in range(4)
        ]
        pred_stable = ai_assistant.build_predictive_context(
            devices=devices,
            device_logs_map={dev1.device_id: stable_logs},
        )
        self.assertEqual(pred_stable["high_risk_count"], 0)
        self.assertEqual(pred_stable["medium_risk_count"], 0)
        self.assertIn("TindakanPreventifUmum(ReadOnly):", pred_stable["context_block"])


if __name__ == "__main__":
    unittest.main()
