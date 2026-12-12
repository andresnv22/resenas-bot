"""Pruebas automatizadas del bot de reseñas Google y alertas Telegram."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app  # noqa: E402


class ReviewsBotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_reviews.sqlite3"
        self.cfg = {
            "db_path": self.db_path,
            "api_token": "secret-token-123",
            "webhook_secret": "hmac-secret-abc",
            "verify_token": "meta-verify-999",
            "google_place_id": "ChIJd8BlQ2BZwokRAFUEcm_qrcA",
            "google_review_url": app.build_review_url("ChIJd8BlQ2BZwokRAFUEcm_qrcA"),
            "business_name": "Consultorio Norte",
            "language": "es",
            "cooldown_days": 90,
            "delay_minutes": 120,
            "nudge_hours": 48,
            "whatsapp_token": "",
            "whatsapp_phone_id": "",
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "smtp_host": "",
            "smtp_port": 587,
            "smtp_user": "",
            "smtp_pass": "",
            "calendar_ics_url": "",
        }
        app.initialize(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_google_place_id_review_url_builder(self) -> None:
        url = app.build_review_url("ChIJd8BlQ2BZwokRAFUEcm_qrcA")
        self.assertEqual(url, "https://search.google.com/local/writereview?placeid=ChIJd8BlQ2BZwokRAFUEcm_qrcA")
        custom = app.build_review_url("ChIJ...", "https://g.page/r/custom/review")
        self.assertEqual(custom, "https://g.page/r/custom/review")

    def test_extract_meta_official_whatsapp_webhook_payload(self) -> None:
        meta_payload = {
            "object": "whatsapp_business_account",
            "entry": [
                {
                    "changes": [
                        {
                            "value": {
                                "messages": [
                                    {"from": "573001112233", "type": "text", "text": {"body": "5 excelente"}},
                                    {
                                        "from": "573009998877",
                                        "type": "interactive",
                                        "interactive": {"button_reply": {"id": "rate_2", "title": "2 estrellas"}},
                                    },
                                ]
                            }
                        }
                    ]
                }
            ],
        }
        items = app.extract_meta_whatsapp_messages(meta_payload)
        self.assertEqual(items, [("573001112233", "5 excelente"), ("573009998877", "2 estrellas")])

    def test_hmac_signature_validation(self) -> None:
        raw = b'{"visit_id":"v1"}'
        sig = "sha256=" + hmac.new(b"hmac-secret-abc", raw, hashlib.sha256).hexdigest()
        self.assertTrue(app.verify_hmac_signature("hmac-secret-abc", raw, sig))
        self.assertFalse(app.verify_hmac_signature("hmac-secret-abc", raw, "sha256=bad"))

    def test_positive_reply_sends_official_place_id_url(self) -> None:
        app.register_completed_visit(
            {"visit_id": "v1", "customer_name": "Laura Méndez", "phone": "+573001112233", "service_name": "Limpieza", "delay_minutes": 0},
            self.cfg,
            now=1000.0,
        )
        app.dispatch_due_requests(self.cfg, now=1000.0)
        res = app.process_customer_reply("+573001112233", "5 ⭐ todo súper bien", self.cfg, now=1060.0)
        self.assertEqual(res["route"], "google_review")
        self.assertIn("search.google.com/local/writereview?placeid=ChIJd8BlQ2BZwokRAFUEcm_qrcA", res["reply"])

    def test_negative_reply_sends_telegram_inline_button_and_callback_resolves(self) -> None:
        cfg = dict(self.cfg, telegram_bot_token="bot123", telegram_chat_id="999")
        app.register_completed_visit(
            {"visit_id": "v2", "customer_name": "Carlos Ruiz", "phone": "+573002223344", "service_name": "Consulta", "delay_minutes": 0},
            cfg,
            now=1000.0,
        )
        app.dispatch_due_requests(cfg, now=1000.0)
        with mock.patch("app.post_json", return_value=(True, "HTTP 200")) as mocked:
            res = app.process_customer_reply("+573002223344", "2 - me hicieron esperar 40 minutos", cfg, now=1100.0)
        self.assertEqual(res["route"], "private_alert")
        self.assertEqual(res["alert_status"], "sent")
        self.assertNotIn("writereview", res["reply"])
        payload = mocked.call_args[0][1]
        cb_data = payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        self.assertTrue(cb_data.startswith("res_ok:"))

        msg = app.handle_telegram_callback(cb_data, cfg)
        self.assertIn("marcada como atendida", msg)
        self.assertEqual(app.get_overview(cfg)["counts"]["unresolved"], 0)

    def test_cooldown_and_opt_out(self) -> None:
        app.register_completed_visit(
            {"visit_id": "vc1", "customer_name": "Ana", "phone": "+573005551122", "service_name": "Control", "delay_minutes": 0},
            self.cfg,
            now=10_000.0,
        )
        app.dispatch_due_requests(self.cfg, now=10_000.0)
        v2, _ = app.register_completed_visit(
            {"visit_id": "vc2", "customer_name": "Ana", "phone": "+573005551122", "service_name": "Control 2", "delay_minutes": 0},
            self.cfg,
            now=10_000.0 + 3 * 86400,
        )
        self.assertEqual(v2["skip_reason"], "cooldown")

        res = app.process_customer_reply("+573005551122", "STOP", self.cfg, now=10_500.0)
        self.assertEqual(res["route"], "opted_out")
        v3, _ = app.register_completed_visit(
            {"visit_id": "vc3", "customer_name": "Ana", "phone": "+573005551122", "service_name": "Control 3", "delay_minutes": 0},
            self.cfg,
            now=100_000_000.0,
        )
        self.assertEqual(v3["skip_reason"], "opted_out")

    def test_48h_nudge_fires_once(self) -> None:
        app.register_completed_visit(
            {"visit_id": "vn1", "customer_name": "Mateo", "phone": "+573007778899", "service_name": "Cita", "delay_minutes": 0},
            self.cfg,
            now=1000.0,
        )
        self.assertEqual(len(app.dispatch_due_requests(self.cfg, now=1000.0)), 1)
        self.assertEqual(app.dispatch_due_requests(self.cfg, now=1000.0 + 24 * 3600), [])
        nudge = app.dispatch_due_requests(self.cfg, now=1000.0 + 49 * 3600)
        self.assertEqual(len(nudge), 1)
        self.assertEqual(nudge[0]["kind"], "reminder_48h")
        self.assertEqual(app.dispatch_due_requests(self.cfg, now=1000.0 + 90 * 3600), [])

    def test_csv_import_ics_parser_and_csv_sanitization(self) -> None:
        csv_file = Path(self.tmp.name) / "citas.csv"
        csv_file.write_text("visit_id,customer_name,phone,service_name\nvcsv1,=CMD(),+573008881122,Ortodoncia\n", encoding="utf-8")
        total, created = app.import_csv_visits(csv_file, self.cfg, now=1000.0)
        self.assertEqual((total, created), (1, 1))
        app.dispatch_due_requests(self.cfg, now=1000.0)
        app.process_customer_reply("+573008881122", "5", self.cfg, now=1100.0)
        self.assertIn("'=CMD()", app.export_feedback_csv(self.cfg))

        ics = (
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:evt-1\nSUMMARY:Sofía Rojas - Limpieza\n"
            "DESCRIPTION:Tel +57 300 444 5566\nDTEND:20261201T140000Z\nEND:VEVENT\nEND:VCALENDAR"
        )
        events = app.parse_ics_completed_events(ics, self.cfg, now=1_800_000_000.0)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["visit_id"], "evt-1")

    def test_http_meta_verification_and_endpoints(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(self.cfg))
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/webhook/whatsapp?hub.mode=subscribe&hub.verify_token=meta-verify-999&hub.challenge=CHAL42")
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read().decode("utf-8"), "CHAL42")

            # Post visit via bearer + HMAC
            body1 = json.dumps({"visit_id": "vh1", "customer_name": "Elena", "phone": "+13055550101", "service_name": "Limpieza", "delay_minutes": 0}).encode()
            sig1 = "sha256=" + hmac.new(b"hmac-secret-abc", body1, hashlib.sha256).hexdigest()
            conn.request("POST", "/webhook/cita-completada", body=body1, headers={"Authorization": "Bearer secret-token-123", "Content-Type": "application/json", "X-Hub-Signature-256": sig1})
            r1 = conn.getresponse()
            self.assertEqual(r1.status, 201)
            r1.read()

            # Meta official webhook payload (no bearer needed, uses HMAC)
            meta_body = json.dumps({
                "entry": [{"changes": [{"value": {"messages": [{"from": "13055550101", "type": "text", "text": {"body": "1 pesimo"}}]}}]}]
            }).encode()
            sig2 = "sha256=" + hmac.new(b"hmac-secret-abc", meta_body, hashlib.sha256).hexdigest()
            conn.request("POST", "/webhook/whatsapp", body=meta_body, headers={"Content-Type": "application/json", "X-Hub-Signature-256": sig2})
            r2 = conn.getresponse()
            self.assertEqual(r2.status, 200)
            parsed = json.loads(r2.read().decode("utf-8"))
            self.assertEqual(parsed["processed"][0]["route"], "private_alert")
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


class CalendarImportTests(unittest.TestCase):
    def test_calendar_timezones_cancelled_and_invalid_events(self):
        from datetime import datetime, timezone
        now=datetime(2026,12,12,17,tzinfo=timezone.utc).timestamp()
        def event(uid,end,status="CONFIRMED"):
            return f"BEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:Ana - +573001112233\r\nDTEND;TZID=America/Bogota:{end}\r\nSTATUS:{status}\r\nEND:VEVENT\r\n"
        feed=event("bad","20261312T110000")+event("late","20261212T130000")+event("cancel","20261212T090000","CANCELLED")+event("done","20261212T100000")
        assert [r["visit_id"] for r in app.parse_ics_completed_events(feed,{"delay_minutes":0},now)]==["done"]


if __name__ == "__main__":
    unittest.main(verbosity=2)
