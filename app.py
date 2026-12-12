"""Bot de reseñas Google y alertas privadas en Telegram.

Diseñado para integrarse con APIs reales sin dependencias externas:
- Meta WhatsApp Cloud API (verificación GET hub.challenge, firma HMAC X-Hub-Signature-256 y payload oficial entry/changes/messages)
- Google Places Write-Review URL oficial por Place ID
- Telegram Bot API con botones inline (alertas 1-3★ y comandos /resumen, /pendientes)
- Importación desde CSV (Sheets/POS) o feed iCalendar (.ics) de Google Calendar
- Fallback SMTP (correo) si el negocio aún no tiene WhatsApp Business API
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import re
import smtplib
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
DEFAULT_DB = BASE / "reviews.sqlite3"
MAX_BODY = 65_536

POSITIVE_WORDS = (
    "excelente", "genial", "increible", "increíble", "buenisimo", "buenísimo",
    "super", "súper", "recomendado", "great", "awesome", "amazing", "love",
    "perfect", "wonderful", "fantastic", "happy", "gracias",
)
NEGATIVE_WORDS = (
    "malo", "mala", "pesimo", "pésimo", "horrible", "demora", "tarde", "grosero",
    "caro", "terrible", "awful", "bad", "slow", "rude", "waited", "disappointed",
    "worst", "never again", "queja",
)
OPTOUT_WORDS = ("stop", "unsubscribe", "no mas", "no más", "baja", "cancelar")


def build_review_url(place_id: str = "", direct_url: str = "") -> str:
    """Construye la URL oficial de Google Places para dejar reseña o usa URL directa."""
    if direct_url and direct_url.strip():
        return direct_url.strip()
    pid = (place_id or "").strip()
    if pid:
        return f"https://search.google.com/local/writereview?placeid={urllib.parse.quote(pid)}"
    return "https://search.google.com/local/writereview?placeid=ChIJd8BlQ2BZwokRAFUEcm_qrcA"


def load_config() -> dict[str, Any]:
    place_id = os.environ.get("GOOGLE_PLACE_ID", "ChIJd8BlQ2BZwokRAFUEcm_qrcA")
    direct_url = os.environ.get("GOOGLE_REVIEW_URL", "")
    return {
        "db_path": Path(os.environ.get("REVIEWS_DB_PATH", str(DEFAULT_DB))),
        "api_token": os.environ.get("REVIEWS_API_TOKEN", ""),
        "webhook_secret": os.environ.get("WHATSAPP_APP_SECRET", "") or os.environ.get("REVIEWS_WEBHOOK_SECRET", ""),
        "verify_token": os.environ.get("WHATSAPP_VERIFY_TOKEN", ""),
        "google_place_id": place_id,
        "google_review_url": build_review_url(place_id, direct_url),
        "business_name": os.environ.get("BUSINESS_NAME", "Consultorio Norte"),
        "language": os.environ.get("BOT_LANG", "es"),
        "cooldown_days": int(os.environ.get("COOLDOWN_DAYS", "90")),
        "delay_minutes": int(os.environ.get("CHECKIN_DELAY_MINUTES", "120")),
        "nudge_hours": int(os.environ.get("NUDGE_HOURS", "48")),
        "whatsapp_token": os.environ.get("WHATSAPP_TOKEN", ""),
        "whatsapp_phone_id": os.environ.get("WHATSAPP_PHONE_ID", ""),
        "telegram_bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", ""),
        "telegram_chat_id": os.environ.get("TELEGRAM_CHAT_ID", ""),
        "smtp_host": os.environ.get("SMTP_HOST", ""),
        "smtp_port": int(os.environ.get("SMTP_PORT", "587")),
        "smtp_user": os.environ.get("SMTP_USER", ""),
        "smtp_pass": os.environ.get("SMTP_PASS", ""),
        "calendar_ics_url": os.environ.get("GOOGLE_CALENDAR_ICS_URL", ""),
    }


@contextlib.contextmanager
def connect(db_path: Path | None = None):
    path = db_path or Path(os.environ.get("REVIEWS_DB_PATH", str(DEFAULT_DB)))
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(db_path: Path | None = None) -> None:
    with connect(db_path) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS visits (
                id INTEGER PRIMARY KEY,
                visit_id TEXT NOT NULL UNIQUE,
                customer_name TEXT NOT NULL,
                phone TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                service_name TEXT NOT NULL,
                completed_at REAL NOT NULL,
                send_after REAL NOT NULL,
                sent_at REAL,
                reminder_sent INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'scheduled',
                skip_reason TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY,
                visit_id TEXT NOT NULL REFERENCES visits(visit_id),
                direction TEXT NOT NULL,
                channel TEXT NOT NULL,
                body TEXT NOT NULL,
                delivery_status TEXT NOT NULL DEFAULT 'dry_run',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY,
                visit_id TEXT NOT NULL UNIQUE REFERENCES visits(visit_id),
                rating INTEGER NOT NULL,
                comment TEXT NOT NULL,
                route TEXT NOT NULL,
                alert_status TEXT NOT NULL DEFAULT 'none',
                resolved INTEGER NOT NULL DEFAULT 0,
                resolved_note TEXT,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS opt_outs (
                phone TEXT PRIMARY KEY,
                created_at REAL NOT NULL
            );
            """
        )


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D+", "", raw or "")
    if len(digits) < 7 or len(digits) > 15:
        raise ValueError("Número de teléfono inválido.")
    return f"+{digits}"


def verify_hmac_signature(secret: str, raw_body: bytes, header_sig: str) -> bool:
    if not secret:
        return True
    if not header_sig or not header_sig.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_sig.strip())


def parse_rating(text: str) -> tuple[int | None, str]:
    clean = (text or "").strip()
    if not clean:
        return None, "empty"
    lowered = clean.casefold()
    if any(word in lowered for word in OPTOUT_WORDS):
        return None, "opt_out"

    match = re.search(r"(?<!\d)([1-5])(?:\s*/\s*5|\s*(?:stars?|estrellas?|⭐|★))?(?!\d)", lowered)
    if match:
        return int(match.group(1)), "numeric"

    stars = clean.count("⭐") + clean.count("★")
    if 1 <= stars <= 5:
        return stars, "stars"

    pos = sum(1 for w in POSITIVE_WORDS if w in lowered)
    neg = sum(1 for w in NEGATIVE_WORDS if w in lowered)
    if pos > neg and pos > 0:
        return 5, "sentiment"
    if neg > pos and neg > 0:
        return 2, "sentiment"
    return None, "unclear"


def extract_meta_whatsapp_messages(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Extrae pares (phone, text) del webhook oficial de Meta WhatsApp Cloud API o formato plano."""
    if "phone" in payload and "text" in payload:
        return [(str(payload["phone"]), str(payload["text"]))]

    extracted: list[tuple[str, str]] = []
    for entry in payload.get("entry") or []:
        for change in entry.get("changes") or []:
            value = change.get("value") or {}
            for msg in value.get("messages") or []:
                sender = str(msg.get("from") or "")
                mtype = msg.get("type")
                text = ""
                if mtype == "text":
                    text = str((msg.get("text") or {}).get("body") or "")
                elif mtype == "interactive":
                    inter = msg.get("interactive") or {}
                    reply = inter.get("button_reply") or inter.get("list_reply") or {}
                    text = str(reply.get("title") or reply.get("id") or "")
                elif mtype == "button":
                    text = str((msg.get("button") or {}).get("text") or "")
                if sender and text:
                    extracted.append((sender, text))
    return extracted


def sanitize_csv_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[bool, str]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return False, str(exc)[:240]


def send_email_fallback(to_email: str, subject: str, body: str, cfg: dict[str, Any]) -> str:
    if not to_email or not cfg["smtp_host"] or not cfg["smtp_user"] or not cfg["smtp_pass"]:
        return "dry_run"
    msg = EmailMessage()
    msg["From"] = f"{cfg['business_name']} <{cfg['smtp_user']}>"
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body, charset="utf-8")
    try:
        with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=10) as server:
            server.starttls()
            server.login(cfg["smtp_user"], cfg["smtp_pass"])
            server.send_message(msg)
        return "sent_email"
    except OSError:
        return "failed"


def send_customer_message(phone: str, email: str, body: str, cfg: dict[str, Any]) -> tuple[str, str]:
    """Envía por WhatsApp Cloud API si hay token, o fallback a SMTP si hay correo."""
    if cfg["whatsapp_token"] and cfg["whatsapp_phone_id"]:
        url = f"https://graph.facebook.com/v20.0/{cfg['whatsapp_phone_id']}/messages"
        ok, _ = post_json(
            url,
            {
                "messaging_product": "whatsapp",
                "to": phone.lstrip("+"),
                "type": "text",
                "text": {"body": body},
            },
            headers={"Authorization": f"Bearer {cfg['whatsapp_token']}"},
        )
        return "whatsapp", ("sent" if ok else "failed")
    if email and cfg["smtp_host"] and cfg["smtp_user"]:
        status = send_email_fallback(email, f"{cfg['business_name']} — ¿Cómo te fue hoy?", body, cfg)
        return "email", status
    return "whatsapp", "dry_run"


def send_telegram_owner_alert(
    feedback_id: int,
    visit: dict[str, Any],
    rating: int,
    comment: str,
    cfg: dict[str, Any],
) -> str:
    """Envía alerta privada al Telegram del dueño con botones inline reales."""
    if not cfg["telegram_bot_token"] or not cfg["telegram_chat_id"]:
        return "dry_run"
    text = (
        f"⚠️ Reseña baja ({rating}/5)\n"
        f"Cliente: {visit['customer_name']}\n"
        f"Tel: {visit['phone']}\n"
        f"Servicio: {visit['service_name']}\n"
        f"Mensaje: {comment}"
    )
    payload = {
        "chat_id": cfg["telegram_chat_id"],
        "text": text,
        "reply_markup": {
            "inline_keyboard": [
                [{"text": "✅ Ya lo llamé / Resuelto", "callback_data": f"res_ok:{feedback_id}"}]
            ]
        },
    }
    url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
    ok, _ = post_json(url, payload)
    return "sent" if ok else "failed"


def register_completed_visit(
    data: dict[str, Any],
    cfg: dict[str, Any],
    now: float | None = None,
) -> tuple[dict[str, Any], bool]:
    if not isinstance(data, dict):
        raise ValueError("Se esperaba un objeto JSON.")
    visit_id = str(data.get("visit_id") or "").strip()
    customer_name = str(data.get("customer_name") or "").strip()
    service_name = str(data.get("service_name") or "").strip()
    email = str(data.get("email") or "").strip()
    if not visit_id or len(visit_id) > 100:
        raise ValueError("visit_id inválido.")
    if not customer_name or len(customer_name) > 100:
        raise ValueError("customer_name inválido.")
    if not service_name or len(service_name) > 120:
        raise ValueError("service_name inválido.")
    phone = normalize_phone(str(data.get("phone") or ""))
    delay_minutes = int(data.get("delay_minutes", cfg.get("delay_minutes", 120)))
    if delay_minutes < 0 or delay_minutes > 10080:
        raise ValueError("delay_minutes inválido.")

    ts = time.time() if now is None else float(now)
    with connect(cfg["db_path"]) as db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute("SELECT * FROM visits WHERE visit_id = ?", (visit_id,)).fetchone()
        if existing:
            if (
                existing["customer_name"] != customer_name
                or existing["phone"] != phone
                or existing["service_name"] != service_name
            ):
                raise ValueError("visit_id ya existe con datos diferentes.")
            return dict(existing), False

        opted_out = db.execute("SELECT 1 FROM opt_outs WHERE phone = ?", (phone,)).fetchone()
        cooldown_cutoff = ts - (cfg["cooldown_days"] * 86400)
        recent = db.execute(
            """
            SELECT 1 FROM visits
            WHERE phone = ? AND status IN ('sent', 'replied_positive', 'replied_negative', 'opted_out')
              AND completed_at >= ?
            """,
            (phone, cooldown_cutoff),
        ).fetchone()

        status = "scheduled"
        skip_reason = None
        if opted_out:
            status = "skipped"
            skip_reason = "opted_out"
        elif recent:
            status = "skipped"
            skip_reason = "cooldown"

        send_after = ts + (delay_minutes * 60)
        db.execute(
            """
            INSERT INTO visits (visit_id, customer_name, phone, email, service_name, completed_at, send_after, status, skip_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (visit_id, customer_name, phone, email, service_name, ts, send_after, status, skip_reason),
        )
        row = db.execute("SELECT * FROM visits WHERE visit_id = ?", (visit_id,)).fetchone()
        return dict(row), True


def dispatch_due_requests(cfg: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
    ts = time.time() if now is None else float(now)
    nudge_cutoff = ts - (cfg.get("nudge_hours", 48) * 3600)
    lang = cfg.get("language", "es")
    dispatched: list[dict[str, Any]] = []

    with connect(cfg["db_path"]) as db:
        db.execute("BEGIN IMMEDIATE")
        due = db.execute(
            "SELECT * FROM visits WHERE status = 'scheduled' AND send_after <= ? ORDER BY id ASC",
            (ts,),
        ).fetchall()
        for row in due:
            first_name = row["customer_name"].split()[0]
            if lang == "en":
                body = (
                    f"Hi {first_name}! Thanks for visiting {cfg['business_name']} for your {row['service_name']}. "
                    f"How was your experience today? Reply 1 to 5."
                )
            else:
                body = (
                    f"Hola {first_name}, gracias por venir a {cfg['business_name']} ({row['service_name']}). "
                    f"¿Cómo te fue hoy? Responde del 1 al 5."
                )
            channel, delivery = send_customer_message(row["phone"], row["email"], body, cfg)
            new_status = "sent" if delivery in ("sent", "sent_email", "dry_run") else "send_failed"
            db.execute(
                "UPDATE visits SET status = ?, sent_at = ? WHERE visit_id = ?",
                (new_status, ts, row["visit_id"]),
            )
            db.execute(
                "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'outbound', ?, ?, ?, ?)",
                (row["visit_id"], channel, body, delivery, ts),
            )
            dispatched.append({"visit_id": row["visit_id"], "phone": row["phone"], "kind": "initial", "status": new_status})

        nudges = db.execute(
            """
            SELECT * FROM visits
            WHERE status = 'sent' AND reminder_sent = 0
              AND sent_at IS NOT NULL AND sent_at <= ?
            ORDER BY id ASC
            """,
            (nudge_cutoff,),
        ).fetchall()
        for row in nudges:
            first_name = row["customer_name"].split()[0]
            if lang == "en":
                nudge = f"Quick follow-up from {cfg['business_name']}, {first_name}: how was your visit (1–5)? Reply STOP to opt out."
            else:
                nudge = f"Hola {first_name}, recordatorio rápido de {cfg['business_name']}: ¿cómo calificarías tu cita del 1 al 5? Responde STOP para no recibir más mensajes."
            channel, delivery = send_customer_message(row["phone"], row["email"], nudge, cfg)
            db.execute("UPDATE visits SET reminder_sent = 1 WHERE visit_id = ?", (row["visit_id"],))
            db.execute(
                "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'outbound', ?, ?, ?, ?)",
                (row["visit_id"], channel, nudge, delivery, ts),
            )
            dispatched.append({"visit_id": row["visit_id"], "phone": row["phone"], "kind": "reminder_48h", "status": "nudge_sent"})
    return dispatched


def process_customer_reply(
    phone_raw: str,
    text: str,
    cfg: dict[str, Any],
    now: float | None = None,
) -> dict[str, Any]:
    phone = normalize_phone(phone_raw)
    ts = time.time() if now is None else float(now)
    rating, kind = parse_rating(text)
    lang = cfg.get("language", "es")

    with connect(cfg["db_path"]) as db:
        db.execute("BEGIN IMMEDIATE")
        visit = db.execute(
            """
            SELECT * FROM visits
            WHERE phone = ? AND status IN ('sent', 'needs_clarification')
            ORDER BY id DESC LIMIT 1
            """,
            (phone,),
        ).fetchone()
        if not visit:
            raise LookupError("No hay solicitud activa para este teléfono.")

        v = dict(visit)
        db.execute(
            "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'inbound', 'whatsapp', ?, 'received', ?)",
            (v["visit_id"], text.strip(), ts),
        )

        if kind == "opt_out":
            db.execute("INSERT OR IGNORE INTO opt_outs (phone, created_at) VALUES (?, ?)", (phone, ts))
            reply = "Entendido, no volveremos a escribirte." if lang == "es" else "Understood — we won't send further follow-ups."
            ch, deliv = send_customer_message(phone, v["email"], reply, cfg)
            db.execute("UPDATE visits SET status = 'opted_out' WHERE visit_id = ?", (v["visit_id"],))
            db.execute(
                "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'outbound', ?, ?, ?, ?)",
                (v["visit_id"], ch, reply, deliv, ts),
            )
            return {"visit_id": v["visit_id"], "route": "opted_out", "reply": reply}

        if rating is None:
            reply = (
                "¡Gracias! ¿Nos regalas un número del 1 al 5 para registrarlo?"
                if lang == "es"
                else "Thanks for replying! Could you share a score from 1 to 5?"
            )
            ch, deliv = send_customer_message(phone, v["email"], reply, cfg)
            db.execute("UPDATE visits SET status = 'needs_clarification' WHERE visit_id = ?", (v["visit_id"],))
            db.execute(
                "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'outbound', ?, ?, ?, ?)",
                (v["visit_id"], ch, reply, deliv, ts),
            )
            return {"visit_id": v["visit_id"], "route": "clarification", "reply": reply}

        first_name = v["customer_name"].split()[0]
        if rating >= 4:
            route = "google_review"
            new_status = "replied_positive"
            reply = (
                f"¡Muchas gracias, {first_name}! Si tienes 20 segundos, tu reseña en Google nos ayuda un montón: {cfg['google_review_url']}"
                if lang == "es"
                else f"Thank you so much, {first_name}! Sharing it on Google takes 20 seconds: {cfg['google_review_url']}"
            )
            alert_status = "none"
        else:
            route = "private_alert"
            new_status = "replied_negative"
            reply = (
                f"Gracias por contarnos con sinceridad, {first_name}. Ya le pasé este aviso por privado al encargado para resolverlo contigo hoy."
                if lang == "es"
                else f"Thank you for telling us honestly, {first_name}. I've flagged this privately for our manager to follow up today."
            )
            alert_status = "pending"

        db.execute("UPDATE visits SET status = ? WHERE visit_id = ?", (new_status, v["visit_id"]))
        db.execute(
            """
            INSERT INTO feedback (visit_id, rating, comment, route, alert_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(visit_id) DO UPDATE SET
                rating=excluded.rating, comment=excluded.comment, route=excluded.route,
                alert_status=excluded.alert_status
            """,
            (v["visit_id"], rating, text.strip(), route, alert_status, ts),
        )
        fb_row = db.execute("SELECT id FROM feedback WHERE visit_id = ?", (v["visit_id"],)).fetchone()
        if route == "private_alert" and fb_row:
            alert_status = send_telegram_owner_alert(fb_row["id"], v, rating, text.strip(), cfg)
            db.execute("UPDATE feedback SET alert_status = ? WHERE id = ?", (alert_status, fb_row["id"]))

        ch, deliv = send_customer_message(phone, v["email"], reply, cfg)
        db.execute(
            "INSERT INTO messages (visit_id, direction, channel, body, delivery_status, created_at) VALUES (?, 'outbound', ?, ?, ?, ?)",
            (v["visit_id"], ch, reply, deliv, ts),
        )
        return {
            "visit_id": v["visit_id"],
            "rating": rating,
            "route": route,
            "alert_status": alert_status,
            "reply": reply,
        }


def resolve_alert(feedback_id: int, note: str, cfg: dict[str, Any]) -> dict[str, Any]:
    clean_note = (note or "").strip()[:400]
    with connect(cfg["db_path"]) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM feedback WHERE id = ?", (feedback_id,)).fetchone()
        if not row:
            raise LookupError("Alerta no encontrada.")
        db.execute(
            "UPDATE feedback SET resolved = 1, resolved_note = ? WHERE id = ?",
            (clean_note or "Atendido por el dueño", feedback_id),
        )
        updated = db.execute("SELECT * FROM feedback WHERE id = ?", (feedback_id,)).fetchone()
        return dict(updated)


def handle_telegram_callback(callback_data: str, cfg: dict[str, Any]) -> str:
    if callback_data.startswith("res_ok:"):
        fb_id = int(callback_data.split(":", 1)[1])
        resolve_alert(fb_id, "Resuelto desde Telegram", cfg)
        return f"✅ Alerta #{fb_id} marcada como atendida."
    return "Acción desconocida."


def telegram_summary_text(cfg: dict[str, Any]) -> str:
    with connect(cfg["db_path"]) as db:
        sent = db.execute("SELECT COUNT(*) FROM visits WHERE status NOT IN ('scheduled','skipped')").fetchone()[0]
        pos = db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'google_review'").fetchone()[0]
        neg = db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'private_alert'").fetchone()[0]
        open_neg = db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'private_alert' AND resolved = 0").fetchone()[0]
    return (
        f"📊 {cfg['business_name']}\n"
        f"• Encuestas enviadas: {sent}\n"
        f"• Enviados a Google (4–5★): {pos}\n"
        f"• Alertas privadas (1–3★): {neg} ({open_neg} pendientes)"
    )


def import_csv_visits(csv_path: Path, cfg: dict[str, Any], now: float | None = None) -> tuple[int, int]:
    """Importa citas completadas desde CSV (columnas: visit_id, customer_name, phone, service_name, email)."""
    created_count = 0
    total = 0
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        for idx, row in enumerate(csv.DictReader(f), 1):
            total += 1
            vid = (row.get("visit_id") or f"csv-{csv_path.stem}-{idx}").strip()
            _, created = register_completed_visit(
                {
                    "visit_id": vid,
                    "customer_name": row.get("customer_name") or row.get("nombre") or "",
                    "phone": row.get("phone") or row.get("telefono") or "",
                    "email": row.get("email") or "",
                    "service_name": row.get("service_name") or row.get("servicio") or "Servicio",
                    "delay_minutes": int(row.get("delay_minutes") or 0),
                },
                cfg,
                now=now,
            )
            if created:
                created_count += 1
    return total, created_count


def parse_ics_completed_events(ics_text: str, cfg: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
    """Lee eventos VEVENT de un feed .ics (Google Calendar) ya terminados y con teléfono en SUMMARY/DESCRIPTION."""
    ts = time.time() if now is None else float(now)
    cutoff = ts - (cfg["delay_minutes"] * 60)
    events: list[dict[str, Any]] = []
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    ics_text = re.sub(r"\n[ \t]", "", ics_text.replace("\r\n", "\n"))
    blocks = re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT", ics_text, flags=re.S)
    for block in blocks:
        uid = re.search(r"^UID:(.+)$", block, flags=re.M)
        summary = re.search(r"^SUMMARY:(.+)$", block, flags=re.M)
        desc = re.search(r"^DESCRIPTION:(.+)$", block, flags=re.M)
        dtend = re.search(r"^DTEND[^:]*:(\d{8}T\d{6}Z?)$", block, flags=re.M)
        if not uid or not summary or not dtend:
            continue
        if re.search(r"^STATUS:CANCELLED\s*$", block, re.M | re.I):
            continue
        end = dtend.group(1)
        tzid = re.search(r';TZID="?([^;":\n]+)', dtend.group(0))
        try:
            zone = (dt.timezone.utc if end.endswith("Z") else
                    ZoneInfo(tzid.group(1) if tzid else cfg.get("timezone", "UTC")))
            end_dt = dt.datetime.strptime(end.rstrip("Z"), "%Y%m%dT%H%M%S").replace(tzinfo=zone)
        except (ValueError, ZoneInfoNotFoundError):
            continue
        if end_dt.timestamp() > cutoff:
            continue
        blob = f"{summary.group(1)} {desc.group(1) if desc else ''}"
        phone_match = re.search(r"\+?\d[\d\s\-()]{7,16}\d", blob)
        if not phone_match:
            continue
        name = summary.group(1).split("-")[0].strip()[:80]
        events.append(
            {
                "visit_id": uid.group(1).strip()[:90],
                "customer_name": name or "Cliente",
                "phone": phone_match.group(0),
                "service_name": "Cita agendada",
                "delay_minutes": 0,
            }
        )
    return events


def export_feedback_csv(cfg: dict[str, Any]) -> str:
    with connect(cfg["db_path"]) as db:
        rows = db.execute(
            """
            SELECT f.visit_id, v.customer_name, v.phone, v.service_name,
                   f.rating, f.route, f.comment, f.resolved, f.resolved_note
            FROM feedback f
            JOIN visits v ON v.visit_id = f.visit_id
            ORDER BY f.id DESC
            """
        ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["visit_id", "customer_name", "phone", "service_name", "rating", "route", "comment", "resolved", "resolved_note"])
    for r in rows:
        writer.writerow([sanitize_csv_cell(r[k]) for k in r.keys()])
    return buf.getvalue()


def get_overview(cfg: dict[str, Any]) -> dict[str, Any]:
    with connect(cfg["db_path"]) as db:
        visits = [dict(r) for r in db.execute("SELECT * FROM visits ORDER BY id DESC LIMIT 30").fetchall()]
        alerts = [
            dict(r)
            for r in db.execute(
                """
                SELECT f.*, v.customer_name, v.phone, v.service_name
                FROM feedback f
                JOIN visits v ON v.visit_id = f.visit_id
                ORDER BY f.id DESC LIMIT 30
                """
            ).fetchall()
        ]
        counts = {
            "total": db.execute("SELECT COUNT(*) FROM visits").fetchone()[0],
            "sent": db.execute("SELECT COUNT(*) FROM visits WHERE status NOT IN ('scheduled','skipped')").fetchone()[0],
            "google_routed": db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'google_review'").fetchone()[0],
            "private_alerts": db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'private_alert'").fetchone()[0],
            "unresolved": db.execute("SELECT COUNT(*) FROM feedback WHERE route = 'private_alert' AND resolved = 0").fetchone()[0],
        }
    return {
        "business_name": cfg["business_name"],
        "google_review_url": cfg["google_review_url"],
        "integrations": {
            "whatsapp_cloud": bool(cfg["whatsapp_token"] and cfg["whatsapp_phone_id"]),
            "telegram_owner": bool(cfg["telegram_bot_token"] and cfg["telegram_chat_id"]),
            "smtp_email": bool(cfg["smtp_host"] and cfg["smtp_user"]),
            "google_calendar_ics": bool(cfg["calendar_ics_url"]),
        },
        "counts": counts,
        "visits": visits,
        "feedback": alerts,
    }


def make_handler(cfg: dict[str, Any]):
    class Handler(BaseHTTPRequestHandler):
        def respond(self, status: int, body: Any) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def read_raw_json(self) -> tuple[bytes, dict[str, Any]]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > MAX_BODY:
                raise ValueError("Tamaño de cuerpo inválido.")
            raw = self.rfile.read(length)
            return raw, json.loads(raw.decode("utf-8"))

        def authorized(self) -> bool:
            token = cfg["api_token"]
            if not token:
                return True
            header = self.headers.get("Authorization", "")
            return hmac.compare_digest(header, f"Bearer {token}")

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                html = (BASE / "index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            if parsed.path == "/health":
                self.respond(200, {"ok": True})
                return
            if parsed.path == "/webhook/whatsapp":
                qs = urllib.parse.parse_qs(parsed.query)
                mode = (qs.get("hub.mode") or [""])[0]
                token = (qs.get("hub.verify_token") or [""])[0]
                challenge = (qs.get("hub.challenge") or [""])[0]
                if mode == "subscribe" and cfg["verify_token"] and hmac.compare_digest(token, cfg["verify_token"]):
                    data = challenge.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.respond(403, {"error": "Invalid verify_token."})
                return
            if not self.authorized():
                self.respond(401, {"error": "Unauthorized."})
                return
            if parsed.path == "/api/overview":
                self.respond(200, get_overview(cfg))
                return
            if parsed.path == "/api/export.csv":
                csv_data = export_feedback_csv(cfg).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="resenas.csv"')
                self.send_header("Content-Length", str(len(csv_data)))
                self.end_headers()
                self.wfile.write(csv_data)
                return
            self.respond(404, {"error": "Not found."})

        def do_POST(self) -> None:
            try:
                if self.path == "/webhook/whatsapp":
                    raw, payload = self.read_raw_json()
                    sig = self.headers.get("X-Hub-Signature-256", "")
                    if not verify_hmac_signature(cfg["webhook_secret"], raw, sig):
                        self.respond(403, {"error": "Invalid HMAC signature."})
                        return
                    items = extract_meta_whatsapp_messages(payload)
                    results = [process_customer_reply(phone, text, cfg) for phone, text in items]
                    self.respond(200, {"processed": results})
                    return

                if not self.authorized():
                    self.respond(401, {"error": "Unauthorized."})
                    return

                if self.path == "/webhook/cita-completada":
                    raw, payload = self.read_raw_json()
                    sig = self.headers.get("X-Hub-Signature-256", "")
                    if not verify_hmac_signature(cfg["webhook_secret"], raw, sig):
                        self.respond(403, {"error": "Invalid HMAC signature."})
                        return
                    visit, created = register_completed_visit(payload, cfg)
                    dispatched = dispatch_due_requests(cfg)
                    self.respond(201 if created else 200, {"visit": visit, "created": created, "dispatched": dispatched})
                    return

                if self.path == "/jobs/dispatch":
                    dispatched = dispatch_due_requests(cfg)
                    self.respond(200, {"dispatched": dispatched})
                    return

                match = re.fullmatch(r"/api/alerts/(\d+)/resolve", self.path)
                if match:
                    _, payload = self.read_raw_json()
                    updated = resolve_alert(int(match.group(1)), str(payload.get("note") or ""), cfg)
                    self.respond(200, {"feedback": updated})
                    return

                self.respond(404, {"error": "Not found."})
            except ValueError as exc:
                self.respond(400, {"error": str(exc)})
            except LookupError as exc:
                self.respond(404, {"error": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bot de reseñas Google + alertas Telegram")
    parser.add_argument("--import-csv", type=Path, help="Importar citas completadas desde archivo CSV")
    parser.add_argument("--dispatch", action="store_true", help="Despachar encuestas pendientes y recordatorios 48h")
    parser.add_argument("--summary", action="store_true", help="Imprimir resumen actual")
    parser.add_argument("--serve", action="store_true", help="Iniciar servidor webhook HTTP")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8790")))
    args = parser.parse_args(argv)

    cfg = load_config()
    initialize(cfg["db_path"])

    if args.import_csv:
        total, created = import_csv_visits(args.import_csv, cfg)
        print(f"[csv] leídas={total} nuevas={created}")
    if args.dispatch:
        out = dispatch_due_requests(cfg)
        print(f"[dispatch] enviadas={len(out)}")
    if args.summary:
        print(telegram_summary_text(cfg))
    if args.serve or not any((args.import_csv, args.dispatch, args.summary)):
        print(f"resenas-bot escuchando en http://127.0.0.1:{args.port}")
        ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(cfg)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
