# Bot de Reseñas Google + Alertas Privadas en Telegram

Servicio Python (stdlib + SQLite) pensado para conectarse con herramientas reales:

- **Google Places Review URL oficial:** genera `https://search.google.com/local/writereview?placeid=<GOOGLE_PLACE_ID>`.
- **Meta WhatsApp Cloud API:** verificación oficial `GET /webhook/whatsapp` (`hub.challenge`), firma `X-Hub-Signature-256` y lectura del payload oficial `entry[].changes[].value.messages[]`.
- **Telegram Bot del dueño:** envía alertas privadas de calificaciones 1–3★ con botón inline (`✅ Ya lo llamé / Resuelto`) y resumen (`/summary`).
- **Fuentes de citas:** webhook (`POST /webhook/cita-completada`), importación CSV (`--import-csv`) o feed `.ics` de Google Calendar (`parse_ics_completed_events`).
- **Fallback por correo (SMTP):** si el cliente tiene `email` y el negocio aún no tiene WhatsApp Business API verificada.
- **Protección anti-spam:** idempotencia por `visit_id`, cooldown de 90 días por teléfono, un solo recordatorio a las 48 h y baja automática (`STOP`).

## Uso rápido (CLI y servidor)

```bash
cp .env.example .env
python3 app.py --import-csv citas.csv --dispatch --summary
python3 app.py --serve --port 8790
```

## Pruebas automatizadas

```bash
python3 -m unittest discover -s tests -v
```
