"""Outgoing e-mail through Brevo's HTTPS API. Many free hosts block SMTP."""
import json
import logging
import ssl
import urllib.request

from app.core.config import get_settings

log = logging.getLogger(__name__)
ENDPOINT = "https://api.brevo.com/v3/smtp/email"


def available() -> bool:
    s = get_settings()
    return s.mail_enabled or s.environment == "development"


def send(to: str, subject: str, text: str, html: str) -> None:
    """Raises OSError when the message is not accepted."""
    s = get_settings()
    if not s.mail_enabled:
        if s.environment != "development":
            raise OSError("E-mail is not configured")
        log.warning("E-mail is not configured. Development only, message for %s:\n%s", to, text)
        return
    body = {"sender": {"name": "Sentinel", "email": s.mail_from.strip()}, "to": [{"email": to}], "subject": subject,
            "textContent": text, "htmlContent": html}
    request = urllib.request.Request(ENDPOINT, json.dumps(body).encode(), {
        "api-key": s.brevo_api_key.strip(), "Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=15, context=ssl.create_default_context()):  # noqa: S310  fixed https URL
        pass
