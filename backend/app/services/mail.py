"""Outgoing e-mail through the HTTPS API of Resend or Brevo. Many free hosts block SMTP."""
import json
import logging
import ssl
import urllib.request

from app.core.config import get_settings

log = logging.getLogger(__name__)
RESEND = "https://api.resend.com/emails"
BREVO = "https://api.brevo.com/v3/smtp/email"
# Works without a domain, but Resend then delivers only to the address of its account owner.
RESEND_TEST_SENDER = "onboarding@resend.dev"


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
    sender = s.mail_from.strip()
    if key := s.resend_api_key.strip():
        url, headers = RESEND, {"Authorization": f"Bearer {key}"}
        body = {"from": f"Sentinel <{sender or RESEND_TEST_SENDER}>", "to": [to], "subject": subject, "text": text,
                "html": html}
    else:
        url, headers = BREVO, {"api-key": s.brevo_api_key.strip()}
        body = {"sender": {"name": "Sentinel", "email": sender}, "to": [{"email": to}], "subject": subject,
                "textContent": text, "htmlContent": html}
    # Resend refuses requests without a User-Agent.
    headers |= {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "sentinel/1.0"}
    request = urllib.request.Request(url, json.dumps(body).encode(), headers)  # noqa: S310  fixed https URLs
    with urllib.request.urlopen(request, timeout=15, context=ssl.create_default_context()):  # noqa: S310
        pass
