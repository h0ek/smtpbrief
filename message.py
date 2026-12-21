import base64
import getpass
import imaplib
import ipaddress
import json
import re
import smtplib
import ssl
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime, make_msgid
from pathlib import Path

from ui_tools import templates

ROOT = Path(__file__).resolve().parent
APPLICATION_VERSION = "0.7.0"
REPORT_SCHEMA_VERSION = 2
LIMIT = 65536
MAX_ADDRESSES = 100
AUTH_MODES = ("required", "none")
SUBMISSION_TLS_MODES = ("starttls", "implicit", "plain")
IMAP_TLS_MODES = ("implicit", "starttls")
SECRET_KEY_MARKERS = (
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "api_key",
    "private_key",
)
ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
DELIVERY_CHECK_FIELDS = {
    "imap_host",
    "imap_port",
    "imap_tls",
    "imap_mailbox",
    "imap_user",
    "imap_verify_tls",
    "timeout_seconds",
}
PROFILE_FIELDS = (
    "name",
    "host",
    "port",
    "tls_mode",
    "tls_verify",
    "timeout_seconds",
    "scope_reference",
    "auth_mode",
    "auth_username",
    "sender",
    "recipients",
    "relay_check",
    "relay_sender",
    "relay_recipient",
    "delivery_check",
)


def visible(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))


def valid_address(value):
    return isinstance(value, str) and len(value) <= 254 and ADDRESS.fullmatch(value) is not None


def valid_host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return HOST.fullmatch(value) is not None


def valid_text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and visible(value) == value


def parse_address_text(text):
    if not isinstance(text, str):
        raise ValueError("Address list must be text")
    addresses = []
    seen = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for item in re.split(r"[,;]+", line):
            address = item.strip()
            if not address:
                continue
            if not valid_address(address):
                raise ValueError(f"Invalid email address: {visible(address)[:80]}")
            key = address.casefold()
            if key not in seen:
                addresses.append(address)
                seen.add(key)
    if not addresses:
        raise ValueError("At least one email address is required")
    if len(addresses) > MAX_ADDRESSES:
        raise ValueError(f"At most {MAX_ADDRESSES} email addresses are supported")
    return addresses


def read_address_file(path):
    path = Path(path).expanduser()
    if path.suffix.lower() != ".txt":
        raise ValueError("Recipient list must be a TXT file")
    with path.open("rb") as file:
        data = file.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Recipient list exceeds 64 KiB")
    return parse_address_text(data.decode("utf-8-sig"))


def tls_context(verify=True):
    if verify:
        return ssl.create_default_context()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def delivery_check_settings(profile):
    raw = profile.get("delivery_check")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("delivery_check must be an object")
    for key in raw:
        lowered = key.casefold()
        if any(marker in lowered for marker in SECRET_KEY_MARKERS):
            raise ValueError("Credentials must not be stored in profiles")
        if key not in DELIVERY_CHECK_FIELDS:
            raise ValueError("Unsupported delivery_check fields")
    host = raw.get("imap_host", profile.get("host"))
    if not valid_host(host):
        raise ValueError("Invalid imap_host")
    tls_mode = raw.get("imap_tls", "implicit")
    if tls_mode not in IMAP_TLS_MODES:
        raise ValueError("IMAP authentication requires implicit TLS or STARTTLS")
    port = raw.get("imap_port", 993 if tls_mode == "implicit" else 143)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid imap_port")
    mailbox = raw.get("imap_mailbox", "INBOX")
    if not valid_text(mailbox, 255):
        raise ValueError("Invalid imap_mailbox")
    user = raw.get("imap_user")
    if user is not None and not valid_text(user, 254):
        raise ValueError("Invalid imap_user")
    verify_tls = raw.get("imap_verify_tls", True)
    if type(verify_tls) is not bool:
        raise ValueError("Invalid imap_verify_tls")
    if not verify_tls:
        raise ValueError("IMAP authentication requires verified TLS")
    timeout = raw.get("timeout_seconds", profile.get("timeout_seconds", 10))
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise ValueError("Invalid delivery_check timeout")
    return {
        "imap_host": host,
        "imap_port": port,
        "imap_tls": tls_mode,
        "imap_mailbox": mailbox,
        "imap_user": user,
        "imap_verify_tls": verify_tls,
        "timeout_seconds": timeout,
    }


def submission_settings(profile):
    if not isinstance(profile, dict):
        raise ValueError("Invalid profile")
    tls_mode = profile.get("tls_mode")
    if tls_mode not in SUBMISSION_TLS_MODES:
        raise ValueError("Submission requires starttls, implicit, or plain TLS mode")
    auth_mode = profile.get("auth_mode", "required")
    if auth_mode not in AUTH_MODES:
        raise ValueError("Invalid auth_mode")
    verify_tls = profile.get("tls_verify", True)
    if type(verify_tls) is not bool:
        raise ValueError("Invalid tls_verify")
    if auth_mode == "required" and (
        tls_mode not in ("starttls", "implicit") or verify_tls is not True
    ):
        raise ValueError(
            "Authenticated SMTP requires implicit TLS or STARTTLS with verified certificates"
        )
    sender = profile.get("sender")
    if sender is not None and not valid_address(sender):
        raise ValueError("Configure a valid sender address")
    recipients = profile.get("recipients", [])
    if (
        not isinstance(recipients, list)
        or len(recipients) > MAX_ADDRESSES
        or not all(valid_address(item) for item in recipients)
    ):
        raise ValueError("Invalid configured recipients")
    username = profile.get("auth_username")
    if username is not None and not valid_text(username, 254):
        raise ValueError("Invalid auth_username")
    delivery = delivery_check_settings(profile)
    return {
        "tls_mode": tls_mode,
        "tls_verify": verify_tls,
        "auth_mode": auth_mode,
        "auth_username": username,
        "sender": sender,
        "recipients": recipients,
        "delivery_check": delivery,
    }


def validate_submission_profile(profile):
    submission_settings(profile)
    return profile


def submission_profile(profile):
    settings = submission_settings(profile)
    sender = settings["sender"]
    recipients = settings["recipients"]
    if not sender or not recipients:
        raise ValueError("Configure one sender and at least one approved recipient")
    return sender, recipients


def make_multi_message(profile, sender, recipients, subject, body, content_type):
    settings = submission_settings(profile)
    chosen_sender = sender if sender is not None else settings["sender"]
    if not valid_address(chosen_sender):
        raise ValueError("Invalid sender address")
    if not isinstance(recipients, list) or not recipients or len(recipients) > MAX_ADDRESSES:
        raise ValueError("At least one recipient is required")
    if not all(valid_address(address) for address in recipients):
        raise ValueError("Invalid recipient address")
    configured = settings["recipients"]
    if configured and any(address not in configured for address in recipients):
        raise ValueError("Recipient is not in this submission profile")
    if not subject or len(subject) > 180 or any(ord(char) < 32 or ord(char) == 127 for char in subject):
        raise ValueError("Invalid subject")
    if content_type not in ("plain", "html") or not body.strip() or len(body.encode("utf-8")) > LIMIT:
        raise ValueError("Invalid or oversized message body")
    if any((ord(char) < 32 and char not in "\r\n\t") or ord(char) == 127 for char in body):
        raise ValueError("Body contains control characters")
    message = EmailMessage(policy=SMTP)
    message["From"] = chosen_sender
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message["Date"] = format_datetime(datetime.now(timezone.utc))
    message["Message-ID"] = make_msgid()
    message.set_content(body, subtype=content_type, charset="utf-8")
    return message


def make_message(profile, recipient, subject, body, content_type, sender=None):
    return make_multi_message(profile, sender, [recipient], subject, body, content_type)


def read_body(source, input_fn=input):
    if source == "1":
        lines = []
        size = 0
        print("Paste body. Enter END on its own line to finish.")
        while True:
            line = input_fn()
            if line == "END":
                return "\n".join(lines)
            size += len(line.encode("utf-8")) + 1
            if size > LIMIT:
                raise ValueError("Body exceeds 64 KiB")
            lines.append(line)
    if source == "2":
        path = Path(input_fn("UTF-8 message file: ")).expanduser()
    elif source == "3":
        names = templates()
        for index, name in enumerate(names, 1):
            print(f"[{index}] {name.parent.name}/{name.name}")
        selection = input_fn("Template: ")
        if not selection.isdecimal() or not 1 <= int(selection) <= len(names):
            raise ValueError("Invalid template selection")
        path = names[int(selection) - 1]
    else:
        raise ValueError("Invalid content source")
    with path.open("rb") as file:
        data = file.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Body exceeds 64 KiB")
    return data.decode("utf-8-sig")


def save_draft(message, directory=ROOT / "drafts"):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / f"{uuid.uuid4().hex}.eml"
    with path.open("xb") as file:
        file.write(message.as_bytes())
    return path


def profile_snapshot(profile):
    return {key: profile[key] for key in PROFILE_FIELDS if key in profile}


def redact_variants(secret, usernames=()):
    if not secret:
        return []
    variants = {str(secret)}
    encoded = base64.b64encode(str(secret).encode("utf-8")).decode("ascii")
    variants.add(encoded)
    for username in usernames:
        if not username:
            continue
        variants.add(
            base64.b64encode(
                f"\0{username}\0{secret}".encode("utf-8")
            ).decode("ascii")
        )
        variants.add(
            base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
        )
    return sorted(variants, key=len, reverse=True)


def safe_error(error, secrets=(), usernames=()):
    text = str(error)
    has_secrets = False
    for secret in secrets:
        if secret:
            has_secrets = True
        for variant in redact_variants(secret, usernames):
            text = text.replace(variant, "[redacted]")
    text = visible(text)
    if has_secrets:
        text = re.sub(r"[A-Za-z0-9+/=]{12,}", "[redacted]", text)
    return f"{type(error).__name__}: {text}"[:1000]


def reply_text(reply):
    if isinstance(reply, bytes):
        return reply.decode("utf-8", errors="replace")[:1000]
    return str(reply)[:1000]


def submit_message(profile, message, password=None, username=None):
    settings = submission_settings(profile)
    sender = str(message["From"])
    recipients = parse_address_text(str(message["To"]))
    configured = settings["recipients"]
    if not valid_address(sender):
        raise ValueError("Invalid sender address")
    if configured and any(address not in configured for address in recipients):
        raise ValueError("Message identities must match the configured submission profile")
    auth_mode = settings["auth_mode"]
    auth_user = username or settings["auth_username"] or sender
    if auth_mode == "required" and not password:
        raise ValueError("SMTP credential is required")
    result = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "application_version": APPLICATION_VERSION,
        "id": uuid.uuid4().hex,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kind": "smtp-submission",
        "profile": profile_snapshot(profile),
        "relay_status": "not-tested",
        "message_id": str(message["Message-ID"]),
        "from": sender,
        "to": ", ".join(recipients),
        "recipients": recipients,
        "subject": str(message["Subject"]),
        "auth_mode": auth_mode,
        "authenticated": False,
        "tls_mode": settings["tls_mode"],
        "tls_status": "not-established",
        "tls_verified": False,
        "submission_status": "failed",
        "delivery_status": "not-verified",
        "smtp_code": None,
        "smtp_reply": None,
    }
    client = None
    try:
        context = tls_context(settings["tls_verify"])
        timeout = profile["timeout_seconds"]
        if settings["tls_mode"] == "implicit":
            client = smtplib.SMTP_SSL(
                profile["host"],
                profile["port"],
                local_hostname="smtpbrief.invalid",
                timeout=timeout,
                context=context,
            )
            result["tls_status"] = "verified" if settings["tls_verify"] else "unverified"
            result["tls_verified"] = settings["tls_verify"]
        else:
            client = smtplib.SMTP(
                profile["host"],
                profile["port"],
                local_hostname="smtpbrief.invalid",
                timeout=timeout,
            )
        client.ehlo()
        if settings["tls_mode"] == "starttls":
            if not client.has_extn("starttls"):
                raise ValueError("STARTTLS is required but was not advertised")
            client.starttls(context=context)
            result["tls_status"] = "verified" if settings["tls_verify"] else "unverified"
            result["tls_verified"] = settings["tls_verify"]
            client.ehlo()
        elif settings["tls_mode"] == "plain":
            result["tls_status"] = "not-used"
        if auth_mode == "required":
            if result["tls_status"] != "verified" or not result["tls_verified"]:
                raise ValueError(
                    "Authenticated SMTP requires verified TLS"
                )
            if not client.has_extn("auth"):
                raise ValueError("AUTH is required but was not advertised")
            code, _ = client.login(auth_user, password)
            if code != 235:
                raise ValueError("Authentication was not confirmed")
            result["authenticated"] = True
        mail_code, mail_reply = client.mail(sender)
        if not 200 <= mail_code <= 299:
            raise smtplib.SMTPResponseException(mail_code, mail_reply)
        for recipient in recipients:
            rcpt_code, rcpt_reply = client.rcpt(recipient)
            if not 200 <= rcpt_code <= 299:
                raise smtplib.SMTPResponseException(rcpt_code, rcpt_reply)
        data_code, data_reply = client.data(message.as_bytes())
        if not 200 <= data_code <= 299:
            raise smtplib.SMTPResponseException(data_code, data_reply)
        result["submission_status"] = "accepted"
        result["delivery_status"] = "accepted-unconfirmed"
        result["smtp_code"] = data_code
        result["smtp_reply"] = reply_text(data_reply)
    except (OSError, smtplib.SMTPException, ValueError) as error:
        result["error"] = safe_error(error, (password,), (auth_user,))
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
    return result


def submit_authenticated(profile, message, password):
    authenticated = dict(profile)
    authenticated["auth_mode"] = "required"
    return submit_message(authenticated, message, password=password)


def _imap_search_found(data):
    for part in data or []:
        if isinstance(part, bytes) and part.strip():
            return True
        if isinstance(part, str) and part.strip():
            return True
    return False


def confirm_delivery_imap(
    profile,
    message_id,
    password,
    *,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
):
    settings = submission_settings(profile)
    config = settings["delivery_check"]
    if config is None:
        return {
            "delivery_status": "accepted-unconfirmed",
            "delivery_method": "smtp-reply",
        }
    user = (
        config["imap_user"]
        or (settings["recipients"][0] if settings["recipients"] else None)
        or settings["sender"]
    )
    if not user or not password:
        raise ValueError("IMAP username and credential are required for delivery confirmation")
    deadline = monotonic_fn() + config["timeout_seconds"]
    last_error = ""
    while True:
        client = None
        remaining = max(0.1, deadline - monotonic_fn())
        try:
            context = tls_context(True)
            timeout = min(float(config["timeout_seconds"]), max(0.1, remaining))
            if config["imap_tls"] == "implicit":
                client = imaplib.IMAP4_SSL(
                    config["imap_host"],
                    config["imap_port"],
                    ssl_context=context,
                    timeout=timeout,
                )
            else:
                client = imaplib.IMAP4(
                    config["imap_host"],
                    config["imap_port"],
                    timeout=timeout,
                )
                if config["imap_tls"] == "starttls":
                    status, _ = client.starttls(ssl_context=context)
                    if status != "OK":
                        raise imaplib.IMAP4.error("IMAP STARTTLS was not confirmed")
            status, _ = client.login(user, password)
            if status != "OK":
                return {
                    "delivery_status": "accepted-unconfirmed",
                    "delivery_method": "imap",
                    "delivery_detail": "IMAP login was not confirmed",
                }
            status, _ = client.select(config["imap_mailbox"], readonly=True)
            if status != "OK":
                raise imaplib.IMAP4.error("IMAP mailbox could not be opened")
            status, data = client.search(None, "HEADER", "Message-ID", message_id)
            if status == "OK" and _imap_search_found(data):
                return {
                    "delivery_status": "delivery-confirmed",
                    "delivery_method": "imap",
                    "delivery_confirmed_utc": datetime.now(timezone.utc).isoformat(),
                    "delivery_detail": "Message-ID found in the configured IMAP mailbox",
                }
            last_error = "Message-ID not found in mailbox"
        except (OSError, imaplib.IMAP4.error, ValueError) as error:
            last_error = safe_error(error, (password,), (user,))
            if "AUTHENTICATION" in str(error).upper():
                break
        finally:
            if client is not None:
                try:
                    client.logout()
                except (OSError, imaplib.IMAP4.error):
                    pass
        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            break
        sleep_fn(min(1.0, remaining))
    return {
        "delivery_status": "accepted-unconfirmed",
        "delivery_method": "imap",
        "delivery_detail": last_error or "Delivery could not be confirmed before timeout",
    }


def submit_with_delivery_confirmation(
    profile,
    message,
    smtp_password=None,
    imap_password=None,
    username=None,
):
    result = submit_message(profile, message, password=smtp_password, username=username)
    settings = submission_settings(profile)
    if result["submission_status"] != "accepted" or settings["delivery_check"] is None:
        return result
    if not imap_password:
        result["delivery_method"] = "imap"
        result["delivery_detail"] = "IMAP credential was not provided"
        return result
    try:
        result.update(confirm_delivery_imap(profile, result["message_id"], imap_password))
    except ValueError as error:
        result["delivery_method"] = "imap"
        result["delivery_detail"] = safe_error(error, (imap_password,))
    return result


def choose_recipients(settings, input_fn=input):
    configured = settings["recipients"]
    if configured:
        print("Configured recipients: " + ", ".join(configured))
    value = input_fn("Recipients (comma-separated, @TXT file, blank = configured): ").strip()
    if not value:
        if not configured:
            raise ValueError("At least one recipient is required")
        return configured
    if value.startswith("@"):
        path = value[1:].strip()
        if not path:
            raise ValueError("TXT recipient path is required after @")
        return read_address_file(path)
    return parse_address_text(value)


def wizard(profile, choose, save_report):
    settings = submission_settings(profile)
    default_sender = settings["sender"] or ""
    prompt = f"From [{default_sender}]: " if default_sender else "From: "
    sender = input(prompt).strip() or default_sender
    if not valid_address(sender):
        raise ValueError("Invalid sender address")
    recipients = choose_recipients(settings)
    send_profile = dict(profile)
    send_profile["sender"] = sender
    send_profile["recipients"] = recipients
    username = settings["auth_username"]
    if "auth_mode" not in profile:
        auth_mode = choose(
            ["required", "none"],
            ["Authenticated (password prompt)", "Unauthenticated SMTP"],
        )
        if auth_mode is None:
            return
        send_profile["auth_mode"] = auth_mode
    else:
        auth_mode = settings["auth_mode"]
    subject = input("Subject: ")
    content_type = choose(["plain", "html"], ["Plain text", "HTML"])
    if not content_type:
        return
    print("[1] Paste multiline content\n[2] Load UTF-8 file\n[3] Choose template")
    body = read_body(input("Select: "))
    message = make_multi_message(send_profile, sender, recipients, subject, body, content_type)
    print(
        f"\nFrom: {sender}\nTo: {', '.join(recipients)}\nSubject: {subject}\n"
        f"Content-Type: text/{content_type}\nSMTP auth: {auth_mode}\n"
    )
    print(body)
    print("\n[1] Save draft\n[2] Submit via SMTP\n[0] Cancel")
    action = input("Select: ").strip()
    if action == "1":
        print(f"Saved: {save_draft(message)}")
    elif action == "2":
        count = len(recipients)
        if input(f"Confirm one message to {count} approved recipient(s) [y/N]: ").lower() != "y":
            return
        smtp_password = None
        if auth_mode == "required":
            suggested = username or sender
            entered = input(f"SMTP username [{suggested}]: ").strip()
            username = entered or suggested
            smtp_password = getpass.getpass("SMTP credential: ")
        delivery = delivery_check_settings(send_profile)
        imap_password = None
        if delivery is not None:
            imap_password = getpass.getpass("IMAP credential (delivery confirmation): ")
        report = submit_with_delivery_confirmation(
            send_profile,
            message,
            smtp_password=smtp_password,
            imap_password=imap_password,
            username=username,
        )
        print(json.dumps(report, indent=2, ensure_ascii=True))
        for path in save_report(report):
            print(f"Saved: {path}")
