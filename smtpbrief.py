import datetime as dt
import ipaddress
import json
import re
import smtplib
import ssl
import sys
import uuid
from pathlib import Path

from message import (
    APPLICATION_VERSION,
    REPORT_SCHEMA_VERSION,
    profile_snapshot,
    tls_context,
    valid_address,
    wizard,
)
from ui_tools import (
    choose_submission_target,
    diagnostic_readiness,
    history,
    load_config_file,
    manage_profiles,
    manage_templates,
    merge_profiles,
    run_verification,
    save_profiles,
    verification_profiles,
    visible,
)

ROOT = Path(__file__).resolve().parent
VERSION = APPLICATION_VERSION
STATUSES = (
    "not-tested",
    "blocked",
    "relay-restricted",
    "open-relay-suspected",
    "accepted-unconfirmed",
    "delivery-confirmed",
    "inconclusive",
)
TLS_MODES = ("starttls", "implicit", "plain", "inspect")
AUTH_MODES = ("required", "none")


def validate_profile(profile):
    if not isinstance(profile, dict):
        raise ValueError("Invalid profile")
    for key in ("name", "host", "scope_reference"):
        if not isinstance(profile.get(key), str) or not profile[key].strip() or len(profile[key]) > 253:
            raise ValueError(f"Invalid {key}")
    host = profile["host"]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
            raise ValueError("Host must be one DNS name or IP address")
    if type(profile.get("port")) is not int or not 1 <= profile["port"] <= 65535:
        raise ValueError("Invalid port")
    if profile.get("tls_mode") not in TLS_MODES:
        raise ValueError("Invalid TLS mode")
    if type(profile.get("timeout_seconds")) is not int or not 1 <= profile["timeout_seconds"] <= 30:
        raise ValueError("Invalid timeout")
    for key in ("tls_verify", "relay_check"):
        if key in profile and type(profile[key]) is not bool:
            raise ValueError(f"Invalid {key}")
    if "auth_mode" in profile and profile["auth_mode"] not in AUTH_MODES:
        raise ValueError("Invalid auth_mode")
    for key in ("relay_sender", "relay_recipient"):
        if key in profile and not valid_address(profile[key]):
            raise ValueError(f"Invalid {key}")
    return profile


def load_config(path):
    return load_config_file(path, validate_profile, migrate=False)["profiles"]


def report_base(profile, kind):
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "application_version": VERSION,
        "id": uuid.uuid4().hex,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "kind": kind,
        "profile": profile_snapshot(profile),
    }


class GreetingRecorder:
    def connect(self, *args, **kwargs):
        code, reply = super().connect(*args, **kwargs)
        self.greeting = (code, reply)
        return code, reply


class DiagnosticSMTP(GreetingRecorder, smtplib.SMTP):
    pass


class DiagnosticSMTPSSL(GreetingRecorder, smtplib.SMTP_SSL):
    pass


def relay_probe_addresses(profile):
    return (
        profile.get("relay_sender") or "relay-probe@example.com",
        profile.get("relay_recipient") or "relay-probe@example.com",
    )


def _decode_reply(reply):
    if isinstance(reply, bytes):
        return reply.decode("utf-8", errors="replace")[:1000]
    return str(reply)[:1000]


def probe_open_relay(client, profile):
    sender, recipient = relay_probe_addresses(profile)
    probe = {
        "sender": sender,
        "recipient": recipient,
        "mail_from_code": None,
        "mail_from_reply": None,
        "rcpt_to_code": None,
        "rcpt_to_reply": None,
        "message_sent": False,
        "error": None,
    }
    mail_accepted = False
    status = "inconclusive"
    try:
        mail_code, mail_reply = client.mail(sender)
        probe["mail_from_code"] = mail_code
        probe["mail_from_reply"] = _decode_reply(mail_reply)
        if 200 <= mail_code <= 299:
            mail_accepted = True
            rcpt_code, rcpt_reply = client.rcpt(recipient)
            probe["rcpt_to_code"] = rcpt_code
            probe["rcpt_to_reply"] = _decode_reply(rcpt_reply)
            if 200 <= rcpt_code <= 299:
                status = "open-relay-suspected"
            elif 500 <= rcpt_code <= 599:
                status = "relay-restricted"
        elif 500 <= mail_code <= 599:
            status = "relay-restricted"
    except (OSError, smtplib.SMTPException) as error:
        probe["error"] = visible(f"{type(error).__name__}: {error}")[:1000]
    finally:
        if mail_accepted:
            try:
                client.rset()
            except (OSError, smtplib.SMTPException) as error:
                if probe["error"] is None:
                    probe["error"] = visible(f"{type(error).__name__}: {error}")[:1000]
    return status, probe


def diagnose(profile):
    validate_profile(profile)
    result = report_base(profile, "smtp-diagnostics")
    result.update(
        {
            "connection": "failed",
            "smtp_status": "not-confirmed",
            "banner": None,
            "tls_status": "not-established",
            "tls_version": None,
            "tls_verified": False,
            "capabilities": {},
            "relay_status": "not-tested",
            "relay_probe": None,
            "error": None,
        }
    )
    client = None
    verify_tls = profile.get("tls_verify", True)
    check_relay = profile.get("relay_check", True)
    context = tls_context(verify_tls)
    try:
        host, port, timeout = profile["host"], profile["port"], profile["timeout_seconds"]
        if profile["tls_mode"] == "implicit":
            client = DiagnosticSMTPSSL(
                host,
                port,
                timeout=timeout,
                context=context,
                local_hostname="smtpbrief.invalid",
            )
            result["tls_status"] = "verified" if verify_tls else "unverified"
            result["tls_verified"] = verify_tls
            result["tls_version"] = client.sock.version()
        else:
            client = DiagnosticSMTP(host, port, timeout=timeout, local_hostname="smtpbrief.invalid")
        result["connection"] = "connected"
        greeting = client.greeting
        result["banner"] = greeting[1].decode("utf-8", errors="replace")[:2000]
        code, reply = client.ehlo()
        if code != 250:
            raise smtplib.SMTPResponseException(code, reply)
        result["smtp_status"] = "confirmed"
        result["capabilities"] = dict(client.esmtp_features)
        if profile["tls_mode"] == "implicit":
            result["capabilities_after_tls"] = dict(client.esmtp_features)
        if profile["tls_mode"] == "starttls":
            if not client.has_extn("starttls"):
                result["tls_status"] = "unavailable"
            else:
                client.starttls(context=context)
                result["tls_status"] = "verified" if verify_tls else "unverified"
                result["tls_verified"] = verify_tls
                result["tls_version"] = client.sock.version()
                code, reply = client.ehlo()
                if code != 250:
                    raise smtplib.SMTPResponseException(code, reply)
                result["capabilities_after_tls"] = dict(client.esmtp_features)
        elif profile["tls_mode"] in ("inspect", "plain"):
            result["tls_status"] = "not-requested"
        if result["tls_status"] in ("verified", "unverified"):
            cert = client.sock.getpeercert()
            result["certificate"] = {
                "not_after": cert.get("notAfter"),
                "subject": cert.get("subject"),
                "issuer": cert.get("issuer"),
            }
        if check_relay:
            relay_status, probe = probe_open_relay(client, profile)
            result["relay_status"] = relay_status
            result["relay_probe"] = probe
        client.quit()
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        result["error"] = visible(f"{type(exc).__name__}: {exc}")[:1000]
        if isinstance(exc, ssl.SSLError):
            result["tls_status"] = "failed"
        if check_relay and result["relay_status"] == "not-tested":
            result["relay_status"] = "inconclusive"
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
    result.update(diagnostic_readiness(result))
    return result


def make_evidence(profile, status, reference, note):
    validate_profile(profile)
    if status not in STATUSES or not reference.strip() or len(reference) > 250 or len(note) > 4000:
        raise ValueError("Invalid evidence")
    result = report_base(profile, "relay-evidence")
    result.update(
        {
            "relay_status": status,
            "evidence_source": "operator-recorded",
            "evidence_reference": reference,
            "notes": note,
        }
    )
    return result


def markdown_summary(report):
    profile = report["profile"]

    def clean(value):
        return (
            re.sub(r"[\r\n\x00-\x1f]+", " ", str(value))
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("|", "\\|")
            .replace("`", "'")
        )

    lines = [
        "# SMTPBrief assessment record",
        "",
        f"- ID: {clean(report['id'])}",
        f"- Application version: {clean(report.get('application_version', 'unknown'))}",
        f"- UTC: {clean(report['timestamp_utc'])}",
        f"- Profile: {clean(profile['name'])}",
        f"- Endpoint: {clean(profile['host'])}:{clean(profile['port'])}",
        f"- Scope: {clean(profile['scope_reference'])}",
        f"- Record type: {clean(report['kind'])}",
        f"- Relay status: {clean(report['relay_status'])}",
    ]
    fields = (
        "connection",
        "smtp_status",
        "assessment_readiness",
        "submission_readiness",
        "banner",
        "tls_status",
        "tls_verified",
        "tls_version",
        "certificate",
        "capabilities",
        "capabilities_after_tls",
        "relay_probe",
        "evidence_source",
        "evidence_reference",
        "notes",
        "submission_status",
        "auth_mode",
        "authenticated",
        "delivery_status",
        "delivery_method",
        "delivery_detail",
        "delivery_confirmed_utc",
        "message_id",
        "from",
        "to",
        "subject",
        "smtp_code",
        "smtp_reply",
        "error",
    )
    for field in fields:
        if report.get(field) is not None:
            lines.append(f"- {field}: {clean(report[field])}")
    lines.extend(
        [
            "",
            "The relay probe stops after RCPT TO and does not transmit a message. An accepted RCPT TO is reported as a suspected open relay.",
            "SMTP acceptance is not proof of inbox delivery. Delivery is marked confirmed only when an IMAP check finds the Message-ID.",
            "",
        ]
    )
    return "\n".join(lines)


def save_report(report, directory=ROOT / "reports"):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stem = f"{report['kind']}-{report['id']}"
    json_path, md_path = directory / f"{stem}.json", directory / f"{stem}.md"
    with json_path.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)
        file.write("\n")
    with md_path.open("x", encoding="utf-8") as file:
        file.write(markdown_summary(report))
    return json_path, md_path


def choose(items, labels):
    for i, label in enumerate(labels, 1):
        print(f"[{i}] {label}")
    selection = input("Select (0 = back): ").strip()
    if not selection.isdecimal() or not 1 <= int(selection) <= len(items):
        return None
    return items[int(selection) - 1]


def main():
    config_path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "config.json"
    try:
        config_state = (
            load_config_file(config_path, validate_profile)
            if config_path.exists()
            else {"profiles": [], "migrated": False, "backup": None}
        )
        profiles = config_state["profiles"]
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        print(f"Configuration error: {visible(exc)}", file=sys.stderr)
        return 2
    if config_state["migrated"]:
        print(f"Configuration migrated; backup: {visible(config_state['backup'])}")
    while True:
        print(
            f"\nSMTPBrief {VERSION}\n"
            "[1] Verify SMTP server\n"
            "[2] Test SMTP submission\n"
            "[3] Test history\n"
            "[4] Manage profiles\n"
            "[5] Manage templates\n"
            "[0] Exit"
        )
        action = input("Select: ").strip()
        if action == "0":
            return 0
        try:
            if action == "3":
                history(choose)
                continue
            if action == "4":
                profiles = manage_profiles(profiles, config_path, validate_profile, choose)
                continue
            if action == "5":
                manage_templates(choose)
                continue
            if action == "2":
                target = choose_submission_target(
                    profiles, choose, validate_profile
                )
                if target:
                    wizard(target, choose, save_report)
                continue
            if action != "1":
                continue
            manual = (
                not profiles or input("Enter endpoint manually [y/N]: ").lower() == "y"
            )
            if manual:
                targets = verification_profiles(validate_profile, choose)
            else:
                if not profiles:
                    print("No saved profiles. Configure an SMTP profile in config.json.")
                    continue
                profile = choose(
                    profiles,
                    [visible(f"{p['name']} ({p['host']}:{p['port']})") for p in profiles],
                )
                targets = [profile] if profile else []
            if not targets:
                continue
            print(f"Scope reference: {visible(targets[0]['scope_reference'])}")
            relay_checks = any(target.get("relay_check", True) for target in targets)
            action_text = (
                "inspection and relay probing without sending a message"
                if relay_checks
                else "inspection"
            )
            if input(f"Confirm these endpoints are approved for {action_text} [y/N]: ").lower() != "y":
                continue
            if manual and input("Save these diagnostic profiles [y/N]: ").lower() == "y":
                merged = merge_profiles(profiles, targets)
                save_profiles(config_path, merged, validate_profile)
                profiles = merged
            run_verification(targets, diagnose, save_report)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            print(f"Error: {visible(exc)}")


def run():
    try:
        return main()
    except (KeyboardInterrupt, EOFError):
        return 130


if __name__ == "__main__":
    sys.exit(run())
