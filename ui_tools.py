import datetime as dt
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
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
MAX_CONFIG = 262144
MAX_TEMPLATE = 65536
MAX_HOST_FILE = 65536
MAX_HOSTS = 64
CONFIG_SCHEMA_VERSION = 2
SECRET_KEY_MARKERS = (
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "api_key",
    "private_key",
)
TOP_LEVEL_FIELDS = {"schema_version", "profiles"}
HOST_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def visible(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))


def clean_profile(profile, validate):
    if not isinstance(profile, dict):
        raise ValueError("Invalid profile")
    unknown = set(profile) - set(PROFILE_FIELDS)
    if unknown:
        if any(
            any(marker in key.casefold() for marker in SECRET_KEY_MARKERS)
            for key in unknown
        ):
            raise ValueError("Credentials must not be stored in profiles")
        raise ValueError("Unsupported profile fields")
    result = {key: profile[key] for key in PROFILE_FIELDS if key in profile}
    result.setdefault("tls_verify", True)
    result.setdefault("relay_check", True)
    if result.get("delivery_check") is None:
        result.pop("delivery_check", None)
    if "auth_mode" not in result and any(
        key in result for key in ("auth_username", "sender", "recipients", "delivery_check")
    ):
        result["auth_mode"] = "required"
    validate(result)
    submission_requested = any(
        key in result for key in ("auth_username", "sender", "recipients", "delivery_check")
    ) or (
        "auth_mode" in result and result.get("tls_mode") in ("starttls", "implicit", "plain")
    )
    if submission_requested:
        from message import delivery_check_settings, validate_submission_profile

        validate_submission_profile(result)
        if "delivery_check" in result:
            normalized = delivery_check_settings(result)
            if normalized is None:
                result.pop("delivery_check")
            else:
                result["delivery_check"] = normalized
    if any(visible(result[key]) != result[key] for key in ("name", "host", "scope_reference")):
        raise ValueError("Invalid control characters in profile")
    return result


def _backup_path(path):
    candidates = [Path(f"{path}.bak")]
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidates.append(Path(f"{path}.{timestamp}.bak"))
    candidates.extend(Path(f"{path}.{timestamp}.{index}.bak") for index in range(1, 100))
    for candidate in candidates:
        if not candidate.exists():
            return candidate
    raise OSError("No available configuration backup path")


def _write_private_file(path, data, *, overwrite):
    path = Path(path)
    if not overwrite:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
        return
    with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        file.write(data)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_config_data(path):
    with path.open("rb") as file:
        raw = file.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise ValueError("Configuration exceeds 256 KiB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as error:
        raise ValueError("Configuration must be valid UTF-8") from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid configuration JSON at line {error.lineno} column {error.colno}"
        ) from error
    if not isinstance(data, dict):
        raise ValueError("Configuration must be a JSON object")
    if set(data) - TOP_LEVEL_FIELDS:
        raise ValueError("Unsupported configuration fields")
    if not isinstance(data.get("profiles"), list):
        raise ValueError("Invalid profile list")
    return raw, data


def load_config_file(path, validate, *, migrate=True):
    path = Path(path)
    raw, data = _read_config_data(path)
    schema_version = data.get("schema_version", 1)
    if type(schema_version) is not int or schema_version not in (1, CONFIG_SCHEMA_VERSION):
        raise ValueError("Unsupported configuration schema version")
    profiles = [clean_profile(item, validate) for item in data["profiles"]]
    if len({item["name"].casefold() for item in profiles}) != len(profiles):
        raise ValueError("Duplicate profile names")
    migrated = False
    backup = None
    if schema_version == 1 and migrate:
        backup = _backup_path(path)
        _write_private_file(backup, raw, overwrite=False)
        save_profiles(path, profiles, validate)
        migrated = True
    return {"profiles": profiles, "migrated": migrated, "backup": backup}


def read_profiles(path, validate):
    return load_config_file(path, validate, migrate=False)["profiles"]


def save_profiles(path, profiles, validate, *, overwrite=True):
    items = [clean_profile(item, validate) for item in profiles]
    if len({item["name"].casefold() for item in items}) != len(items):
        raise ValueError("Duplicate profile names")
    content = json.dumps(
        {"schema_version": CONFIG_SCHEMA_VERSION, "profiles": items},
        indent=2,
        ensure_ascii=False,
    ) + "\n"
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_CONFIG:
        raise ValueError("Configuration exceeds 256 KiB")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_private_file(path, encoded, overwrite=overwrite)


def merge_profiles(existing, incoming):
    result = list(existing)
    names = {item["name"].casefold() for item in existing}
    for item in incoming:
        if item["name"].casefold() in names:
            raise ValueError(f"Duplicate profile name: {visible(item['name'])}")
        result.append(item)
        names.add(item["name"].casefold())
    return result


def manual_profile(validate, choose):
    host = input("Approved hostname or IP: ").strip()
    if not host:
        return None
    port = input("Port [25]: ").strip() or "25"
    if not port.isdecimal():
        raise ValueError("Invalid port")
    mode = choose(
        ["plain", "starttls", "implicit", "inspect"],
        ["Plain SMTP (no TLS)", "STARTTLS", "Implicit TLS", "Inspect capabilities only"],
    )
    if mode is None:
        return None
    result = {
        "host": host,
        "port": int(port),
        "tls_mode": mode,
        "timeout_seconds": 10,
    }
    if mode in ("starttls", "implicit"):
        result["tls_verify"] = input("Verify TLS certificate [Y/n]: ").strip().lower() != "n"
    result["relay_check"] = input("Check open relay automatically [Y/n]: ").strip().lower() != "n"
    if mode != "inspect":
        result["auth_mode"] = (
            "none"
            if input("Allow unauthenticated sending in this profile [y/N]: ").strip().lower() == "y"
            else "required"
        )
    scope = input("Assessment scope reference: ").strip()
    name = input(f"Profile name [{host}:{port}]: ").strip() or f"{host}:{port}"
    result.update({"name": name, "scope_reference": scope})
    return clean_profile(result, validate)


def _valid_host(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return HOST_PATTERN.fullmatch(host) is not None


def parse_host_text(text):
    if not isinstance(text, str):
        raise ValueError("Host list must be text")
    hosts = []
    seen = set()
    for item in re.split(r"[,;\r\n]+", text):
        host = item.split("#", 1)[0].strip()
        if not host:
            continue
        if not _valid_host(host):
            raise ValueError(f"Invalid host: {visible(host)[:80]}")
        key = host.casefold()
        if key not in seen:
            hosts.append(host)
            seen.add(key)
    if not hosts:
        raise ValueError("At least one host is required")
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"At most {MAX_HOSTS} hosts are supported")
    return hosts


def read_host_file(path):
    path = Path(path).expanduser()
    if path.suffix.lower() != ".txt":
        raise ValueError("Host list must be a TXT file")
    with path.open("rb") as file:
        data = file.read(MAX_HOST_FILE + 1)
    if len(data) > MAX_HOST_FILE:
        raise ValueError("Host list exceeds 64 KiB")
    return parse_host_text(data.decode("utf-8-sig"))


def standard_profiles(hosts, scope, validate, *, tls_verify=True, relay_check=True):
    host_list = parse_host_text(hosts) if isinstance(hosts, str) else list(hosts)
    if not host_list or len(host_list) > MAX_HOSTS or not all(_valid_host(host) for host in host_list):
        raise ValueError("Invalid host list")
    if len({host.casefold() for host in host_list}) != len(host_list):
        raise ValueError("Duplicate hosts")
    result = []
    for host in host_list:
        for port, mode in ((25, "starttls"), (465, "implicit"), (587, "starttls")):
            profile = {
                "name": f"{host}:{port}",
                "host": host,
                "port": port,
                "tls_mode": mode,
                "tls_verify": tls_verify,
                "timeout_seconds": 5,
                "scope_reference": scope,
                "relay_check": relay_check,
            }
            result.append(clean_profile(profile, validate))
    return result


def verification_profiles(validate, choose):
    mode = choose(["standard", "custom"], ["Standard SMTP ports (25, 465, 587)", "One custom SMTP port"])
    if mode not in ("standard", "custom"):
        return []
    source = choose(["manual", "txt"], ["Enter host(s) manually", "Load host list from TXT file"])
    if source is None:
        return []
    if source == "txt":
        hosts = read_host_file(input("TXT host list file: ").strip())
    else:
        text = input("Approved hostname(s) or IP(s), comma-separated: ").strip()
        if not text:
            return []
        hosts = parse_host_text(text)
    if mode == "standard":
        verify_tls = input("Verify TLS certificates [Y/n]: ").strip().lower() != "n"
        scope = input("Assessment scope reference: ").strip()
        return standard_profiles(hosts, scope, validate, tls_verify=verify_tls)
    port = input("Port [25]: ").strip() or "25"
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid port")
    tls_mode = choose(
        ["plain", "starttls", "implicit", "inspect"],
        ["Plain SMTP (no TLS)", "STARTTLS", "Implicit TLS", "Inspect capabilities only"],
    )
    if tls_mode is None:
        return []
    verify_tls = True
    if tls_mode in ("starttls", "implicit"):
        verify_tls = input("Verify TLS certificates [Y/n]: ").strip().lower() != "n"
    scope = input("Assessment scope reference: ").strip()
    result = []
    for target in hosts:
        profile = {
            "name": f"{target}:{port}",
            "host": target,
            "port": int(port),
            "tls_mode": tls_mode,
            "timeout_seconds": 10,
            "scope_reference": scope,
            "relay_check": True,
        }
        if tls_mode in ("starttls", "implicit"):
            profile["tls_verify"] = verify_tls
        result.append(clean_profile(profile, validate))
    return result


def run_verification(profiles, diagnose, save_report):
    results = []
    for profile in profiles:
        try:
            record = diagnose(profile)
            record.update(diagnostic_readiness(record))
            results.append(record)
            print_diagnostics(record)
            for path in save_report(record):
                print(f"Saved: {path}")
        except (OSError, ValueError, TypeError) as error:
            print(f"{visible(profile['host'])}:{profile['port']}: {visible(error)}")
    if len(profiles) > 1:
        print("\nSMTP service summary")
        for record in results:
            print(
                f"{visible(record['profile']['host'])}:{record['profile']['port']:>5}  "
                f"SMTP: {visible(record.get('smtp_status', 'not-confirmed'))}  "
                f"TLS: {visible(record['tls_status'])}  "
                f"Relay: {visible(record.get('relay_status', 'not-tested'))}  "
                f"Submission: {visible(record['submission_readiness'])}"
            )
    suspected = [
        record
        for record in results
        if record.get("relay_status") == "open-relay-suspected"
    ]
    if suspected:
        print("\nOpen-relay-suspected endpoints (probe only; no message sent):")
        for record in suspected:
            print(
                f"  {visible(record['profile']['host'])}:{record['profile']['port']} "
                f"({visible(record['profile']['tls_mode'])})"
            )
        print("Use [2] Test SMTP submission to select a detected endpoint.")
    return results


def print_status(label, value, good, warning=()):
    color = "32" if value in good else "33" if value in warning else "31"
    text = visible(value)
    if sys.stdout.isatty() and not os.getenv("NO_COLOR"):
        text = f"\x1b[{color}m{text}\x1b[0m"
    print(f"{label}: {text}")


def diagnostic_readiness(report):
    service = report.get("smtp_status") == "confirmed"
    status = "inconclusive"
    if service:
        profile = report["profile"]
        mode = profile["tls_mode"]
        auth_mode = profile.get("auth_mode", "required")
        if mode == "inspect":
            status = "not-applicable"
        else:
            if auth_mode == "required":
                tls_ready = mode in ("starttls", "implicit") and report.get("tls_status") == "verified"
            else:
                tls_ready = mode == "plain" or report.get("tls_status") in ("verified", "unverified")
            if not tls_ready:
                status = "tls-not-verified"
            elif report.get("error"):
                status = "inconclusive"
            elif auth_mode == "none":
                status = "ready-for-unauthenticated-submission"
            else:
                capabilities = report.get("capabilities_after_tls", {})
                status = (
                    "ready-for-authentication"
                    if capabilities.get("auth")
                    else "auth-not-advertised"
                )
    return {"assessment_readiness": "service-confirmed" if service else "inconclusive",
            "submission_readiness": status}


def print_diagnostics(report):
    print("\nSMTP diagnostics")
    print(f"Endpoint: {visible(report['profile']['host'])}:{report['profile']['port']}")
    print_status("Connection", report["connection"], {"connected"})
    print_status("SMTP", report.get("smtp_status", "not-confirmed"), {"confirmed"}, {"not-confirmed"})
    if report.get("banner"):
        print(f"Banner: {visible(report['banner'])}")
    print_status("TLS", report["tls_status"], {"verified"}, {"unverified", "unavailable", "not-requested", "not-established", "not-used"})
    if report.get("tls_version"):
        print(f"TLS version: {visible(report['tls_version'])}")
    if report.get("certificate"):
        for field in ("subject", "issuer", "not_after"):
            if report["certificate"].get(field):
                print(f"Certificate {field}: {visible(report['certificate'][field])}")
    print("Capabilities: " + ", ".join(sorted(visible(key) for key in report.get("capabilities", {}))))
    fields = diagnostic_readiness(report)
    print_status("Further SMTP assessment", fields["assessment_readiness"], {"service-confirmed"}, {"inconclusive"})
    print_status(
        "Submission readiness",
        fields["submission_readiness"],
        {"ready-for-authentication", "ready-for-unauthenticated-submission"},
        {"not-applicable", "inconclusive"},
    )
    relay_status = report.get("relay_status", "not-tested")
    print_status(
        "Relay policy",
        relay_status,
        {"relay-restricted"},
        {"not-tested", "inconclusive"},
    )
    probe = report.get("relay_probe")
    if isinstance(probe, dict):
        print(
            "Relay probe: "
            f"{visible(probe.get('sender', '?'))} -> {visible(probe.get('recipient', '?'))} "
            f"(MAIL {probe.get('mail_from_code', '-')}, RCPT {probe.get('rcpt_to_code', '-')}; no message sent)"
        )
    if report.get("error"):
        print("Error: " + visible(report["error"]))


def read_template(path):
    if path.suffix.lower() not in (".txt", ".html"):
        raise ValueError("Only .txt and .html templates are supported")
    with path.open("rb") as file:
        body = file.read(MAX_TEMPLATE + 1)
    if len(body) > MAX_TEMPLATE:
        raise ValueError("Template exceeds 64 KiB")
    body.decode("utf-8-sig")
    return body


def import_template(source, directory=ROOT / "user_templates"):
    data = read_template(source)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.(?:txt|html)", source.name, re.I):
        raise ValueError("Use a simple template filename")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / source.name
    with target.open("xb") as file:
        file.write(data)
    return target


def templates():
    return sorted(item for folder in (ROOT / "templates", ROOT / "user_templates")
                  if folder.is_dir() for item in folder.iterdir()
                  if item.is_file() and item.suffix.lower() in (".txt", ".html"))


def load_history(directory=ROOT / "reports"):
    if not directory.is_dir():
        return []
    entries = []
    for path in sorted(directory.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True)[:100]:
        try:
            with path.open("rb") as file:
                content = file.read(MAX_CONFIG + 1)
            if len(content) > MAX_CONFIG:
                continue
            record = json.loads(content)
            if (
                isinstance(record, dict)
                and isinstance(record.get("profile"), dict)
                and record.get("schema_version") in (1, 2)
            ):
                entries.append(record)
        except (OSError, ValueError):
            continue
    return entries


def suspected_relay_profiles(validate, directory=ROOT / "reports"):
    profiles = []
    seen = set()
    for record in load_history(directory):
        if record.get("kind") != "smtp-diagnostics":
            continue
        diagnostic = record.get("profile")
        if not isinstance(diagnostic, dict):
            continue
        host = diagnostic.get("host")
        port = diagnostic.get("port")
        if not isinstance(host, str) or type(port) is not int:
            continue
        key = (host.casefold(), port)
        if key in seen:
            continue
        seen.add(key)
        if record.get("relay_status") != "open-relay-suspected":
            continue
        diagnostic_mode = diagnostic.get("tls_mode")
        tls_status = record.get("tls_status")
        if diagnostic_mode == "implicit":
            tls_mode = "implicit"
        elif diagnostic_mode == "starttls" and tls_status in ("verified", "unverified"):
            tls_mode = "starttls"
        else:
            tls_mode = "plain"
        profile = {
            "name": f"Detected open relay {host}:{port}",
            "host": host,
            "port": port,
            "tls_mode": tls_mode,
            "timeout_seconds": diagnostic.get("timeout_seconds", 10),
            "scope_reference": diagnostic.get("scope_reference", "UNSPECIFIED"),
            "auth_mode": "none",
            "relay_check": True,
        }
        if tls_mode in ("starttls", "implicit"):
            profile["tls_verify"] = bool(diagnostic.get("tls_verify", True))
        try:
            profiles.append(clean_profile(profile, validate))
        except (TypeError, ValueError):
            continue
    return profiles


def manual_submission_profile(validate, choose):
    host = input("Approved hostname or IP: ").strip()
    if not host:
        return None
    port = input("Port [25]: ").strip() or "25"
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid port")
    tls_mode = choose(
        ["plain", "starttls", "implicit"],
        ["Plain SMTP (no TLS)", "STARTTLS", "Implicit TLS"],
    )
    if tls_mode is None:
        return None
    profile = {
        "name": f"Manual submission {host}:{port}",
        "host": host,
        "port": int(port),
        "tls_mode": tls_mode,
        "timeout_seconds": 10,
        "scope_reference": input("Assessment scope reference [MANUAL]: ").strip() or "MANUAL",
        "relay_check": True,
    }
    if tls_mode in ("starttls", "implicit"):
        profile["tls_verify"] = input("Verify TLS certificate [Y/n]: ").strip().lower() != "n"
    return clean_profile(profile, validate)


def choose_submission_target(profiles, choose, validate):
    detected = suspected_relay_profiles(validate)
    items = [
        {"kind": "profile", "profile": profile}
        for profile in profiles
    ] + [
        {"kind": "detected", "profile": profile}
        for profile in detected
    ] + [{"kind": "manual", "profile": None}]
    labels = [
        visible(
            f"Saved profile: {profile['name']} ({profile['host']}:{profile['port']}, {profile['tls_mode']})"
        )
        for profile in profiles
    ] + [
        visible(
            f"Detected open relay: {profile['host']}:{profile['port']} "
            f"({profile['tls_mode']}, auth_mode=none)"
        )
        for profile in detected
    ] + ["Enter host, port and TLS mode manually"]
    selected = choose(items, labels)
    if not selected:
        return None
    if selected["kind"] == "manual":
        return manual_submission_profile(validate, choose)
    return selected["profile"]


def history(choose):
    entries = load_history()
    if not entries:
        print("No test records.")
        return
    labels = [visible(f"{r.get('timestamp_utc', '?')} | {r.get('kind', '?')} | "
                      f"{r['profile'].get('name', '?')} | {r.get('submission_status', r.get('connection', r.get('relay_status', '?')))} | "
                      f"message {r.get('message_id', '-')}") for r in entries]
    record = choose(entries, labels)
    if record:
        print(json.dumps(record, indent=2, ensure_ascii=True))


def manage_profiles(profiles, path, validate, choose):
    print("[1] Import profiles\n[2] Export profiles\n[3] Add diagnostic profile\n[0] Back")
    action = input("Select: ").strip()
    if action == "1":
        added = read_profiles(Path(input("Profile JSON file: ")).expanduser(), validate)
        merged = merge_profiles(profiles, added)
        save_profiles(path, merged, validate)
        return merged
    if action == "2":
        if not profiles:
            print("No saved profiles.")
            return profiles
        target = Path(input("Export JSON path: ")).expanduser()
        save_profiles(target, profiles, validate, overwrite=False)
        print(f"Exported: {target}")
    if action == "3":
        profile = manual_profile(validate, choose)
        if profile:
            merged = merge_profiles(profiles, [profile])
            save_profiles(path, merged, validate)
            return merged
    return profiles


def manage_templates(choose):
    print("[1] Import template\n[2] Export template\n[0] Back")
    action = input("Select: ").strip()
    if action == "1":
        destination = import_template(Path(input("Template file: ")).expanduser())
        print(f"Imported: {destination}")
    if action == "2":
        available = templates()
        source = choose(available, [visible(f"{item.parent.name}/{item.name}") for item in available])
        if source:
            target = Path(input("Export path: ")).expanduser()
            if target.suffix.lower() != source.suffix.lower():
                raise ValueError("File extension must match the source template")
            with target.open("xb") as file:
                file.write(read_template(source))
            print(f"Exported: {target}")
