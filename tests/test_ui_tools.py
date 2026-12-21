import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from smtpbrief import validate_profile
from ui_tools import (
    choose_submission_target,
    clean_profile,
    diagnostic_readiness,
    import_template,
    load_config_file,
    load_history,
    manual_profile,
    merge_profiles,
    parse_host_text,
    print_diagnostics,
    read_host_file,
    read_profiles,
    run_verification,
    save_profiles,
    standard_profiles,
    suspected_relay_profiles,
    verification_profiles,
)


def profile(name="Lab"):
    return {
        "name": name,
        "host": "127.0.0.1",
        "port": 2525,
        "tls_mode": "inspect",
        "timeout_seconds": 2,
        "scope_reference": "LOCAL-LAB",
    }


class UITests(unittest.TestCase):
    @patch(
        "builtins.input",
        side_effect=["127.0.0.1", "2525", "", "LOCAL-LAB", ""],
    )
    def test_manual_profile(self, _):
        result = manual_profile(validate_profile, lambda *args: "inspect")
        self.assertEqual(result["name"], "127.0.0.1:2525")
        self.assertEqual(result["port"], 2525)
        self.assertTrue(result["relay_check"])
        self.assertNotIn("auth_mode", result)

    def test_single_endpoint(self):
        data = profile()
        data["host"] = "127.0.0.1,127.0.0.2"
        with self.assertRaises(ValueError):
            clean_profile(data, validate_profile)

    def test_private_profile_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            save_profiles(path, [profile()], validate_profile)
            expected = {**profile(), "tls_verify": True, "relay_check": True}
            self.assertEqual(read_profiles(path, validate_profile), [expected])
            saved = json.loads(path.read_text())
            self.assertEqual(saved["schema_version"], 2)
            with self.assertRaises(ValueError):
                save_profiles(
                    path,
                    [{**profile(), "password": "test-secret"}],
                    validate_profile,
                )
            self.assertNotIn("test-secret", path.read_text())
            with self.assertRaises(FileExistsError):
                save_profiles(path, [], validate_profile, overwrite=False)

    def test_legacy_configuration_migrates_with_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            original = json.dumps({"profiles": [profile()]}, indent=2).encode("utf-8")
            path.write_bytes(original)
            state = load_config_file(path, validate_profile)
            self.assertTrue(state["migrated"])
            self.assertTrue(state["backup"].exists())
            self.assertEqual(state["backup"].read_bytes(), original)
            saved = json.loads(path.read_text())
            self.assertEqual(saved["schema_version"], 2)
            self.assertIs(saved["profiles"][0]["tls_verify"], True)
            self.assertIs(saved["profiles"][0]["relay_check"], True)
            second = load_config_file(path, validate_profile)
            self.assertFalse(second["migrated"])
            self.assertIsNone(second["backup"])

    def test_invalid_legacy_configuration_is_not_rewritten(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            bad_profile = profile()
            bad_profile.update(
                {"tls_mode": "plain", "tls_verify": False, "auth_mode": "required"}
            )
            original = json.dumps({"profiles": [bad_profile]}).encode("utf-8")
            path.write_bytes(original)
            with self.assertRaises(ValueError):
                load_config_file(path, validate_profile)
            self.assertEqual(path.read_bytes(), original)
            self.assertFalse(Path(f"{path}.bak").exists())

    def test_configuration_validation_rejects_unknown_and_secret_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "profiles": [{**profile(), "api_token": "do-not-store"}],
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "Credentials"):
                load_config_file(path, validate_profile)
            path.write_text(
                json.dumps({"schema_version": 99, "profiles": [profile()]})
            )
            with self.assertRaisesRegex(ValueError, "schema version"):
                load_config_file(path, validate_profile)
            path.write_text("{")
            with self.assertRaisesRegex(ValueError, "Invalid configuration JSON"):
                load_config_file(path, validate_profile)

    def test_profile_extended_fields_and_delivery_secret_rejection(self):
        data = profile()
        data["tls_mode"] = "plain"
        data.update(
            {
                "tls_verify": False,
                "auth_mode": "none",
                "relay_check": True,
                "relay_sender": "probe@example.invalid",
                "relay_recipient": "sink@example.invalid",
                "delivery_check": {
                    "imap_host": "imap.example.invalid",
                    "imap_tls": "implicit",
                    "imap_mailbox": "INBOX",
                },
            }
        )
        cleaned = clean_profile(data, validate_profile)
        self.assertFalse(cleaned["tls_verify"])
        self.assertEqual(cleaned["auth_mode"], "none")
        self.assertEqual(cleaned["delivery_check"]["imap_host"], "imap.example.invalid")
        data["delivery_check"]["imap_password"] = "never-store-me"
        with self.assertRaises(ValueError):
            clean_profile(data, validate_profile)
        bad = profile()
        bad["tls_verify"] = "false"
        with self.assertRaises(ValueError):
            clean_profile(bad, validate_profile)

    def test_duplicate_profile(self):
        with self.assertRaises(ValueError):
            merge_profiles([profile()], [profile("LAB")])

    def test_template_import(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "note.txt"
            source.write_bytes(b"Hello\r\n\r\nRegards")
            path = import_template(source, root / "private")
            self.assertEqual(path.read_bytes(), source.read_bytes())
            with self.assertRaises(FileExistsError):
                import_template(source, root / "private")

    def test_history(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            record = {
                "schema_version": 1,
                "kind": "smtp-submission",
                "profile": profile(),
                "message_id": "<fixture@example.invalid>",
            }
            current = {**record, "schema_version": 2}
            (root / "valid.json").write_text(json.dumps(record))
            (root / "current.json").write_text(json.dumps(current))
            (root / "invalid.json").write_text("{")
            self.assertCountEqual(load_history(root), [record, current])

    def test_standard_ports_and_multiple_hosts(self):
        result = standard_profiles(
            "127.0.0.1, 127.0.0.2, 127.0.0.1", "LOCAL-LAB", validate_profile
        )
        self.assertEqual(len(result), 6)
        self.assertEqual([item["host"] for item in result].count("127.0.0.1"), 3)
        self.assertEqual([item["port"] for item in result[:3]], [25, 465, 587])
        self.assertEqual(
            [item["tls_mode"] for item in result[:3]],
            ["starttls", "implicit", "starttls"],
        )
        self.assertTrue(all(item["relay_check"] is True for item in result))
        insecure = standard_profiles(
            "127.0.0.1", "LOCAL-LAB", validate_profile, tls_verify=False
        )
        self.assertTrue(all(item["tls_verify"] is False for item in insecure))
        with self.assertRaises(ValueError):
            standard_profiles("127.0.0.1, bad host", "LOCAL-LAB", validate_profile)

    def test_comma_and_txt_host_lists(self):
        self.assertEqual(
            parse_host_text(
                "127.0.0.1, smtp.example.invalid; 127.0.0.1 # duplicate\n"
                "# comment\n2001:db8::1"
            ),
            ["127.0.0.1", "smtp.example.invalid", "2001:db8::1"],
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "targets.txt"
            path.write_text(
                "\ufeff# approved targets\n127.0.0.1\nsmtp.example.invalid\n",
                encoding="utf-8",
            )
            self.assertEqual(
                read_host_file(path),
                ["127.0.0.1", "smtp.example.invalid"],
            )
            wrong = Path(folder) / "targets.csv"
            wrong.write_text("127.0.0.1", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_host_file(wrong)

    def test_verification_wizard_accepts_txt_and_custom_port_for_all_hosts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "targets.txt"
            path.write_text("127.0.0.1\nsmtp.example.invalid\n", encoding="utf-8")
            choices = iter(["custom", "txt", "starttls"])
            with patch("builtins.input", side_effect=[str(path), "2525", "n", "LOCAL-LAB"]):
                result = verification_profiles(
                    validate_profile, lambda items, labels: next(choices)
                )
            self.assertEqual(
                [(item["host"], item["port"]) for item in result],
                [("127.0.0.1", 2525), ("smtp.example.invalid", 2525)],
            )
            self.assertTrue(all(item["tls_verify"] is False for item in result))
            self.assertTrue(all(item["relay_check"] is True for item in result))

    def test_detected_open_relays_become_submission_profiles(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            diagnostic = profile("Relay candidate")
            diagnostic.update(
                {
                    "host": "relay.example.invalid",
                    "port": 25,
                    "tls_mode": "starttls",
                    "tls_verify": False,
                }
            )
            report = {
                "schema_version": 2,
                "kind": "smtp-diagnostics",
                "profile": diagnostic,
                "relay_status": "open-relay-suspected",
                "tls_status": "unavailable",
            }
            (root / "relay.json").write_text(json.dumps(report))
            detected = suspected_relay_profiles(
                validate_profile, directory=root
            )
            self.assertEqual(len(detected), 1)
            self.assertEqual(detected[0]["host"], "relay.example.invalid")
            self.assertEqual(detected[0]["port"], 25)
            self.assertEqual(detected[0]["tls_mode"], "plain")
            self.assertEqual(detected[0]["auth_mode"], "none")

    @patch("ui_tools.suspected_relay_profiles")
    def test_submission_chooser_lists_detected_relay(self, suspected):
        detected = {
            **profile("Detected"),
            "host": "relay.example.invalid",
            "port": 25,
            "tls_mode": "plain",
            "auth_mode": "none",
        }
        suspected.return_value = [detected]
        captured = {}

        def choose(items, labels):
            captured["items"] = items
            captured["labels"] = labels
            return items[1]

        result = choose_submission_target(
            [profile()], choose, validate_profile
        )
        self.assertEqual(result, detected)
        self.assertIn("Detected open relay: relay.example.invalid:25", captured["labels"][1])

    @patch("builtins.print")
    def test_failed_port_does_not_stop_verification(self, _):
        targets = standard_profiles("127.0.0.1", "LOCAL-LAB", validate_profile)
        ports = []
        saved = []

        def diagnose(target):
            ports.append(target["port"])
            return {
                "profile": target,
                "connection": "failed" if target["port"] == 25 else "connected",
                "smtp_status": "not-confirmed"
                if target["port"] == 25
                else "confirmed",
                "tls_status": "not-established"
                if target["port"] == 25
                else "verified",
                "relay_status": "inconclusive"
                if target["port"] == 25
                else "relay-restricted",
                "capabilities": {},
            }

        def save(record):
            saved.append(record["profile"]["port"])
            return []

        result = run_verification(targets, diagnose, save)
        self.assertEqual(ports, [25, 465, 587])
        self.assertEqual(saved, ports)
        self.assertEqual(len(result), 3)
        self.assertEqual(result[1]["relay_status"], "relay-restricted")

    def test_readiness_distinguishes_service_from_submission(self):
        record = {
            "profile": profile(),
            "smtp_status": "confirmed",
            "tls_status": "not-requested",
        }
        self.assertEqual(
            diagnostic_readiness(record),
            {
                "assessment_readiness": "service-confirmed",
                "submission_readiness": "not-applicable",
            },
        )
        record["smtp_status"] = "not-confirmed"
        self.assertEqual(
            diagnostic_readiness(record)["assessment_readiness"], "inconclusive"
        )

    def test_readiness_supports_tls_modes_auth_modes_and_custom_ports(self):
        cases = (
            (25, "starttls", "unavailable", "tls-not-verified"),
            (465, "implicit", "verified", "ready-for-authentication"),
            (2525, "plain", "not-requested", "tls-not-verified"),
            (465, "implicit", "unverified", "tls-not-verified"),
        )
        for port, mode, tls_status, expected in cases:
            data = profile()
            data.update(port=port, tls_mode=mode, auth_mode="required")
            record = {
                "profile": data,
                "smtp_status": "confirmed",
                "tls_status": tls_status,
                "capabilities": {"auth": "PLAIN"},
            }
            if mode == "implicit":
                record["capabilities_after_tls"] = {"auth": "PLAIN"}
            self.assertEqual(
                diagnostic_readiness(record)["submission_readiness"], expected
            )
        data = profile()
        data.update(port=25, tls_mode="plain", auth_mode="none")
        record = {
            "profile": data,
            "smtp_status": "confirmed",
            "tls_status": "not-requested",
            "capabilities": {},
        }
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"],
            "ready-for-unauthenticated-submission",
        )
        data["tls_mode"] = "implicit"
        data["auth_mode"] = "none"
        data["tls_verify"] = False
        record = {
            "profile": data,
            "smtp_status": "confirmed",
            "tls_status": "unverified",
            "capabilities": {},
        }
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"],
            "ready-for-unauthenticated-submission",
        )

    def test_readiness_requires_post_tls_auth_for_starttls(self):
        data = profile()
        data.update(port=587, tls_mode="starttls")
        record = {
            "profile": data,
            "smtp_status": "confirmed",
            "tls_status": "unavailable",
            "capabilities": {"auth": "PLAIN"},
        }
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"],
            "tls-not-verified",
        )
        record["tls_status"] = "verified"
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"],
            "auth-not-advertised",
        )
        record["capabilities_after_tls"] = {"auth": "PLAIN"}
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"],
            "ready-for-authentication",
        )
        record["error"] = "Connection closed after TLS"
        self.assertEqual(
            diagnostic_readiness(record)["submission_readiness"], "inconclusive"
        )

    @patch("builtins.print")
    def test_diagnostics_reports_open_relay_probe_without_claiming_delivery(self, output):
        report = {
            "profile": profile(),
            "connection": "connected",
            "smtp_status": "confirmed",
            "tls_status": "verified",
            "capabilities": {"size": "10"},
            "relay_status": "open-relay-suspected",
            "relay_probe": {
                "sender": "relay-probe@example.com",
                "recipient": "relay-probe@example.com",
                "mail_from_code": 250,
                "rcpt_to_code": 250,
                "message_sent": False,
            },
        }
        print_diagnostics(report)
        lines = " ".join(str(item) for item in output.call_args_list)
        self.assertIn("open-relay-suspected", lines)
        self.assertIn("no message sent", lines)


if __name__ == "__main__":
    unittest.main()
