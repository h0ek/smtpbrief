import json
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import smtpbrief


class FakeSocket:
    def version(self):
        return "TLSv1.3"

    def getpeercert(self):
        return {
            "notAfter": "Jan 1 00:00:00 2030 GMT",
            "subject": (("commonName", "fixture.invalid"),),
            "issuer": (("commonName", "Fixture CA"),),
        }


class FakeSMTP:
    def __init__(self, fixture, *args, **kwargs):
        self.fixture = fixture
        self.greeting = (220, b"example.invalid ESMTP fixture")
        self.esmtp_features = dict(fixture.features)
        self.sock = FakeSocket()
        self.closed = False

    def ehlo(self):
        self.fixture.commands.append("ehlo")
        return self.fixture.ehlo_reply

    def has_extn(self, name):
        return name.lower() in self.esmtp_features

    def starttls(self, context=None):
        self.fixture.commands.append("starttls")
        self.fixture.tls_contexts.append(context)
        self.fixture.verify_mode = context.verify_mode

    def mail(self, sender):
        self.fixture.commands.append("mail")
        return self.fixture.mail_reply

    def rcpt(self, recipient):
        self.fixture.commands.append("rcpt")
        return self.fixture.rcpt_reply

    def rset(self):
        self.fixture.commands.append("rset")
        return 250, b"Reset"

    def quit(self):
        self.fixture.commands.append("quit")
        return 221, b"Bye"

    def close(self):
        self.closed = True


class Fixture:
    def __init__(self, relay_accept=False, features=None):
        self.commands = []
        self.tls_contexts = []
        self.verify_mode = None
        self.features = features or {"size": "1024"}
        self.ehlo_reply = (250, b"example.invalid")
        self.mail_reply = (250, b"Sender accepted")
        self.rcpt_reply = (
            (250, b"Recipient accepted") if relay_accept else (550, b"Relaying denied")
        )

    def client(self, *args, **kwargs):
        self.last_client = FakeSMTP(self, *args, **kwargs)
        return self.last_client


def profile(port=2525, mode="inspect", **overrides):
    data = {
        "name": "Fixture",
        "host": "127.0.0.1",
        "port": port,
        "tls_mode": mode,
        "timeout_seconds": 2,
        "scope_reference": "LOCAL-LAB",
    }
    data.update(overrides)
    return data


class Tests(unittest.TestCase):
    def test_bad_profile(self):
        cases = (
            ("port", 0),
            ("host", "host1,host2"),
            ("timeout_seconds", 31),
            ("tls_mode", "unsafe"),
            ("scope_reference", ""),
            ("tls_verify", "false"),
            ("relay_check", 1),
            ("auth_mode", "optional"),
            ("relay_sender", "not-an-address"),
        )
        for key, value in cases:
            data = profile()
            data[key] = value
            with self.assertRaises(ValueError, msg=key):
                smtpbrief.validate_profile(data)
        smtpbrief.validate_profile(
            profile(
                port=465,
                mode="implicit",
                tls_verify=False,
                auth_mode="none",
                relay_check=True,
            )
        )

    def test_evidence(self):
        data = smtpbrief.make_evidence(
            profile(), "inconclusive", "LAB-1", "Offline record"
        )
        self.assertEqual(data["evidence_source"], "operator-recorded")
        with self.assertRaises(ValueError):
            smtpbrief.make_evidence(profile(), "unknown", "LAB-1", "")

    def test_report_files(self):
        with tempfile.TemporaryDirectory() as directory:
            data = smtpbrief.make_evidence(profile(), "blocked", "LAB-1", "Fixture")
            paths = smtpbrief.save_report(data, Path(directory))
            saved = json.loads(paths[0].read_text())
            self.assertEqual(saved["relay_status"], "blocked")
            self.assertEqual(saved["schema_version"], 2)
            self.assertEqual(saved["application_version"], "0.7.0")
            text = paths[1].read_text()
            self.assertIn("operator-recorded", text)
            self.assertIn("does not transmit a message", text)
            self.assertIn("Application version: 0.7.0", text)

    def test_open_relay_probe_restricted(self):
        client = MagicMock()
        client.mail.return_value = (250, b"Sender ok")
        client.rcpt.return_value = (550, b"Relaying denied")
        status, probe = smtpbrief.probe_open_relay(client, profile())
        self.assertEqual(status, "relay-restricted")
        self.assertTrue(probe["message_sent"] is False)
        self.assertEqual(probe["rcpt_to_code"], 550)
        client.rset.assert_called_once()
        client.data.assert_not_called()

    def test_open_relay_probe_suspected(self):
        client = MagicMock()
        client.mail.return_value = (250, b"Sender ok")
        client.rcpt.return_value = (250, b"Recipient ok")
        status, probe = smtpbrief.probe_open_relay(
            client,
            profile(
                relay_sender="sender@example.invalid",
                relay_recipient="sink@example.invalid",
            ),
        )
        self.assertEqual(status, "open-relay-suspected")
        self.assertEqual(probe["sender"], "sender@example.invalid")
        self.assertEqual(probe["recipient"], "sink@example.invalid")
        self.assertEqual(probe["mail_from_code"], 250)
        self.assertEqual(probe["rcpt_to_code"], 250)
        self.assertFalse(probe["message_sent"])
        client.rset.assert_called_once()
        client.data.assert_not_called()

    def test_unverified_tls_context(self):
        context = smtpbrief.tls_context(False)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)

    @patch("smtpbrief.main", side_effect=KeyboardInterrupt)
    def test_interrupt_returns_130(self, _):
        self.assertEqual(smtpbrief.run(), 130)

    @patch("smtpbrief.DiagnosticSMTP")
    def test_diagnose_relay_restricted(self, factory):
        fixture = Fixture(relay_accept=False)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(profile(relay_check=True))
        self.assertEqual(result["relay_status"], "relay-restricted")
        self.assertEqual(result["connection"], "connected")
        self.assertEqual(result["capabilities"]["size"], "1024")
        self.assertEqual(result["smtp_status"], "confirmed")
        self.assertIn("ESMTP fixture", result["banner"])
        self.assertFalse(result["relay_probe"]["message_sent"])
        self.assertEqual(
            fixture.commands,
            ["ehlo", "mail", "rcpt", "rset", "quit"],
        )

    @patch("smtpbrief.DiagnosticSMTP")
    def test_diagnose_open_relay_suspected_without_data(self, factory):
        fixture = Fixture(relay_accept=True)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(profile(relay_check=True))
        self.assertEqual(result["relay_status"], "open-relay-suspected")
        self.assertFalse(result["relay_probe"]["message_sent"])
        self.assertNotIn("data", fixture.commands)

    @patch("smtpbrief.DiagnosticSMTP")
    def test_relay_probe_is_enabled_by_default(self, factory):
        fixture = Fixture(relay_accept=False)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(profile())
        self.assertEqual(result["relay_status"], "relay-restricted")
        self.assertEqual(fixture.commands, ["ehlo", "mail", "rcpt", "rset", "quit"])

    @patch("smtpbrief.DiagnosticSMTP")
    def test_relay_probe_can_be_disabled(self, factory):
        fixture = Fixture(relay_accept=False)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(profile(relay_check=False))
        self.assertEqual(result["relay_status"], "not-tested")
        self.assertEqual(fixture.commands, ["ehlo", "quit"])

    @patch("smtpbrief.DiagnosticSMTP")
    def test_starttls_unavailable_still_checks_plain_channel(self, factory):
        fixture = Fixture(relay_accept=False)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(profile(mode="starttls", relay_check=True))
        self.assertEqual(result["tls_status"], "unavailable")
        self.assertEqual(result["relay_status"], "relay-restricted")

    @patch("smtpbrief.DiagnosticSMTP")
    def test_starttls_can_ignore_invalid_certificate(self, factory):
        fixture = Fixture(features={"starttls": "", "size": "1024"})
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(
            profile(mode="starttls", port=587, tls_verify=False, relay_check=True)
        )
        self.assertEqual(result["tls_status"], "unverified")
        self.assertFalse(result["tls_verified"])
        self.assertEqual(fixture.verify_mode, ssl.CERT_NONE)
        self.assertEqual(fixture.commands, ["ehlo", "starttls", "ehlo", "mail", "rcpt", "rset", "quit"])

    @patch("smtpbrief.DiagnosticSMTPSSL")
    def test_implicit_tls_can_ignore_invalid_certificate(self, factory):
        fixture = Fixture(relay_accept=False)
        factory.side_effect = fixture.client
        result = smtpbrief.diagnose(
            profile(mode="implicit", port=465, tls_verify=False)
        )
        self.assertEqual(result["tls_status"], "unverified")
        self.assertEqual(result["tls_version"], "TLSv1.3")
        self.assertFalse(result["tls_verified"])


if __name__ == "__main__":
    unittest.main()
