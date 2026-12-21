import base64
import smtplib
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from message import (
    confirm_delivery_imap,
    delivery_check_settings,
    make_message,
    make_multi_message,
    parse_address_text,
    read_address_file,
    read_body,
    safe_error,
    save_draft,
    submit_authenticated,
    submit_message,
    submit_with_delivery_confirmation,
    tls_context,
)


def profile(**overrides):
    data = {
        "name": "Fixture",
        "host": "smtp.example.invalid",
        "port": 587,
        "tls_mode": "starttls",
        "scope_reference": "LOCAL-LAB",
        "timeout_seconds": 2,
        "sender": "sender@example.invalid",
        "recipients": ["recipient@example.invalid"],
    }
    data.update(overrides)
    return data


def with_imap(data, **overrides):
    check = {
        "imap_host": "imap.example.invalid",
        "imap_port": 993,
        "imap_tls": "implicit",
        "imap_mailbox": "INBOX",
        "imap_user": "recipient@example.invalid",
        "imap_verify_tls": True,
        "timeout_seconds": 1,
    }
    check.update(overrides)
    data = dict(data)
    data["delivery_check"] = check
    return data


def accept_transaction(client):
    client.mail.return_value = (250, b"Sender ok")
    client.rcpt.return_value = (250, b"Recipient ok")
    client.data.return_value = (250, b"2.0.0 Queued as fixture")


class MessageTests(unittest.TestCase):
    def make(self, data=None):
        return make_message(
            data or profile(),
            "recipient@example.invalid",
            "Test",
            "Hello\n\nRegards",
            "plain",
        )

    def test_multiline(self):
        lines = iter(["Hello", "", "Message", "", "Regards", "END"])
        body = read_body("1", lambda *args: next(lines))
        self.assertEqual(body, "Hello\n\nMessage\n\nRegards")
        message = make_message(
            profile(), "recipient@example.invalid", "Test", body, "plain"
        )
        self.assertEqual(message.get_content().splitlines(), body.splitlines())

    def test_html_draft(self):
        message = make_message(
            profile(), "recipient@example.invalid", "Test", "<p>Hello</p>", "html"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = save_draft(message, Path(directory))
            self.assertIn(b"Content-Type: text/html", path.read_bytes())

    def test_policy_and_ports(self):
        inspect = profile(port=25, tls_mode="inspect")
        with self.assertRaises(ValueError):
            make_message(inspect, "recipient@example.invalid", "Test", "Hello", "plain")
        with self.assertRaises(ValueError):
            make_message(profile(), "outside@example.invalid", "Test", "Hello", "plain")
        with self.assertRaises(ValueError):
            make_message(profile(), "recipient@example.invalid", "Bad\r\nHeader", "Hello", "plain")
        for port, mode in ((25, "starttls"), (465, "implicit"), (2525, "plain")):
            message = make_message(
                profile(
                    port=port,
                    tls_mode=mode,
                    auth_mode="none" if mode == "plain" else "required",
                ),
                "recipient@example.invalid",
                "Test",
                "Hello",
                "plain",
            )
            self.assertEqual(message["To"], "recipient@example.invalid")

    def test_arbitrary_sender_and_multiple_recipients(self):
        recipients = ["one@example.invalid", "two@example.invalid"]
        data = profile(recipients=recipients, auth_mode="none", port=25, tls_mode="plain")
        message = make_multi_message(
            data,
            "arbitrary@example.invalid",
            recipients,
            "Test",
            "Hello",
            "plain",
        )
        self.assertEqual(message["From"], "arbitrary@example.invalid")
        self.assertEqual(message["To"], "one@example.invalid, two@example.invalid")

    def test_address_lists_comma_and_txt(self):
        self.assertEqual(
            parse_address_text(
                "# note\n"
                "one@example.invalid, two@example.invalid; one@example.invalid\n"
                "three@example.invalid"
            ),
            [
                "one@example.invalid",
                "two@example.invalid",
                "three@example.invalid",
            ],
        )
        with self.assertRaises(ValueError):
            parse_address_text("not-an-address")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "recipients.txt"
            path.write_text(
                "\ufeff# approved\nalpha@example.invalid,\nbeta@example.invalid\n",
                encoding="utf-8",
            )
            self.assertEqual(
                read_address_file(path),
                ["alpha@example.invalid", "beta@example.invalid"],
            )
            wrong = Path(folder) / "recipients.json"
            wrong.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_address_file(wrong)

    def test_delivery_check_validation_and_no_stored_secrets(self):
        data = with_imap(profile(), imap_port=None)
        data["delivery_check"].pop("imap_port")
        result = delivery_check_settings(data)
        self.assertEqual(result["imap_port"], 993)
        secret = with_imap(profile())
        secret["delivery_check"]["imap_password"] = "must-not-store"
        with self.assertRaises(ValueError):
            delivery_check_settings(secret)
        unverified = with_imap(profile(), imap_verify_tls=False)
        with self.assertRaises(ValueError):
            delivery_check_settings(unverified)
        plain_imap = with_imap(profile(), imap_tls="plain")
        with self.assertRaises(ValueError):
            delivery_check_settings(plain_imap)

    def test_authenticated_smtp_requires_verified_tls(self):
        cases = (
            {"tls_mode": "plain", "tls_verify": True},
            {"tls_mode": "starttls", "tls_verify": False},
            {"tls_mode": "implicit", "tls_verify": False},
        )
        for overrides in cases:
            with self.assertRaises(ValueError):
                make_message(
                    profile(auth_mode="required", **overrides),
                    "recipient@example.invalid",
                    "Test",
                    "Hello",
                    "plain",
                )

    @patch("message.smtplib.SMTP")
    def test_tls_required(self, factory):
        client = factory.return_value
        client.has_extn.return_value = False
        result = submit_authenticated(profile(), self.make(), "test-secret")
        self.assertEqual(result["submission_status"], "failed")
        client.login.assert_not_called()
        client.mail.assert_not_called()
        client.data.assert_not_called()

    @patch("message.smtplib.SMTP")
    def test_auth_required(self, factory):
        client = factory.return_value
        client.has_extn.return_value = True
        client.login.return_value = (503, b"Not confirmed")
        result = submit_authenticated(profile(), self.make(), "test-secret")
        self.assertEqual(result["submission_status"], "failed")
        client.mail.assert_not_called()
        client.data.assert_not_called()

    @patch("message.smtplib.SMTP")
    def test_authenticated_submission_result(self, factory):
        client = factory.return_value
        client.has_extn.return_value = True
        client.login.return_value = (235, b"Authenticated")
        accept_transaction(client)
        result = submit_authenticated(profile(), self.make(), "test-secret")
        self.assertEqual(result["submission_status"], "accepted")
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["application_version"], "0.7.0")
        self.assertEqual(result["delivery_status"], "accepted-unconfirmed")
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["relay_status"], "not-tested")
        self.assertNotIn("test-secret", str(result))
        client.mail.assert_called_once_with("sender@example.invalid")
        client.rcpt.assert_called_once_with("recipient@example.invalid")
        client.data.assert_called_once()

    @patch("message.smtplib.SMTP")
    def test_unauthenticated_submission_with_arbitrary_sender_and_recipients(self, factory):
        client = factory.return_value
        accept_transaction(client)
        recipients = ["one@example.invalid", "two@example.invalid"]
        data = profile(
            port=25,
            tls_mode="plain",
            auth_mode="none",
            recipients=recipients,
        )
        message = make_multi_message(
            data,
            "arbitrary@example.invalid",
            recipients,
            "Test",
            "Hello",
            "plain",
        )
        result = submit_message(data, message)
        self.assertEqual(result["submission_status"], "accepted")
        self.assertFalse(result["authenticated"])
        self.assertEqual(result["tls_status"], "not-used")
        client.login.assert_not_called()
        client.mail.assert_called_once_with("arbitrary@example.invalid")
        self.assertEqual(
            [call.args[0] for call in client.rcpt.call_args_list], recipients
        )
        client.data.assert_called_once()
        sent_bytes = client.data.call_args.args[0]
        self.assertIn(b"Message-ID: <", sent_bytes)

    @patch("message.smtplib.SMTP")
    def test_rejected_recipient_stops_before_data(self, factory):
        client = factory.return_value
        client.has_extn.return_value = False
        client.mail.return_value = (250, b"Sender ok")
        client.rcpt.side_effect = [(250, b"First ok"), (550, b"Second refused")]
        data = profile(
            port=25,
            tls_mode="plain",
            auth_mode="none",
            recipients=["one@example.invalid", "two@example.invalid"],
        )
        message = make_multi_message(
            data,
            "sender@example.invalid",
            data["recipients"],
            "Test",
            "Hello",
            "plain",
        )
        result = submit_message(data, message)
        self.assertEqual(result["submission_status"], "failed")
        self.assertEqual(client.rcpt.call_count, 2)
        client.data.assert_not_called()

    @patch("message.smtplib.SMTP_SSL")
    def test_implicit_tls_port_465_can_skip_certificate_validation(self, factory):
        client = factory.return_value
        accept_transaction(client)
        data = profile(
            port=465,
            tls_mode="implicit",
            tls_verify=False,
            auth_mode="none",
        )
        result = submit_message(data, self.make(data))
        self.assertEqual(result["submission_status"], "accepted")
        self.assertEqual(result["tls_status"], "unverified")
        self.assertFalse(result["tls_verified"])
        context = factory.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)

    @patch("message.smtplib.SMTP")
    def test_custom_port_starttls_and_separate_auth_username(self, factory):
        client = factory.return_value
        client.has_extn.return_value = True
        client.login.return_value = (235, b"Authenticated")
        accept_transaction(client)
        data = profile(
            port=2525,
            tls_mode="starttls",
            tls_verify=True,
            auth_username="account@example.invalid",
            sender="arbitrary@example.invalid",
        )
        message = self.make(data)
        result = submit_message(data, message, password="test-secret")
        self.assertEqual(result["submission_status"], "accepted")
        self.assertEqual(factory.call_args.args[:2], ("smtp.example.invalid", 2525))
        context = client.starttls.call_args.kwargs["context"]
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        client.login.assert_called_once_with("account@example.invalid", "test-secret")
        client.mail.assert_called_once_with("arbitrary@example.invalid")
        client.rcpt.assert_called_once_with("recipient@example.invalid")
        client.data.assert_called_once()

    @patch("message.imaplib.IMAP4_SSL")
    def test_imap_delivery_confirmation(self, factory):
        client = factory.return_value
        client.login.return_value = ("OK", [b"Logged in"])
        client.select.return_value = ("OK", [b"1"])
        client.search.return_value = ("OK", [b"42"])
        data = with_imap(profile(auth_mode="none", tls_mode="plain", port=25))
        result = confirm_delivery_imap(data, "<fixture@example.invalid>", "imap-secret")
        self.assertEqual(result["delivery_status"], "delivery-confirmed")
        self.assertEqual(result["delivery_method"], "imap")
        client.login.assert_called_once_with("recipient@example.invalid", "imap-secret")
        client.search.assert_called_once_with(
            None, "HEADER", "Message-ID", "<fixture@example.invalid>"
        )
        client.logout.assert_called_once()

    @patch("message.imaplib.IMAP4_SSL")
    def test_imap_delivery_not_found_times_out(self, factory):
        client = factory.return_value
        client.login.return_value = ("OK", [b"Logged in"])
        client.select.return_value = ("OK", [b"1"])
        client.search.return_value = ("OK", [b""])
        data = with_imap(profile(auth_mode="none", tls_mode="plain", port=25))
        clock = iter([0.0, 0.1, 1.1])
        result = confirm_delivery_imap(
            data,
            "<missing@example.invalid>",
            "imap-secret",
            sleep_fn=lambda _: None,
            monotonic_fn=lambda: next(clock),
        )
        self.assertEqual(result["delivery_status"], "accepted-unconfirmed")
        self.assertEqual(result["delivery_method"], "imap")

    @patch("message.confirm_delivery_imap")
    @patch("message.submit_message")
    def test_submission_automatically_confirms_delivery_when_configured(
        self, submit_mock, confirm_mock
    ):
        data = with_imap(profile(auth_mode="none", tls_mode="plain", port=25))
        submit_mock.return_value = {
            "submission_status": "accepted",
            "delivery_status": "accepted-unconfirmed",
            "message_id": "<fixture@example.invalid>",
        }
        confirm_mock.return_value = {
            "delivery_status": "delivery-confirmed",
            "delivery_method": "imap",
        }
        result = submit_with_delivery_confirmation(
            data, self.make(data), imap_password="imap-secret"
        )
        self.assertEqual(result["delivery_status"], "delivery-confirmed")
        confirm_mock.assert_called_once()

    def test_tls_context_and_error_redaction(self):
        default = tls_context(True)
        self.assertEqual(default.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(default.check_hostname)
        self.assertNotIn("supersecret", safe_error(ValueError("supersecret"), ("supersecret",)))

    @patch("message.smtplib.SMTP")
    def test_authentication_errors_redact_raw_and_base64_credentials(self, factory):
        secret = "Sup3r-Secret-Password"
        username = "account@example.invalid"
        plain_payload = base64.b64encode(
            f"\0{username}\0{secret}".encode("utf-8")
        ).decode("ascii")
        secret_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        client = factory.return_value
        client.has_extn.return_value = True
        client.login.side_effect = smtplib.SMTPAuthenticationError(
            535, f"{secret} {plain_payload} {secret_b64}".encode("ascii")
        )
        data = profile(auth_username=username)
        result = submit_message(
            data,
            make_message(data, "recipient@example.invalid", "Test", "Hello", "plain"),
            password=secret,
        )
        rendered = str(result)
        self.assertEqual(result["submission_status"], "failed")
        self.assertNotIn(secret, rendered)
        self.assertNotIn(plain_payload, rendered)
        self.assertNotIn(secret_b64, rendered)
        self.assertIn("[redacted]", result["error"])


if __name__ == "__main__":
    unittest.main()
