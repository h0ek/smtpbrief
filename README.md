# SMTPBrief

SMTPBrief is a small command-line tool for authorized SMTP diagnostics, open-relay checks and controlled message-submission tests. Its default relay probe verifies whether a server accepts unauthenticated relay commands but **never sends a message during diagnostics**. Only the separate submission wizard transmits a message, after explicit confirmation.

Use it only against systems you own or are authorized to test.

## Run

Linux:

```bash
python3 smtpbrief.py
pwsh -File ./smtpbrief.ps1
```

Windows:

```powershell
py -3 smtpbrief.py
pwsh -File .\smtpbrief.ps1
```

Pass a configuration file as the first argument:

```bash
python3 smtpbrief.py config.json
pwsh -File ./smtpbrief.ps1 ./config.json
```

Both implementations use only the standard library or built-in .NET APIs. No SMTP, TLS or MIME package is required.

## Menu

```text
[1] Verify SMTP server
[2] Test SMTP submission
[3] Test history
[4] Manage profiles
[5] Manage templates
[0] Exit
```

Diagnostics accept hosts entered after commas or loaded from a UTF-8 TXT file. Each line or comma-separated entry is one host; blank lines and `#` comments are ignored.

Templates are UTF-8 `.txt` or `.html` files containing only the message body. Bundled templates are in `templates/`; use **[5] Manage templates** to import or export bodies, then select a template in the submission wizard. Imported templates stay in ignored `user_templates/`.

## Typical workflow

1. Choose **[1] Verify SMTP server**.
2. Select standard ports `25, 465, 587` or one custom port, then paste hosts or load a TXT list.
3. SMTPBrief checks SMTP, TLS and advertised capabilities, then runs `MAIL FROM` → `RCPT TO` → `RSET` for each endpoint. It stops before `DATA`; no mail is sent.
4. Results marked `open-relay-suspected` are saved in `reports/`.
5. Choose **[2] Test SMTP submission** and select a saved profile, a detected relay endpoint, or enter a host and port manually.
6. Enter the sender, recipient, subject and TXT/HTML content. Review the preview and confirm transmission.

## Configuration

The top-level configuration file is UTF-8 JSON:

```json
{
  "schema_version": 2,
  "profiles": [
    {
      "name": "Local SMTP",
      "host": "127.0.0.1",
      "port": 2525,
      "tls_mode": "starttls",
      "tls_verify": true,
      "timeout_seconds": 10,
      "scope_reference": "LOCAL-LAB",
      "relay_check": true
    }
  ]
}
```

`config.example.json` contains diagnostic and authenticated-submission examples. Copy it to `config.json`; local configurations are ignored by Git.

Configurations without `schema_version` are treated as legacy. On load, SMTPBrief validates them, writes the original bytes to `config.json.bak` (or a timestamped `.bak` if needed), and atomically rewrites them in schema version 2. Invalid legacy data is not rewritten.

### Profile fields

| Field | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Unique profile label |
| `host` | yes | One hostname or IP address |
| `port` | yes | Port from 1 to 65535 |
| `tls_mode` | yes | `plain`, `starttls`, `implicit`, or `inspect` |
| `tls_verify` | no | Default `true`; `false` accepts invalid certificates |
| `timeout_seconds` | yes | Integer from 1 to 30 |
| `scope_reference` | yes | Assessment or change reference |
| `auth_mode` | no | `required` (default for submission profiles) or `none` |
| `auth_username` | no | SMTP login name; defaults to the sender |
| `sender` | no | Default sender address |
| `recipients` | no | Default recipient list |
| `relay_check` | no | Default `true`; set `false` to disable the RCPT relay probe |
| `relay_sender`, `relay_recipient` | no | Probe addresses; defaults use `example.com` |
| `delivery_check` | no | Optional IMAP delivery-confirmation object |

Unknown fields and credential-like fields (`password`, `token`, `secret`, `credential`, etc.) are rejected. Passwords are prompted during the operation and are never stored, exported or written to reports.

Authenticated SMTP requires `starttls` or `implicit` with `tls_verify: true`. IMAP authentication requires `imap_tls` set to `implicit` or `starttls` and `imap_verify_tls: true`. These combinations are enforced during validation and again before login.

### IMAP delivery confirmation

```json
"delivery_check": {
  "imap_host": "imap.example.invalid",
  "imap_port": 993,
  "imap_tls": "implicit",
  "imap_mailbox": "INBOX",
  "imap_user": "recipient@example.invalid",
  "imap_verify_tls": true,
  "timeout_seconds": 10
}
```

After the SMTP server accepts a message, SMTPBrief polls this mailbox for the generated `Message-ID`. It reports `delivery-confirmed` only when the message is found before the timeout.

## Imported files

Profile import uses the same object structure as the configuration file, with a `profiles` array. Duplicate profile names and unsupported fields are rejected. Import does not open a network connection.

Recipient lists may be typed after commas or supplied as a UTF-8 TXT file with one address per line:

```text
first@example.invalid
second@example.invalid
```

Host lists use the same text format. Files are limited to 64 KiB; configuration import is limited to 256 KiB.

## Status interpretation

Relay status:

| Status | Meaning |
| --- | --- |
| `not-tested` | Probing was disabled with `relay_check: false` |
| `relay-restricted` | Server rejected the unauthenticated relay attempt with 5xx |
| `open-relay-suspected` | Unrelated recipient was accepted at RCPT TO; no message was sent |
| `inconclusive` | 4xx, transport error or earlier failure prevented a conclusion |

The relay probe is enabled by default and runs `MAIL FROM`, `RCPT TO` and `RSET`, never `DATA`. Set `relay_check: false` for passive-only diagnostics.

Submission readiness statuses:

| Status | Meaning |
| --- | --- |
| `ready-for-authentication` | Verified TLS and post-TLS AUTH were observed for an authenticated profile |
| `ready-for-unauthenticated-submission` | `auth_mode: none` and the configured TLS mode is usable |
| `tls-not-verified` | Required verified TLS is absent or the configured mode cannot authenticate safely |
| `auth-not-advertised` | AUTH was not advertised after verified TLS |
| `not-applicable` | Inspect-only profile |
| `inconclusive` | Connection or protocol error prevented a conclusion |

Submission status `accepted` means the SMTP server returned a success reply after DATA. It does not prove inbox delivery. Without a successful `delivery_check`, the report keeps `delivery_status: accepted-unconfirmed`.

A missing port response, failed TLS handshake or blocked connection is inconclusive rather than proof that SMTP is absent. A banner or EHLO response does not by itself establish relay policy.
