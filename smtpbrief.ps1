param([string]$Config = (Join-Path $PSScriptRoot 'config.json'), [switch]$LibraryOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'message.ps1')
. (Join-Path $PSScriptRoot 'ui-tools.ps1')
$script:statuses = @(
    'not-tested', 'blocked', 'relay-restricted', 'open-relay-suspected',
    'accepted-unconfirmed', 'delivery-confirmed', 'inconclusive'
)
$script:version = '0.7.0'
$script:reportSchemaVersion = 2

function Test-Profile {
    param($Profile)
    foreach ($key in @('name', 'host', 'scope_reference')) {
        if ($Profile[$key] -isnot [string] -or [string]::IsNullOrWhiteSpace($Profile[$key]) -or $Profile[$key].Length -gt 253) {
            throw "Invalid $key"
        }
    }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Profile.host, [ref]$ip) -and $Profile.host -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$') {
        throw 'Host must be one DNS name or IP address'
    }
    if ($Profile.port -isnot [long] -and $Profile.port -isnot [int]) { throw 'Invalid port' }
    if ($Profile.port -lt 1 -or $Profile.port -gt 65535) { throw 'Invalid port' }
    if ([string]$Profile.tls_mode -cnotin @('starttls', 'implicit', 'plain', 'inspect')) { throw 'Invalid TLS mode' }
    if ($Profile.timeout_seconds -isnot [long] -and $Profile.timeout_seconds -isnot [int]) { throw 'Invalid timeout' }
    if ($Profile.timeout_seconds -lt 1 -or $Profile.timeout_seconds -gt 30) { throw 'Invalid timeout' }
    foreach ($key in @('tls_verify', 'relay_check')) {
        if ($Profile.Contains($key) -and $Profile[$key] -isnot [bool]) { throw "Invalid $key" }
    }
    if ($Profile.Contains('auth_mode') -and [string]$Profile.auth_mode -cnotin @('required', 'none')) {
        throw 'Invalid auth_mode'
    }
    foreach ($key in @('relay_sender', 'relay_recipient')) {
        if ($Profile.Contains($key) -and -not (Test-MailAddress ([string]$Profile[$key]))) { throw "Invalid $key" }
    }
}

function New-Record {
    param($Profile, [string]$Kind)
    $safeProfile = [ordered]@{}
    foreach ($key in @(
        'name', 'host', 'port', 'tls_mode', 'tls_verify', 'timeout_seconds', 'scope_reference',
        'auth_mode', 'auth_username', 'sender', 'recipients', 'relay_check', 'relay_sender',
        'relay_recipient', 'delivery_check'
    )) {
        if ($Profile.Contains($key)) { $safeProfile[$key] = $Profile[$key] }
    }
    return [ordered]@{
        schema_version = $script:reportSchemaVersion
        application_version = $script:version
        id = [guid]::NewGuid().ToString('N')
        timestamp_utc = [datetime]::UtcNow.ToString('o')
        kind = $Kind
        profile = $safeProfile
    }
}

function Read-SmtpReply {
    param([IO.Stream]$Stream)
    $lines = [Collections.Generic.List[string]]::new()
    $responseCode = $null
    for ($i = 0; $i -lt 100; $i++) {
        $bytes = [Collections.Generic.List[byte]]::new()
        while ($true) {
            $value = $Stream.ReadByte()
            if ($value -lt 0) { throw 'SMTP connection closed' }
            if ($value -eq 10) { break }
            if ($bytes.Count -ge 2048) { throw 'SMTP reply line is too long' }
            $bytes.Add([byte]$value)
        }
        $line = [Text.Encoding]::ASCII.GetString($bytes.ToArray()).TrimEnd([char]13)
        if ($line -notmatch '^(\d{3})([- ])(.*)$') { throw 'Invalid SMTP reply' }
        $code = [int]$Matches[1]
        if ($null -eq $responseCode) { $responseCode = $code }
        if ($code -ne $responseCode) { throw 'Inconsistent SMTP reply' }
        $lines.Add($Matches[3])
        if ($Matches[2] -eq ' ') {
            return [pscustomobject]@{ Code = $code; Lines = $lines.ToArray() }
        }
    }
    throw 'SMTP reply exceeds allowed length'
}

function Invoke-SmtpGreetingCommand {
    param([IO.Stream]$Stream, [ValidateSet('EHLO smtpbrief.invalid','STARTTLS','QUIT')][string]$Command)
    return Invoke-SmtpCommand $Stream $Command
}

function Get-Capabilities {
    param($Reply)
    $capabilities = [ordered]@{}
    foreach ($line in @($Reply.Lines | Select-Object -Skip 1)) {
        if ($line -match '^([A-Za-z0-9-]+)(?:\s+(.*))?$') {
            $capabilities[$Matches[1].ToLowerInvariant()] = if ($Matches.ContainsKey(2)) { $Matches[2] } else { '' }
        }
    }
    return $capabilities
}

function Get-RelayProbeAddresses {
    param($Profile)
    $sender = if ($Profile.Contains('relay_sender')) { [string]$Profile['relay_sender'] } else { 'relay-probe@example.com' }
    $recipient = if ($Profile.Contains('relay_recipient')) { [string]$Profile['relay_recipient'] } else { 'relay-probe@example.com' }
    return [pscustomobject]@{ Sender = $sender; Recipient = $recipient }
}

function Invoke-RelayProbe {
    param([IO.Stream]$Stream, $Profile)
    $targets = Get-RelayProbeAddresses $Profile
    $probe = [ordered]@{
        sender = $targets.Sender
        recipient = $targets.Recipient
        mail_from_code = $null
        mail_from_reply = $null
        rcpt_to_code = $null
        rcpt_to_reply = $null
        message_sent = $false
        error = $null
    }
    $status = 'inconclusive'
    $mailAccepted = $false
    try {
        $reply = Invoke-SmtpCommand $Stream "MAIL FROM:<$($targets.Sender)>"
        $probe.mail_from_code = $reply.Code
        $probe.mail_from_reply = @($reply.Lines) -join ' '
        if ($reply.Code -ge 200 -and $reply.Code -le 299) {
            $mailAccepted = $true
            $reply = Invoke-SmtpCommand $Stream "RCPT TO:<$($targets.Recipient)>"
            $probe.rcpt_to_code = $reply.Code
            $probe.rcpt_to_reply = @($reply.Lines) -join ' '
            if ($reply.Code -ge 200 -and $reply.Code -le 299) {
                $status = 'open-relay-suspected'
            } elseif ($reply.Code -ge 500 -and $reply.Code -le 599) {
                $status = 'relay-restricted'
            }
        } elseif ($reply.Code -ge 500 -and $reply.Code -le 599) {
            $status = 'relay-restricted'
        }
    } catch {
        $probe.error = "$($_.Exception.GetType().Name): $($_.Exception.Message)"
    } finally {
        if ($mailAccepted) {
            try { $null = Invoke-SmtpCommand $Stream 'RSET' } catch {
                if ($null -eq $probe.error) { $probe.error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
            }
        }
    }
    return [pscustomobject]@{ Status = $status; Probe = $probe }
}

function Invoke-Diagnostics {
    param($Profile)
    Test-Profile $Profile
    $record = New-Record $Profile 'smtp-diagnostics'
    $record.connection = 'failed'
    $record.smtp_status = 'not-confirmed'
    $record.banner = $null
    $record.tls_status = 'not-established'
    $record.tls_version = $null
    $record.tls_verified = $false
    $record.capabilities = [ordered]@{}
    $record.relay_status = 'not-tested'
    $record.relay_probe = $null
    $record.error = $null
    $tcp = [Net.Sockets.TcpClient]::new()
    $stream = $null
    $sslStream = $null
    $tlsAttempt = $false
    $verifyTls = if ($Profile.Contains('tls_verify')) { [bool]$Profile['tls_verify'] } else { $true }
    $checkRelay = if ($Profile.Contains('relay_check')) { [bool]$Profile['relay_check'] } else { $true }
    try {
        $timeout = [int]$Profile.timeout_seconds * 1000
        if (-not $tcp.ConnectAsync([string]$Profile.host, [int]$Profile.port).Wait($timeout)) { throw 'Connection timed out' }
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = $timeout
        $stream.WriteTimeout = $timeout
        $record.connection = 'connected'
        if ($Profile.tls_mode -eq 'implicit') {
            $tlsAttempt = $true
            $sslStream = New-TlsStream $stream ([string]$Profile.host) $verifyTls
            $stream = $sslStream
            $record.tls_status = if ($verifyTls) { 'verified' } else { 'unverified' }
            $record.tls_verified = $verifyTls
            $record.tls_version = [string]$sslStream.SslProtocol
        }
        $greeting = Read-SmtpReply $stream
        if ($greeting.Code -ne 220) { throw 'Server did not return SMTP greeting 220' }
        $banner = $greeting.Lines -join ' '
        $record.banner = $banner.Substring(0, [Math]::Min(2000, $banner.Length))
        $reply = Invoke-SmtpCommand $stream 'EHLO smtpbrief.invalid'
        if ($reply.Code -ne 250) { throw 'Server rejected EHLO' }
        $record.smtp_status = 'confirmed'
        $record.capabilities = Get-Capabilities $reply
        if ($Profile.tls_mode -eq 'implicit') {
            $record.capabilities_after_tls = Get-Capabilities $reply
        }
        if ($Profile.tls_mode -eq 'starttls') {
            if (-not $record.capabilities.Contains('starttls')) {
                $record.tls_status = 'unavailable'
            } else {
                $tlsAttempt = $true
                $reply = Invoke-SmtpCommand $stream 'STARTTLS'
                if ($reply.Code -ne 220) { throw 'Server rejected STARTTLS' }
                $sslStream = New-TlsStream $stream ([string]$Profile.host) $verifyTls
                $stream = $sslStream
                $record.tls_status = if ($verifyTls) { 'verified' } else { 'unverified' }
                $record.tls_verified = $verifyTls
                $record.tls_version = [string]$sslStream.SslProtocol
                $reply = Invoke-SmtpCommand $stream 'EHLO smtpbrief.invalid'
                if ($reply.Code -ne 250) { throw 'Server rejected EHLO after TLS' }
                $record.capabilities_after_tls = Get-Capabilities $reply
            }
        } elseif ($Profile.tls_mode -in @('inspect', 'plain')) {
            $record.tls_status = 'not-requested'
        }
        if ($null -ne $sslStream -and $record.tls_status -in @('verified', 'unverified')) {
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($sslStream.RemoteCertificate)
            try {
                $record.certificate = [ordered]@{
                    not_after = $cert.NotAfter.ToUniversalTime().ToString('o')
                    subject = $cert.Subject
                    issuer = $cert.Issuer
                }
            } finally { $cert.Dispose() }
        }
        if ($checkRelay) {
            $relayResult = Invoke-RelayProbe $stream $Profile
            $record.relay_status = $relayResult.Status
            $record.relay_probe = $relayResult.Probe
        }
        $null = Invoke-SmtpCommand $stream 'QUIT'
    } catch {
        $record.error = ConvertTo-SafeErrorText $_
        if ($tlsAttempt -and $record.tls_status -ne 'verified' -and $record.tls_status -ne 'unverified') {
            $record.tls_status = 'failed'
        }
        if ($checkRelay -and $record.relay_status -eq 'not-tested') {
            $record.relay_status = 'inconclusive'
        }
    } finally {
        if ($null -ne $sslStream) { $sslStream.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        $tcp.Dispose()
    }
    Set-DiagnosticReadiness $record
    return $record
}

function ConvertTo-SafeMarkdown {
    param($Value)
    return ([string]$Value -replace '[\x00-\x1f]', ' ').Replace('<', '&lt;').Replace('>', '&gt;').Replace('|', '\|').Replace('`', "'")
}

function Write-NewTextFile {
    param([string]$Path, [string]$Content)
    $file = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $writer = [IO.StreamWriter]::new($file, [Text.UTF8Encoding]::new($false))
        try { $writer.WriteLine($Content) } finally { $writer.Dispose() }
    } finally { $file.Dispose() }
}

function Save-Record {
    param($Record)
    $directory = Join-Path $PSScriptRoot 'reports'
    $null = New-Item -ItemType Directory -Force -Path $directory
    $stem = "$($Record.kind)-$($Record.id)"
    $jsonPath = Join-Path $directory "$stem.json"
    $mdPath = Join-Path $directory "$stem.md"
    $json = $Record | ConvertTo-Json -Depth 12 -EscapeHandling EscapeNonAscii
    $lines = @('# SMTPBrief assessment record', '')
    foreach ($key in @(
        'id', 'application_version', 'timestamp_utc', 'kind', 'relay_status', 'connection', 'smtp_status',
        'assessment_readiness', 'submission_readiness', 'banner', 'tls_status', 'tls_verified',
        'tls_version', 'auth_mode', 'authenticated', 'evidence_source', 'evidence_reference',
        'notes', 'submission_status', 'delivery_status', 'delivery_method', 'delivery_detail',
        'delivery_confirmed_utc', 'message_id', 'from', 'to', 'subject', 'smtp_code',
        'smtp_reply', 'error'
    )) {
        if ($Record.Contains($key) -and $null -ne $Record[$key]) {
            $lines += "- ${key}: $(ConvertTo-SafeMarkdown $Record[$key])"
        }
    }
    foreach ($key in @('certificate','capabilities','capabilities_after_tls','relay_probe')) {
        if ($Record.Contains($key) -and $null -ne $Record[$key]) {
            $lines += "- ${key}: $(ConvertTo-SafeMarkdown ($Record[$key] | ConvertTo-Json -Compress -Depth 8))"
        }
    }
    $lines += "- Profile: $(ConvertTo-SafeMarkdown $Record.profile.name)"
    $lines += "- Endpoint: $(ConvertTo-SafeMarkdown $Record.profile.host):$($Record.profile.port)"
    $lines += "- Scope: $(ConvertTo-SafeMarkdown $Record.profile.scope_reference)"
    $lines += '', 'The relay probe stops after RCPT TO and does not transmit a message. An accepted RCPT TO is reported as a suspected open relay.'
    $lines += 'SMTP acceptance is not proof of inbox delivery. Delivery is marked confirmed only when an IMAP check finds the Message-ID.'
    Write-NewTextFile $jsonPath $json
    Write-NewTextFile $mdPath ($lines -join "`n")
    if ($Record.Contains('submission_status')) {
        Write-StatusLine 'Submission' $Record.submission_status @('accepted')
        Write-Host "Message ID: $($Record.message_id)"
        Write-Host "Delivery: $($Record.delivery_status)"
    }
    Write-Host "Saved: $jsonPath"
    Write-Host "Saved: $mdPath"
}

function Select-Item {
    param($Items, [string[]]$Labels)
    for ($i = 0; $i -lt $Labels.Count; $i++) { Write-Host "[$($i + 1)] $($Labels[$i])" }
    $selection = 0
    if (-not [int]::TryParse((Read-Host 'Select (0 = back)'), [ref]$selection) -or $selection -lt 1 -or $selection -gt $Labels.Count) {
        return $null
    }
    return $Items[$selection - 1]
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string[]]$Good = @(), [string[]]$Warning = @())
    $color = if ($Value -in $Good) { 'Green' } elseif ($Value -in $Warning) { 'Yellow' } else { 'Red' }
    Write-Host "${Label}: " -NoNewline
    if ($env:NO_COLOR -or [Console]::IsOutputRedirected) { Write-Host (ConvertTo-Visible $Value) }
    else { Write-Host (ConvertTo-Visible $Value) -ForegroundColor $color }
}

function Set-DiagnosticReadiness {
    param($Record)
    $service = $Record.smtp_status -eq 'confirmed'
    $status = 'inconclusive'
    if ($service) {
        $mode = [string]$Record.profile.tls_mode
        $authMode = if ($Record.profile.Contains('auth_mode')) { [string]$Record.profile.auth_mode } else { 'required' }
        if ($mode -ceq 'inspect') {
            $status = 'not-applicable'
        } else {
            $tlsReady = if ($authMode -ceq 'required') {
                $mode -cin @('starttls','implicit') -and $Record.tls_status -eq 'verified'
            } else {
                $mode -eq 'plain' -or $Record.tls_status -in @('verified','unverified')
            }
            if (-not $tlsReady) {
                $status = 'tls-not-verified'
            } elseif ($Record.error) {
                $status = 'inconclusive'
            } elseif ($authMode -ceq 'none') {
                $status = 'ready-for-unauthenticated-submission'
            } else {
                $capabilities = if ($Record.Contains('capabilities_after_tls')) {
                    $Record.capabilities_after_tls
                } else {
                    [ordered]@{}
                }
                if ($null -eq $capabilities -or -not $capabilities.Contains('auth')) {
                    $status = 'auth-not-advertised'
                } else {
                    $status = 'ready-for-authentication'
                }
            }
        }
    }
    $Record.assessment_readiness = if ($service) { 'service-confirmed' } else { 'inconclusive' }
    $Record.submission_readiness = $status
}

function Show-Diagnostics {
    param($Record)
    Write-Host "`nSMTP diagnostics"
    Write-Host "Endpoint: $(ConvertTo-Visible $Record.profile.host):$($Record.profile.port)"
    Write-StatusLine 'Connection' $Record.connection @('connected')
    Write-StatusLine 'SMTP' $Record.smtp_status @('confirmed') @('not-confirmed')
    if ($Record.banner) { Write-Host "Banner: $(ConvertTo-Visible $Record.banner)" }
    Write-StatusLine 'TLS' $Record.tls_status @('verified') @('unverified','unavailable','not-requested','not-established','not-used')
    if ($Record.tls_version) { Write-Host "TLS version: $(ConvertTo-Visible $Record.tls_version)" }
    if ($Record.Contains('certificate') -and $null -ne $Record.certificate) {
        foreach ($field in @('subject','issuer','not_after')) {
            if ($Record.certificate[$field]) { Write-Host "Certificate ${field}: $(ConvertTo-Visible $Record.certificate[$field])" }
        }
    }
    Write-Host ("Capabilities: " + (($Record.capabilities.Keys | ForEach-Object { ConvertTo-Visible $_ } | Sort-Object) -join ', '))
    Set-DiagnosticReadiness $Record
    Write-StatusLine 'Further SMTP assessment' $Record.assessment_readiness @('service-confirmed') @('inconclusive')
    Write-StatusLine 'Submission readiness' $Record.submission_readiness @('ready-for-authentication','ready-for-unauthenticated-submission') @('not-applicable','inconclusive','tls-not-verified','auth-not-advertised')
    Write-StatusLine 'Relay policy' $Record.relay_status @('relay-restricted') @('not-tested','inconclusive')
    if ($Record.Contains('relay_probe') -and $null -ne $Record.relay_probe) {
        $probe = $Record.relay_probe
        Write-Host "Relay probe: $(ConvertTo-Visible $probe.sender) -> $(ConvertTo-Visible $probe.recipient) (MAIL $($probe.mail_from_code), RCPT $($probe.rcpt_to_code); no message sent)"
    }
    if ($Record.error) { Write-Host "Error: $(ConvertTo-Visible $Record.error)" }
}

if ($LibraryOnly) { return }

try {
    $configState = if (Test-Path -LiteralPath $Config) { Read-ConfigFile $Config -Migrate } else {
        [pscustomobject]@{ Profiles = @(); Migrated = $false; BackupPath = $null }
    }
    $profiles = @($configState.Profiles | Where-Object { $null -ne $_ })
} catch {
    Write-Error "Configuration error: $(ConvertTo-SafeErrorText $_)" -ErrorAction Continue
    exit 2
}
if ($configState.Migrated) {
    Write-Host "Configuration migrated; backup: $(ConvertTo-Visible $configState.BackupPath)"
}

while ($true) {
    Write-Host "`nSMTPBrief $script:version`n[1] Verify SMTP server`n[2] Test SMTP submission`n[3] Test history`n[4] Manage profiles`n[5] Manage templates`n[0] Exit"
    $action = Read-Host 'Select'
    if ($action -eq '0') { break }
    try {
        if ($action -eq '3') { Show-History; continue }
        if ($action -eq '4') { $profiles = @(Invoke-ProfileManager $profiles $Config); continue }
        if ($action -eq '5') { Invoke-TemplateManager; continue }
        if ($action -eq '2') {
            $target = Select-SubmissionTarget $profiles
            if ($null -ne $target) { Invoke-MessageWizard $target }
            continue
        }
        if ($action -ne '1') { continue }
        $manual = $profiles.Count -eq 0 -or (Read-Host 'Enter endpoint manually [y/N]') -eq 'y'
        if ($manual) { $targets = @(New-VerificationProfiles | Where-Object { $null -ne $_ }) }
        else {
            if ($profiles.Count -eq 0) { Write-Host 'No saved profiles. Configure an SMTP profile in config.json.'; continue }
            $labels = @($profiles | ForEach-Object { ConvertTo-Visible "$($_.name) ($($_.host):$($_.port))" })
            $profile = Select-Item $profiles $labels
            $targets = @($profile | Where-Object { $null -ne $_ })
        }
        if ($targets.Count -eq 0) { continue }
        Write-Host "Scope reference: $(ConvertTo-Visible $targets[0].scope_reference)"
        $relayChecks = @($targets | Where-Object { -not $_.Contains('relay_check') -or [bool]$_['relay_check'] }).Count -gt 0
        $actionText = if ($relayChecks) { 'inspection and relay probing without sending a message' } else { 'inspection' }
        if ((Read-Host "Confirm these endpoints are approved for $actionText [y/N]") -ne 'y') { continue }
        if ($manual -and (Read-Host 'Save these diagnostic profiles [y/N]') -eq 'y') {
            $merged = @(Merge-Profiles $profiles $targets)
            Save-ProfileList $Config $merged -Overwrite
            $profiles = $merged
        }
        Invoke-Verification $targets
    } catch { Write-Host "Error: $(ConvertTo-SafeErrorText $_)" }
}
