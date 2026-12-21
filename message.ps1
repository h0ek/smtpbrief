$script:messageLimit = 65536
$script:maxAddresses = 100

function Test-MailAddress {
    param($Address)
    return ($Address -is [string] -and $Address.Length -le 254 -and $Address -cmatch '^[A-Za-z0-9.!#$%&''*+/=?^_{|}~\x60-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$')
}

function ConvertFrom-AddressListText {
    param([string]$Text)
    $addresses = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in ($Text -split '\r?\n')) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        foreach ($item in ($trimmed -split '[,;]+')) {
            $address = $item.Trim()
            if (-not $address) { continue }
            if (-not (Test-MailAddress $address)) { throw "Invalid email address: $(ConvertTo-Visible $address)" }
            if ($seen.Add($address)) { $addresses.Add($address) }
        }
    }
    if ($addresses.Count -eq 0) { throw 'At least one email address is required' }
    if ($addresses.Count -gt $script:maxAddresses) { throw "At most $($script:maxAddresses) email addresses are supported" }
    return $addresses.ToArray()
}

function Read-RecipientFile {
    param([string]$Path)
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer -or $info.Extension -ine '.txt' -or $info.Length -gt $script:messageLimit) {
        throw 'Recipient list must be a TXT file up to 64 KiB'
    }
    $bytes = [IO.File]::ReadAllBytes($info.FullName)
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    return ConvertFrom-AddressListText $text
}

function Get-DeliveryCheckSettings {
    param($Profile)
    if (-not $Profile.Contains('delivery_check') -or $null -eq $Profile['delivery_check']) { return $null }
    $raw = $Profile['delivery_check']
    if ($raw -isnot [Collections.IDictionary]) { throw 'delivery_check must be an object' }
    $allowed = @('imap_host','imap_port','imap_tls','imap_mailbox','imap_user','imap_verify_tls','timeout_seconds')
    foreach ($key in $raw.Keys) {
        $lower = ([string]$key).ToLowerInvariant()
        if ($lower -match 'password|passwd|secret|token|credential|api_key|private_key') { throw 'Credentials must not be stored in profiles' }
        if ($key -cnotin $allowed) { throw 'Unsupported delivery_check fields' }
    }
    $hostName = if ($raw.Contains('imap_host')) { [string]$raw['imap_host'] } else { [string]$Profile['host'] }
    $parsedIp = $null
    if (-not [Net.IPAddress]::TryParse($hostName, [ref]$parsedIp) -and $hostName -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$') {
        throw 'Invalid imap_host'
    }
    $imapTls = if ($raw.Contains('imap_tls')) { [string]$raw['imap_tls'] } else { 'implicit' }
    if ($imapTls -cnotin @('implicit','starttls')) { throw 'IMAP authentication requires implicit TLS or STARTTLS' }
    $port = if ($raw.Contains('imap_port')) { $raw['imap_port'] } else { if ($imapTls -eq 'implicit') { 993 } else { 143 } }
    if (($port -isnot [int] -and $port -isnot [long]) -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid imap_port' }
    $mailbox = if ($raw.Contains('imap_mailbox')) { [string]$raw['imap_mailbox'] } else { 'INBOX' }
    if ([string]::IsNullOrWhiteSpace($mailbox) -or $mailbox.Length -gt 255 -or $mailbox -match '[\x00-\x1f\x7f]') {
        throw 'Invalid imap_mailbox'
    }
    $user = if ($raw.Contains('imap_user')) { [string]$raw['imap_user'] } else { $null }
    if ($null -ne $user -and ($user.Length -gt 254 -or $user -match '[\x00-\x1f\x7f]')) { throw 'Invalid imap_user' }
    $verify = if ($raw.Contains('imap_verify_tls')) { $raw['imap_verify_tls'] } else { $true }
    if ($verify -isnot [bool]) { throw 'Invalid imap_verify_tls' }
    if (-not $verify) { throw 'IMAP authentication requires verified TLS' }
    $timeout = if ($raw.Contains('timeout_seconds')) { $raw['timeout_seconds'] } else { [int]$Profile['timeout_seconds'] }
    if (($timeout -isnot [int] -and $timeout -isnot [long]) -or $timeout -lt 1 -or $timeout -gt 60) {
        throw 'Invalid delivery_check timeout'
    }
    return [ordered]@{
        imap_host = $hostName
        imap_port = [int]$port
        imap_tls = $imapTls
        imap_mailbox = $mailbox
        imap_user = $user
        imap_verify_tls = [bool]$verify
        timeout_seconds = [int]$timeout
    }
}

function Test-SubmissionProfile {
    param($Profile)
    if ([string]$Profile['tls_mode'] -cnotin @('starttls','implicit','plain')) {
        throw 'Submission requires starttls, implicit, or plain TLS mode'
    }
    $authMode = if ($Profile.Contains('auth_mode')) { [string]$Profile['auth_mode'] } else { 'required' }
    if ($authMode -cnotin @('required','none')) { throw 'Invalid auth_mode' }
    if ($Profile.Contains('tls_verify') -and $Profile['tls_verify'] -isnot [bool]) { throw 'Invalid tls_verify' }
    $tlsVerify = if ($Profile.Contains('tls_verify')) { [bool]$Profile['tls_verify'] } else { $true }
    if ($authMode -eq 'required' -and ([string]$Profile['tls_mode'] -notin @('starttls','implicit') -or -not $tlsVerify)) {
        throw 'Authenticated SMTP requires implicit TLS or STARTTLS with verified certificates'
    }
    if ($Profile.Contains('sender') -and -not (Test-MailAddress ([string]$Profile['sender']))) {
        throw 'Configure a valid sender address'
    }
    if ($Profile.Contains('recipients')) {
        $recipients = $Profile['recipients']
        if ($recipients -isnot [array] -or $recipients.Count -gt $script:maxAddresses) {
            throw 'Invalid configured recipients'
        }
        foreach ($recipient in $recipients) {
            if (-not (Test-MailAddress $recipient)) { throw 'Invalid configured recipient' }
        }
    }
    if ($Profile.Contains('auth_username')) {
        $username = [string]$Profile['auth_username']
        if ([string]::IsNullOrEmpty($username) -or $username.Length -gt 254 -or $username -match '[\x00-\x1f\x7f]') {
            throw 'Invalid auth_username'
        }
    }
    $null = Get-DeliveryCheckSettings $Profile
}

function Read-TestBody {
    param([string]$Source)
    if ($Source -eq '1') {
        $lines = [Collections.Generic.List[string]]::new()
        $size = 0
        Write-Host 'Paste body. Enter END on its own line to finish.'
        while ($true) {
            $line = Read-Host
            if ($line -ceq 'END') { return ($lines -join "`n") }
            $size += [Text.Encoding]::UTF8.GetByteCount($line) + 1
            if ($size -gt $script:messageLimit) { throw 'Body exceeds 64 KiB' }
            $lines.Add($line)
        }
    }
    if ($Source -eq '2') {
        $path = Read-Host 'UTF-8 message file'
    } elseif ($Source -eq '3') {
        $files = @(Get-TemplateFiles)
        $file = Select-Item $files @($files | ForEach-Object { ConvertTo-Visible "$($_.Directory.Name)/$($_.Name)" })
        if ($null -eq $file) { throw 'Invalid template selection' }
        $path = $file.FullName
    } else { throw 'Invalid content source' }
    $path = (Resolve-Path -LiteralPath $path).ProviderPath
    $info = Get-Item -LiteralPath $path
    if ($info.PSIsContainer -or $info.Length -gt $script:messageLimit) { throw 'Invalid or oversized message file' }
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -gt $script:messageLimit) { throw 'Body exceeds 64 KiB' }
    return [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
}

function New-TlsStream {
    param([IO.Stream]$InnerStream, [string]$HostName, [bool]$Verify = $true)
    if ($Verify) {
        $sslStream = [Net.Security.SslStream]::new($InnerStream, $false)
    } else {
        $callback = [Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $certificate, $chain, $sslPolicyErrors)
            return $true
        }
        $sslStream = [Net.Security.SslStream]::new($InnerStream, $false, $callback)
    }
    $sslStream.AuthenticateAsClient($HostName)
    return $sslStream
}

function ConvertFrom-SecureStringText {
    param([Security.SecureString]$Secret)
    if ($null -eq $Secret -or $Secret.Length -eq 0) { return '' }
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function ConvertTo-SafeErrorText {
    param($ErrorRecord, [string[]]$Secrets = @(), [string[]]$Usernames = @())
    $exceptionType = $null
    if ($ErrorRecord -is [Management.Automation.ErrorRecord]) {
        $exceptionType = $ErrorRecord.Exception.GetType().Name
        $text = [string]$ErrorRecord.Exception.Message
    } else {
        $text = [string]$ErrorRecord
    }
    $variants = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($secret in @($Secrets)) {
        if ([string]::IsNullOrEmpty($secret)) { continue }
        [void]$variants.Add($secret)
        [void]$variants.Add([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($secret)))
        foreach ($username in @($Usernames)) {
            if ([string]::IsNullOrEmpty($username)) { continue }
            [void]$variants.Add([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0$username`0$secret")))
            [void]$variants.Add([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${username}:${secret}")))
        }
    }
    foreach ($variant in @($variants | Sort-Object Length -Descending)) {
        $text = $text.Replace($variant, '[redacted]')
    }
    $text = ConvertTo-Visible $text
    if (@($Secrets | Where-Object { -not [string]::IsNullOrEmpty($_) }).Count -gt 0) {
        $text = $text -replace '[A-Za-z0-9+/=]{12,}', '[redacted]'
    }
    if ($exceptionType) { $text = "${exceptionType}: $text" }
    return $text.Substring(0, [Math]::Min(1000, $text.Length))
}

function Invoke-SmtpCommand {
    param([IO.Stream]$Stream, [string]$Command)
    if ($Command -match '[\r\n]') { throw 'Invalid SMTP command' }
    $bytes = [Text.Encoding]::ASCII.GetBytes("$Command`r`n")
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
    return Read-SmtpReply $Stream
}

function ConvertTo-SmtpEncodedWord {
    param([string]$Value)
    if ($Value -cmatch '^[\x20-\x7e]*$') { return $Value }
    return "=?UTF-8?B?$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Value)))?="
}

function ConvertTo-MimeBytes {
    param($Draft)
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes([string]$Draft.body)
    $encoded = [Convert]::ToBase64String($bodyBytes)
    $bodyLines = [Collections.Generic.List[string]]::new()
    for ($offset = 0; $offset -lt $encoded.Length; $offset += 76) {
        $bodyLines.Add($encoded.Substring($offset, [Math]::Min(76, $encoded.Length - $offset)))
    }
    if ($bodyLines.Count -eq 0) { $bodyLines.Add('') }
    $recipients = @($Draft.recipients)
    $date = [DateTimeOffset]::UtcNow.ToString(
        'ddd, dd MMM yyyy HH:mm:ss +0000',
        [Globalization.CultureInfo]::InvariantCulture
    )
    $headers = @(
        "From: <$($Draft.from)>"
        "To: <$($recipients -join '>, <')>"
        "Subject: $(ConvertTo-SmtpEncodedWord ([string]$Draft.subject))"
        "Date: $date"
        "Message-ID: <$($Draft.message_id)>"
        'MIME-Version: 1.0'
        "Content-Type: text/$($Draft.content_type); charset=utf-8"
        'Content-Transfer-Encoding: base64'
    )
    $mime = ($headers -join "`r`n") + "`r`n`r`n" + ($bodyLines -join "`r`n") + "`r`n"
    $bytes = [Text.Encoding]::ASCII.GetBytes($mime)
    return ,$bytes
}

function ConvertTo-SmtpDataBytes {
    param([byte[]]$MessageBytes)
    $text = [Text.Encoding]::ASCII.GetString($MessageBytes)
    $normalized = $text.Replace("`r`n", "`n").Replace("`r", "`n")
    $builder = [Text.StringBuilder]::new()
    foreach ($line in $normalized.Split([char]10)) {
        if ($line.StartsWith('.')) { [void]$builder.Append('.') }
        [void]$builder.Append($line)
        [void]$builder.Append("`r`n")
    }
    [void]$builder.Append(".`r`n")
    $bytes = [Text.Encoding]::ASCII.GetBytes($builder.ToString())
    return ,$bytes
}

function New-TestMessage {
    param(
        $Profile,
        [string[]]$Recipient,
        [string]$Subject,
        [string]$Body,
        [string]$ContentType,
        [string]$Sender
    )
    Test-SubmissionProfile $Profile
    $recipients = @($Recipient)
    if ($recipients.Count -eq 0) { throw 'At least one recipient is required' }
    foreach ($item in $recipients) {
        if (-not (Test-MailAddress $item)) { throw 'Invalid recipient address' }
    }
    if ($Profile.Contains('recipients') -and @($Profile['recipients']).Count -gt 0) {
        foreach ($item in $recipients) {
            if ($item -cnotin @($Profile['recipients'])) { throw 'Recipient is not in this submission profile' }
        }
    }
    $from = if (-not [string]::IsNullOrWhiteSpace($Sender)) {
        $Sender
    } elseif ($Profile.Contains('sender')) {
        [string]$Profile['sender']
    } else {
        ''
    }
    if (-not (Test-MailAddress $from)) { throw 'Invalid sender address' }
    if ([string]::IsNullOrWhiteSpace($Subject) -or $Subject.Length -gt 180 -or $Subject -match '[\x00-\x1f\x7f]') {
        throw 'Invalid subject'
    }
    if ($ContentType -cnotin @('plain', 'html') -or [string]::IsNullOrWhiteSpace($Body) -or [Text.Encoding]::UTF8.GetByteCount($Body) -gt $script:messageLimit) {
        throw 'Invalid or oversized message body'
    }
    if ($Body -match '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]') { throw 'Body contains control characters' }
    return [ordered]@{
        from = $from
        to = $recipients -join ', '
        recipients = $recipients
        subject = $Subject
        body = $Body
        content_type = $ContentType
        message_id = "$([guid]::NewGuid().ToString('N'))@smtpbrief.invalid"
    }
}

function Save-TestDraft {
    param($Draft)
    $bytes = ConvertTo-MimeBytes $Draft
    $directory = Join-Path $PSScriptRoot 'drafts'
    $null = New-Item -ItemType Directory -Force -Path $directory
    $path = Join-Path $directory "$([guid]::NewGuid().ToString('N')).eml"
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Write-Host "Saved: $path"
}

function Invoke-SmtpAuth {
    param(
        [IO.Stream]$Stream,
        $Capabilities,
        [string]$Username,
        [string]$Password
    )
    $mechanisms = ([string]$Capabilities['auth']).ToUpperInvariant()
    $canPlain = [string]::IsNullOrWhiteSpace($mechanisms) -or $mechanisms -match '\bPLAIN\b'
    $canLogin = [string]::IsNullOrWhiteSpace($mechanisms) -or $mechanisms -match '\bLOGIN\b'
    if ($canPlain) {
        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0$Username`0$Password"))
        $reply = Invoke-SmtpCommand $Stream "AUTH PLAIN $payload"
        if ($reply.Code -eq 334) { $reply = Invoke-SmtpCommand $Stream $payload }
        if ($reply.Code -eq 235) { return }
        if (-not $canLogin) { throw 'SMTP authentication was not accepted' }
    }
    if ($canLogin) {
        $reply = Invoke-SmtpCommand $Stream 'AUTH LOGIN'
        if ($reply.Code -ne 334) { throw 'SMTP LOGIN authentication was not accepted' }
        $reply = Invoke-SmtpCommand $Stream ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Username)))
        if ($reply.Code -ne 334) { throw 'SMTP username was not accepted' }
        $reply = Invoke-SmtpCommand $Stream ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Password)))
        if ($reply.Code -ne 235) { throw 'SMTP authentication was not accepted' }
        return
    }
    throw 'No supported SMTP authentication mechanism was advertised'
}

function Invoke-SmtpSubmission {
    param(
        $Profile,
        $Draft,
        [Security.SecureString]$Secret,
        [string]$Username
    )
    Test-SubmissionProfile $Profile
    $authMode = if ($Profile.Contains('auth_mode')) { [string]$Profile['auth_mode'] } else { 'required' }
    $tlsVerify = if ($Profile.Contains('tls_verify')) { [bool]$Profile['tls_verify'] } else { $true }
    if ($authMode -eq 'required' -and ($null -eq $Secret -or $Secret.Length -eq 0)) {
        throw 'SMTP credential is required'
    }
    $record = New-Record $Profile 'smtp-submission'
    $record.relay_status = 'not-tested'
    $record.message_id = $Draft.message_id
    $record.from = $Draft.from
    $record.to = $Draft.to
    $record.recipients = @($Draft.recipients)
    $record.subject = $Draft.subject
    $record.auth_mode = $authMode
    $record.authenticated = $false
    $record.tls_mode = [string]$Profile.tls_mode
    $record.tls_status = 'not-established'
    $record.tls_verified = $false
    $record.submission_status = 'failed'
    $record.delivery_status = 'not-verified'
    $record.smtp_code = $null
    $record.smtp_reply = $null
    $tcp = [Net.Sockets.TcpClient]::new()
    $stream = $null
    $sslStream = $null
    $secretText = ''
    $authUser = if (-not [string]::IsNullOrWhiteSpace($Username)) {
        $Username
    } elseif ($Profile.Contains('auth_username')) {
        [string]$Profile['auth_username']
    } else {
        [string]$Draft.from
    }
    try {
        $secretText = ConvertFrom-SecureStringText $Secret
        $timeout = [int]$Profile.timeout_seconds * 1000
        if (-not $tcp.ConnectAsync([string]$Profile.host, [int]$Profile.port).Wait($timeout)) {
            throw 'Connection timed out'
        }
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = $timeout
        $stream.WriteTimeout = $timeout
        if ($Profile.tls_mode -eq 'implicit') {
            $sslStream = New-TlsStream $stream ([string]$Profile.host) $tlsVerify
            $stream = $sslStream
            $record.tls_status = if ($tlsVerify) { 'verified' } else { 'unverified' }
            $record.tls_verified = $tlsVerify
        }
        $greeting = Read-SmtpReply $stream
        if ($greeting.Code -ne 220) { throw 'Server did not return SMTP greeting 220' }
        $reply = Invoke-SmtpCommand $stream 'EHLO smtpbrief.invalid'
        if ($reply.Code -ne 250) { throw 'Server rejected EHLO' }
        $capabilities = Get-Capabilities $reply
        if ($Profile.tls_mode -eq 'starttls') {
            if (-not $capabilities.Contains('starttls')) { throw 'STARTTLS is required but was not advertised' }
            $reply = Invoke-SmtpCommand $stream 'STARTTLS'
            if ($reply.Code -ne 220) { throw 'Server rejected STARTTLS' }
            $sslStream = New-TlsStream $stream ([string]$Profile.host) $tlsVerify
            $stream = $sslStream
            $record.tls_status = if ($tlsVerify) { 'verified' } else { 'unverified' }
            $record.tls_verified = $tlsVerify
            $reply = Invoke-SmtpCommand $stream 'EHLO smtpbrief.invalid'
            if ($reply.Code -ne 250) { throw 'Server rejected EHLO after TLS' }
            $capabilities = Get-Capabilities $reply
        } elseif ($Profile.tls_mode -eq 'plain') {
            $record.tls_status = 'not-used'
        }
        if ($authMode -eq 'required') {
            if ($record.tls_status -ne 'verified' -or -not $record.tls_verified) {
                throw 'Authenticated SMTP requires verified TLS'
            }
            if (-not $capabilities.Contains('auth')) { throw 'AUTH is required but was not advertised' }
            Invoke-SmtpAuth $stream $capabilities $authUser $secretText
            $record.authenticated = $true
        }
        $reply = Invoke-SmtpCommand $stream "MAIL FROM:<$($Draft.from)>"
        if ($reply.Code -notin @(250,251,252)) { throw 'Server rejected MAIL FROM' }
        foreach ($recipient in @($Draft.recipients)) {
            $reply = Invoke-SmtpCommand $stream "RCPT TO:<$recipient>"
            if ($reply.Code -notin @(250,251,252)) { throw 'Server rejected a recipient' }
        }
        $reply = Invoke-SmtpCommand $stream 'DATA'
        if ($reply.Code -ne 354) { throw 'Server rejected DATA' }
        $data = ConvertTo-SmtpDataBytes (ConvertTo-MimeBytes $Draft)
        $stream.Write($data, 0, $data.Length)
        $stream.Flush()
        $reply = Read-SmtpReply $stream
        if ($reply.Code -ne 250) { throw 'Server did not accept the message' }
        $record.smtp_code = $reply.Code
        $record.smtp_reply = (@($reply.Lines) -join ' ')
        $record.submission_status = 'accepted'
        $record.delivery_status = 'accepted-unconfirmed'
        try { $null = Invoke-SmtpCommand $stream 'QUIT' } catch { }
    } catch {
        $record.error = ConvertTo-SafeErrorText $_ @($secretText) @($authUser)
    } finally {
        $secretText = $null
        if ($null -ne $sslStream) { $sslStream.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        $tcp.Dispose()
    }
    return $record
}

function Invoke-AuthenticatedSubmission {
    param($Profile, $Draft, [Security.SecureString]$Secret)
    $authenticated = [ordered]@{}
    foreach ($key in $Profile.Keys) { $authenticated[$key] = $Profile[$key] }
    $authenticated['auth_mode'] = 'required'
    return Invoke-SmtpSubmission $authenticated $Draft $Secret
}

function Read-ImapLine {
    param([IO.Stream]$Stream)
    $bytes = [Collections.Generic.List[byte]]::new()
    while ($true) {
        $value = $Stream.ReadByte()
        if ($value -lt 0) { throw 'IMAP connection closed' }
        if ($value -eq 10) { break }
        if ($bytes.Count -ge 65536) { throw 'IMAP reply line is too long' }
        $bytes.Add([byte]$value)
    }
    return [Text.Encoding]::UTF8.GetString($bytes.ToArray()).TrimEnd([char]13)
}

function Send-ImapRaw {
    param([IO.Stream]$Stream, [string]$Text)
    if ($Text -match '[\r\n]') { throw 'Invalid IMAP command' }
    $bytes = [Text.Encoding]::ASCII.GetBytes("$Text`r`n")
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

function Read-ImapReply {
    param([IO.Stream]$Stream, [string]$Tag, [switch]$StopOnContinuation)
    $lines = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt 200; $i++) {
        $line = Read-ImapLine $Stream
        $lines.Add($line)
        if ($line.StartsWith("$Tag ", [StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Lines = $lines.ToArray(); Completed = $true; Continuation = $false }
        }
        if ($StopOnContinuation -and $line.StartsWith('+')) {
            return [pscustomobject]@{ Lines = $lines.ToArray(); Completed = $false; Continuation = $true }
        }
    }
    throw 'IMAP reply exceeds allowed length'
}

function Test-ImapOk {
    param($Reply, [string]$Tag)
    foreach ($line in @($Reply.Lines)) {
        if ($line.StartsWith("$Tag OK", [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Invoke-ImapCommand {
    param([IO.Stream]$Stream, [string]$Tag, [string]$Command)
    Send-ImapRaw $Stream "$Tag $Command"
    return Read-ImapReply $Stream $Tag
}

function ConvertTo-ImapQuoted {
    param([string]$Value)
    if ($Value -notmatch '^[\x20-\x7e]*$') { throw 'IMAP LOGIN requires printable ASCII credentials' }
    return '"' + $Value.Replace('\', '\\').Replace('"', '\"') + '"'
}

function Invoke-ImapLogin {
    param([IO.Stream]$Stream, [string]$Username, [string]$Password)
    Send-ImapRaw $Stream 'a2 AUTHENTICATE PLAIN'
    $reply = Read-ImapReply $Stream 'a2' -StopOnContinuation
    if (Test-ImapOk $reply 'a2') { return }
    if ($reply.Continuation) {
        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0$Username`0$Password"))
        Send-ImapRaw $Stream $payload
        $reply = Read-ImapReply $Stream 'a2'
        if (Test-ImapOk $reply 'a2') { return }
    }
    $quotedUser = ConvertTo-ImapQuoted $Username
    $quotedPassword = ConvertTo-ImapQuoted $Password
    $reply = Invoke-ImapCommand $Stream 'a3' "LOGIN $quotedUser $quotedPassword"
    if (-not (Test-ImapOk $reply 'a3')) { throw 'IMAP authentication was not accepted' }
}

function Confirm-ImapDelivery {
    param($Profile, [string]$MessageId, [Security.SecureString]$Secret)
    $check = Get-DeliveryCheckSettings $Profile
    if ($null -eq $check) {
        return [ordered]@{ delivery_status = 'accepted-unconfirmed'; delivery_method = 'smtp-reply' }
    }
    if ($null -eq $Secret -or $Secret.Length -eq 0) { throw 'IMAP credential is required for delivery confirmation' }
    $user = if (-not [string]::IsNullOrWhiteSpace([string]$check.imap_user)) {
        [string]$check.imap_user
    } elseif ($Profile.Contains('recipients') -and @($Profile['recipients']).Count -gt 0) {
        [string](@($Profile['recipients'])[0])
    } elseif ($Profile.Contains('sender') -and -not [string]::IsNullOrWhiteSpace([string]$Profile['sender'])) {
        [string]$Profile['sender']
    } else {
        ''
    }
    if ([string]::IsNullOrWhiteSpace($user)) { throw 'IMAP username is required for delivery confirmation' }
    $password = ConvertFrom-SecureStringText $Secret
    $deadline = [DateTime]::UtcNow.AddSeconds([int]$check.timeout_seconds)
    $lastError = ''
    try {
        while ($true) {
            $tcp = [Net.Sockets.TcpClient]::new()
            $stream = $null
            $sslStream = $null
            try {
                $remainingMs = [Math]::Max(100, [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds)
                $timeout = [Math]::Min([int]$check.timeout_seconds * 1000, $remainingMs)
                if (-not $tcp.ConnectAsync([string]$check.imap_host, [int]$check.imap_port).Wait($timeout)) {
                    throw 'IMAP connection timed out'
                }
                $stream = $tcp.GetStream()
                $stream.ReadTimeout = $timeout
                $stream.WriteTimeout = $timeout
                if ($check.imap_tls -eq 'implicit') {
                    $sslStream = New-TlsStream $stream ([string]$check.imap_host) $true
                    $stream = $sslStream
                }
                $greeting = Read-ImapLine $stream
                if ($greeting -notmatch '^\*\s+OK\b') { throw 'IMAP server did not return an OK greeting' }
                if ($check.imap_tls -eq 'starttls') {
                    $reply = Invoke-ImapCommand $stream 'a1' 'STARTTLS'
                    if (-not (Test-ImapOk $reply 'a1')) { throw 'IMAP STARTTLS was rejected' }
                    $sslStream = New-TlsStream $stream ([string]$check.imap_host) $true
                    $stream = $sslStream
                }
                Invoke-ImapLogin $stream $user $password
                $reply = Invoke-ImapCommand $stream 'a5' "SELECT $(ConvertTo-ImapQuoted ([string]$check.imap_mailbox))"
                if (-not (Test-ImapOk $reply 'a5')) { throw 'IMAP mailbox could not be opened' }
                $reply = Invoke-ImapCommand $stream 'a6' "SEARCH HEADER Message-ID `"$MessageId`""
                if (-not (Test-ImapOk $reply 'a6')) { throw 'IMAP search was rejected' }
                $found = $false
                foreach ($line in @($reply.Lines)) {
                    if ($line -match '^\*\s+SEARCH(?:\s+(\d+(?:\s+\d+)*))?\s*$' -and $Matches.ContainsKey(1) -and $Matches[1]) {
                        $found = $true
                        break
                    }
                }
                try { $null = Invoke-ImapCommand $stream 'a7' 'LOGOUT' } catch { }
                if ($found) {
                    return [ordered]@{
                        delivery_status = 'delivery-confirmed'
                        delivery_method = 'imap'
                        delivery_confirmed_utc = [DateTime]::UtcNow.ToString('o')
                        delivery_detail = 'Message-ID found in the configured IMAP mailbox'
                    }
                }
                $lastError = 'Message-ID not found in mailbox'
            } catch {
                $authFailure = "$($_.Exception.Message)" -match 'AUTHENTICAT|LOGIN'
                $lastError = ConvertTo-SafeErrorText $_ @($password) @($user)
                if ($authFailure) { break }
            } finally {
                if ($null -ne $sslStream) { $sslStream.Dispose() }
                if ($null -ne $stream) { $stream.Dispose() }
                $tcp.Dispose()
            }
            $remaining = $deadline - [DateTime]::UtcNow
            if ($remaining.TotalMilliseconds -le 0) { break }
            Start-Sleep -Milliseconds ([int][Math]::Min(1000, [Math]::Max(1, $remaining.TotalMilliseconds)))
        }
    } finally {
        $password = $null
    }
    return [ordered]@{
        delivery_status = 'accepted-unconfirmed'
        delivery_method = 'imap'
        delivery_detail = if ($lastError) { $lastError.Substring(0, [Math]::Min(1000, $lastError.Length)) } else { 'Delivery confirmation timed out' }
    }
}

function Invoke-MessageWizard {
    param($Profile)
    Test-SubmissionProfile $Profile
    $defaultSender = if ($Profile.Contains('sender')) { [string]$Profile['sender'] } else { '' }
    $senderPrompt = if ($defaultSender) { "From [$defaultSender]" } else { 'From' }
    $enteredSender = (Read-Host $senderPrompt).Trim()
    $sender = if ($enteredSender) { $enteredSender } else { $defaultSender }
    if (-not (Test-MailAddress $sender)) { throw 'Invalid sender address' }
    $configured = if ($Profile.Contains('recipients')) { @($Profile['recipients']) } else { @() }
    if ($configured.Count -gt 0) { Write-Host "Configured recipients: $($configured -join ', ')" }
    $recipientText = (Read-Host 'Recipients (comma-separated, @TXT file, blank = configured)').Trim()
    if (-not $recipientText) {
        if ($configured.Count -eq 0) { throw 'At least one recipient is required' }
        $recipients = $configured
    } elseif ($recipientText.StartsWith('@')) {
        $path = $recipientText.Substring(1).Trim()
        if (-not $path) { throw 'TXT recipient path is required after @' }
        $recipients = @(Read-RecipientFile $path)
    } else {
        $recipients = @(ConvertFrom-AddressListText $recipientText)
    }
    $sendProfile = [ordered]@{}
    foreach ($key in $Profile.Keys) { $sendProfile[$key] = $Profile[$key] }
    $sendProfile['sender'] = $sender
    $sendProfile['recipients'] = $recipients
    if (-not $Profile.Contains('auth_mode')) {
        $authMode = Select-Item @('required','none') @('Authenticated (password prompt)','Unauthenticated SMTP')
        if ($null -eq $authMode) { return }
        $sendProfile['auth_mode'] = $authMode
    } else {
        $authMode = [string]$Profile['auth_mode']
    }
    $subject = Read-Host 'Subject'
    $contentType = Select-Item @('plain','html') @('Plain text','HTML')
    if ($null -eq $contentType) { return }
    Write-Host "[1] Paste multiline content`n[2] Load UTF-8 file`n[3] Choose template"
    $body = Read-TestBody (Read-Host 'Select')
    $draft = New-TestMessage $sendProfile $recipients $subject $body $contentType $sender
    Write-Host "`nFrom: $($draft.from)`nTo: $($draft.to)`nSubject: $subject`nContent-Type: text/$contentType`nSMTP auth: $authMode`n"
    Write-Host $body
    Write-Host "`n[1] Save draft`n[2] Submit via SMTP`n[0] Cancel"
    $action = Read-Host 'Select'
    if ($action -eq '1') { Save-TestDraft $draft }
    elseif ($action -eq '2') {
        if ((Read-Host "Confirm one message to $($recipients.Count) approved recipient(s) [y/N]") -ne 'y') { return }
        $username = if ($sendProfile.Contains('auth_username')) { [string]$sendProfile['auth_username'] } else { $sender }
        $smtpSecret = [Security.SecureString]::new()
        if ($authMode -eq 'required') {
            $enteredUsername = (Read-Host "SMTP username [$username]").Trim()
            if ($enteredUsername) { $username = $enteredUsername }
            $smtpSecret = Read-Host 'SMTP credential' -AsSecureString
        }
        try {
            $record = Invoke-SmtpSubmission $sendProfile $draft $smtpSecret $username
            $check = Get-DeliveryCheckSettings $sendProfile
            if ($record.submission_status -eq 'accepted' -and $null -ne $check) {
                $imapSecret = Read-Host 'IMAP credential (delivery confirmation)' -AsSecureString
                try {
                    if ($imapSecret.Length -eq 0) {
                        $record.delivery_method = 'imap'
                        $record.delivery_detail = 'IMAP credential was not provided'
                    } else {
                        $delivery = Confirm-ImapDelivery $sendProfile $record.message_id $imapSecret
                        foreach ($key in $delivery.Keys) { $record[$key] = $delivery[$key] }
                    }
                } finally { $imapSecret.Dispose() }
            }
            Save-Record $record
        } finally { $smtpSecret.Dispose() }
    }
}
