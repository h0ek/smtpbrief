$script:profileFields = @(
    'name', 'host', 'port', 'tls_mode', 'tls_verify', 'timeout_seconds', 'scope_reference',
    'auth_mode', 'auth_username', 'sender', 'recipients', 'relay_check', 'relay_sender',
    'relay_recipient', 'delivery_check'
)
$script:maxConfig = 262144
$script:maxTemplate = 65536
$script:maxHostFile = 65536
$script:maxHosts = 64
$script:configSchemaVersion = 2
$script:sensitiveKeyMarkers = @('password','passwd','secret','token','credential','api_key','private_key')

function ConvertTo-Visible {
    param($Value)
    return ([string]$Value -replace '[\x00-\x1f\x7f-\x9f]', ' ')
}

function ConvertTo-PublicProfile {
    param($Profile)
    if ($Profile -isnot [Collections.IDictionary]) { throw 'Invalid profile' }
    foreach ($key in $Profile.Keys) {
        if ($key -cnotin $script:profileFields) {
            $lower = ([string]$key).ToLowerInvariant()
            if (@($script:sensitiveKeyMarkers | Where-Object { $lower.Contains($_) }).Count -gt 0) {
                throw 'Credentials must not be stored in profiles'
            }
            throw 'Unsupported profile fields'
        }
    }
    $public = [ordered]@{}
    foreach ($key in $script:profileFields) {
        if ($Profile.Contains($key)) { $public[$key] = $Profile[$key] }
    }
    if (-not $public.Contains('tls_verify')) { $public['tls_verify'] = $true }
    if (-not $public.Contains('relay_check')) { $public['relay_check'] = $true }
    if ($public.Contains('delivery_check') -and $null -eq $public['delivery_check']) {
        $public.Remove('delivery_check')
    }
    if (-not $public.Contains('auth_mode') -and @(@('auth_username','sender','recipients','delivery_check') | Where-Object { $public.Contains($_) }).Count -gt 0) {
        $public['auth_mode'] = 'required'
    }
    Test-Profile $public
    foreach ($key in @('name','host','scope_reference')) {
        if ((ConvertTo-Visible $public[$key]) -cne $public[$key]) { throw 'Invalid control characters in profile' }
    }
    $submissionRequested = @(@('auth_username','sender','recipients','delivery_check') | Where-Object { $public.Contains($_) })
    if ($submissionRequested.Count -gt 0 -or ($public.Contains('auth_mode') -and $public.tls_mode -in @('starttls','implicit','plain'))) {
        Test-SubmissionProfile $public
        if ($public.Contains('delivery_check')) {
            $public['delivery_check'] = Get-DeliveryCheckSettings $public
        }
    }
    return $public
}

function ConvertFrom-ConfigJson {
    param([byte[]]$Bytes)
    if ($Bytes.Length -gt $script:maxConfig) { throw 'Configuration exceeds 256 KiB' }
    try {
        $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes).TrimStart([char]0xFEFF)
        $data = $text | ConvertFrom-Json -AsHashtable
    } catch {
        throw 'Invalid configuration JSON'
    }
    if ($data -isnot [Collections.IDictionary]) { throw 'Configuration must be a JSON object' }
    foreach ($key in $data.Keys) {
        if ($key -cnotin @('schema_version','profiles')) { throw 'Unsupported configuration fields' }
    }
    $schemaVersion = if ($data.Contains('schema_version')) { $data['schema_version'] } else { 1 }
    if (($schemaVersion -isnot [int] -and $schemaVersion -isnot [long]) -or $schemaVersion -notin @(1,$script:configSchemaVersion)) {
        throw 'Unsupported configuration schema version'
    }
    if (-not $data.Contains('profiles') -or $data.profiles -isnot [array]) {
        throw 'Invalid profile list'
    }
    $profiles = [Collections.Generic.List[object]]::new()
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($profile in $data.profiles) {
        $item = ConvertTo-PublicProfile $profile
        if (-not $names.Add($item.name)) { throw 'Duplicate profile names' }
        $profiles.Add($item)
    }
    return [pscustomobject]@{
        SchemaVersion = [int]$schemaVersion
        Profiles = $profiles.ToArray()
    }
}

function Read-ProfileList {
    param([string]$Path)
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer) { throw 'Configuration path is a directory' }
    $parsed = ConvertFrom-ConfigJson ([IO.File]::ReadAllBytes($info.FullName))
    return $parsed.Profiles
}

function Get-ConfigBackupPath {
    param([string]$Path)
    $candidate = "$Path.bak"
    if (-not (Test-Path -LiteralPath $candidate)) { return $candidate }
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    for ($index = 0; $index -lt 100; $index++) {
        $suffix = if ($index -eq 0) { '' } else { ".$index" }
        $candidate = "$Path.$stamp$suffix.bak"
        if (-not (Test-Path -LiteralPath $candidate)) { return $candidate }
    }
    throw 'No available configuration backup path'
}

function Read-ConfigFile {
    param([string]$Path, [switch]$Migrate)
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer) { throw 'Configuration path is a directory' }
    $bytes = [IO.File]::ReadAllBytes($info.FullName)
    $parsed = ConvertFrom-ConfigJson $bytes
    $backupPath = $null
    $migrated = $false
    if ($parsed.SchemaVersion -eq 1 -and $Migrate) {
        $backupPath = Get-ConfigBackupPath $info.FullName
        Write-NewBytes $backupPath $bytes
        Save-ProfileList $info.FullName $parsed.Profiles -Overwrite
        $migrated = $true
    }
    return [pscustomobject]@{
        Profiles = @($parsed.Profiles)
        Migrated = $migrated
        BackupPath = $backupPath
    }
}

function Save-ProfileList {
    param([string]$Path, $Profiles, [switch]$Overwrite)
    $items = @($Profiles | ForEach-Object { ConvertTo-PublicProfile $_ })
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $items) {
        if (-not $names.Add($item.name)) { throw 'Duplicate profile names' }
    }
    $content = [ordered]@{schema_version = $script:configSchemaVersion; profiles = $items} | ConvertTo-Json -Depth 12
    if ([Text.Encoding]::UTF8.GetByteCount($content) -gt $script:maxConfig) { throw 'Configuration exceeds 256 KiB' }
    $absolute = [IO.Path]::GetFullPath($Path)
    $parent = [IO.Path]::GetDirectoryName($absolute)
    $null = [IO.Directory]::CreateDirectory($parent)
    if (-not $Overwrite) {
        Write-NewTextFile $absolute $content
        return
    }
    $temporary = Join-Path $parent ".$([guid]::NewGuid().ToString('N')).tmp"
    try {
        Write-NewTextFile $temporary $content
        [IO.File]::Move($temporary, $absolute, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    }
}

function Merge-Profiles {
    param($Existing, $Incoming)
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($profile in @($Existing) + @($Incoming)) {
        if (-not $names.Add($profile.name)) { throw "Duplicate profile name: $(ConvertTo-Visible $profile.name)" }
        $profile
    }
}

function ConvertFrom-HostListText {
    param([string]$Text)
    $hosts = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in ($Text -split '[,;\r\n]+')) {
        $hostName = ($item -split '#', 2)[0].Trim()
        if (-not $hostName) { continue }
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($hostName, [ref]$ip) -and $hostName -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$') {
            throw "Invalid host: $(ConvertTo-Visible $hostName)"
        }
        if ($seen.Add($hostName)) { $hosts.Add($hostName) }
    }
    if ($hosts.Count -eq 0) { throw 'At least one host is required' }
    if ($hosts.Count -gt $script:maxHosts) { throw "At most $($script:maxHosts) hosts are supported" }
    return $hosts.ToArray()
}

function Read-HostListFile {
    param([string]$Path)
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer -or $info.Extension -ine '.txt' -or $info.Length -gt $script:maxHostFile) {
        throw 'Host list must be a TXT file up to 64 KiB'
    }
    $bytes = [IO.File]::ReadAllBytes($info.FullName)
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
    return ConvertFrom-HostListText $text
}

function New-ManualProfile {
    $hostName = (Read-Host 'Approved hostname or IP').Trim()
    if (-not $hostName) { return $null }
    $portText = (Read-Host 'Port [25]').Trim()
    if (-not $portText) { $portText = '25' }
    $port = 0
    if (-not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid port' }
    $mode = Select-Item @('plain','starttls','implicit','inspect') @(
        'Plain SMTP (no TLS)','STARTTLS','Implicit TLS','Inspect capabilities only'
    )
    if ($null -eq $mode) { return $null }
    $profile = [ordered]@{
        name = ''
        host = $hostName
        port = $port
        tls_mode = $mode
        timeout_seconds = 10
        scope_reference = ''
        relay_check = (Read-Host 'Check open relay automatically [Y/n]') -ne 'n'
    }
    if ($mode -in @('starttls','implicit')) {
        $profile['tls_verify'] = (Read-Host 'Verify TLS certificate [Y/n]') -ne 'n'
    }
    if ($mode -ne 'inspect') {
        $profile['auth_mode'] = if ((Read-Host 'Allow unauthenticated sending in this profile [y/N]') -eq 'y') { 'none' } else { 'required' }
    }
    $profile['scope_reference'] = (Read-Host 'Assessment scope reference').Trim()
    $defaultName = "${hostName}:$port"
    $name = (Read-Host "Profile name [$defaultName]").Trim()
    $profile['name'] = if ($name) { $name } else { $defaultName }
    return ConvertTo-PublicProfile $profile
}

function New-StandardProfiles {
    param($HostName,[string]$Scope,[bool]$VerifyTls = $true,[bool]$RelayCheck = $true)
    $text = if ($HostName -is [array]) { $HostName -join ',' } else { [string]$HostName }
    $hosts = @(ConvertFrom-HostListText $text)
    foreach ($target in $hosts) {
        foreach ($port in @(25,465,587)) {
            $mode = if ($port -eq 465) { 'implicit' } else { 'starttls' }
            ConvertTo-PublicProfile ([ordered]@{
                name = "${target}:$port"; host = $target; port = $port; tls_mode = $mode
                tls_verify = $VerifyTls; timeout_seconds = 5; scope_reference = $Scope
                relay_check = $RelayCheck
            })
        }
    }
}

function New-VerificationProfiles {
    $mode = Select-Item @('standard','custom') @('Standard SMTP ports (25, 465, 587)','One custom SMTP port')
    if ($mode -notin @('standard','custom')) { return }
    $source = Select-Item @('manual','txt') @('Enter host(s) manually','Load host list from TXT file')
    if ($null -eq $source) { return }
    $hosts = if ($source -eq 'txt') {
        @(Read-HostListFile (Read-Host 'TXT host list file'))
    } else {
        @(ConvertFrom-HostListText (Read-Host 'Approved hostname(s) or IP(s), comma-separated'))
    }
    if ($mode -eq 'standard') {
        $verifyTls = (Read-Host 'Verify TLS certificates [Y/n]') -ne 'n'
        $scope = (Read-Host 'Assessment scope reference').Trim()
        New-StandardProfiles $hosts $scope $verifyTls
        return
    }
    $portText = (Read-Host 'Port [25]').Trim()
    if (-not $portText) { $portText = '25' }
    $port = 0
    if (-not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid port' }
    $tlsMode = Select-Item @('plain','starttls','implicit','inspect') @(
        'Plain SMTP (no TLS)','STARTTLS','Implicit TLS','Inspect capabilities only'
    )
    if ($null -eq $tlsMode) { return }
    $verifyTls = $true
    if ($tlsMode -in @('starttls','implicit')) {
        $verifyTls = (Read-Host 'Verify TLS certificates [Y/n]') -ne 'n'
    }
    $scope = (Read-Host 'Assessment scope reference').Trim()
    foreach ($target in $hosts) {
        $profile = [ordered]@{
            name = "${target}:$port"; host = $target; port = $port; tls_mode = $tlsMode
            timeout_seconds = 10; scope_reference = $scope; relay_check = $true
        }
        if ($tlsMode -in @('starttls','implicit')) { $profile['tls_verify'] = $verifyTls }
        ConvertTo-PublicProfile $profile
    }
}

function Invoke-Verification {
    param($Targets)
    $results = @(
        foreach ($target in $Targets) {
            try {
                $record = Invoke-Diagnostics $target
                Show-Diagnostics $record
                try { Save-Record $record } catch { Write-Host "Report save error: $(ConvertTo-Visible $_.Exception.Message)" }
                $record
            } catch {
                Write-Host "$(ConvertTo-Visible $target.host):$($target.port): $(ConvertTo-Visible $_.Exception.Message)"
            }
        }
    )
    if ($Targets.Count -gt 1) {
        Write-Host "`nSMTP service summary"
        foreach ($record in $results) {
            Write-Host "$(ConvertTo-Visible $record.profile.host):$($record.profile.port)  SMTP: $(ConvertTo-Visible $record.smtp_status)  TLS: $(ConvertTo-Visible $record.tls_status)  Relay: $(ConvertTo-Visible $record.relay_status)  Submission: $(ConvertTo-Visible $record.submission_readiness)"
        }
    }
    $suspected = @($results | Where-Object { $_.relay_status -eq 'open-relay-suspected' })
    if ($suspected.Count -gt 0) {
        Write-Host "`nOpen-relay-suspected endpoints (probe only; no message sent):"
        foreach ($record in $suspected) {
            Write-Host "  $(ConvertTo-Visible $record.profile.host):$($record.profile.port) ($(ConvertTo-Visible $record.profile.tls_mode))"
        }
        Write-Host 'Use [2] Test SMTP submission to select a detected endpoint.'
    }
}

function Get-TemplateFiles {
    foreach ($folder in @('templates','user_templates')) {
        $directory = Join-Path $PSScriptRoot $folder
        if (Test-Path -LiteralPath $directory -PathType Container) {
            Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Extension -in @('.txt','.html') } | Sort-Object Name
        }
    }
}

function Read-TemplateBytes {
    param([string]$Path)
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer -or $info.Extension -notin @('.txt','.html') -or $info.Length -gt $script:maxTemplate) {
        throw 'Only TXT/HTML templates up to 64 KiB are supported'
    }
    $bytes = [IO.File]::ReadAllBytes($info.FullName)
    if ($bytes.Length -gt $script:maxTemplate) { throw 'Template exceeds 64 KiB' }
    $null = [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
    return ,$bytes
}

function Write-NewBytes {
    param([string]$Path, [byte[]]$Bytes)
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($Bytes,0,$Bytes.Length) } finally { $stream.Dispose() }
}

function Import-TemplateFile {
    param([string]$Path, [string]$Directory = (Join-Path $PSScriptRoot 'user_templates'))
    $info = Get-Item -LiteralPath $Path
    if ($info.Name -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.(?:txt|html)$') { throw 'Use a simple template filename' }
    $bytes = Read-TemplateBytes $info.FullName
    $null = New-Item -ItemType Directory -Path $Directory -Force
    $target = Join-Path $Directory $info.Name
    Write-NewBytes $target $bytes
    return $target
}

function Show-History {
    $directory = Join-Path $PSScriptRoot 'reports'
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { Write-Host 'No test records.'; return }
    $entries = @(
        foreach ($file in (Get-ChildItem -LiteralPath $directory -Filter '*.json' -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 100)) {
            try {
                if ($file.Length -gt $script:maxConfig) { continue }
                $r = Get-Content -LiteralPath $file.FullName -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
                if ($r -is [Collections.IDictionary] -and $r['schema_version'] -in @(1,2) -and $r['profile'] -is [Collections.IDictionary]) { $r }
            } catch { continue }
        }
    )
    if ($entries.Count -eq 0) { Write-Host 'No test records.'; return }
    $labels = @($entries | ForEach-Object {
        $status = if ($_['submission_status']) { $_['submission_status'] } elseif ($_['connection']) { $_['connection'] } else { $_['relay_status'] }
        ConvertTo-Visible "$($_['timestamp_utc']) | $($_['kind']) | $($_.profile['name']) | $status | message $($_['message_id'])"
    })
    $record = Select-Item $entries $labels
    if ($null -ne $record) { Write-Host ($record | ConvertTo-Json -Depth 12 -EscapeHandling EscapeNonAscii) }
}

function Invoke-ProfileManager {
    param($Profiles, [string]$Path)
    Write-Host "[1] Import profiles`n[2] Export profiles`n[3] Add diagnostic profile`n[0] Back"
    $action = Read-Host 'Select'
    if ($action -eq '1') {
        $incoming = @(Read-ProfileList (Read-Host 'Profile JSON file'))
        $merged = @(Merge-Profiles $Profiles $incoming)
        Save-ProfileList $Path $merged -Overwrite
        return $merged
    }
    if ($action -eq '2') {
        if (@($Profiles).Count -eq 0) { Write-Host 'No saved profiles.' }
        else { Save-ProfileList (Read-Host 'Export JSON path') $Profiles; Write-Host 'Exported profiles.' }
    }
    if ($action -eq '3') {
        $profile = New-ManualProfile
        if ($null -ne $profile) {
            $merged = @(Merge-Profiles $Profiles @($profile))
            Save-ProfileList $Path $merged -Overwrite
            return $merged
        }
    }
    return $Profiles
}

function Invoke-TemplateManager {
    Write-Host "[1] Import template`n[2] Export template`n[0] Back"
    $action = Read-Host 'Select'
    if ($action -eq '1') {
        $destination = Import-TemplateFile (Read-Host 'Template file')
        Write-Host "Imported: $destination"
    }
    if ($action -eq '2') {
        $files = @(Get-TemplateFiles)
        $source = Select-Item $files @($files | ForEach-Object { ConvertTo-Visible "$($_.Directory.Name)/$($_.Name)" })
        if ($null -eq $source) { return }
        $target = Read-Host 'Export path'
        if ([IO.Path]::GetExtension($target) -ine $source.Extension) { throw 'File extension must match the source template' }
        Write-NewBytes $target (Read-TemplateBytes $source.FullName)
        Write-Host "Exported: $target"
    }
}

function Get-SuspectedRelayProfiles {
    param([string]$Directory = (Join-Path $PSScriptRoot 'reports'))
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) { return @() }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $profiles = [Collections.Generic.List[object]]::new()
    foreach ($file in (Get-ChildItem -LiteralPath $Directory -Filter '*.json' -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 100)) {
        try {
            if ($file.Length -gt $script:maxConfig) { continue }
            $record = Get-Content -LiteralPath $file.FullName -Raw -Encoding utf8 | ConvertFrom-Json -AsHashtable
        } catch { continue }
        if ($record -isnot [Collections.IDictionary] -or $record['schema_version'] -notin @(1,2) -or $record['kind'] -cne 'smtp-diagnostics' -or $record['profile'] -isnot [Collections.IDictionary]) { continue }
        $diagnostic = $record['profile']
        $hostName = [string]$diagnostic['host']
        $portValue = $diagnostic['port']
        if ([string]::IsNullOrWhiteSpace($hostName) -or ($portValue -isnot [int] -and $portValue -isnot [long])) { continue }
        $key = "$($hostName.ToLowerInvariant()):$portValue"
        if (-not $seen.Add($key)) { continue }
        if ($record['relay_status'] -cne 'open-relay-suspected') { continue }
        $diagnosticMode = [string]$diagnostic['tls_mode']
        $tlsStatus = [string]$record['tls_status']
        $tlsMode = if ($diagnosticMode -eq 'implicit') {
            'implicit'
        } elseif ($diagnosticMode -eq 'starttls' -and $tlsStatus -in @('verified','unverified')) {
            'starttls'
        } else {
            'plain'
        }
        $candidate = [ordered]@{
            name = "Detected open relay ${hostName}:$portValue"
            host = $hostName
            port = [int]$portValue
            tls_mode = $tlsMode
            timeout_seconds = if ($diagnostic.Contains('timeout_seconds')) { [int]$diagnostic['timeout_seconds'] } else { 10 }
            scope_reference = if ($diagnostic.Contains('scope_reference')) { [string]$diagnostic['scope_reference'] } else { 'UNSPECIFIED' }
            auth_mode = 'none'
            relay_check = $true
        }
        if ($tlsMode -in @('starttls','implicit')) {
            $candidate['tls_verify'] = if ($diagnostic.Contains('tls_verify')) { [bool]$diagnostic['tls_verify'] } else { $true }
        }
        try {
            $profiles.Add((ConvertTo-PublicProfile $candidate))
        } catch {
            continue
        }
    }
    return $profiles.ToArray()
}

function New-ManualSubmissionProfile {
    $hostName = (Read-Host 'Approved hostname or IP').Trim()
    if (-not $hostName) { return $null }
    $portText = (Read-Host 'Port [25]').Trim()
    if (-not $portText) { $portText = '25' }
    $port = 0
    if (-not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid port' }
    $tlsMode = Select-Item @('plain','starttls','implicit') @('Plain SMTP (no TLS)','STARTTLS','Implicit TLS')
    if ($null -eq $tlsMode) { return $null }
    $scope = (Read-Host 'Assessment scope reference [MANUAL]').Trim()
    $profile = [ordered]@{
        name = "Manual submission ${hostName}:$port"
        host = $hostName
        port = $port
        tls_mode = $tlsMode
        timeout_seconds = 10
        scope_reference = if ($scope) { $scope } else { 'MANUAL' }
        relay_check = $true
    }
    if ($tlsMode -in @('starttls','implicit')) {
        $profile['tls_verify'] = (Read-Host 'Verify TLS certificate [Y/n]') -ne 'n'
    }
    return ConvertTo-PublicProfile $profile
}

function Select-SubmissionTarget {
    param($Profiles)
    $items = [Collections.Generic.List[object]]::new()
    $labels = [Collections.Generic.List[string]]::new()
    foreach ($profile in @($Profiles)) {
        if ($null -eq $profile) { continue }
        $items.Add([pscustomobject]@{ Kind = 'profile'; Profile = $profile })
        $labels.Add((ConvertTo-Visible "Saved profile: $($profile.name) ($($profile.host):$($profile.port), $($profile.tls_mode))"))
    }
    foreach ($profile in @(Get-SuspectedRelayProfiles)) {
        if ($null -eq $profile) { continue }
        $items.Add([pscustomobject]@{ Kind = 'detected'; Profile = $profile })
        $labels.Add((ConvertTo-Visible "Detected open relay: $($profile.host):$($profile.port) ($($profile.tls_mode), auth_mode=none)"))
    }
    $items.Add([pscustomobject]@{ Kind = 'manual'; Profile = $null })
    $labels.Add('Enter host, port and TLS mode manually')
    $selected = Select-Item $items.ToArray() $labels.ToArray()
    if ($null -eq $selected) { return $null }
    if ($selected.Kind -eq 'manual') { return New-ManualSubmissionProfile }
    return $selected.Profile
}
