BeforeAll {
    . (Join-Path $PSScriptRoot '../smtpbrief.ps1') -LibraryOnly
    function New-FixtureProfile {
        param([string]$Name = 'Lab')
        return [ordered]@{
            name = $Name
            host = '127.0.0.1'
            port = 2525
            tls_mode = 'plain'
            timeout_seconds = 2
            scope_reference = 'LOCAL-LAB'
        }
    }
}

Describe 'SMTPBrief profile management' {
    It 'validates one endpoint per profile and extended submission fields' {
        $profile = New-FixtureProfile
        { Test-Profile $profile } | Should -Not -Throw
        $profile.host = '127.0.0.1,127.0.0.2'
        { Test-Profile $profile } | Should -Throw
        $profile = New-FixtureProfile
        $profile.tls_verify = $false
        $profile.auth_mode = 'none'
        $profile.relay_check = $true
        { Test-Profile $profile } | Should -Not -Throw
        $profile.tls_verify = 'false'
        { Test-Profile $profile } | Should -Throw
    }

    It 'rejects credentials in profiles and does not write them' {
        $profile = New-FixtureProfile
        $profile.password = 'test-secret'
        $path = Join-Path $TestDrive 'profile.json'
        { Save-ProfileList $path @($profile) } | Should -Throw
        Test-Path -LiteralPath $path | Should -Be $false
    }

    It 'rejects credentials stored inside delivery_check' {
        $profile = New-FixtureProfile
        $profile.auth_mode = 'required'
        $profile.delivery_check = [ordered]@{
            imap_host = 'imap.example.invalid'
            imap_password = 'must-not-store'
        }
        { ConvertTo-PublicProfile $profile } | Should -Throw
    }

    It 'rejects duplicate profile labels' {
        { @(Merge-Profiles @((New-FixtureProfile 'Lab')) @((New-FixtureProfile 'LAB'))) } | Should -Throw
    }

    It 'imports a UTF-8 template without overwriting an existing file' {
        $source = Join-Path $TestDrive 'sample.txt'
        $directory = Join-Path $TestDrive 'templates'
        $body = "Hello`r`n`r`nRegards"
        [IO.File]::WriteAllText($source,$body,[Text.UTF8Encoding]::new($false))
        $result = Import-TemplateFile $source $directory
        [IO.File]::ReadAllText($result) | Should -Be $body
        { Import-TemplateFile $source $directory } | Should -Throw
    }

    It 'migrates legacy configuration with backup and passive defaults' {
        $path = Join-Path $TestDrive 'legacy-config.json'
        $original = '{"profiles":[{"name":"Lab","host":"127.0.0.1","port":2525,"tls_mode":"inspect","timeout_seconds":2,"scope_reference":"LOCAL-LAB"}]}'
        [IO.File]::WriteAllText($path, $original, [Text.UTF8Encoding]::new($false))
        $state = Read-ConfigFile $path -Migrate
        $state.Migrated | Should -Be $true
        Test-Path -LiteralPath $state.BackupPath | Should -Be $true
        [IO.File]::ReadAllText($state.BackupPath) | Should -Be $original
        $saved = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
        $saved.schema_version | Should -Be 2
        $saved.profiles[0].tls_verify | Should -Be $true
        $saved.profiles[0].relay_check | Should -Be $true
    }

    It 'keeps report schema and application version consistent' {
        $record = New-Record (ConvertTo-PublicProfile (New-FixtureProfile)) 'smtp-diagnostics'
        $record.schema_version | Should -Be 2
        $record.application_version | Should -Be '0.7.0'
    }
}

Describe 'SMTPBrief message policy and raw MIME' {
    BeforeEach {
        $profile = New-FixtureProfile
        $profile.port = 587
        $profile.tls_mode = 'starttls'
        $profile.sender = 'sender@example.invalid'
        $profile.recipients = @('recipient@example.invalid')
    }

    It 'preserves paragraphs in a composed message' {
        $body = "Hello`n`nRegards"
        $record = New-TestMessage $profile 'recipient@example.invalid' 'Test' $body 'plain'
        $record.body | Should -Be $body
    }

    It 'rejects a recipient outside the configured profile list' {
        { New-TestMessage $profile 'other@example.invalid' 'Test' 'Body' 'plain' } | Should -Throw
    }

    It 'accepts port 25, implicit 465 and custom ports while rejecting inspect for submission' {
        $profile.port = 25
        $profile.tls_mode = 'starttls'
        { New-TestMessage $profile 'recipient@example.invalid' 'Test' 'Body' 'plain' } | Should -Not -Throw
        $profile.port = 465
        $profile.tls_mode = 'implicit'
        { New-TestMessage $profile 'recipient@example.invalid' 'Test' 'Body' 'plain' } | Should -Not -Throw
        $profile.port = 2525
        $profile.tls_mode = 'plain'
        { New-TestMessage $profile 'recipient@example.invalid' 'Test' 'Body' 'plain' } | Should -Throw
        $profile.auth_mode = 'none'
        { New-TestMessage $profile 'recipient@example.invalid' 'Test' 'Body' 'plain' } | Should -Not -Throw
        $profile.tls_mode = 'inspect'
        { New-TestMessage $profile 'recipient@example.invalid' 'Test' 'Body' 'plain' } | Should -Throw
    }

    It 'requires verified TLS for SMTP and IMAP authentication' {
        $profile.auth_mode = 'required'
        $profile.tls_mode = 'plain'
        { Test-SubmissionProfile $profile } | Should -Throw
        $profile.tls_mode = 'starttls'
        $profile.tls_verify = $false
        { Test-SubmissionProfile $profile } | Should -Throw
        $profile.tls_verify = $true
        { Test-SubmissionProfile $profile } | Should -Not -Throw
        $profile.delivery_check = [ordered]@{
            imap_host = 'imap.example.invalid'
            imap_tls = 'plain'
            imap_verify_tls = $false
        }
        { Get-DeliveryCheckSettings $profile } | Should -Throw
    }

    It 'supports arbitrary sender, multiple comma recipients and unauthenticated profiles' {
        $profile.auth_mode = 'none'
        $profile.tls_mode = 'plain'
        $profile.port = 25
        $profile.Remove('sender')
        $profile.Remove('recipients')
        $recipients = @(ConvertFrom-AddressListText 'one@example.invalid, two@example.invalid')
        $draft = New-TestMessage $profile $recipients 'Test' 'Body' 'plain' 'arbitrary@example.invalid'
        $draft.from | Should -Be 'arbitrary@example.invalid'
        $draft.recipients.Count | Should -Be 2
        $draft.to | Should -Be 'one@example.invalid, two@example.invalid'
    }

    It 'reads recipient lists from UTF-8 TXT files and rejects other extensions' {
        $path = Join-Path $TestDrive 'recipients.txt'
        [IO.File]::WriteAllText($path, "# approved`na@example.invalid,`nb@example.invalid", [Text.UTF8Encoding]::new($false))
        $recipients = @(Read-RecipientFile $path)
        $recipients -join ',' | Should -Be 'a@example.invalid,b@example.invalid'
        $wrong = Join-Path $TestDrive 'recipients.json'
        [IO.File]::WriteAllText($wrong, '[]')
        { Read-RecipientFile $wrong } | Should -Throw
    }

    It 'rejects header line breaks' {
        { New-TestMessage $profile 'recipient@example.invalid' "Bad`r`nHeader" 'Body' 'plain' } | Should -Throw
    }

    It 'builds a complete UTF-8 base64 MIME message without MailKit' {
        $draft = New-TestMessage $profile 'recipient@example.invalid' 'Temat zażółć' 'Hello UTF-8 zażółć' 'plain'
        $bytes = ConvertTo-MimeBytes $draft
        $mime = [Text.Encoding]::ASCII.GetString($bytes)
        $mime | Should -Match "MIME-Version: 1\.0"
        $mime | Should -Match "Content-Type: text/plain; charset=utf-8"
        $mime | Should -Match "Content-Transfer-Encoding: base64"
        $mime | Should -Match "Subject: =\?UTF-8\?B\?"
        $mime | Should -Match "Message-ID: <$([regex]::Escape($draft.message_id))>"
    }
}

Describe 'SMTP service verification and relay probes' {
    It 'generates the three fixed SMTP service checks for one host' {
        $targets = @(New-StandardProfiles '127.0.0.1' 'LOCAL-LAB')
        ($targets.port -join ',') | Should -Be '25,465,587'
        ($targets.tls_mode -join ',') | Should -Be 'starttls,implicit,starttls'
        ($targets.relay_check -join ',') | Should -Be 'True,True,True'
    }

    It 'accepts comma-separated hosts and TXT host lists' {
        $targets = @(New-StandardProfiles '127.0.0.1,127.0.0.2' 'LOCAL-LAB')
        $targets.Count | Should -Be 6
        $path = Join-Path $TestDrive 'hosts.txt'
        [IO.File]::WriteAllText($path, "# approved`n127.0.0.1`n127.0.0.2", [Text.UTF8Encoding]::new($false))
        $hosts = @(Read-HostListFile $path)
        $hosts -join ',' | Should -Be '127.0.0.1,127.0.0.2'
    }

    It 'rejects invalid host entries' {
        { @(ConvertFrom-HostListText '127.0.0.1,bad host') } | Should -Throw
    }

    It 'uses harmless relay probe addresses and allows overrides' {
        $profile = New-FixtureProfile
        $addresses = Get-RelayProbeAddresses $profile
        $addresses.Sender | Should -Be 'relay-probe@example.com'
        $addresses.Recipient | Should -Be 'relay-probe@example.com'
        $profile.relay_sender = 'probe@example.invalid'
        $profile.relay_recipient = 'sink@example.invalid'
        $addresses = Get-RelayProbeAddresses $profile
        $addresses.Sender | Should -Be 'probe@example.invalid'
        $addresses.Recipient | Should -Be 'sink@example.invalid'
    }

    It 'turns detected open relays into selectable submission profiles' {
        $directory = Join-Path $TestDrive 'reports'
        $null = New-Item -ItemType Directory -Path $directory -Force
        $report = [ordered]@{
            schema_version = 2
            kind = 'smtp-diagnostics'
            tls_status = 'unavailable'
            relay_status = 'open-relay-suspected'
            profile = [ordered]@{
                name = 'Relay candidate'; host = 'relay.example.invalid'; port = 25
                tls_mode = 'starttls'; tls_verify = $false; timeout_seconds = 10
                scope_reference = 'LOCAL-LAB'
            }
        }
        [IO.File]::WriteAllText((Join-Path $directory 'relay.json'), ($report | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
        $detected = @(Get-SuspectedRelayProfiles -Directory $directory)
        $detected.Count | Should -Be 1
        $detected[0].host | Should -Be 'relay.example.invalid'
        $detected[0].port | Should -Be 25
        $detected[0].tls_mode | Should -Be 'plain'
        $detected[0].auth_mode | Should -Be 'none'
    }
}

Describe 'Diagnostic readiness' {
    It 'does not infer relay policy from an SMTP greeting' {
        $profile = New-FixtureProfile
        $profile.tls_mode = 'inspect'
        $result = [ordered]@{
            profile = $profile; smtp_status = 'confirmed'; tls_status = 'not-requested'
            error = $null; relay_status = 'relay-restricted'
        }
        Set-DiagnosticReadiness $result
        $result.assessment_readiness | Should -Be 'service-confirmed'
        $result.submission_readiness | Should -Be 'not-applicable'
        $result.relay_status | Should -Be 'relay-restricted'
    }

    It 'requires post-TLS AUTH for authenticated STARTTLS submission' {
        $profile = New-FixtureProfile
        $profile.port = 587
        $profile.tls_mode = 'starttls'
        $result = [ordered]@{
            profile = $profile; smtp_status = 'confirmed'; tls_status = 'unavailable'
            error = $null; relay_status = 'not-tested'; capabilities = [ordered]@{ auth = 'PLAIN' }
        }
        Set-DiagnosticReadiness $result
        $result.submission_readiness | Should -Be 'tls-not-verified'
        $result.tls_status = 'verified'
        Set-DiagnosticReadiness $result
        $result.submission_readiness | Should -Be 'auth-not-advertised'
        $result.capabilities_after_tls = [ordered]@{ auth = 'PLAIN' }
        Set-DiagnosticReadiness $result
        $result.submission_readiness | Should -Be 'ready-for-authentication'
    }

    It 'allows unauthenticated and custom-port submission modes' {
        $profile = New-FixtureProfile
        $profile.port = 2525
        $profile.tls_mode = 'plain'
        $profile.auth_mode = 'none'
        $result = [ordered]@{
            profile = $profile; smtp_status = 'confirmed'; tls_status = 'not-requested'
            error = $null; relay_status = 'relay-restricted'; capabilities = [ordered]@{}
        }
        Set-DiagnosticReadiness $result
        $result.submission_readiness | Should -Be 'ready-for-unauthenticated-submission'
    }

    It 'redacts raw and encoded credentials from error text' {
        $secret = 'Sup3r-Secret'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($secret))
        $message = ConvertTo-SafeErrorText ([Exception]::new("$secret $encoded")) @($secret)
        $message | Should -Not -Match 'Sup3r-Secret'
        $message | Should -Not -Match ([regex]::Escape($encoded))
        $message | Should -Match '\[redacted\]'
    }
}
