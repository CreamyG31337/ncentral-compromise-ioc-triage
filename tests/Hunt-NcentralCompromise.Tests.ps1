#requires -Version 5.1
<#
    Pester 5 suite for the read-only N-central compromise hunter.

    The scanner is dot-sourced, which loads its functions without starting a
    scan. Every test operates on synthetic fixtures under TestDrive: — nothing
    here touches real services, event logs, or user profiles.
#>

BeforeAll {
    $script:RepoRoot = Split-Path $PSScriptRoot -Parent
    $script:ScriptPath = Join-Path $script:RepoRoot 'scripts\Hunt-NcentralCompromise.ps1'
    $script:IocPath = Join-Path $script:RepoRoot 'iocs.json'
    . $script:ScriptPath

    function New-TestEvent {
        param([int]$Id, [datetime]$Time, [string]$Message = '', [string]$Provider = 'TestProvider')
        [pscustomobject]@{
            Id           = $Id
            TimeCreated  = $Time
            Message      = $Message
            ProviderName = $Provider
        }
    }

    function New-GzipFile {
        param([string]$Path, [string]$Content)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
        $file = [System.IO.File]::Create($Path)
        try {
            $gz = New-Object System.IO.Compression.GzipStream($file, [System.IO.Compression.CompressionMode]::Compress)
            try { $gz.Write($bytes, 0, $bytes.Length) } finally { $gz.Dispose() }
        }
        finally { $file.Dispose() }
    }
}

Describe 'Script contract' {
    It 'parses without syntax errors' {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$errors) | Out-Null
        $errors | Should -BeNullOrEmpty
    }

    It 'contains no state-modifying cmdlets (read-only invariant)' {
        $content = Get-Content -LiteralPath $script:ScriptPath -Raw
        foreach ($forbidden in @(
            'Remove-Item', 'Stop-Service', 'Set-Service', 'Remove-Service',
            'Stop-Process', 'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty',
            'Set-Acl', 'Rename-Item', 'Move-Item', 'Clear-EventLog'
        )) {
            $content | Should -Not -Match ([regex]::Escape($forbidden))
        }
    }

    It 'writes output only through the report paths' {
        # Set-Content / Out-File would be a report writer; assert the only file
        # writer is the explicit UTF-8 helper plus Export-Csv.
        $content = Get-Content -LiteralPath $script:ScriptPath -Raw
        $content | Should -Not -Match 'Set-Content'
        $content | Should -Match 'Write-Utf8NoBomFile'
    }

    It 'does not require elevation at parse time (keeps the suite runnable)' {
        $content = Get-Content -LiteralPath $script:ScriptPath -Raw
        $content | Should -Not -Match '#requires -RunAsAdministrator'
    }
}

Describe 'iocs.json' {
    BeforeAll { $script:Iocs = Get-Content -LiteralPath $script:IocPath -Raw -Encoding UTF8 | ConvertFrom-Json }

    It 'is valid JSON and passes schema validation' {
        @(Test-IocSchema -Iocs $script:Iocs) | Should -BeNullOrEmpty
    }

    It 'lists syntactically valid, unique attacker IPs' {
        $ips = @($script:Iocs.network.attackerIps)
        $ips.Count | Should -BeGreaterThan 0
        foreach ($ip in $ips) {
            ([ipaddress]::TryParse($ip, [ref]$null)) | Should -BeTrue -Because "$ip must be an IP address"
        }
        @($ips | Select-Object -Unique).Count | Should -Be $ips.Count
    }

    It 'lists unique malicious domains without scheme or path' {
        $domains = @($script:Iocs.network.maliciousDomains)
        foreach ($domain in $domains) {
            $domain | Should -Not -Match '^\w+://'
            $domain | Should -Not -Match '/'
        }
        @($domains | Select-Object -Unique).Count | Should -Be $domains.Count
    }

    It 'cites at least one public source per campaign' {
        @($script:Iocs.sources).Count | Should -BeGreaterThan 0
        foreach ($source in $script:Iocs.sources) { $source | Should -Match '^https://' }
    }

    It 'uses positive lookback and correlation defaults' {
        [int]$script:Iocs.endpoint.recentDays | Should -BeGreaterThan 0
        [int]$script:Iocs.endpoint.eventCorrelationWindowMinutes | Should -BeGreaterThan 0
    }

    It 'flags a document missing a required section' {
        $broken = [pscustomobject]@{ network = [pscustomobject]@{ attackerIps = @() } }
        $problems = @(Test-IocSchema -Iocs $broken)
        $problems.Count | Should -BeGreaterThan 0
        ($problems -join ';') | Should -Match 'endpoint'
    }

    It 'flags a null document' {
        @(Test-IocSchema -Iocs $null).Count | Should -Be 1
    }
}

Describe 'Get-ExecutableFromCommand' {
    BeforeAll {
        # Real files, because unquoted-path resolution probes the filesystem.
        $script:SpacedDir = Join-Path $TestDrive 'Program Files (x86)\Some App'
        New-Item -ItemType Directory -Path $script:SpacedDir -Force | Out-Null
        $script:SpacedExe = Join-Path $script:SpacedDir 'app.exe'
        Set-Content -LiteralPath $script:SpacedExe -Value 'stub' -Encoding Ascii
    }

    It 'reads a quoted path with arguments' {
        Get-ExecutableFromCommand -Command '"C:\Program Files\cloudflared\cloudflared.exe" tunnel run' |
            Should -Be 'C:\Program Files\cloudflared\cloudflared.exe'
    }

    It 'reads an unquoted path without spaces' {
        Get-ExecutableFromCommand -Command 'C:\Windows\System32\svchost.exe -k netsvcs' |
            Should -Be 'C:\Windows\System32\svchost.exe'
    }

    It 'resolves an unquoted path containing spaces when the file exists' {
        # Regression: the original first-token split returned $null here, losing
        # the executable for every legitimately unquoted service path.
        Get-ExecutableFromCommand -Command "$script:SpacedExe /svc" | Should -Be $script:SpacedExe
    }

    It 'falls back to the executable-extension prefix for a deleted binary' {
        Get-ExecutableFromCommand -Command 'C:\No Such Dir\ghost.exe --run' |
            Should -Be 'C:\No Such Dir\ghost.exe'
    }

    It 'expands environment variables' {
        Get-ExecutableFromCommand -Command '%SystemRoot%\System32\svchost.exe -k netsvcs' |
            Should -Be (Join-Path $env:SystemRoot 'System32\svchost.exe')
    }

    It 'returns null for empty input' {
        Get-ExecutableFromCommand -Command '' | Should -BeNullOrEmpty
        Get-ExecutableFromCommand -Command '   ' | Should -BeNullOrEmpty
    }
}

Describe 'Test-SuspiciousServicePath' {
    BeforeAll { $script:Patterns = @('\Users\', '\AppData\', '\ProgramData\', '\Temp\', '\Downloads\') }

    It 'flags user-writable locations' -ForEach @(
        @{ Path = 'C:\Users\bob\AppData\Local\Temp\cloudflared.exe' }
        @{ Path = 'C:\ProgramData\svc\cloudflared.exe' }
        @{ Path = 'D:\users\alice\downloads\x.exe' }
    ) {
        Test-SuspiciousServicePath -Path $Path -Patterns $script:Patterns | Should -BeTrue
    }

    It 'does not flag Program Files or System32' -ForEach @(
        @{ Path = 'C:\Program Files\Cloudflare\cloudflared.exe' }
        @{ Path = 'C:\Windows\System32\svchost.exe' }
    ) {
        Test-SuspiciousServicePath -Path $Path -Patterns $script:Patterns | Should -BeFalse
    }

    It 'returns false for empty input' {
        Test-SuspiciousServicePath -Path '' -Patterns $script:Patterns | Should -BeFalse
    }
}

Describe 'Test-CloudflaredCommand' {
    BeforeAll { $script:BinaryNames = @('cloudflared.exe') }

    It 'matches known binary names and tunnel arguments' -ForEach @(
        @{ Command = 'C:\ProgramData\cloudflared.exe tunnel run --token eyJ' }
        @{ Command = '"C:\Users\bob\CLOUDFLARED.EXE" service install' }
        @{ Command = 'C:\tools\tunnelhelper.exe --url http://localhost:3389' }
    ) {
        Test-CloudflaredCommand -Command $Command -BinaryNames $script:BinaryNames | Should -BeTrue
    }

    It 'does not match unrelated services' -ForEach @(
        @{ Command = 'C:\Windows\system32\svchost.exe -k WerSvcGroup' }
        @{ Command = '"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"' }
        @{ Command = 'C:\Program Files\N-able\agent.exe' }
        @{ Command = '' }
    ) {
        Test-CloudflaredCommand -Command $Command -BinaryNames $script:BinaryNames | Should -BeFalse
    }
}

Describe 'Find-IndicatorMatches' {
    It 'matches IPs and domains case-insensitively' {
        $result = Find-IndicatorMatches -Text 'session from 173.249.252.176 to MOUSEARS.synology.me' `
            -Ips @('173.249.252.176', '8.8.8.8') -Domains @('mousears.synology.me')
        $result.Ips | Should -Be @('173.249.252.176')
        $result.Domains | Should -Be @('mousears.synology.me')
    }

    It 'returns empty sets for empty text' {
        $result = Find-IndicatorMatches -Text '' -Ips @('1.2.3.4') -Domains @('x.example')
        @($result.Ips).Count | Should -Be 0
        @($result.Domains).Count | Should -Be 0
    }
}

Describe 'Find-IndicatorMatchesInFile' {
    BeforeAll {
        $script:Ips = @('173.249.252.176', '92.118.112.181')
        $script:Domains = @('mousears.synology.me')
    }

    It 'finds an indicator in a plain text log' {
        $path = Join-Path $TestDrive 'plain.log'
        Set-Content -LiteralPath $path -Value "start`nviewer 173.249.252.176 connected`nend" -Encoding UTF8
        $result = Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains
        $result.Ips | Should -Be @('173.249.252.176')
        $result.Truncated | Should -BeFalse
    }

    It 'finds an indicator inside a gzip log' {
        $path = Join-Path $TestDrive 'rolled.log.gz'
        New-GzipFile -Path $path -Content "noise`nmousears.synology.me`nnoise"
        $result = Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains
        $result.Domains | Should -Be @('mousears.synology.me')
    }

    It 'detects gzip content even when the extension lies' {
        $path = Join-Path $TestDrive 'BASupSrvc_1.log'
        New-GzipFile -Path $path -Content '92.118.112.181'
        (Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains).Ips |
            Should -Be @('92.118.112.181')
    }

    It 'finds an indicator far past the old 1 MB read limit' {
        # Regression: the original reader stopped after 1,048,576 characters and
        # reported no match for anything later in the file.
        $path = Join-Path $TestDrive 'huge.log'
        $writer = [System.IO.StreamWriter]::new($path, $false, [System.Text.UTF8Encoding]::new($false))
        try {
            $filler = 'a' * 4096
            for ($i = 0; $i -lt 600; $i++) { $writer.Write($filler) }   # ~2.4 MB
            $writer.Write(' 173.249.252.176 ')
        }
        finally { $writer.Dispose() }

        $result = Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains
        $result.Ips | Should -Be @('173.249.252.176')
        $result.Truncated | Should -BeFalse
        $result.CharsScanned | Should -BeGreaterThan 1048576
    }

    It 'finds an indicator that straddles a chunk boundary' {
        $path = Join-Path $TestDrive 'boundary.log'
        # Place the IP so it spans the end of chunk 1 and the start of chunk 2.
        $prefix = 'b' * (1024 - 7)
        Set-Content -LiteralPath $path -Value ($prefix + '173.249.252.176' + 'c' * 100) -Encoding UTF8 -NoNewline
        $result = Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains -ChunkSize 1024
        $result.Ips | Should -Be @('173.249.252.176')
    }

    It 'reports truncation instead of silently claiming a clean file' {
        $path = Join-Path $TestDrive 'capped.log'
        Set-Content -LiteralPath $path -Value (('d' * 5000) + '173.249.252.176') -Encoding UTF8 -NoNewline
        $result = Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains -MaxChars 1000
        @($result.Ips).Count | Should -Be 0
        $result.Truncated | Should -BeTrue
        $result.CharsScanned | Should -Be 1000
    }

    It 'reads a file that another process holds open' {
        $path = Join-Path $TestDrive 'locked.log'
        Set-Content -LiteralPath $path -Value 'viewer 92.118.112.181' -Encoding UTF8
        $handle = [System.IO.File]::Open($path, 'Open', 'Read', 'Read')
        try {
            (Find-IndicatorMatchesInFile -Path $path -Ips $script:Ips -Domains $script:Domains).Ips |
                Should -Be @('92.118.112.181')
        }
        finally { $handle.Dispose() }
    }

    It 'returns null and records a scan error for an unreadable path' {
        $before = $script:Errors.Count
        Find-IndicatorMatchesInFile -Path (Join-Path $TestDrive 'missing.log') -Ips $script:Ips -Domains $script:Domains |
            Should -BeNullOrEmpty
        $script:Errors.Count | Should -BeGreaterThan $before
    }
}

Describe 'Get-EventTriadCluster' {
    BeforeAll {
        $script:Base = [datetime]'2026-08-01T12:00:00'
        $script:Required = @(4102, 8192, 8193)
    }

    It 'reports a complete triad inside the window' {
        $events = @(
            New-TestEvent -Id 4102 -Time $script:Base
            New-TestEvent -Id 8192 -Time $script:Base.AddMinutes(2)
            New-TestEvent -Id 8193 -Time $script:Base.AddMinutes(3)
        )
        $clusters = @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15)
        $clusters.Count | Should -Be 1
        @($clusters[0].Events).Count | Should -Be 3
    }

    It 'reports a triad whose first event is not 4102' {
        # Regression: the original code only anchored on 4102 and missed triads
        # where 8192 or 8193 was logged first.
        $events = @(
            New-TestEvent -Id 8192 -Time $script:Base
            New-TestEvent -Id 8193 -Time $script:Base.AddMinutes(1)
            New-TestEvent -Id 4102 -Time $script:Base.AddMinutes(2)
        )
        @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 1
    }

    It 'does not report an incomplete triad' {
        $events = @(
            New-TestEvent -Id 4102 -Time $script:Base
            New-TestEvent -Id 8192 -Time $script:Base.AddMinutes(1)
        )
        @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 0
    }

    It 'does not report events spread beyond the window' {
        $events = @(
            New-TestEvent -Id 4102 -Time $script:Base
            New-TestEvent -Id 8192 -Time $script:Base.AddMinutes(1)
            New-TestEvent -Id 8193 -Time $script:Base.AddMinutes(45)
        )
        @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 0
    }

    It 'emits one cluster per burst instead of one per anchor' {
        # Regression: overlapping windows previously produced a near-duplicate
        # finding for every 4102 in the burst.
        $events = @(
            New-TestEvent -Id 4102 -Time $script:Base
            New-TestEvent -Id 4102 -Time $script:Base.AddMinutes(1)
            New-TestEvent -Id 4102 -Time $script:Base.AddMinutes(2)
            New-TestEvent -Id 8192 -Time $script:Base.AddMinutes(3)
            New-TestEvent -Id 8193 -Time $script:Base.AddMinutes(4)
        )
        @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 1
    }

    It 'reports two separate sessions as two clusters' {
        $events = @(
            New-TestEvent -Id 4102 -Time $script:Base
            New-TestEvent -Id 8192 -Time $script:Base.AddMinutes(1)
            New-TestEvent -Id 8193 -Time $script:Base.AddMinutes(2)
            New-TestEvent -Id 4102 -Time $script:Base.AddHours(6)
            New-TestEvent -Id 8192 -Time $script:Base.AddHours(6).AddMinutes(1)
            New-TestEvent -Id 8193 -Time $script:Base.AddHours(6).AddMinutes(2)
        )
        @(Get-EventTriadCluster -Events $events -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 2
    }

    It 'handles empty and null input' {
        @(Get-EventTriadCluster -Events @() -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 0
        @(Get-EventTriadCluster -Events $null -RequiredIds $script:Required -WindowMinutes 15).Count | Should -Be 0
    }
}

Describe 'Add-Finding' {
    BeforeEach { $script:Findings.Clear() }
    AfterAll { $script:Findings.Clear() }

    It 'records the documented finding shape' {
        Add-Finding -Severity 'Critical' -ArtifactType 'unit_test' -Details 'd' -Target 't' -Evidence ([ordered]@{ a = 1 })
        $finding = $script:Findings[0]
        $finding.Severity | Should -Be 'Critical'
        $finding.ArtifactType | Should -Be 'unit_test'
        $finding.ComputerName | Should -Be $env:COMPUTERNAME
        $finding.Evidence.a | Should -Be 1
    }

    It 'defaults the timestamp to an ISO-8601 UTC value' {
        Add-Finding -Severity 'Info' -ArtifactType 'unit_test' -Details 'd'
        $script:Findings[0].Timestamp | Should -Match '^\d{4}-\d{2}-\d{2}T'
        [datetime]::Parse($script:Findings[0].Timestamp) | Should -BeOfType [datetime]
    }

    It 'rejects an unknown severity' {
        { Add-Finding -Severity 'Bogus' -ArtifactType 'unit_test' -Details 'd' } | Should -Throw
    }

    It 'accepts an ordered evidence dictionary so JSON key order is stable' {
        Add-Finding -Severity 'Info' -ArtifactType 'unit_test' -Details 'd' -Evidence ([ordered]@{ z = 1; a = 2 })
        ($script:Findings[0].Evidence.PSObject.Properties.Name) | Should -Be @('z', 'a')
    }
}

Describe 'Get-FileHashSafe' {
    It 'hashes a readable file' {
        $path = Join-Path $TestDrive 'hashme.bin'
        Set-Content -LiteralPath $path -Value 'abc' -Encoding Ascii -NoNewline
        Get-FileHashSafe -Path $path | Should -Be (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }

    It 'returns a reason string instead of throwing when hashing fails' {
        # Regression: a hash failure used to abort the whole Critical finding.
        Get-FileHashSafe -Path (Join-Path $TestDrive 'nope.bin') | Should -Match '^unavailable:'
    }
}

Describe 'Convert-FindingsToCsvRows' {
    It 'flattens evidence to a JSON string' {
        $finding = [pscustomobject]@{
            Severity = 'High'; ArtifactType = 'x'; Details = 'd'; Timestamp = 't'
            Target = 'g'; ComputerName = 'c'; Evidence = [pscustomobject]@{ k = 'v' }
        }
        $row = Convert-FindingsToCsvRows -Findings @($finding)
        $row.Evidence | Should -Be '{"k":"v"}'
        $row.Severity | Should -Be 'High'
    }
}

Describe 'Write-Utf8NoBomFile' {
    It 'writes UTF-8 without a byte-order mark' {
        $path = Join-Path $TestDrive 'report.json'
        Write-Utf8NoBomFile -Path $path -Content '{"a":1}' | Out-Null
        $bytes = [System.IO.File]::ReadAllBytes($path)
        # 0xEF 0xBB 0xBF would break strict JSON consumers.
        $bytes[0] | Should -Be 0x7B
        (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).a | Should -Be 1
    }
}

Describe 'Resolve-DefaultIocFile' {
    It 'resolves iocs.json as a sibling of the scripts directory' {
        Resolve-DefaultIocFile -ScriptRoot (Join-Path $script:RepoRoot 'scripts') |
            Should -Be $script:IocPath
    }

    It 'falls back to the current directory when the script root is unknown' {
        Resolve-DefaultIocFile -ScriptRoot '' | Should -Be (Join-Path (Get-Location).ProviderPath 'iocs.json')
    }
}

Describe 'End-to-end scan' {
    BeforeAll {
        $script:ReportPath = Join-Path $TestDrive 'e2e.json'
        $script:CsvReportPath = Join-Path $TestDrive 'e2e.csv'
        $script:Output = & $script:ScriptPath -SkipServices -SkipEvents -SkipDocuments `
            -AllowNonElevated -OutputPath $script:ReportPath -CsvPath $script:CsvReportPath 2>&1
        $script:ExitCode = $LASTEXITCODE
        $script:Report = Get-Content -LiteralPath $script:ReportPath -Raw | ConvertFrom-Json
    }

    It 'exits 0 when nothing Critical or High is found' {
        $script:ExitCode | Should -Be 0
    }

    It 'writes a parseable report with the documented top-level fields' {
        $script:Report.scanner | Should -Be 'ncentral-compromise-endpoint'
        $script:Report.readOnly | Should -BeTrue
        $script:Report.PSObject.Properties.Name | Should -Contain 'summary'
        $script:Report.PSObject.Properties.Name | Should -Contain 'findings'
        $script:Report.PSObject.Properties.Name | Should -Contain 'errors'
        @($script:Report.cves).Count | Should -BeGreaterThan 0
    }

    It 'records which checks were skipped' {
        @($script:Report.skipped) | Should -Contain 'services'
        @($script:Report.skipped) | Should -Contain 'events'
        @($script:Report.skipped) | Should -Contain 'documents'
    }

    It 'keeps summary counts consistent with the findings array' {
        $findings = @($script:Report.findings)
        $script:Report.summary.total | Should -Be $findings.Count
        $script:Report.summary.critical | Should -Be @($findings | Where-Object { $_.Severity -eq 'Critical' }).Count
        $script:Report.summary.info | Should -Be @($findings | Where-Object { $_.Severity -eq 'Info' }).Count
    }

    It 'exports a CSV with the documented columns' {
        $rows = @(Import-Csv -LiteralPath $script:CsvReportPath)
        if ($rows.Count -gt 0) {
            $rows[0].PSObject.Properties.Name | Should -Be @(
                'Severity', 'ArtifactType', 'Details', 'Timestamp', 'Target', 'ComputerName', 'Evidence')
        }
    }

    It 'exits 2 on a missing IoC file' {
        & $script:ScriptPath -IocFile (Join-Path $TestDrive 'no-such-iocs.json') `
            -AllowNonElevated -OutputPath (Join-Path $TestDrive 'unused.json') 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 2
    }

    It 'exits 2 on a malformed IoC file rather than crashing mid-scan' {
        $badIocs = Join-Path $TestDrive 'bad-iocs.json'
        Set-Content -LiteralPath $badIocs -Value '{"network":{"attackerIps":[]}}' -Encoding UTF8
        & $script:ScriptPath -IocFile $badIocs -AllowNonElevated `
            -OutputPath (Join-Path $TestDrive 'unused2.json') 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 2
    }

    # -Skip is evaluated during discovery, before BeforeAll dot-sources the
    # scanner, so the elevation probe has to be inline here.
    It 'refuses to run unelevated without -AllowNonElevated' -Skip:(
        [Security.Principal.WindowsPrincipal]::new(
            [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
    ) {
        & $script:ScriptPath -SkipServices -SkipEvents -SkipDocuments -SkipLogs `
            -OutputPath (Join-Path $TestDrive 'unused3.json') 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 2
    }

    It 'runs under powershell.exe -File with no -IocFile (RMM invocation)' {
        # Regression: [CmdletBinding()] leaves $PSScriptRoot empty while parameter
        # defaults are bound under -File, so a $PSScriptRoot-derived default for
        # -IocFile made the script die before the first check.
        $reportPath = Join-Path $TestDrive 'byfile.json'
        $output = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile `
            -ExecutionPolicy Bypass -File $script:ScriptPath `
            -SkipServices -SkipEvents -SkipDocuments -SkipLogs -AllowNonElevated `
            -OutputPath $reportPath 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($output | Out-String)
        Test-Path -LiteralPath $reportPath | Should -BeTrue
        (Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json).scanner |
            Should -Be 'ncentral-compromise-endpoint'
    }

    It 'emits finding objects with -PassThru' {
        $findings = @(& $script:ScriptPath -SkipServices -SkipEvents -SkipDocuments -AllowNonElevated `
            -OutputPath (Join-Path $TestDrive 'pt.json') -PassThru 6>$null)
        foreach ($finding in $findings) {
            $finding.PSObject.Properties.Name | Should -Contain 'ArtifactType'
        }
    }
}
