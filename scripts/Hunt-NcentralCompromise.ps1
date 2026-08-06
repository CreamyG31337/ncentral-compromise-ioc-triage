#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
Read-only Windows endpoint hunt for post-exploitation artifacts tied to
N-able N-central CVE-2026-18556 and CVE-2026-18577.

.DESCRIPTION
CVE-2026-18556 and the incomplete-fix follow-on CVE-2026-18577 enable
unauthenticated authentication bypass / account takeover against vulnerable
N-central servers (unaffected build: 2026.3.1.7). Threat actors abuse the
built-in Take Control feature to pivot into managed Windows endpoints, then
install rogue Cloudflare Tunnels (cloudflared) as Windows services for
outbound-only persistence.

This script is intentionally read-only. It flags and reports findings but
does not delete files, stop services, modify the registry, or otherwise alter
system state.

A positive finding means evidence consistent with published N-able / Huntress
indicators was observed and should be investigated. Legitimate MSP Take Control
sessions and authorized cloudflared deployments can produce overlapping
artifacts — correlate with ticket history, viewer identity, and N-central UI
logs before concluding compromise.

.PARAMETER IocFile
Path to machine-readable IoCs (default: ../iocs.json relative to this script).

.PARAMETER RecentDays
Lookback window for Take Control logs and Application Event Log queries
(default from iocs.json, typically 14).

.PARAMETER EventCorrelationWindowMinutes
Maximum span used when clustering Application Event IDs 4102, 8192, and 8193.

.PARAMETER SkipServices
Skip Windows service / cloudflared checks.

.PARAMETER SkipLogs
Skip Take Control log discovery and content scanning.

.PARAMETER SkipEvents
Skip Application Event Log correlation.

.PARAMETER SkipDocuments
Skip Documents\svchost.exe checks.

.PARAMETER OutputPath
JSON report path. Defaults to a timestamped file in the current directory.

.PARAMETER CsvPath
Optional CSV export of findings (flattened columns).

.PARAMETER PassThru
Return finding objects to the pipeline in addition to writing reports.

.EXAMPLE
PS> .\Hunt-NcentralCompromise.ps1

.EXAMPLE
PS> .\Hunt-NcentralCompromise.ps1 -RecentDays 7 -CsvPath .\findings.csv

.NOTES
Sources:
  https://www.n-able.com/blog/n-central-security-update-august-4-2026
  https://www.huntress.com/blog/n-able-vulnerability-exploitation
#>
[CmdletBinding()]
param(
    [string]$IocFile = (Join-Path (Split-Path $PSScriptRoot -Parent) 'iocs.json'),
    [int]$RecentDays = 0,
    [int]$EventCorrelationWindowMinutes = 0,
    [switch]$SkipServices,
    [switch]$SkipLogs,
    [switch]$SkipEvents,
    [switch]$SkipDocuments,
    [string]$OutputPath,
    [string]$CsvPath,
    [switch]$PassThru
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Errors = New-Object 'System.Collections.Generic.List[object]'
$ScannerVersion = '1.0.0'

function Add-Finding {
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Info')]
        [string]$Severity,
        [string]$ArtifactType,
        [string]$Details,
        [string]$Timestamp = '',
        [string]$Target = '',
        [hashtable]$Evidence = @{}
    )
    if ([string]::IsNullOrWhiteSpace($Timestamp)) {
        $Timestamp = [DateTime]::UtcNow.ToString('o')
    }
    $script:Findings.Add([pscustomobject]@{
        Severity     = $Severity
        ArtifactType = $ArtifactType
        Details      = $Details
        Timestamp    = $Timestamp
        Target       = $Target
        ComputerName = $env:COMPUTERNAME
        Evidence     = [pscustomobject]$Evidence
    })
}

function Add-ScanError {
    param([string]$Target, [System.Exception]$Exception)
    $script:Errors.Add([pscustomobject]@{
        Target = $Target
        Error  = $Exception.Message
    })
}

function Get-ExecutableFromCommand {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($expanded -match '^\s*"([^"]+\.(?:exe|com|scr|bin))"') {
        return $Matches[1]
    }
    if ($expanded -match '^\s*([^\s]+\.(?:exe|com|scr|bin))') {
        return $Matches[1]
    }
    return $null
}

function Test-SuspiciousServicePath {
    param([string]$Path, [string[]]$Patterns)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    foreach ($pattern in $Patterns) {
        if ($Path.IndexOf($pattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }
    return $false
}

function Test-CloudflaredCommand {
    param([string]$Command, [string[]]$BinaryNames)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
    foreach ($name in $BinaryNames) {
        if ($Command.IndexOf($name, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }
    if ($Command -match '(?i)\b(tunnel|cloudflare)\b' -and $Command -match '(?i)\b(run|service|token|--token|--url)\b') {
        return $true
    }
    return $false
}

function Get-TextFromMaybeGzip {
    param(
        [string]$Path,
        [int]$MaxChars = 1048576
    )
    $stream = $null
    $gz = $null
    $reader = $null
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        $isGzip = $Path.EndsWith('.gz', [StringComparison]::OrdinalIgnoreCase)
        if (-not $isGzip -and $stream.Length -ge 2) {
            $header = New-Object byte[] 2
            [void]$stream.Read($header, 0, 2)
            $stream.Position = 0
            if ($header[0] -eq 0x1F -and $header[1] -eq 0x8B) {
                $isGzip = $true
            }
        }
        if ($isGzip) {
            $gz = New-Object System.IO.Compression.GzipStream(
                $stream,
                [System.IO.Compression.CompressionMode]::Decompress
            )
            $reader = New-Object System.IO.StreamReader($gz, [System.Text.Encoding]::UTF8, $true)
        }
        else {
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8, $true)
        }
        $buffer = New-Object char[] $MaxChars
        $read = $reader.Read($buffer, 0, $MaxChars)
        if ($read -le 0) { return '' }
        return -join $buffer[0..($read - 1)]
    }
    catch {
        Add-ScanError -Target $Path -Exception $_.Exception
        return $null
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        elseif ($null -ne $gz) { $gz.Dispose() }
        elseif ($null -ne $stream) { $stream.Dispose() }
    }
}

function Find-IndicatorMatches {
    param(
        [string]$Text,
        [string[]]$Ips,
        [string[]]$Domains
    )
    $matchedIps = New-Object 'System.Collections.Generic.List[string]'
    $matchedDomains = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrEmpty($Text)) {
        return [pscustomobject]@{ Ips = @(); Domains = @() }
    }
    foreach ($ip in $Ips) {
        if ($Text.IndexOf($ip, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $matchedIps.Add($ip)
        }
    }
    foreach ($domain in $Domains) {
        if ($Text.IndexOf($domain, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $matchedDomains.Add($domain)
        }
    }
    return [pscustomobject]@{
        Ips     = @($matchedIps | Select-Object -Unique)
        Domains = @($matchedDomains | Select-Object -Unique)
    }
}

function Invoke-ServiceChecks {
    param([object]$EndpointIocs)

    $services = @()
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
    }
    catch {
        Add-ScanError -Target 'Win32_Service' -Exception $_.Exception
        return
    }

    $exactNames = @($EndpointIocs.serviceNameExact | ForEach-Object { [string]$_ })
    $binaryNames = @($EndpointIocs.cloudflaredBinaryNames | ForEach-Object { [string]$_ })
    $pathPatterns = @($EndpointIocs.suspiciousServicePathPatterns | ForEach-Object { [string]$_ })

    foreach ($service in $services) {
        try {
            $name = [string]$service.Name
            $displayName = [string]$service.DisplayName
            $pathName = [string]$service.PathName
            $startMode = [string]$service.StartMode
            $state = [string]$service.State
            $executable = Get-ExecutableFromCommand -Command $pathName
            $nameIsCloudflared = $false
            foreach ($exact in $exactNames) {
                if ($name.Equals($exact, [StringComparison]::OrdinalIgnoreCase) -or
                    $displayName.Equals($exact, [StringComparison]::OrdinalIgnoreCase)) {
                    $nameIsCloudflared = $true
                }
            }
            $cmdLooksLikeTunnel = Test-CloudflaredCommand -Command $pathName -BinaryNames $binaryNames
            $suspiciousPath = $false
            if ($executable) {
                $suspiciousPath = Test-SuspiciousServicePath -Path $executable -Patterns $pathPatterns
            }
            else {
                $suspiciousPath = Test-SuspiciousServicePath -Path $pathName -Patterns $pathPatterns
            }

            if (-not ($nameIsCloudflared -or $cmdLooksLikeTunnel)) {
                # Still flag brand-new services that run from user/temp/ProgramData paths
                # only when the binary name vaguely suggests a tunnel/proxy helper.
                if ($suspiciousPath -and ($pathName -match '(?i)(tunnel|cloudflare|cf[-_]?tunnel|ngrok|bore|frpc)')) {
                    Add-Finding -Severity 'High' -ArtifactType 'suspicious_service_path' `
                        -Target $name `
                        -Timestamp ([DateTime]::UtcNow.ToString('o')) `
                        -Details 'Service executes a tunnel-related binary from a user, Temp, or ProgramData path.' `
                        -Evidence @{
                            displayName = $displayName
                            pathName    = $pathName
                            executable  = $executable
                            startMode   = $startMode
                            state       = $state
                        }
                }
                continue
            }

            $severity = if ($nameIsCloudflared -or ($cmdLooksLikeTunnel -and $suspiciousPath)) {
                'Critical'
            }
            elseif ($cmdLooksLikeTunnel) {
                'High'
            }
            else {
                'Medium'
            }

            $details = if ($nameIsCloudflared) {
                'Registered service name matches published Cloudflared persistence IOC. Confirm organizational authorization, install provenance, and tunnel destination.'
            }
            else {
                'Service command line references cloudflared or Cloudflare tunnel-style arguments. Validate whether this tunnel is approved.'
            }

            Add-Finding -Severity $severity -ArtifactType 'cloudflared_service' `
                -Target $name `
                -Timestamp ([DateTime]::UtcNow.ToString('o')) `
                -Details $details `
                -Evidence @{
                    displayName      = $displayName
                    pathName         = $pathName
                    executable       = $executable
                    startMode        = $startMode
                    state            = $state
                    exactNameMatch   = $nameIsCloudflared
                    suspiciousPath   = $suspiciousPath
                    fileExists       = if ($executable) { Test-Path -LiteralPath $executable -PathType Leaf } else { $false }
                }
        }
        catch {
            Add-ScanError -Target ("service:{0}" -f $service.Name) -Exception $_.Exception
        }
    }

    # Running processes that look like cloudflared even without a matching service
    try {
        $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, Name, ExecutablePath, CommandLine, CreationDate)
        foreach ($process in $processes) {
            $commandLine = [string]$process.CommandLine
            $executablePath = [string]$process.ExecutablePath
            $combined = "$commandLine $executablePath"
            if (-not (Test-CloudflaredCommand -Command $combined -BinaryNames $binaryNames)) {
                continue
            }
            $suspiciousPath = Test-SuspiciousServicePath -Path $executablePath -Patterns $pathPatterns
            $created = ''
            if ($process.CreationDate) {
                try {
                    $created = ([System.Management.ManagementDateTimeConverter]::ToDateTime($process.CreationDate)).ToUniversalTime().ToString('o')
                }
                catch {
                    $created = [string]$process.CreationDate
                }
            }
            Add-Finding -Severity $(if ($suspiciousPath) { 'High' } else { 'Medium' }) `
                -ArtifactType 'cloudflared_process' `
                -Target ("PID {0} ({1})" -f $process.ProcessId, $process.Name) `
                -Timestamp $(if ($created) { $created } else { [DateTime]::UtcNow.ToString('o') }) `
                -Details 'Running process appears related to cloudflared / Cloudflare Tunnel.' `
                -Evidence @{
                    processId      = $process.ProcessId
                    name           = $process.Name
                    executablePath = $executablePath
                    commandLine    = $commandLine
                    suspiciousPath = $suspiciousPath
                }
        }
    }
    catch {
        Add-ScanError -Target 'Win32_Process' -Exception $_.Exception
    }
}

function Invoke-DocumentsSvchostChecks {
    param([object]$EndpointIocs)

    $relative = [string]$EndpointIocs.documentsSvchostRelativePath
    if ([string]::IsNullOrWhiteSpace($relative)) {
        $relative = 'Documents\svchost.exe'
    }

    $userRoots = @()
    try {
        $userRoots = @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction Stop |
            Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') })
    }
    catch {
        Add-ScanError -Target 'C:\Users' -Exception $_.Exception
        return
    }

    foreach ($userDir in $userRoots) {
        $candidate = Join-Path $userDir.FullName $relative
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        try {
            $item = Get-Item -LiteralPath $candidate -Force
            Add-Finding -Severity 'Critical' -ArtifactType 'documents_svchost' `
                -Target $item.FullName `
                -Timestamp $item.LastWriteTimeUtc.ToString('o') `
                -Details 'svchost.exe located under a user Documents folder, matching N-able published post-exploitation guidance. Preserve the file for analysis; do not confuse with legitimate System32\svchost.exe.' `
                -Evidence @{
                    length           = $item.Length
                    creationTimeUtc  = $item.CreationTimeUtc.ToString('o')
                    lastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('o')
                    lastAccessTimeUtc = $item.LastAccessTimeUtc.ToString('o')
                    sha256           = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
                }
        }
        catch {
            Add-ScanError -Target $candidate -Exception $_.Exception
        }
    }
}

function Invoke-TakeControlLogChecks {
    param(
        [object]$EndpointIocs,
        [object]$NetworkIocs,
        [int]$Days
    )

    $logDir = [string]$EndpointIocs.takeControlLogDirectory
    $patterns = @($EndpointIocs.takeControlLogPatterns | ForEach-Object { [string]$_ })
    $ips = @($NetworkIocs.attackerIps | ForEach-Object { [string]$_ })
    $domains = @($NetworkIocs.maliciousDomains | ForEach-Object { [string]$_ })
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$Days)

    if (-not (Test-Path -LiteralPath $logDir -PathType Container)) {
        Add-Finding -Severity 'Info' -ArtifactType 'take_control_logs_absent' `
            -Target $logDir `
            -Details 'Take Control log directory not present. Host may not be N-central managed, or the agent/path differs.' `
            -Evidence @{ exists = $false }
        return
    }

    Add-Finding -Severity 'Info' -ArtifactType 'take_control_logs_present' `
        -Target $logDir `
        -Details 'Take Control log directory exists. Recent log files are expected for legitimate MSP support and become high-signal only when correlated with IOC IPs or unexplained sessions.' `
        -Evidence @{ exists = $true }

    $files = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    foreach ($pattern in $patterns) {
        try {
            Get-ChildItem -LiteralPath $logDir -File -Filter $pattern -ErrorAction SilentlyContinue |
                ForEach-Object { $files.Add($_) }
        }
        catch {
            Add-ScanError -Target "$logDir\$pattern" -Exception $_.Exception
        }
    }

    $unique = @($files | Sort-Object FullName -Unique)
    foreach ($file in $unique) {
        $recent = ($file.LastWriteTimeUtc -ge $cutoff) -or ($file.CreationTimeUtc -ge $cutoff)
        if (-not $recent) { continue }

        Add-Finding -Severity 'Medium' -ArtifactType 'take_control_log_recent' `
            -Target $file.FullName `
            -Timestamp $file.LastWriteTimeUtc.ToString('o') `
            -Details 'Recently created/modified Take Control log. Presence alone is not compromise; inspect contents for IOC IPs and unexplained session timing.' `
            -Evidence @{
                length            = $file.Length
                creationTimeUtc   = $file.CreationTimeUtc.ToString('o')
                lastWriteTimeUtc  = $file.LastWriteTimeUtc.ToString('o')
            }

        $text = Get-TextFromMaybeGzip -Path $file.FullName
        if ($null -eq $text) { continue }
        $matches = Find-IndicatorMatches -Text $text -Ips $ips -Domains $domains
        if ($matches.Ips.Count -gt 0 -or $matches.Domains.Count -gt 0) {
            Add-Finding -Severity 'Critical' -ArtifactType 'take_control_log_ioc_match' `
                -Target $file.FullName `
                -Timestamp $file.LastWriteTimeUtc.ToString('o') `
                -Details 'Take Control log content references published attacker infrastructure (IP and/or domain). Correlate with N-central UI session logs and ticket history.' `
                -Evidence @{
                    matchedIps     = $matches.Ips
                    matchedDomains = $matches.Domains
                    scannedChars   = $text.Length
                    note           = [string]$NetworkIocs.notes
                }
        }
    }
}

function Invoke-EventLogChecks {
    param(
        [object]$EndpointIocs,
        [object]$NetworkIocs,
        [int]$Days,
        [int]$WindowMinutes
    )

    $eventIds = @($EndpointIocs.applicationEventIds | ForEach-Object { [int]$_ })
    $tokens = @($EndpointIocs.suspiciousEventTokens | ForEach-Object { [string]$_ })
    $ips = @($NetworkIocs.attackerIps | ForEach-Object { [string]$_ })
    $startTime = (Get-Date).AddDays(-$Days)

    $events = @()
    try {
        $filter = @{
            LogName   = 'Application'
            Id        = $eventIds
            StartTime = $startTime
        }
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
    }
    catch [System.Management.Automation.CmdletInvocationException] {
        if ($_.Exception.Message -match 'No events were found') {
            return
        }
        Add-ScanError -Target 'Application Event Log' -Exception $_.Exception
        return
    }
    catch {
        Add-ScanError -Target 'Application Event Log' -Exception $_.Exception
        return
    }

    if ($events.Count -eq 0) { return }

    # Individual events mentioning IOC IPs or MSP Support tokens
    foreach ($evt in $events) {
        $message = [string]$evt.Message
        $ipHits = Find-IndicatorMatches -Text $message -Ips $ips -Domains @()
        $tokenHits = @($tokens | Where-Object {
            $message.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
        if ($ipHits.Ips.Count -eq 0 -and $tokenHits.Count -eq 0) { continue }

        $severity = if ($ipHits.Ips.Count -gt 0) { 'Critical' } else { 'High' }
        Add-Finding -Severity $severity -ArtifactType 'application_event_ioc' `
            -Target ("Application/EventID {0}" -f $evt.Id) `
            -Timestamp $evt.TimeCreated.ToUniversalTime().ToString('o') `
            -Details 'Application event matches Take Control abuse tokens and/or published attacker IPs observed during malicious MSP Support sessions.' `
            -Evidence @{
                eventId      = $evt.Id
                providerName = $evt.ProviderName
                matchedIps   = $ipHits.Ips
                matchedTokens = $tokenHits
                messagePreview = $(if ($message.Length -gt 400) { $message.Substring(0, 400) + '...' } else { $message })
            }
    }

    # Cluster: 4102 + 8192 + 8193 occurring closely together (Huntress observation)
    $ordered = @($events | Sort-Object TimeCreated)
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        $anchor = $ordered[$i]
        $windowEnd = $anchor.TimeCreated.AddMinutes($WindowMinutes)
        $cluster = @($ordered | Where-Object {
            $_.TimeCreated -ge $anchor.TimeCreated -and $_.TimeCreated -le $windowEnd
        })
        $ids = @($cluster.Id | Select-Object -Unique)
        $has4102 = $ids -contains 4102
        $has8192 = $ids -contains 8192
        $has8193 = $ids -contains 8193
        if (-not ($has4102 -and $has8192 -and $has8193)) { continue }

        # Deduplicate by emitting once per anchor that starts a full triad
        if ($anchor.Id -ne 4102) { continue }

        $clusterMessages = ($cluster | ForEach-Object { [string]$_.Message }) -join "`n"
        $ipHits = Find-IndicatorMatches -Text $clusterMessages -Ips $ips -Domains @()
        $tokenHits = @($tokens | Where-Object {
            $clusterMessages.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
        $severity = if ($ipHits.Ips.Count -gt 0 -or $tokenHits.Count -gt 0) { 'Critical' } else { 'High' }

        Add-Finding -Severity $severity -ArtifactType 'application_event_triad' `
            -Target ("Application Event IDs 4102/8192/8193 near {0:o}" -f $anchor.TimeCreated.ToUniversalTime()) `
            -Timestamp $anchor.TimeCreated.ToUniversalTime().ToString('o') `
            -Details 'Event IDs 4102, 8192, and 8193 occurred within the correlation window. Huntress observed this triad during malicious Take Control connections via MSP Support.' `
            -Evidence @{
                windowMinutes = $WindowMinutes
                eventCount    = $cluster.Count
                eventIds      = @($cluster | ForEach-Object {
                    [pscustomobject]@{
                        id        = $_.Id
                        timeUtc   = $_.TimeCreated.ToUniversalTime().ToString('o')
                        provider  = $_.ProviderName
                    }
                })
                matchedIps    = $ipHits.Ips
                matchedTokens = $tokenHits
            }
    }
}

function Convert-FindingsToCsvRows {
    param([object[]]$Findings)
    foreach ($finding in $Findings) {
        $evidenceJson = ''
        try {
            $evidenceJson = ($finding.Evidence | ConvertTo-Json -Compress -Depth 6)
        }
        catch {
            $evidenceJson = [string]$finding.Evidence
        }
        [pscustomobject]@{
            Severity     = $finding.Severity
            ArtifactType = $finding.ArtifactType
            Details      = $finding.Details
            Timestamp    = $finding.Timestamp
            Target       = $finding.Target
            ComputerName = $finding.ComputerName
            Evidence     = $evidenceJson
        }
    }
}

try {
    if (-not (Test-Path -LiteralPath $IocFile -PathType Leaf)) {
        throw "IoC file not found: $IocFile"
    }

    $iocs = Get-Content -LiteralPath $IocFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $endpointIocs = $iocs.endpoint
    $networkIocs = $iocs.network

    if ($RecentDays -le 0) { $RecentDays = [int]$endpointIocs.recentDays }
    if ($RecentDays -le 0) { throw 'RecentDays must be greater than zero.' }

    if ($EventCorrelationWindowMinutes -le 0) {
        $EventCorrelationWindowMinutes = [int]$endpointIocs.eventCorrelationWindowMinutes
    }
    if ($EventCorrelationWindowMinutes -le 0) { $EventCorrelationWindowMinutes = 15 }

    Write-Host ("[{0}] N-central compromise hunt v{1} on {2}" -f (Get-Date -Format o), $ScannerVersion, $env:COMPUTERNAME)
    Write-Host ("Lookback: {0} day(s); event window: {1} minute(s); IoC file: {2}" -f $RecentDays, $EventCorrelationWindowMinutes, $IocFile)
    Write-Host 'Mode: read-only (no remediation).'

    if (-not $SkipServices) {
        Write-Host 'Checking services and processes for cloudflared / tunnel persistence...'
        Invoke-ServiceChecks -EndpointIocs $endpointIocs
    }
    if (-not $SkipDocuments) {
        Write-Host 'Checking user Documents folders for svchost.exe...'
        Invoke-DocumentsSvchostChecks -EndpointIocs $endpointIocs
    }
    if (-not $SkipLogs) {
        Write-Host 'Scanning Take Control logs for recent activity and IOC matches...'
        Invoke-TakeControlLogChecks -EndpointIocs $endpointIocs -NetworkIocs $networkIocs -Days $RecentDays
    }
    if (-not $SkipEvents) {
        Write-Host 'Querying Application Event Log for 4102 / 8192 / 8193 correlation...'
        Invoke-EventLogChecks -EndpointIocs $endpointIocs -NetworkIocs $networkIocs -Days $RecentDays -WindowMinutes $EventCorrelationWindowMinutes
    }

    $ordered = @($script:Findings | Sort-Object @{
        Expression = {
            switch ($_.Severity) {
                'Critical' { 0 }
                'High' { 1 }
                'Medium' { 2 }
                default { 3 }
            }
        }
    }, ArtifactType, Target)

    $summary = [ordered]@{
        total      = $ordered.Count
        critical   = @($ordered | Where-Object Severity -eq 'Critical').Count
        high       = @($ordered | Where-Object Severity -eq 'High').Count
        medium     = @($ordered | Where-Object Severity -eq 'Medium').Count
        info       = @($ordered | Where-Object Severity -eq 'Info').Count
        scanErrors = $script:Errors.Count
    }

    $report = [ordered]@{
        scanner      = 'ncentral-compromise-endpoint'
        version      = $ScannerVersion
        generatedAt  = [DateTime]::UtcNow.ToString('o')
        computerName = $env:COMPUTERNAME
        cves         = @($iocs.cves)
        recentDays   = $RecentDays
        eventCorrelationWindowMinutes = $EventCorrelationWindowMinutes
        readOnly     = $true
        sources      = @($iocs.sources)
        summary      = $summary
        findings     = $ordered
        errors       = $script:Errors.ToArray()
    }

    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $OutputPath = "ncentral-endpoint-scan-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')
    }
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8

    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        Convert-FindingsToCsvRows -Findings $ordered |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    }

    $actionable = @($ordered | Where-Object { $_.Severity -in @('Critical', 'High', 'Medium') })
    if ($actionable.Count -gt 0) {
        $actionable |
            Select-Object Severity, ArtifactType, Timestamp, Target, Details |
            Format-Table -Wrap -AutoSize
    }
    else {
        Write-Host 'No Critical/High/Medium findings.'
    }

    Write-Host ("Findings: {0} (Critical={1}, High={2}, Medium={3}, Info={4}); errors={5}" -f `
        $summary.total, $summary.critical, $summary.high, $summary.medium, $summary.info, $summary.scanErrors)
    Write-Host "JSON report: $OutputPath"
    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        Write-Host "CSV report:  $CsvPath"
    }

    if ($PassThru) {
        $ordered
    }

    if ($summary.critical -gt 0 -or $summary.high -gt 0) { exit 1 }
    exit 0
}
catch {
    Write-Error $_
    exit 2
}
