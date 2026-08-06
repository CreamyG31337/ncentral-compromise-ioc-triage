#requires -Version 5.1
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

Administrative rights are required for full coverage (other users' profiles,
service command lines, Application Event Log). The script exits 2 when not
elevated unless -AllowNonElevated is supplied.

Dot-sourcing this file loads its functions without running a scan, which is how
the Pester suite in tests/ exercises the detection logic.

.PARAMETER IocFile
Path to machine-readable IoCs (default: ../iocs.json relative to this script).

.PARAMETER RecentDays
Lookback window for Take Control logs and Application Event Log queries
(default from iocs.json, typically 14).

.PARAMETER EventCorrelationWindowMinutes
Maximum span used when clustering Application Event IDs 4102, 8192, and 8193.

.PARAMETER MaxLogScanBytes
Upper bound on bytes read per Take Control log file during content scanning
(default 64 MB). Files larger than this are scanned up to the cap and the
finding records truncated = $true.

.PARAMETER SkipServices
Skip Windows service / cloudflared checks.

.PARAMETER SkipLogs
Skip Take Control log discovery and content scanning.

.PARAMETER SkipEvents
Skip Application Event Log correlation.

.PARAMETER SkipDocuments
Skip Documents\svchost.exe checks.

.PARAMETER AllowNonElevated
Continue with reduced coverage instead of exiting when not running elevated.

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
    # No $PSScriptRoot-derived default here: under `powershell.exe -File` (how an
    # RMM pushes this script) $PSScriptRoot is still empty while an advanced
    # script's parameter defaults are bound, so the default is resolved in
    # Resolve-DefaultIocFile instead.
    [string]$IocFile,
    [ValidateRange(0, 3650)]
    [int]$RecentDays = 0,
    [ValidateRange(0, 10080)]
    [int]$EventCorrelationWindowMinutes = 0,
    [ValidateRange(65536, 2147483647)]
    [int]$MaxLogScanBytes = 67108864,
    [switch]$SkipServices,
    [switch]$SkipLogs,
    [switch]$SkipEvents,
    [switch]$SkipDocuments,
    [switch]$AllowNonElevated,
    [string]$OutputPath,
    [string]$CsvPath,
    [switch]$PassThru
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Errors = New-Object 'System.Collections.Generic.List[object]'
$ScannerVersion = '1.1.0'

function Add-Finding {
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Info')]
        [string]$Severity,
        [string]$ArtifactType,
        [string]$Details,
        [string]$Timestamp = '',
        [string]$Target = '',
        [System.Collections.IDictionary]$Evidence = @{}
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

function Test-IsElevated {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Resolve-DefaultIocFile {
    <#
    .SYNOPSIS
    Returns the repository's iocs.json path (sibling of the scripts directory),
    falling back to the current directory when the script location is unknown.
    #>
    param([string]$ScriptRoot = $PSScriptRoot)
    $root = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) {
        Split-Path $ScriptRoot -Parent
    }
    else {
        (Get-Location).ProviderPath
    }
    if ([string]::IsNullOrWhiteSpace($root)) { $root = (Get-Location).ProviderPath }
    return (Join-Path $root 'iocs.json')
}

function Test-IocSchema {
    <#
    .SYNOPSIS
    Validates that a parsed IoC document carries the fields the scanner reads.
    Returns the list of problems; an empty list means the document is usable.
    Explicit validation keeps a malformed IoC file from surfacing as an opaque
    StrictMode "property not found" failure mid-scan.
    #>
    param([object]$Iocs)

    $problems = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $Iocs) {
        $problems.Add('IoC document is empty or not valid JSON.')
        return $problems
    }

    $requiredSections = @{
        'network'  = @('attackerIps', 'maliciousDomains')
        'endpoint' = @(
            'takeControlLogDirectory', 'takeControlLogPatterns', 'serviceNameExact',
            'cloudflaredBinaryNames', 'suspiciousServicePathPatterns',
            'documentsSvchostRelativePath', 'applicationEventIds',
            'suspiciousEventTokens', 'recentDays'
        )
    }

    foreach ($section in $requiredSections.Keys) {
        $sectionValue = $Iocs.PSObject.Properties[$section]
        if ($null -eq $sectionValue -or $null -eq $sectionValue.Value) {
            $problems.Add("Missing required section: $section")
            continue
        }
        foreach ($field in $requiredSections[$section]) {
            if ($null -eq $sectionValue.Value.PSObject.Properties[$field]) {
                $problems.Add("Missing required field: $section.$field")
            }
        }
    }
    return $problems
}

function Get-ExecutableFromCommand {
    <#
    .SYNOPSIS
    Extracts the image path from a service/process command line.
    .DESCRIPTION
    Windows service PathName values are frequently unquoted even when the path
    contains spaces (e.g. C:\Program Files (x86)\App\app.exe /svc). Splitting on
    the first space would drop the executable entirely, so unquoted input is
    resolved by testing progressively longer prefixes against the filesystem
    before falling back to the first token.
    #>
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())

    if ($expanded -match '^\s*"([^"]+)"') {
        return $Matches[1]
    }

    $tokens = $expanded -split '\s+'
    $candidate = ''
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $candidate = if ($i -eq 0) { $tokens[0] } else { "$candidate $($tokens[$i])" }
        foreach ($probe in @($candidate, "$candidate.exe")) {
            try {
                if (Test-Path -LiteralPath $probe -PathType Leaf) { return $probe }
            }
            catch {
                # Malformed path fragment (invalid characters); keep extending.
            }
        }
    }

    # Nothing resolved on disk (deleted binary, remote path, odd quoting):
    # fall back to the longest leading run that ends in an executable extension.
    if ($expanded -match '^(.+?\.(?:exe|com|scr|bin))(?:\s|$)') {
        return $Matches[1]
    }
    if ($tokens.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($tokens[0])) {
        return $tokens[0]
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
    # Leading word boundary only, so cloudflared / tunnelhelper / tunneld variants
    # are still caught. Both halves must match, which keeps ordinary services that
    # merely contain the word "service" out of the results.
    if ($Command -match '(?i)\b(tunnel|cloudflare)' -and $Command -match '(?i)(\brun\b|\bservice\b|\btoken\b|--token|--url)') {
        return $true
    }
    return $false
}

function Get-LocalUserProfilePath {
    <#
    .SYNOPSIS
    Enumerates real user profile directories from the ProfileList registry key,
    falling back to <SystemDrive>\Users. Avoids assuming Windows lives on C:.
    Read-only: the registry is queried, never written.
    #>
    param()
    $paths = New-Object 'System.Collections.Generic.List[string]'
    $profileListKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    try {
        foreach ($key in @(Get-ChildItem -LiteralPath $profileListKey -ErrorAction Stop)) {
            $sid = Split-Path $key.Name -Leaf
            # Skip LocalSystem / LocalService / NetworkService.
            if ($sid -match '^S-1-5-(18|19|20)$') { continue }
            $imagePath = (Get-ItemProperty -LiteralPath $key.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
            if ([string]::IsNullOrWhiteSpace($imagePath)) { continue }
            $imagePath = [Environment]::ExpandEnvironmentVariables($imagePath)
            if (Test-Path -LiteralPath $imagePath -PathType Container) {
                $paths.Add($imagePath)
            }
        }
    }
    catch {
        Add-ScanError -Target $profileListKey -Exception $_.Exception
    }

    if ($paths.Count -eq 0) {
        $usersRoot = Join-Path ($env:SystemDrive + '\') 'Users'
        try {
            Get-ChildItem -LiteralPath $usersRoot -Directory -ErrorAction Stop |
                Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } |
                ForEach-Object { $paths.Add($_.FullName) }
        }
        catch {
            Add-ScanError -Target $usersRoot -Exception $_.Exception
        }
    }
    return @($paths | Sort-Object -Unique)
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

function Find-IndicatorMatchesInFile {
    <#
    .SYNOPSIS
    Streams a (optionally gzip-compressed) log file and reports which IoC IPs and
    domains appear in it.
    .DESCRIPTION
    Reads in overlapping chunks so the whole file is covered without loading it
    into memory and without missing an indicator that straddles a chunk boundary.
    Returns $null only when the file could not be read at all; the Truncated flag
    reports whether MaxChars stopped the scan early, so a partial scan is never
    silently presented as a clean one.
    #>
    param(
        [string]$Path,
        [string[]]$Ips,
        [string[]]$Domains,
        [int]$MaxChars = 67108864,
        [int]$ChunkSize = 262144
    )

    $indicators = @(@($Ips) + @($Domains) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $overlap = 0
    foreach ($indicator in $indicators) {
        if ($indicator.Length -gt $overlap) { $overlap = $indicator.Length }
    }
    if ($overlap -gt 0) { $overlap = $overlap - 1 }
    if ($ChunkSize -le $overlap) { $ChunkSize = $overlap + 1 }

    $matchedIps = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $matchedDomains = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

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

        $buffer = New-Object char[] $ChunkSize
        $carry = ''
        $charsScanned = 0
        $truncated = $false

        while ($true) {
            $toRead = $ChunkSize
            $remaining = $MaxChars - $charsScanned
            if ($remaining -le 0) { $truncated = $true; break }
            if ($remaining -lt $toRead) { $toRead = $remaining }

            $read = $reader.Read($buffer, 0, $toRead)
            if ($read -le 0) { break }
            $charsScanned += $read

            $window = $carry + [string]::new($buffer, 0, $read)
            foreach ($ip in $Ips) {
                if (-not $matchedIps.Contains($ip) -and
                    $window.IndexOf($ip, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    [void]$matchedIps.Add($ip)
                }
            }
            foreach ($domain in $Domains) {
                if (-not $matchedDomains.Contains($domain) -and
                    $window.IndexOf($domain, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    [void]$matchedDomains.Add($domain)
                }
            }

            if ($overlap -gt 0 -and $window.Length -gt $overlap) {
                $carry = $window.Substring($window.Length - $overlap)
            }
            elseif ($overlap -gt 0) {
                $carry = $window
            }
        }

        return [pscustomobject]@{
            Ips          = @($matchedIps)
            Domains      = @($matchedDomains)
            CharsScanned = $charsScanned
            Truncated    = $truncated
        }
    }
    catch {
        Add-ScanError -Target $Path -Exception $_.Exception
        return $null
    }
    finally {
        # Disposing the reader disposes the streams it wraps; dispose the rest
        # only when construction never got that far.
        if ($null -ne $reader) { $reader.Dispose() }
        elseif ($null -ne $gz) { $gz.Dispose() }
        elseif ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-FileHashSafe {
    <#
    .SYNOPSIS
    SHA-256 of a file, or a short reason string when hashing fails. Hashing a
    locked or in-use binary must never suppress the finding that referenced it.
    #>
    param([string]$Path)
    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    catch {
        return "unavailable: $($_.Exception.Message)"
    }
}

function Get-EventTriadCluster {
    <#
    .SYNOPSIS
    Finds time-local clusters that contain every ID in -RequiredIds.
    .DESCRIPTION
    Order-independent: a triad is reported whichever ID happens to arrive first,
    and each event is consumed by at most one reported cluster so a burst of
    events does not emit one near-duplicate finding per anchor.
    Input objects need TimeCreated and Id properties (Get-WinEvent records, or
    equivalents in tests).
    #>
    param(
        [object[]]$Events,
        [int[]]$RequiredIds,
        [int]$WindowMinutes
    )
    $clusters = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $Events -or @($Events).Count -eq 0) { return $clusters }

    $ordered = @($Events | Sort-Object TimeCreated)
    $consumed = New-Object 'System.Collections.Generic.HashSet[int]'

    for ($i = 0; $i -lt $ordered.Count; $i++) {
        if ($consumed.Contains($i)) { continue }
        $anchor = $ordered[$i]
        $windowEnd = $anchor.TimeCreated.AddMinutes($WindowMinutes)

        $memberIndexes = New-Object 'System.Collections.Generic.List[int]'
        for ($j = $i; $j -lt $ordered.Count; $j++) {
            if ($ordered[$j].TimeCreated -gt $windowEnd) { break }
            if ($consumed.Contains($j)) { continue }
            $memberIndexes.Add($j)
        }

        $members = @($memberIndexes | ForEach-Object { $ordered[$_] })
        $ids = @($members | ForEach-Object { [int]$_.Id } | Select-Object -Unique)
        $complete = $true
        foreach ($requiredId in $RequiredIds) {
            if ($ids -notcontains $requiredId) { $complete = $false; break }
        }
        if (-not $complete) { continue }

        foreach ($index in $memberIndexes) { [void]$consumed.Add($index) }
        $clusters.Add([pscustomobject]@{
            Anchor = $anchor
            Events = $members
        })
    }
    return $clusters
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
                        -Details 'Service executes a tunnel-related binary from a user, Temp, or ProgramData path.' `
                        -Evidence ([ordered]@{
                            displayName = $displayName
                            pathName    = $pathName
                            executable  = $executable
                            startMode   = $startMode
                            state       = $state
                        })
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

            $fileExists = $false
            $sha256 = $null
            if ($executable) {
                try { $fileExists = Test-Path -LiteralPath $executable -PathType Leaf } catch { $fileExists = $false }
                if ($fileExists) { $sha256 = Get-FileHashSafe -Path $executable }
            }

            Add-Finding -Severity $severity -ArtifactType 'cloudflared_service' `
                -Target $name `
                -Details $details `
                -Evidence ([ordered]@{
                    displayName    = $displayName
                    pathName       = $pathName
                    executable     = $executable
                    startMode      = $startMode
                    state          = $state
                    exactNameMatch = $nameIsCloudflared
                    suspiciousPath = $suspiciousPath
                    fileExists     = $fileExists
                    sha256         = $sha256
                })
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
                    $created = ([DateTime]$process.CreationDate).ToUniversalTime().ToString('o')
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
                -Evidence ([ordered]@{
                    processId      = $process.ProcessId
                    name           = $process.Name
                    executablePath = $executablePath
                    commandLine    = $commandLine
                    suspiciousPath = $suspiciousPath
                })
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

    $userRoots = @(Get-LocalUserProfilePath)
    if ($userRoots.Count -eq 0) {
        Add-ScanError -Target 'user profiles' -Exception (
            New-Object System.Exception('No user profile directories could be enumerated.'))
        return
    }

    foreach ($userDir in $userRoots) {
        $candidate = Join-Path $userDir $relative
        try {
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            $item = Get-Item -LiteralPath $candidate -Force
            Add-Finding -Severity 'Critical' -ArtifactType 'documents_svchost' `
                -Target $item.FullName `
                -Timestamp $item.LastWriteTimeUtc.ToString('o') `
                -Details 'svchost.exe located under a user Documents folder, matching N-able published post-exploitation guidance. Preserve the file for analysis; do not confuse with legitimate System32\svchost.exe.' `
                -Evidence ([ordered]@{
                    length            = $item.Length
                    creationTimeUtc   = $item.CreationTimeUtc.ToString('o')
                    lastWriteTimeUtc  = $item.LastWriteTimeUtc.ToString('o')
                    lastAccessTimeUtc = $item.LastAccessTimeUtc.ToString('o')
                    sha256            = (Get-FileHashSafe -Path $item.FullName)
                })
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
        [int]$Days,
        [int]$MaxScanChars = 67108864
    )

    $logDir = [Environment]::ExpandEnvironmentVariables([string]$EndpointIocs.takeControlLogDirectory)
    $patterns = @($EndpointIocs.takeControlLogPatterns | ForEach-Object { [string]$_ })
    $ips = @($NetworkIocs.attackerIps | ForEach-Object { [string]$_ })
    $domains = @($NetworkIocs.maliciousDomains | ForEach-Object { [string]$_ })
    $cutoff = (Get-Date).ToUniversalTime().AddDays(-$Days)

    if (-not (Test-Path -LiteralPath $logDir -PathType Container)) {
        Add-Finding -Severity 'Info' -ArtifactType 'take_control_logs_absent' `
            -Target $logDir `
            -Details 'Take Control log directory not present. Host may not be N-central managed, or the agent/path differs.' `
            -Evidence ([ordered]@{ exists = $false })
        return
    }

    Add-Finding -Severity 'Info' -ArtifactType 'take_control_logs_present' `
        -Target $logDir `
        -Details 'Take Control log directory exists. Recent log files are expected for legitimate MSP support and become high-signal only when correlated with IOC IPs or unexplained sessions.' `
        -Evidence ([ordered]@{ exists = $true })

    $files = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    foreach ($pattern in $patterns) {
        try {
            Get-ChildItem -LiteralPath $logDir -File -Filter $pattern -Recurse -ErrorAction SilentlyContinue |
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
            -Evidence ([ordered]@{
                length           = $file.Length
                creationTimeUtc  = $file.CreationTimeUtc.ToString('o')
                lastWriteTimeUtc = $file.LastWriteTimeUtc.ToString('o')
            })

        $scan = Find-IndicatorMatchesInFile -Path $file.FullName -Ips $ips -Domains $domains -MaxChars $MaxScanChars
        if ($null -eq $scan) { continue }
        if ($scan.Ips.Count -gt 0 -or $scan.Domains.Count -gt 0) {
            Add-Finding -Severity 'Critical' -ArtifactType 'take_control_log_ioc_match' `
                -Target $file.FullName `
                -Timestamp $file.LastWriteTimeUtc.ToString('o') `
                -Details 'Take Control log content references published attacker infrastructure (IP and/or domain). Correlate with N-central UI session logs and ticket history.' `
                -Evidence ([ordered]@{
                    matchedIps     = @($scan.Ips)
                    matchedDomains = @($scan.Domains)
                    scannedChars   = $scan.CharsScanned
                    truncated      = $scan.Truncated
                    note           = [string]$NetworkIocs.notes
                })
        }
        elseif ($scan.Truncated) {
            Add-Finding -Severity 'Info' -ArtifactType 'take_control_log_scan_truncated' `
                -Target $file.FullName `
                -Timestamp $file.LastWriteTimeUtc.ToString('o') `
                -Details 'Log exceeded the content-scan cap; the tail of this file was not searched for IOC infrastructure. Re-run with a larger -MaxLogScanBytes to scan it fully.' `
                -Evidence ([ordered]@{
                    scannedChars = $scan.CharsScanned
                    length       = $file.Length
                })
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
        # Get-WinEvent raises a terminating error when a filter matches nothing;
        # SilentlyContinue keeps "no events" from being reported as a scan error,
        # and is locale-independent unlike matching the exception message text.
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue -ErrorVariable winEventError)
        if ($events.Count -eq 0 -and $winEventError) {
            $realError = @($winEventError | Where-Object {
                $_.Exception -isnot [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] -and
                $_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'
            })
            if ($realError.Count -gt 0) {
                Add-ScanError -Target 'Application Event Log' -Exception $realError[0].Exception
            }
        }
    }
    catch {
        Add-ScanError -Target 'Application Event Log' -Exception $_.Exception
        return
    }

    if ($events.Count -eq 0) { return }

    # Individual events mentioning IOC IPs or MSP Support tokens.
    # Token-only hits stay Medium: "Take Control" / "BASup" strings appear in
    # every legitimate support session, so promoting them to High would make the
    # exit code meaningless on any actively managed endpoint.
    foreach ($evt in $events) {
        $message = [string]$evt.Message
        $ipHits = Find-IndicatorMatches -Text $message -Ips $ips -Domains @()
        $tokenHits = @($tokens | Where-Object {
            $message.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
        if ($ipHits.Ips.Count -eq 0 -and $tokenHits.Count -eq 0) { continue }

        $severity = if ($ipHits.Ips.Count -gt 0) { 'Critical' } else { 'Medium' }
        Add-Finding -Severity $severity -ArtifactType 'application_event_ioc' `
            -Target ("Application/EventID {0}" -f $evt.Id) `
            -Timestamp $evt.TimeCreated.ToUniversalTime().ToString('o') `
            -Details 'Application event matches Take Control abuse tokens and/or published attacker IPs observed during malicious MSP Support sessions.' `
            -Evidence ([ordered]@{
                eventId        = $evt.Id
                providerName   = $evt.ProviderName
                matchedIps     = @($ipHits.Ips)
                matchedTokens  = @($tokenHits)
                messagePreview = $(if ($message.Length -gt 400) { $message.Substring(0, 400) + '...' } else { $message })
            })
    }

    # Cluster: 4102 + 8192 + 8193 occurring closely together (Huntress observation)
    $clusters = @(Get-EventTriadCluster -Events $events -RequiredIds $eventIds -WindowMinutes $WindowMinutes)
    foreach ($cluster in $clusters) {
        $clusterMessages = ($cluster.Events | ForEach-Object { [string]$_.Message }) -join "`n"
        $ipHits = Find-IndicatorMatches -Text $clusterMessages -Ips $ips -Domains @()
        $tokenHits = @($tokens | Where-Object {
            $clusterMessages.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
        $severity = if ($ipHits.Ips.Count -gt 0) { 'Critical' } else { 'High' }

        Add-Finding -Severity $severity -ArtifactType 'application_event_triad' `
            -Target ("Application Event IDs 4102/8192/8193 near {0:o}" -f $cluster.Anchor.TimeCreated.ToUniversalTime()) `
            -Timestamp $cluster.Anchor.TimeCreated.ToUniversalTime().ToString('o') `
            -Details 'Event IDs 4102, 8192, and 8193 occurred within the correlation window. Huntress observed this triad during malicious Take Control connections via MSP Support.' `
            -Evidence ([ordered]@{
                windowMinutes = $WindowMinutes
                eventCount    = @($cluster.Events).Count
                eventIds      = @($cluster.Events | ForEach-Object {
                    [pscustomobject]@{
                        id       = $_.Id
                        timeUtc  = $_.TimeCreated.ToUniversalTime().ToString('o')
                        provider = $_.ProviderName
                    }
                })
                matchedIps    = @($ipHits.Ips)
                matchedTokens = @($tokenHits)
            })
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

function Write-Utf8NoBomFile {
    <#
    .SYNOPSIS
    Writes text as UTF-8 without a BOM. Windows PowerShell 5.1's -Encoding UTF8
    emits a BOM, which several JSON consumers reject.
    #>
    param([string]$Path, [string]$Content)
    $fullPath = $Path
    if (-not [System.IO.Path]::IsPathRooted($fullPath)) {
        $fullPath = Join-Path (Get-Location).ProviderPath $fullPath
    }
    [System.IO.File]::WriteAllText($fullPath, $Content, (New-Object System.Text.UTF8Encoding($false)))
    return $fullPath
}

function Invoke-NcentralHunt {
    <#
    .SYNOPSIS
    Orchestrates the configured checks and writes the reports. Returns the exit
    code the caller should surface.
    #>
    param()

    if ([string]::IsNullOrWhiteSpace($IocFile)) {
        $IocFile = Resolve-DefaultIocFile
    }
    if (-not (Test-Path -LiteralPath $IocFile -PathType Leaf)) {
        throw "IoC file not found: $IocFile"
    }

    $iocs = Get-Content -LiteralPath $IocFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $schemaProblems = @(Test-IocSchema -Iocs $iocs)
    if ($schemaProblems.Count -gt 0) {
        throw ("Invalid IoC file '{0}':{1}{2}" -f $IocFile, [Environment]::NewLine, ($schemaProblems -join [Environment]::NewLine))
    }

    $endpointIocs = $iocs.endpoint
    $networkIocs = $iocs.network

    if ($RecentDays -le 0) { $RecentDays = [int]$endpointIocs.recentDays }
    if ($RecentDays -le 0) { throw 'RecentDays must be greater than zero.' }

    if ($EventCorrelationWindowMinutes -le 0) {
        if ($null -ne $endpointIocs.PSObject.Properties['eventCorrelationWindowMinutes']) {
            $EventCorrelationWindowMinutes = [int]$endpointIocs.eventCorrelationWindowMinutes
        }
    }
    if ($EventCorrelationWindowMinutes -le 0) { $EventCorrelationWindowMinutes = 15 }

    $elevated = Test-IsElevated
    if (-not $elevated) {
        $message = 'Not running elevated. Service command lines, other users'' profiles, and the Application Event Log may be unreadable.'
        if (-not $AllowNonElevated) {
            throw "$message Re-run from an elevated session, or pass -AllowNonElevated to accept reduced coverage."
        }
        Write-Warning $message
    }

    Write-Host ("[{0}] N-central compromise hunt v{1} on {2}" -f (Get-Date -Format o), $ScannerVersion, $env:COMPUTERNAME)
    Write-Host ("Lookback: {0} day(s); event window: {1} minute(s); IoC file: {2}" -f $RecentDays, $EventCorrelationWindowMinutes, $IocFile)
    Write-Host ("Mode: read-only (no remediation); elevated: {0}." -f $elevated)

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
        Invoke-TakeControlLogChecks -EndpointIocs $endpointIocs -NetworkIocs $networkIocs -Days $RecentDays -MaxScanChars $MaxLogScanBytes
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
        elevated     = $elevated
        skipped      = @(@(
            $(if ($SkipServices) { 'services' })
            $(if ($SkipDocuments) { 'documents' })
            $(if ($SkipLogs) { 'logs' })
            $(if ($SkipEvents) { 'events' })
        ) | Where-Object { $_ })
        readOnly     = $true
        sources      = @($iocs.sources)
        summary      = $summary
        findings     = $ordered
        errors       = $script:Errors.ToArray()
    }

    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $OutputPath = "ncentral-endpoint-scan-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')
    }
    $writtenPath = Write-Utf8NoBomFile -Path $OutputPath -Content ($report | ConvertTo-Json -Depth 8)

    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        Convert-FindingsToCsvRows -Findings $ordered |
            Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    }

    $actionable = @($ordered | Where-Object { $_.Severity -in @('Critical', 'High', 'Medium') })
    if ($actionable.Count -gt 0) {
        $actionable |
            Select-Object Severity, ArtifactType, Timestamp, Target, Details |
            Format-Table -Wrap -AutoSize |
            Out-Host
    }
    else {
        Write-Host 'No Critical/High/Medium findings.'
    }

    Write-Host ("Findings: {0} (Critical={1}, High={2}, Medium={3}, Info={4}); errors={5}" -f `
        $summary.total, $summary.critical, $summary.high, $summary.medium, $summary.info, $summary.scanErrors)
    Write-Host "JSON report: $writtenPath"
    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        Write-Host "CSV report:  $CsvPath"
    }

    if ($PassThru) {
        $ordered
    }

    if ($summary.critical -gt 0 -or $summary.high -gt 0) { return 1 }
    return 0
}

# Dot-sourcing loads the functions above for testing without starting a scan.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        $exitCode = 0
        Invoke-NcentralHunt | ForEach-Object {
            if ($_ -is [int]) { $exitCode = $_ } else { $_ }
        }
        exit $exitCode
    }
    catch {
        # -ErrorAction Continue is required: this script sets $ErrorActionPreference
        # to Stop, which would otherwise make Write-Error itself terminating and
        # skip the exit below, surfacing exit code 1 instead of the documented 2.
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        exit 2
    }
}
