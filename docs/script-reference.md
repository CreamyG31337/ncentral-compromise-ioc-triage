# Script reference

## PowerShell endpoint hunter

```powershell
.\scripts\Hunt-NcentralCompromise.ps1
.\scripts\Hunt-NcentralCompromise.ps1 -RecentDays 7 -CsvPath .\findings.csv
```

Requires Windows PowerShell 5.1+. Elevation is checked at runtime rather than
with `#requires -RunAsAdministrator`, so that a non-elevated session exits with
the documented code `2` instead of PowerShell's own `1`, and so the test suite
can dot-source the script.

| Parameter | Description |
|---|---|
| `-IocFile` | Override the root `iocs.json` (default: sibling of `scripts/`) |
| `-RecentDays` | Lookback for Take Control logs and Application events |
| `-EventCorrelationWindowMinutes` | Max span when clustering Event IDs 4102/8192/8193 |
| `-MaxLogScanBytes` | Per-file cap on log content scanning (default 64 MB) |
| `-SkipServices` | Skip service/process tunnel checks |
| `-SkipLogs` | Skip Take Control log checks |
| `-SkipEvents` | Skip Application Event Log checks |
| `-SkipDocuments` | Skip Documents `\svchost.exe` checks |
| `-AllowNonElevated` | Warn and continue with reduced coverage instead of exiting |
| `-OutputPath` | JSON report path (timestamped default) |
| `-CsvPath` | Optional CSV export of findings |
| `-PassThru` | Emit finding objects to the pipeline |

## Modular functions

| Function | Responsibility |
|---|---|
| `Invoke-ServiceChecks` | Cloudflared / suspicious tunnel services and processes |
| `Invoke-DocumentsSvchostChecks` | User Documents `\svchost.exe` |
| `Invoke-TakeControlLogChecks` | Recent `BASup*` logs + streaming gzip/text IOC scan |
| `Invoke-EventLogChecks` | Application Event IDs 4102/8192/8193 + triad clustering |
| `Invoke-NcentralHunt` | Orchestration; returns the process exit code |

Pure helpers used by those checks — and covered directly by the test suite —
are `Get-ExecutableFromCommand`, `Test-SuspiciousServicePath`,
`Test-CloudflaredCommand`, `Find-IndicatorMatches`,
`Find-IndicatorMatchesInFile`, `Get-EventTriadCluster`, `Test-IocSchema`,
`Resolve-DefaultIocFile`, `Get-FileHashSafe`, and `Write-Utf8NoBomFile`.

Update IoCs primarily in `iocs.json`. Add new hunt logic as additional
`Invoke-*` functions and call them from `Invoke-NcentralHunt`.

## Testing

Dot-sourcing the script loads its functions without starting a scan:

```powershell
. .\scripts\Hunt-NcentralCompromise.ps1
Get-EventTriadCluster -Events $events -RequiredIds @(4102,8192,8193) -WindowMinutes 15
```

The Pester 5 suite in `tests/` relies on this. Run it with
`.\tests\Invoke-Tests.ps1` (add `-CI` for NUnit XML output and a non-zero exit
on failure).

## Report schema

JSON reports contain scanner metadata, CVE list, summary counts, `findings`,
and `errors`. Each finding includes:

| Property | Description |
|---|---|
| `Severity` | `Critical`, `High`, `Medium`, or `Info` |
| `ArtifactType` | Stable finding category string |
| `Details` | Human-readable interpretation / next step |
| `Timestamp` | Best artifact time in UTC ISO-8601 when known |
| `Target` | Service name, path, or event locator |
| `ComputerName` | Host that produced the finding |
| `Evidence` | Structured supporting fields |

Reports are written as UTF-8 **without** a BOM, since Windows PowerShell 5.1's
`-Encoding UTF8` emits one and several JSON consumers reject it. The report also
carries `elevated` and `skipped`, so a partial scan is never mistaken for a
clean full scan.

## Exit codes

- `0` — no Critical or High findings
- `1` — one or more Critical or High findings
- `2` — invalid input, missing IoC data, not elevated, or fatal scanner error

An absence of findings is not proof that a system is clean. Inaccessible paths,
cleared event logs, renamed binaries, and in-memory-only activity can all limit
coverage.
