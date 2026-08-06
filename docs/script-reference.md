# Script reference

## PowerShell endpoint hunter

```powershell
.\scripts\Hunt-NcentralCompromise.ps1
.\scripts\Hunt-NcentralCompromise.ps1 -RecentDays 7 -CsvPath .\findings.csv
```

Requires an elevated Windows PowerShell 5.1+ session (`#requires -RunAsAdministrator`).

| Parameter | Description |
|---|---|
| `-IocFile` | Override the root `iocs.json` |
| `-RecentDays` | Lookback for Take Control logs and Application events |
| `-EventCorrelationWindowMinutes` | Max span when clustering Event IDs 4102/8192/8193 |
| `-SkipServices` | Skip service/process tunnel checks |
| `-SkipLogs` | Skip Take Control log checks |
| `-SkipEvents` | Skip Application Event Log checks |
| `-SkipDocuments` | Skip Documents `\svchost.exe` checks |
| `-OutputPath` | JSON report path (timestamped default) |
| `-CsvPath` | Optional CSV export of findings |
| `-PassThru` | Emit finding objects to the pipeline |

## Modular functions

| Function | Responsibility |
|---|---|
| `Invoke-ServiceChecks` | Cloudflared / suspicious tunnel services and processes |
| `Invoke-DocumentsSvchostChecks` | User Documents `\svchost.exe` |
| `Invoke-TakeControlLogChecks` | Recent `BASup*` logs + in-memory gzip/text IOC scan |
| `Invoke-EventLogChecks` | Application Event IDs 4102/8192/8193 + triad clustering |

Update IoCs primarily in `iocs.json`. Add new hunt logic as additional
`Invoke-*` functions and call them from the main orchestration block.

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

## Exit codes

- `0` — no Critical or High findings
- `1` — one or more Critical or High findings
- `2` — invalid input, missing IoC data, or fatal scanner error

An absence of findings is not proof that a system is clean. Inaccessible paths,
cleared event logs, renamed binaries, and in-memory-only activity can all limit
coverage.
