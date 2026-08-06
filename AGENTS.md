# Agent guide

## Purpose

This repository contains a read-only defensive hunting tool for documented
N-able N-central post-exploitation indicators tied to CVE-2026-18556 and
CVE-2026-18577. Do not add exploit code, payloads, shellcode, credential
values, remediation, or destructive behavior.

## Layout

- `iocs.json` — machine-readable indicator source of truth.
- `scripts/Hunt-NcentralCompromise.ps1` — Windows PowerShell 5.1 endpoint hunter.
- `docs/ncentral-compromise-iocs.md` — human-readable indicators and confidence.
- `docs/script-reference.md` — CLI, report schema, and exit codes.

## Required invariants

1. Keep `iocs.json`, scanner behavior, README, and IoC docs synchronized.
2. Every new indicator must cite public threat research (N-able, Huntress, or equivalent).
3. Keep all checks read-only and defensive.
4. Never stop services, delete files, quarantine binaries, or alter configuration.
5. Distinguish exact IOCs (service name `Cloudflared`, Documents `svchost.exe`,
   published IPs) from contextual heuristics (recent Take Control logs).
6. Preserve Windows PowerShell 5.1 compatibility (`#requires -Version 5.1`).
7. Keep checks modular (`Invoke-ServiceChecks`, `Invoke-TakeControlLogChecks`,
   `Invoke-EventLogChecks`, etc.) so IoCs can be extended without rewriting the
   orchestration block.
8. Generated `ncentral-*-scan-*.json` / `.csv` files must remain untracked.

## Validation

```powershell
python -m json.tool .\iocs.json
```

PowerShell syntax validation:

```powershell
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path .\scripts\Hunt-NcentralCompromise.ps1),
  [ref]$null,
  [ref]$errors
) | Out-Null
$errors
```

Exercise against a controlled host or VM you own. Do not scan third-party
systems without authorization.
