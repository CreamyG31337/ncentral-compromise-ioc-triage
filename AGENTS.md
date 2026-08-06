# Agent guide

## Purpose

This repository contains a read-only defensive hunting tool for documented
N-able N-central post-exploitation indicators tied to CVE-2026-18556 and
CVE-2026-18577. Do not add exploit code, payloads, shellcode, credential
values, remediation, or destructive behavior.

## Layout

- `iocs.json` — machine-readable indicator source of truth.
- `scripts/Hunt-NcentralCompromise.ps1` — Windows PowerShell 5.1 endpoint hunter.
- `tests/` — Pester 5 suite and runner.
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
9. The script must stay dot-sourceable without running a scan — the test suite
   depends on it. Keep the `$MyInvocation.InvocationName -ne '.'` guard, and do
   not reintroduce `#requires -RunAsAdministrator` (it blocks dot-sourcing and
   makes a non-elevated run exit `1`, colliding with the "findings found" code).
10. Do not give `-IocFile` a `$PSScriptRoot`-derived parameter default. With
    `[CmdletBinding()]`, `$PSScriptRoot` is empty while defaults are bound under
    `powershell.exe -File`, which is how an RMM invokes this. Resolve it in
    `Resolve-DefaultIocFile` instead.
11. New detection logic belongs in a pure, testable function (see
    `Get-EventTriadCluster`) with the `Invoke-*` check as a thin wrapper.

## Validation

```powershell
python -m json.tool .\iocs.json
.\tests\Invoke-Tests.ps1 -CI
```

The suite covers parsing, the read-only invariant, `iocs.json` shape, every pure
helper, and end-to-end exit codes including the `powershell.exe -File`
invocation path. Run it under Windows PowerShell 5.1, not just PowerShell 7, to
keep 5.1 compatibility honest:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
```

Exercise against a controlled host or VM you own. Do not scan third-party
systems without authorization.
