# Contributing

Contributions that improve defensive accuracy, portability, documentation, or
false-positive handling are welcome.

## Indicator updates

Every IoC change must:

1. Cite a stable, public threat-intelligence source.
2. Distinguish exact indicators from contextual heuristics.
3. Update `iocs.json` and `docs/ncentral-compromise-iocs.md` together.
4. Update scanner logic and documentation when the schema changes.
5. Avoid publishing live credentials, victim data, or unredacted sensitive
   infrastructure details not already in the cited research.

## Code requirements

- Keep checks read-only; do not add quarantine or remediation.
- Do not add exploit code, malware samples, payload builders, or shellcode.
- Keep PowerShell compatible with Windows PowerShell 5.1.
- Prefer adding modular `Invoke-*` functions over growing the main block.
- Put decision logic in a pure function the tests can call directly, and keep
  the `Invoke-*` check a thin wrapper around it.
- Explain likely false positives and confidence in finding `Details` text.
- Note when published IPs are commercial VPN exits.

## Validation

Before opening a pull request:

```powershell
python -m json.tool .\iocs.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
```

Run the suite under Windows PowerShell 5.1 (as above) rather than only
PowerShell 7 — that is the supported target. Pester 5.x is required:

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser -Force -SkipPublisherCheck
```

New detections need a test. Bug fixes need a regression test that fails without
the fix. Then exercise the scanner against a controlled test host; it only ever
produces reports.

## Reports and issues

When reporting a false positive, redact sensitive host data. Include the
scanner version, `ArtifactType`, relevant `Evidence`, and why the artifact is
known legitimate.

By contributing, you agree that your contribution is licensed under the MIT
License.
