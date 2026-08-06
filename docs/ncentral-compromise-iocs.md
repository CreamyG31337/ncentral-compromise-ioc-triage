# N-central compromise indicators

Defensive notes for CVE-2026-18556 / CVE-2026-18577 post-exploitation hunting.
Machine-readable copy lives in [`../iocs.json`](../iocs.json).

## Attack summary

1. Attacker bypasses authentication on a vulnerable N-central server and obtains
   administrative console access.
2. Built-in **Take Control** is used to open remote sessions into managed
   Windows endpoints (often high-value hosts such as domain controllers).
3. On the endpoint, persistence is established with a **Cloudflare Tunnel**
   registered as a Windows service (commonly named `Cloudflared`), enabling
   outbound-only access that can survive N-central access revocation.
4. N-able also published a pivot of `svchost.exe` under a user’s Documents folder.

## Exact / high-confidence endpoint pivots

| Indicator | Notes |
|---|---|
| Service name `Cloudflared` | Confirm authorization; cloudflared can be legitimate. |
| `cloudflared.exe` service/process from unusual paths | User profiles, `ProgramData`, Temp are higher risk. |
| `%USERPROFILE%\Documents\svchost.exe` | Not the legitimate `System32\svchost.exe`. Preserve for analysis. |
| Take Control log hits on published IPs/domains | Strong correlation signal when present in `BASup*` logs. |

## Take Control logs

- Directory: `C:\ProgramData\GetSupportService_N-Central\Logs\`
- Patterns: `BASupSrvc_*.log*`, `BASupTSHelper_*.log*`
- Presence of recent logs is **normal** after legitimate MSP sessions.
- Treat as a pivot: match content against published IPs/domains and unexplained
  session times.

## Application Event Log

Huntress observed Event IDs **4102**, **8192**, and **8193** occurring closely
together during malicious connections via the default **MSP Support** Take
Control identity. Cluster those IDs within a short window and inspect message
text for support identities and IOC IPs.

## Network indicators

Published by N-able (August 2026 updates), including:

| IP | Notes |
|---|---|
| `173.249.252.176` | Vendor-published |
| `173.249.252.200` | Vendor-published; also called out by Huntress |
| `185.156.46.150` | Vendor-published |
| `23.234.94.43` | Vendor-published |
| `37.153.90.88` | Vendor-published (Aug 2 update) |
| `37.19.210.32` | Mullvad-associated per Huntress |
| `68.235.46.214` | Vendor-published |
| `68.235.46.235` | Vendor-published |
| `87.249.138.34` | NordVPN-associated per Huntress |
| `92.118.112.181` | Vendor-published (Aug 2 update) |

Domains reported by Huntress:

- `mousears.synology.me`
- `wagoosh.direct.quickconnect.to`
- `who-ripped-one.direct.quickconnect.to`

## Confidence guidance

| Severity | Typical meaning |
|---|---|
| Critical | Documents `svchost.exe`, Cloudflared from unusual path / exact name with tunnel args, or log/event match to published attacker infrastructure |
| High | Cloudflared-like service/process needing review; full event triad without an IP match |
| Medium | Recent Take Control logs without IOC content match; single events matching only Take Control tokens |
| Info | Directory presence / absence context; a log too large to scan within the byte cap |

A single event mentioning `MSP Support`, `Take Control`, or `BASup` is **Medium**,
not High: those strings appear in every legitimate support session, so scoring
them higher would make the exit code meaningless on any actively managed
endpoint. The full 4102 / 8192 / 8193 triad remains High, and any published
attacker IP promotes the finding to Critical.

## Sources

- https://www.n-able.com/blog/n-central-security-update-august-4-2026
- https://www.huntress.com/blog/n-able-vulnerability-exploitation
- https://developer.n-able.com/n-central/recipes/cve-2026-18577-detection
