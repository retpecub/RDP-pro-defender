# RDP Pro Defender

**Windows Server RDP brute-force protection and firewall management.**

Русское описание: [README.ru.md](README.ru.md).

RDP Pro Defend is a small Windows service and tray application that helps administrators detect repeated failed RDP logins and manage blocking rules in Windows Defender Firewall. It correlates Windows Security and RDP Core TS events, maintains temporary bans and permanent denylist entries, and lets administrators set trusted addresses and observe proposed decisions before enabling protection.

**Status: 1.2.0 release candidate. Not production-certified.** Test on an isolated Windows Server 2019 VM first. Keep an independent console/recovery path. No production deployment or real firewall test has been performed for this candidate.

## Features
- Windows Server 2019 / .NET Framework 4.7.2.
- Observation mode is enabled by default on new installations (automatic blocking is off).
- Correlation of failed authentication and RDP transport events to avoid counting the same attempt twice; no ban for attempts without an attributable IP.
- Configurable thresholds and durations. Repeated distinct strict bans escalate through the configured duration schedule: 1 day, 7 days, then permanent by default.
- Permanent bans are stored in the denylist rather than duplicated in temporary bans. Older permanent bans are migrated when the service starts.
- Explicit allowlist and trusted addresses take precedence over block entries; overlapping rules are removed and logged. Verify that broad subnet rules are still appropriate after such changes.
- Wrong passwords for known-account logins remain temporary by default. An IP with a recent successful login is exempt from new automatic bans for the configured window. Further attempts during an active block are reported, not counted as another independent ban.
- Configurable subnet aggregation; a subnet with protected addresses is not automatically blocked.
- Administrative GUI with per-address management, event log, and pause/resume.

## Install / test
1. Build on a Windows machine with .NET SDK 8 and WiX 5 (see below). Do not use an unverified MSI in production.
2. Install only on a test VM with independent console or remote recovery access.
3. Add the actual administrator access addresses to the allowlist or trusted list locally. All three lists are empty on a new install. Never commit your own addresses or logs.
4. In observation mode review the event log and simulated block decisions. Enable automatic blocking only after verifying the exclusions.
5. Confirm that legitimate access still works, that blocked test addresses are denied, and that pause/resume and uninstall behave as intended. A Windows firewall test is mandatory before production use.

## Build
```powershell
dotnet build RdpProDefend.sln -c Release
.\tests\RdpProDefend.Tests\bin\Release\net472\RdpProDefend.Tests.exe
dotnet build installer/RdpProDefend.Installer.wixproj -c Release -p:Version=1.2.0
```

Tests use documentation addresses (RFC 5737), private and loopback addresses, and sample account names. The test mode exercises the decision engine without changing the OS firewall or storing real log data.

## Security / privacy
Settings, lists and logs are stored locally under `C:\ProgramData\RdpProDefend`. Do not upload these files or exported logs to public issues. Report vulnerabilities privately if possible. Avoid disabling antivirus or adding broad security exclusions. The candidate is unsigned and has no independent security audit; verify source and build provenance before installation. This tool is not a replacement for limited RDP exposure, VPN, access controls, OS updates, MFA where available, and monitoring.

## License
Original source and original project artwork: [MIT](LICENSE). Third-party build tools and platform components retain their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Upgrade notes for the pending build

A 4625 event without an address is logged separately. Its username cannot trigger a trap on a nearby 140 event. An independent 140 still counts as an unknown-user failure. Same-IP duplicate suppression remains in place.

Strict and trap bans share one escalation schedule. Soft bans have a separate counter and expiry. Manual bans advance neither. The untyped counter from older versions is excluded from escalation while the last ban timestamp still guards against replay. Existing blocks and permanent entries remain in place. Enabling protection or resuming after a pause starts a fresh failure window.

Manual temporary bans require positive minutes. Use the explicit blacklist action for permanent entries. A save error raises an alert and schedules a retry. The previous test report covers the original RC only.
