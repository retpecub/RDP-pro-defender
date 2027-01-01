# Changelog

## 1.3.0 RC

- Add minute-level overview, health indicators, themes and RU/EN panel controls.
- Add local configuration snapshots, offline restore and optional Telegram counts.
- Add stable release discovery and interactive MSI updates with identity and SHA-256 checks.
- Carry forward separate escalation counters and time-window safeguards from the 1.2.3 candidate.
- Add Windows installer identity, upgrade and configuration retention checks.

## 1.2.0 RC — 2027-01-01

- Automatic duration-0 bans are persisted in the permanent denylist.
- Migrate legacy non-expiring bans into the denylist at startup.
- Avoid duplicate active/permanent entries, including manual promotion.
- Allowlist and trusted additions remove intersecting block entries and report this in the log.
- Ignore already-accounted startup history when evaluating escalation.
- Preserve the previous file if an atomic JSON replacement fails.
- Replace all real infrastructure/test identifiers with RFC 5737 samples and fictional usernames. No operational data is bundled.
- Fresh original icon and bilingual documentation.
- Source-only release candidate. Windows integration and MSI remain unverified.

## Validation

Compiled the actual .NET Framework 4.7.2 application and test executable against Microsoft reference assemblies using Roslyn. Ran the actual executable test suite under Mono 6.12: 75 checks passed, 0 failed. Tests include JSON round-trip and repeated write of permanent list, migration, no duplicate blocks, precedence of exclusions, monitoring mode, temporary known-account handling and pause/resume. No Windows service, named pipe permissions, Windows Firewall COM operations or installer were exercised by these tests. Test on an isolated Windows Server 2019 VM before any production deployment.
