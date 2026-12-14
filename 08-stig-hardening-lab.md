# STIG Hardening Lab: Findings → Fixes → Controls

The other pages in this project describe an assessment on paper. This one is hands-on. I scanned a real Windows 11 machine against the DoD Windows 11 STIG, fixed a set of findings, rescanned to prove the fixes, and tied each one back to the NIST SP 800-53 control it supports. That scan → fix → rescan → map loop is what the [Assessment Plan](04-assessment-plan.md) and [Continuous Monitoring](07-continuous-monitoring.md) pages look like in practice.

---

## Setup

| Item | Detail |
|------|--------|
| Target | Windows 11 Enterprise Evaluation (build 26300), fresh install, VirtualBox VM |
| Benchmark | DISA Microsoft Windows 11 STIG V2R11 (SCAP benchmark 002.011.019) |
| Scanner | DISA SCAP Compliance Checker (SCC) 5.16 |
| Review tool | DISA STIG Viewer 3.8.1 |
| Method | Baseline scan → apply fixes through local Group Policy → `gpupdate /force` → rescan |

I verified the SHA-256 of every tool against DISA's published checksums before installing, and took a VM snapshot before making any changes so every fix could be rolled back.

---

## Baseline Scan

The untouched install scored **38.36%**, with 143 open findings across 257 rules.

| Severity | Open | Not a Finding | Not Applicable / Not Reviewed |
|----------|------|---------------|-------------------------------|
| CAT I (High) | 13 | 11 | 3 |
| CAT II (Medium) | 122 | 73 | 20 |
| CAT III (Low) | 8 | 5 | 2 |

A fresh, unmanaged Windows install fails most of the STIG out of the box. The biggest clusters were audit policy (about 30 rules), account and password policy, and remote-access hardening (RDP, WinRM, SMB).

---

## Findings Fixed

I started with CAT II findings that each map cleanly to one control family, so the control story stays easy to follow.

| STIG Rule | Finding | Fix (Computer Configuration) | CCI | NIST 800-53 |
|-----------|---------|------------------------------|-----|-------------|
| V-253303 (WN11-AC-000035) | Minimum password length was below 14 | Password Policy → Minimum password length = 14 | CCI-000205 | IA-5(1) |
| V-253298 (WN11-AC-000010) | No limit on bad logon attempts | Account Lockout Policy → Threshold = 3 | CCI-000044 | AC-7 |
| V-253297 (WN11-AC-000005) | No account lockout duration | Account Lockout Policy → Duration = 15 min | CCI-002238 | AC-7 |
| V-253299 (WN11-AC-000015) | Bad-logon counter reset not set | Account Lockout Policy → Reset counter after = 15 min | CCI-000044 | AC-7 |
| V-253414 (WN11-CC-000326) | PowerShell script block logging off | Windows PowerShell → Turn on Script Block Logging = Enabled | CCI-000135 | AU-3(1) |
| V-253449 (WN11-SO-000100) | SMB client signing not required | Security Options → Network client: Digitally sign (always) = Enabled | CCI-002418 | SC-8 |
| V-253451 (WN11-SO-000120) | SMB server signing not required | Security Options → Network server: Digitally sign (always) = Enabled | CCI-002418 | SC-8 |

**Why these matter:**
- **AC-7 / IA-5(1):** Short passwords and unlimited guesses are what make password spraying and brute force work. Lockout after three tries shuts that down.
- **AU-3(1):** Script block logging records the actual PowerShell code that runs, including decoded and obfuscated scripts. That's often the only trace of an attacker living off the land.
- **SC-8:** Required SMB signing blocks relay and tampering attacks on file-share traffic.

---

## Rescan Results

All 7 findings flipped from **Open** to **Not a Finding**, and no other rule changed status, so the fixes didn't break anything else.

| Metric | Before | After |
|--------|--------|-------|
| Score | 38.36% | ~41.4% |
| Open findings | 143 | 136 |
| Not a Finding | 89 | 96 |

SCC scores passed rules divided by passed plus open rules. That formula reproduces the 38.36% baseline exactly, and gives about 41.4% (96 of 232) for the rescan.

---

## Where This Fits in RMF

- **Implement (Step 4):** STIG settings are how a DoD system actually implements many 800-53 controls. "IA-5(1)" turns into a specific registry value on a specific OS.
- **Assess (Step 5):** The SCC scan is the assessment evidence. The STIG rule's Check text is the test procedure, and the CCI is the link from that test result back to the control.
- **Authorize (Step 6):** Open findings like the 136 that remain become POA&M items, each with a severity, a fix, and a target date. They feed the same risk logic as the [Findings Summary](05-findings-summary.md) and [ATO Recommendation](06-ato-recommendation.md).
- **Monitor (Step 7):** Rerunning the same scan on a schedule and diffing results is configuration-drift detection in its simplest form.

---

## Next Steps

- Fix the 13 open CAT I findings. CAT I items are the ones that block an ATO.
- Work through the audit policy cluster (the AU family), the largest group of open CAT II findings.
- Build a POA&M for whatever stays open, with a risk justification for each item.

---

*Control mappings follow the DISA CCI list. Scan date: 2026-12-14.*
