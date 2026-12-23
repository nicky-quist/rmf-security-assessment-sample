# STIG Hardening Lab: Findings → Fixes → Controls

The other pages in this project describe an assessment on paper. This one is hands-on. I scanned a real Windows 11 machine against the DoD Windows 11 STIG, fixed a set of findings, rescanned to prove the fixes, and tied each one back to the NIST SP 800-53 control it supports. That scan → fix → rescan → map loop is what the [Assessment Plan](04-assessment-plan.md) and [Continuous Monitoring](07-continuous-monitoring.md) pages look like in practice.

---

## Setup

| Item | Detail |
|------|--------|
| Target | Windows 11 Enterprise Evaluation (24H2, build 26100), fresh install, VirtualBox VM |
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

## Round 2: CAT I Findings

CAT I findings are the ones that block an ATO, so I went after them next. Of the 16 CAT I items, 13 were open and 3 couldn't be checked automatically.

**Fixed (10).** All ten come down to registry values, so I applied them with one PowerShell script, using the exact values from each rule's Check text, then rebooted and rescanned.

| STIG Rule | Finding | Setting | CCI | NIST 800-53 |
|-----------|---------|---------|-----|-------------|
| V-253284 (WN11-00-000150) | SEHOP off | `DisableExceptionChainValidation` = 0 | CCI-002824 | SI-16 |
| V-253382 (WN11-CC-000155) | Solicited Remote Assistance allowed | `fAllowToGetHelp` = 0 | CCI-001090 | SC-4 |
| V-253386 (WN11-CC-000180) | AutoPlay on for non-volume devices | `NoAutoplayfornonVolume` = 1 | CCI-001764 | CM-7(2) |
| V-253387 (WN11-CC-000185) | AutoRun commands allowed | `NoAutorun` = 1 | CCI-001764 | CM-7(2) |
| V-253388 (WN11-CC-000190) | AutoPlay on for all drives | `NoDriveTypeAutoRun` = 255 | CCI-001764 | CM-7(2) |
| V-253411 (WN11-CC-000315) | "Always install with elevated privileges" not disabled | `AlwaysInstallElevated` = 0 | CCI-001812 | CM-11(2) |
| V-253416 (WN11-CC-000330) | WinRM client allows Basic auth | WinRM Client `AllowBasic` = 0 | CCI-000877 | MA-4 |
| V-253418 (WN11-CC-000345) | WinRM service allows Basic auth | WinRM Service `AllowBasic` = 0 | CCI-000877 | MA-4 |
| V-253454 (WN11-SO-000150) | Anonymous SAM/share enumeration allowed | `RestrictAnonymous` = 1 | CCI-001090 | SC-4 |
| V-253462 (WN11-SO-000205) | LM and NTLM responses accepted | `LmCompatibilityLevel` = 5 | CCI-000366 | CM-6 |

**Reviewed by hand (3).** These are policy questions a scanner can't answer. I reviewed each one in STIG Viewer and recorded the result in the checklist:

| STIG Rule | Question | Result | Reasoning |
|-----------|----------|--------|-----------|
| V-253264 | Is antivirus running? | Not a Finding | Microsoft Defender Antivirus is on and current |
| V-253269 | Do only system admins have admin rights? | Not a Finding | Only labadmin, the system owner, is in Administrators |
| V-253294 | Are admin accounts kept off the internet? | **Open** | The one account does both admin work and browsing |

**Results:**

| Metric | Before | After |
|--------|--------|-------|
| Score | 41.38% | 45.69% |
| CAT I open | 13 | 3 (+1 from manual review) |
| Total open | 136 | 126 |

All 10 fixed rules flipped to Not a Finding, and nothing else changed status.

---

## Round 3: BitLocker and Audit Policy

This round (2026-12-23) went after the two fixable CAT I items left in the POA&M and the audit cluster, the biggest group of open CAT II findings. I applied everything with two PowerShell scripts, restarted, and rescanned.

**Disk encryption (3).** BitLocker is on with the VM's virtual TPM and a startup PIN, so the disk can't be unlocked without the PIN or the recovery key.

| STIG Rule | Finding | Fix | CCI | NIST 800-53 |
|-----------|---------|-----|-----|-------------|
| V-253259 (WN11-00-000030) | Disk not encrypted | BitLocker on for C: | CCI-002475 | SC-28(1) |
| V-253260 (WN11-00-000031) | No pre-boot PIN | Require startup PIN with TPM | CCI-002476 | SC-28(1) |
| V-253261 (WN11-00-000032) | No minimum PIN length | `MinimumPIN` = 6 | CCI-000804 | IA-8 |

**Audit policy (34).** Grouped by the control each rule maps to:

| What changed | Rules | NIST 800-53 |
|--------------|-------|-------------|
| Success/failure auditing for logons, process creation, file shares, removable storage, registry, privilege use and policy changes | 21 | AU-12 c |
| Auditing for firewall rule changes, detailed file share access and other logon/policy events | 6 | AU-3 |
| Security, System and Application log sizes raised | 3 | AU-4 |
| Failed privilege use and process creation audited | 2 | AC-6(9) |
| Failed account management audited | 1 | SI-11 b |
| Subcategory settings override the older category settings | 1 | AU-12 a |

**Why it matters:** detections only work if the events exist. Before this round, the machine wasn't recording process creation or file share access, which are two of the first things an analyst looks for.

**Results:**

| Metric | Before | After |
|--------|--------|-------|
| Score | 45.69% | 61.21% |
| CAT I open (scanner) | 3 | 1 |
| Total open | 126 | 90 |

All 37 targeted rules flipped to Not a Finding. One new finding opened: V-288812 (CAT III, unused accounts), because the new standard account had never signed in when the scan ran. That's a good example of why you rescan after every change.

---

## POA&M (Open CAT I Items)

Some findings can't be fixed right away. Instead of hiding them, they go into a Plan of Action and Milestones (POA&M), which records each weakness, its risk, why it's still open, and the plan to close it. This is what an authorizing official reviews alongside the scan results.

| # | Weakness | STIG Rule | Control | Risk | Status | Fix | Milestone |
|---|----------|-----------|---------|------|---------------|-------------|-----------|
| 1 | Disk not encrypted | V-253259 | SC-28(1) | High: data on a lost or stolen disk is readable | **Closed** | BitLocker enabled with the VM's virtual TPM | Done 2026-12-23, confirmed by rescan |
| 2 | No pre-boot PIN | V-253260 | SC-28(1) | High: TPM-only unlock is open to some physical attacks | **Closed** | Startup PIN with TPM required, 6 digits minimum | Done 2026-12-23, confirmed by rescan |
| 3 | Credential Guard not running | V-253370 | CM-6 | High: credentials in memory can be stolen with tools like Mimikatz | **Open.** Not feasible here: Credential Guard needs virtualization-based security, which this VM can't run nested under Hyper-V | Validate on physical hardware or a Hyper-V VM with nested virtualization; until then, accept the risk for the lab only | Risk accepted (lab) |
| 4 | Admin account used for browsing | V-253294 | CM-6 | High: a browser exploit runs with admin rights | **Open, partly fixed.** A standard user now exists for daily use, but nothing stops the admin account from browsing, and the rule asks for that | Write the policy and block browsers for admin accounts (AppLocker) | Next lab session |

Item 3 is the realistic one. Not every finding can be fixed on every platform, so an assessor documents the technical limit and the risk decision rather than marking it fixed or ignoring it.

---

## Where This Fits in RMF

- **Implement (Step 4):** STIG settings are how a DoD system actually implements many 800-53 controls. "IA-5(1)" turns into a specific registry value on a specific OS.
- **Assess (Step 5):** The SCC scan is the assessment evidence. The STIG rule's Check text is the test procedure, and the CCI is the link from that test result back to the control.
- **Authorize (Step 6):** Open findings become POA&M items, each with a risk, a fix, and a milestone, like the CAT I POA&M above. They feed the same risk logic as the [Findings Summary](05-findings-summary.md) and [ATO Recommendation](06-ato-recommendation.md).
- **Monitor (Step 7):** Rerunning the same scan on a schedule and diffing results is configuration-drift detection in its simplest form.

---

## Next Steps

- Close POA&M item 4 by blocking browsers for admin accounts.
- Sign in with the standard account and rescan to clear V-288812.
- Extend the POA&M to cover the CAT II items that stay open.

---

*Control mappings follow the DISA CCI list. Scan dates: 2026-12-14 and 2026-12-23.*
