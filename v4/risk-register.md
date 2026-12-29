# v4 Risk Register - the residual gaps, committed in advance and then measured

The gaps below were written into [the v4 plan](README.md#deliberate-residual-gaps) on 24 October
2026, **before any run**, as the deliberate holes a hardened-but-real estate leaves open. The point
of committing to them first is the same as the matrix's: a gap written down after the attack got
through is an excuse, and a gap written down before it is a risk register. The 24 October wording is
left unchanged in the README so it stays auditable.

This file adds the half that only exists after the runs: **what each gap actually did** when the kill
chain worked through it. The verdicts are transcribed from [the coverage
matrix](coverage-matrix.md#consolidated-verdicts---before-step-7-step-9-side-by-side); this register
makes no detection claim that the matrix does not. Last updated 29 December 2026.

A gap here is realistic, chosen, and load-bearing for a phase. It is not a bug and not a finding. The
finding is whether the attack that the gap admits is then seen by a detection, and that is what the
right-hand column records.

## The five deliberate gaps, with their measured outcome

| Gap | Why it is realistic | Phase left viable | What the runs measured |
| --- | ------------------- | ----------------- | ---------------------- |
| One legacy service account (`SQLService`) stays human-managed with an SPN | Applications that cannot use gMSA are the most common real exception | Kerberoasting (4a) | Attack viable in before and step 7: the service ticket was obtained. Detection holds: `#4` (etype-agnostic) **fires**, `#3` (RC4-specific) is **silent by design** because the ticket was AES, `#13` is **silent**. Parity before vs step 7. |
| Lockout enforced, but the spray stays under the threshold | One password per account per window is what real spray does | Password spray (2) | Attack viable in before and step 7: `fcastle` recovered. `#6` Spray Success **fires**; `#5` Password Spray is **silent**, and the reason is sharper than the threshold (see below). `#12` lockout fires but its output is unusable. |
| WinRM left reachable east-west between workstations | The deliberate, monitored pivot the lateral-movement detection watches | Lateral movement (7) | Attack viable in before and step 7: the pivot succeeds, a second session lands on THEPUNISHER. **No Splunk coverage** - the rule is Sigma-only and not deployed. Wazuh's own `92110` [alerted in both runs](coverage-matrix-5-after-the-runs.md#winrm-was-alerted-on-in-both-runs-at-level-4), at a level nobody reads. A failure here would be the regression, not the success. **Since 28 December a Splunk rule [is deployed](coverage-matrix-5-after-the-runs.md#the-other-rules-over-60-days)**; it returns both runs when it is run over them, and it was not there while they ran. |
| Credential Guard on one endpoint, not both | Uneven rollout is the norm | LSASS access (8) | The control could not be built as written (see below); `RunAsPPL` took its place. Measured delta: before `#10` **fires** on an un-hardened THEPUNISHER; step 7 and step 9 THEPUNISHER is **blocked** (PPL, no telemetry) and SPIDERMAN is **silent** (no privilege). This is the one before/after reversal in the whole matrix. |
| PowerShell logging on, application allowlisting off | Extremely common combination | PowerShell execution (3, LOLBin) | **Never exercised.** Phase 3 was not run in any column (`N/E` across before, step 7, step 9), so this committed gap has a rationale and no measurement behind it. Recorded as owed, not as closed. |

## Where measurement changed a gap

**Credential Guard could not be built, and the reason is the row's own rationale.** Both endpoints run
Windows 10 Pro, and Credential Guard ships only on Enterprise and Education; the firmware confirms it
twice (one host UEFI with Secure Boot off reporting `AvailableSecurityProperties {4,5,6}`, the other on
legacy BIOS reporting `{0}`), so VBS is unavailable on both without an edition change and a firmware
conversion. That is evidence **for** the gap, not against it: Pro editions and legacy firmware are
exactly why Credential Guard is uneven in real estates. `RunAsPPL` (LSA Protection) replaces it as the
control that produces the split, because it works on Pro and on BIOS with only a restart. The full
measurement is in [bundle 2](coverage-matrix-2-hardening.md#bundle-2-measured-9-nov-2026---lsa-protection-blocks-the-attack-and-erases-the-evidence)
and in the phase 8 sections of step 7 and step 9.

**The spray gap has two halves, and the detection half is the one that bites.** The committed gap is
about the *attack* staying under the lockout threshold, which held. But the spray proper produces only
three accounts that emit a `4771` (a fourth, `tstark`, lands in the same window from an adjacent
`bruteuser`), and `#5` needs five, so the detection does not fire even on a spray that is otherwise
visible. That is not hardening breaking a rule; it is the lab being two accounts short of the rule's
own floor. So the spray cell is `✗ silent` for a reason that has nothing
to do with the hardening the matrix is measuring, and the register records it here so the silence is
not read as a coverage regression.

## Accepted gaps outside the original five

These were not in the 24 October register but are real, chosen gaps the project settled on the way
through. They are collected here so the register is the one place that holds every accepted hole.

- **The firewall baseline GPO was never built.** The plan called for one `MARVEL-Firewall-Baseline`
  group policy; the estate got the inbound-Block default and the SMB rules set per host instead. The
  effect was measured (phase 11 blocks), the mechanism (one GPO) was not delivered. See
  [the README note](README.md#firewall-baseline-gpo).
- **IPsec domain isolation, LAPS and gMSA were dropped from the plan**, because no detection in this
  estate would show the difference between having them and not. Dropping a control that changes no
  measurement is a scoping decision, not a gap in coverage, but it is recorded as accepted risk.
- ~~**The honeypot service account and its rule do not exist.** The plan named a decoy SPN that any
  Kerberos request would incriminate; nothing in `detections/` keys on a honeypot or decoy SPN, so the
  one detection that would have been true-positive by construction is absent.~~ **Closed 28 December 2026:**
  [both exist and a test request raised the alert](coverage-matrix-5-after-the-runs.md#the-honeypot-exists-and-so-does-its-rule). They were absent from all three runs.
- **PowerShell transcription is not set.** Script-block and module logging are on and verified across
  all three hosts; transcription is owed and belongs to step 8 rather than the hardening bundles. (Still not set on
  28 December.)
- **AMSI is an uncounted blocking layer.** The lab's own v2 playbook records AMSI stopping the DCSync
  call in memory, and the matrix counts Splunk, Wazuh, Suricata, Zeek and Defender but not AMSI. The
  one control with a confirmed block in this estate's history therefore appears in no coverage cell,
  and the phase it blocked (9c DCSync) is `N/E`.

## Found on 26 December, and not chosen

The gaps above were accepted. These three were not known about until the
[read-only pass](coverage-matrix-5-after-the-runs.md#read-only-pass-over-the-index-and-the-hosts-26-december-2026), ~~and each has a fix waiting for the next change window~~
and all three were fixed in [the change window of 28 December](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026).

- **A C2 session that connects once and stays is seen by no rule.** `#2` and `#14` count repeated connections.
  Three sessions of 9 to 14 hours went unseen in the before run.
  **Fixed:** `#2` needs one connection now. A program outside the user-writable folders it watches still gets past it.
- **Suricata has never had a signature loaded.** It looks for its rule file in the wrong directory. Its flow,
  protocol and anomaly records are good; anything said about its signatures is not.
  **Fixed:** [52,795 rules are loaded](coverage-matrix-5-after-the-runs.md#suricata-has-signatures-now-and-what-they-cost). No attack has been run against them, and no saved search
  reads what they write.
- **The DCSync rule is scheduled and has no input.** The audit subcategory it reads was switched on in November
  and [did not hold](infrastructure/hardening-baseline.md#why-the-three-did-not-hold-read-26-december-2026).
  **Fixed:** the auditing is set by group policy, and the search, which [could not have matched](coverage-matrix-5-after-the-runs.md#8-could-not-have-matched-even-with-its-input) either, reads
  the right part of the event. It has alerted on a harmless test.

## Left open on 28 December

- **The password of the domain `Administrator` is saved on THEPUNISHER, and was on SPIDERMAN too.** Found on 29 December. Windows
  used it [79 times](coverage-matrix-5-after-the-runs.md#the-password-of-the-domain-administrator-was-saved-on-both-workstations) to open a shared
  folder on the DC, the last time on 28 December. Whoever gets into that user's session has the DC's own
  Administrator within reach, and none of the hardening covers it. The repair is to delete it on both and to open the folder with
  an account that has no other rights.
- **Alerts reach nobody.** All 24 searches are scheduled and record their alerts in Splunk. None sends anything. On
  22 December [seven alerts in a row](coverage-matrix-4-step-9.md#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026) went unread for that reason.
- **An alert can come back once, about a day later.** 21 of the 24 searches look back 24 hours and then to the start of the
  hour, so up to 24 hours and 59 minutes, and stay quiet about the same source for 24. When the quiet ends, the event can still
  be in the window, and if Splunk is on it is reported a second time. This is read from the settings. The alerts of [4 to 6
  December](coverage-matrix-3-step-7.md#the-alert-history-of-4-to-6-december-read-28-december-2026) do not show it, because no rule alerted in the
  hours when it could have. They show a relative of it: a read that fell in the quiet was reported 22 hours late. A quiet of
  25 hours closes the first, and belongs in the same deployment as the notifications.
- **Pass-the-Ticket and Kerberos enumeration have no rule.** The evidence for both is in the index.
- **Nothing watches the disk of the Splunk machine.** When the Wazuh machine's disk filled up, [sixteen hours of its data
  were lost](benign-baseline.md#6-measured-overnight-2-3-nov-2026---the-window-bound-moves-to-1840). A rule notices now when that machine
  goes quiet. A full disk under Splunk would take every rule with it.
- **The Splunk licence ends on 29 March 2027.** Without a new one the instance can only go on as Splunk
  Free, which [has no alerting](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configure-splunk-licenses/about-splunk-free), so the whole pack goes quiet, and the rules that watch for silence go quiet with it.
- **The local `Administrator` is enabled on both workstations**, read on 28 December. In step 7 the two had
  [the same password hash](coverage-matrix-3-step-7.md#phase-9b---sam-hive-dump-thepunisher-frankcastle---measured-4-dec-2026), so what is taken from one opens the other. Whether they still do was not read, and LAPS, which
  exists for this, was dropped from the plan.
- **THEPUNISHER runs with User Account Control off**, since v2.
- **HYDRA-DC is years behind on updates, and updates are still frozen on all three Windows hosts.** The DC's build,
  `20348.169`, is [older than January 2022](coverage-matrix-2-hardening.md#the-lever-that-works-is-the-policy-not-the-service). The workstations
  are at October 2025, the month in which support for Windows 10 ended. The freeze was declared to the end of step 9, and nothing has
  lifted it.
- **HYDRA-DC is set to take its time from the attacker's machine.** Its time source is `192.168.182.133`, which is Kali:
  [found during the benign window](benign-baseline.md#4-measured-during-the-window-2-nov-2026) and still so on 25 December. The domain
  follows the clock of its DC, and a logon in Kerberos depends on that clock.
- **Two of the four readers of LSASS on Wazuh's suppression list [have not been shown to be suppressed](coverage-matrix-5-after-the-runs.md#the-wazuh-suppression-list-works-for-two-of-the-four-readers-it-names)**,
  `csrss.exe` and `wininit.exe`. If they are not, the cost is two false alerts at a restart.

## What this register does not cover

- **Step 9's scope.** Step 9 re-ran phases 8 to 12 only, so the gaps tied to phases 1 to 7 carry no
  step-9 measurement. That is scope, not a new hole.
- **The non-Splunk layers in step 9.** Wazuh, Suricata and Zeek were not re-checked in step 9, so this
  register's step-9-era statements about those layers rest on their step-7 readings. (Two Wazuh rules
  [were read later](coverage-matrix-5-after-the-runs.md#wazuh-in-step-9-two-rules).)
- **Phase 3.** As above, the PowerShell-execution gap has never been exercised, so its entry is a
  rationale waiting for a run, not a closed result.
