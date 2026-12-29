# v4 hardening baseline - what was set, and what shows that it works

One row for each control in the [24 October plan](../README.md#hardening-baseline): what the hosts had
before, what was set, and what shows that it works. The measurements themselves are in
[`coverage-matrix.md`](../coverage-matrix.md), and each section below links to its own.

**Draft, 24 December. First step-9 reading taken 25 December**, with
[`preflight-step9-hardening.ps1`](preflight-step9-hardening.ps1), and recorded in
[its own section at the end](#step-9-pre-flight-reading-25-december-2026) rather than as a column, because
what matters is the handful of values that moved since November, not a column that mostly repeats *Set to*.
The run that followed it, 25-26 December, has [a second section](#step-9-run-25-26-december-2026---the-controls-held)
for the same reason: what it adds is which rows below now carry a second date, not a new column.

*Set to* and *Shown to work* are two columns on purpose. The first is what was configured, and the second
is an effect that was measured. Several controls here reported success and did nothing, so the first is no
evidence for the second. In the second column:

- **yes** and **no** are measured
- *not measured* means that nobody looked, which is not the same as a control that failed

## Audit policy: bundle 1, 9 November

[What was missing](../coverage-matrix-2-hardening.md#what-four-bundles-revealed-about-v4s-own-premise) of the planned
auditing was one subcategory.

| Control | Before | Set to | Shown to work | Last read |
| ------- | ------ | ------ | ------------- | --------- |
| `Directory Service Access` | off on all three hosts | applied, and the matrix has no reading after it; by group policy on the DC [since 28 Dec](#change-window-28-december-2026) | ~~**off again on 25 Dec** (see below)~~ **yes**, on the DC: it writes the `4662` that `#8` reads, and it held through a restart | 9 Nov, 25 Dec and 28 Dec |
| the other planned subcategories, and the command line in process events | on | unchanged | **yes**: the detections read these events in both runs | 4 Dec, by the events |
| auditing entries on AdminSDHolder, group policies and OUs | not recorded | not recorded | not measured | never |
| `Filtering Platform Connection`, `Filtering Platform Packet Drop`, `Handle Manipulation` | off | [left off on purpose](../README.md#build-sequence): no rule reads them, and a domain controller writes tens of thousands an hour | not applicable | 9 Nov |

## Credential protection: bundle 2, 9 November

Measured in [bundle 2](../coverage-matrix-2-hardening.md#what-bundle-2-actually-changed), and Protected Users in
[bundle 4b](../coverage-matrix-2-hardening.md#bundle-4b-measured-10-nov-2026---the-control-that-closes-4as-hole-and-logs-it).

| Control | Before | Set to | Shown to work | Last read |
| ------- | ------ | ------ | ------------- | --------- |
| `RunAsPPL` | absent on all three | `1` on THEPUNISHER, and left absent on the other two so that the pair can be compared | **yes**: the event at boot says that LSASS started protected, and an attempt to read it was refused there and allowed on SPIDERMAN | 4 Dec and 25-26 Dec (see below) |
| WDigest `UseLogonCredential` | absent, which means off | `0` on all three | not measured | 9 Nov |
| `LmCompatibilityLevel` | absent, which means `3` | `5` on all three | not measured | 9 Nov |
| `NoLMHash` | `1` | unchanged | not measured | 9 Nov |
| `RestrictAnonymousSAM` | `1` | unchanged | not measured | 9 Nov |
| Protected Users | empty | `fcastle` and `SQLService`, on 10 November | **yes**, for `fcastle`: an NTLM logon is refused, and the refusal is logged | 4 Dec, by the refusal |
| Credential Guard | [not available](../README.md#deliberate-residual-gaps): both workstations run Windows 10 Pro | not set; `RunAsPPL` on one host took its place | not applicable | 2 Nov |

## Accounts and Kerberos: bundle 4, 10 November

Four settings are said to stop RC4, and
[only one of them does](../coverage-matrix-2-hardening.md#four-levers-and-only-the-fourth-one-refuses-anything).

| Control | Before | Set to | Shown to work | Last read |
| ------- | ------ | ------ | ------------- | --------- |
| `SupportedEncryptionTypes` in the DC's own Kerberos policy | not recorded | `0x18`, AES only | **yes**: a logon that had been given RC4 tickets was given none, and went through over NTLM instead | 4 Dec |
| `DefaultDomainSupportedEncTypes` on the DC | absent, and the built-in default allows RC4 | `0x18` | ~~**no**: RC4 tickets were still issued~~ not measured: it is [where the KDC does not look](#why-the-three-did-not-hold-read-26-december-2026) (corrected 28 Dec) | 10 Nov and 25 Dec |
| `msDS-SupportedEncryptionTypes` of `Administrator` and the three computers | `28`, RC4 allowed | `24`, AES only; back at `28` on both workstations by 25 Dec (see below) | **no**: on a test account the same attribute decided nothing | 10 Nov and 25 Dec |
| the same attribute of `krbtgt` | unset | tried at `24`, ~~whether it was kept is not recorded~~ and still there on 25 Dec | **no**: RC4 tickets were still issued | 10 Nov and 25 Dec |
| `ms-DS-MachineAccountQuota` | `10` | `0` | not measured | 10 Nov |
| password and lockout policy `Strong-Users` | in force since 4 June: 14 characters, lockout after 5 failures in 30 minutes | unchanged | **yes**: the lockout was logged in both runs | 4 Dec, by the event |

## Execution and logging: bundle 5, 10 November

Measured in
[bundle 5a](../coverage-matrix-2-hardening.md#bundle-5a-measured-10-nov-2026---nothing-to-apply-and-an-empty-control-found-while-checking)
and
[bundle 5b](../coverage-matrix-2-hardening.md#bundle-5b-measured-10-nov-2026---asr-configures-does-not-enforce-and-four-hypotheses-died-on-the-way).

| Control | Before | Set to | Shown to work | Last read |
| ------- | ------ | ------ | ------------- | --------- |
| PowerShell script-block and module logging | on, for every module | unchanged | **yes**: all three hosts send `4103` and `4104` | 10 Nov |
| PowerShell transcription | absent | not set, and still owed | not applicable | 10 Nov |
| Defender real-time and behaviour monitoring, download scanning, tamper protection | on | unchanged | **yes**: it detected and removed files during both runs | 4 Dec, by its detections |
| five attack surface reduction rules | none | audit mode, through the policy key | **no**: what one of them watches for happened twice, and nothing was logged | 10 Nov |
| Print Spooler on the DC | running | stopped and disabled | not measured | 10 Nov |
| AppLocker, not in the plan | present on THEPUNISHER with an empty policy | unchanged | **no**: there is no rule for it to apply | 10 Nov |

## Network protocols and firewall: bundle 3, 10 November

Measured in
[bundle 3a](../coverage-matrix-2-hardening.md#bundle-3a-measured-10-nov-2026---two-test-designs-failed-before-one-worked)
and
[bundle 3b](../coverage-matrix-2-hardening.md#bundle-3b-measured-10-nov-2026---the-default-block-prediction-was-wrong-and-the-instrument-had-to-be-found-first).

| Control | Before | Set to | Shown to work | Last read |
| ------- | ------ | ------ | ------------- | --------- |
| LLMNR | on: by default on the DC, by policy on the workstations | off | **yes** on 10 Nov; ~~**on again on the workstations by 25 Dec** (see below)~~ back off by group policy and through a restart, by its setting | 10 Nov, 25 Dec and 28 Dec |
| NetBIOS name service | taken from DHCP | off | **yes**, in the same way | 10 Nov |
| mDNS | on | off | **yes**, but for one event that could not be attributed | 10 Nov |
| WPAD | its service cannot be disabled, even by an administrator | `wpad` pointed at a dead address in `hosts` | **yes**: the name resolves to that address on all three | 10 Nov |
| SMBv1 | removed on all three | unchanged | not measured | 10 Nov |
| SMB signing required | on the DC; missing on the workstations | ~~not recorded for the workstations~~ required there too, by the reading of 25 Dec | not measured | 10 Nov, before the change, and 25 Dec |
| LDAP signing on the DC | `1`, not required | `2`, required | ~~**back to `1` by 25 Dec** (see below), set by Default Domain Controllers Policy~~ `2` again, from that same policy, and through a restart. A refused unsigned logon was not tested | 10 Nov, 25 Dec and 28 Dec |
| LDAP channel binding on the DC | absent | `2` | not measured, as above | 10 Nov |
| default action for inbound traffic | `Allow` on the DC, not set on the workstations | Block on every profile of all three | **yes**, where no rule allows the traffic: SMB over IPv6 to SPIDERMAN is refused | 15 Dec, on two of the three |
| `File and Printer Sharing` inbound rules on the workstations | 17 on each, enabled | disabled | **yes**: with them off, SMB to SPIDERMAN is closed in IPv4 and IPv6, and WinRM stays open | 15 Dec, on SPIDERMAN |
| one rule on each workstation that blocks SMB from the other, from v3 | in place | unchanged | **yes**, over IPv4 to SPIDERMAN | 15 Dec and 25-26 Dec (see below) |

## Planned and not done

- **The firewall group policy, `MARVEL-Firewall-Baseline`.** It
  [does not exist](../README.md#firewall-baseline-gpo). The inbound Block and the SMB rules were set on
  each host instead.
- **IPsec domain isolation, LAPS and gMSA.** Dropped from the plan, because no detection would show the
  difference ([the reasoning](../README.md#which-hardening-controls-stay-and-the-rule-that-decides-it)).
- ~~**The honeypot account** and the rule that watches it.~~ [Built 28 December](../coverage-matrix-5-after-the-runs.md#the-honeypot-exists-and-so-does-its-rule).
- **PowerShell transcription.**

The README calls the bundles group policies. On 15 December the domain had five group policies, and none
of them is named after a bundle. ~~What each one sets, and where it is linked, has not been read.~~ Where they
are linked was read on 25 December, and the audit part of them [on 26 December](#why-the-three-did-not-hold-read-26-december-2026).

## Changed since, and not hardening

- [Windows Update has been frozen](../coverage-matrix-2-hardening.md#windows-update-frozen-11-nov-2026---declared-with-its-cost)
  since 11 November. The policy was off from 4 to 23 December, and no cumulative update was installed. The DC
  [was years behind before that](../risk-register.md#left-open-on-28-december).
- [IPv6 has been off](topology.md#which-paths-are-open) on the three hosts since 4 December.

## Step 9 pre-flight reading, 25 December 2026

The script ran on all three hosts about an hour after a cold boot: HYDRA-DC 26 pass, THEPUNISHER 22 pass,
SPIDERMAN 21 pass, 2 CHECK on the DC and 1 on each workstation. Defender definitions were `1.467.168.0` on
all three at the start, and still `1.467.168.0` on all three after phase 12 - one unchanging signature set
for the whole run, not one that updated partway through. The patch level and the update policy held across
the boot.

**Three controls set in November were not in place, which is the finding this baseline exists to catch.**

- `Directory Service Access` auditing reads `No Auditing` on all three. That was the one concrete change
  bundle 1 made, so `#8`'s input does not exist again.
- `LDAPServerIntegrity` reads `1` on the DC, not the `2` set in bundle 3a. `Default Domain Controllers
  Policy` carries `1`, so the November value was overwritten at the next policy refresh.
- LLMNR reads `EnableMulticast = 1` on both workstations, not the `0` set in bundle 3a. The DC reads `0`.

None of the three touches a phase 8 to 12 step, ~~and no shipped rule reads them,~~ so the run proceeds. All
three are the same shape as the rest of this page: set once, not held. (Corrected 26 December: `#8`,
`Purple - DCSync from non-DC`, reads the first one. It is scheduled, and it has no input while that
subcategory is off.)

> **Added 28 December 2026: a fourth had gone back too.** The script printed it as a note and not as a `CHECK`, so it was
> not counted: `msDS-SupportedEncryptionTypes` reads `28` on both workstations, which allows RC4, and `24` on the
> DC. What put it back was not looked at. It decides nothing here, because the DC's own policy is what refuses RC4.

## Why the three did not hold, read 26 December 2026

Each was set directly on the host in November, and in each case a policy set it back.

| Setting | What sets it back | How it was read |
| ------- | ----------------- | --------------- |
| `LDAPServerIntegrity = 1` on the DC | `Default Domain Controllers Policy` carries `1` | `gpresult`, and the policy's `GptTmpl.inf` |
| `EnableMulticast = 1` on both workstations | the **local** group policy on each of them | `gpresult` on THEPUNISHER and SPIDERMAN |
| `Directory Service Access` off on all three | three policies each deliver an advanced audit list, and none of the lists has it | `audit.csv` of `SOC_Visibility`, `Default Domain Policy` and `Default Domain Controllers Policy` |

The third needs one more sentence. When group policy applies an advanced audit list, Windows
[clears the audit settings already on the computer](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq)
first. A subcategory switched on with `auditpol` therefore lasts until the next policy refresh. That is what
the documentation says and it fits all three hosts; the reset itself was not watched happening.

So all three have to be set in a domain policy: `Directory Service Access` in the audit list of `Default
Domain Controllers Policy`, `LDAPServerIntegrity` in the same policy, and LLMNR in one that applies to the
workstations, where it outranks the local one. After that the DCSync rule still needs its input shown to
arrive before it is believed.

> **Done 28 December 2026**, all three in domain policies. See [the last section](#change-window-28-december-2026).

**The six questions this section used to ask, answered:**

1. SMB signing is required on both workstations (`True`).
2. `Directory Service Access` is off, as above.
3. User Account Control: `EnableLUA = 0` on THEPUNISHER, still off since v2; `1` on SPIDERMAN and the DC.
4. THEPUNISHER no longer asks for RC4 only; the 10 November test setting was undone.
5. `krbtgt` kept `24`; the `rc4test` account is gone.
6. The five group policies are linked under `MARVEL.local`: `Default Domain Controllers Policy` on the
   Domain Controllers OU, the other four on the domain root. `Disable Windows Defender` is linked but its
   link is **disabled**.

**One left open, for phase 6 rather than now.** `DefaultDomainSupportedEncTypes` reads absent under
`Services\KDC`, where the script looked, and `24` under `Lsa\Kerberos\Parameters`. Neither this reading nor
the script confirms which path, and which exact value name, the KDC actually reads, so November's "this
lever did not stop RC4" is not re-judged here. RC4 is refused today by the DC's own machine Kerberos policy
(`SupportedEncryptionTypes = 24`, measured). The phase 6 Pass-the-Ticket attempt settles whether RC4 is
still issued, and the script's path is corrected then.

> **Settled 28 December 2026, from the documentation and not from the lab.** The script looked in the right place, and
> the value is in the wrong one. [Microsoft documents it](https://support.microsoft.com/en-us/help/5021131) under
> `Services\KDC`, for domain controllers with the updates of 8 November 2022 or later, and [this one is
> older](../coverage-matrix-2-hardening.md#the-lever-that-works-is-the-policy-not-the-service). So November's test [said
> nothing about this setting](../coverage-matrix-2-hardening.md#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour).
> Phase 6 was not run again, because step 9 covered phases 8 to 12. That RC4 is refused had already been measured in step 7,
> where a ticket asked for with RC4 was answered with `0xE`.

## Step 9 run, 25-26 December 2026 - the controls held

Phases 8 to 12 ran against the state the pre-flight above describes, with steady internet and IPv6 off on
all three hosts (`ms_tcpip6` disabled estate-wide, carried over from the NAT fix). Command by command, the
run is in [`coverage-matrix.md`'s own Step 9
section](../coverage-matrix-4-step-9.md#step-9---hardened-kill-chain-re-run-with-steady-internet-phases-8-12---measured-25-26-dec-2026).
What belongs on this page is narrower: which of the controls above were actually exercised again, and
whether they still did what this page already says they do.

**`RunAsPPL` held exactly as on 4 December.** SharpKatz self-aborted on THEPUNISHER before calling
`OpenProcess`, the same signature as the 4 December reading. SPIDERMAN's run did not re-test the PPL
boundary at all - the foothold there sits at Medium integrity with no `SeDebugPrivilege`, so the attack
stopped at that gap before reaching a point where PPL (which THEPUNISHER has and SPIDERMAN does not) would
even become relevant.

**The IPv4 SMB block held exactly as on 15 December.** THEPUNISHER's attempt to copy a file to SPIDERMAN
over port 445 was refused - one connection attempt, five retransmitted SYNs, nothing answered, the same
shape measured on 15 December. This run did not touch the IPv6 half of that finding: it ran with IPv6 off
estate-wide by design, so the `File and Printer Sharing` rules' role in the IPv6 path (above) is not
re-confirmed here, only the per-host Block rule's IPv4 path is.

**Nothing drifted further than the pre-flight already found.** The three controls marked drifted above -
`Directory Service Access` auditing, `LDAPServerIntegrity`, LLMNR - stayed drifted through the run and
touched none of the five phases, exactly as predicted before the run started.

**Not re-checked this time:** whether Defender eventually removes this run's persistence artifact the way
it removed `\WindowsDefenderScan` and `OneDriveUpdater.exe` a few hours after the 4 December run (above).
Signature definitions did not move during the run (see the pre-flight paragraph above), and Defender did
not block any step live, but a delayed removal - which is what actually happened last time - was not
looked for after the fact here. (28 December 2026: it had not happened this time. Two days later the cleanup found
`\Updater` still registered on THEPUNISHER, and removed it.)

## Change window, 28 December 2026

What was set, after a backup of all five policies, and what a restart of all three hosts left of it:

| Setting | Set in | Read after the restart |
| ------- | ------ | ---------------------- |
| `Directory Service Access`, success and failure | `Default Domain Controllers Policy` | `Success and Failure` on the DC |
| `LDAPServerIntegrity = 2`, signing required | `Default Domain Controllers Policy` | `2` on the DC |
| LLMNR off, `EnableMulticast = 0` | a new policy, `MARVEL-LLMNR-Off`, at the domain root | `0` on both workstations |

The restarts were at 15:52 for the DC and at 15:57 and 15:58 for the workstations. In November the same three
did not last, because they had been set on the hosts and [a policy set each of them
back](#why-the-three-did-not-hold-read-26-december-2026). So the lesson of this page has its other half now:
**a setting holds when it is put where the last word is, and a restart is the cheapest way to find out where
that is.**

- **`Directory Service Access` is on for the DC only.** The workstations hold no directory, and `#8` needs
  nothing from them.
- **Whether something in the domain still signs in to LDAP without signing is not settled.** Before the change
  the DC's log had event `2886`, which says that signing is not required, and no `2887`, which counts the
  clients that did not sign. Only the six latest events of that kind were read, back to 6 December, and in a lab
  that is off most of the time that is weak evidence. Nothing broke after the change.

Not in the plan, and hardening all the same: the everyday user of each workstation had full control of
`C:\Program Files\SplunkUniversalForwarder`, `peterparker` on SPIDERMAN and `frankcastle` on THEPUNISHER. On
SPIDERMAN that was [the way to SYSTEM in step
7](../coverage-matrix-3-step-7.md#after-run-step-7-measured-4-dec-2026---the-fresh-full-re-run). Both permissions were
removed. The attack was not repeated against the new state.

One thing learned on the way: `Restart-Service Sysmon64` is refused on the DC even to an administrator. For an
attacker that is one more obstacle, and for this lab it means that a test which needs Sysmon to start again
needs a restart of the host.
