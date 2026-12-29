# Lab v4 - Hardened Baseline and Alert Triage Case Files

> ## Status: closed 28 Dec 2026. Predictions written 24 Oct; five hardening bundles applied; the before run, the after run (step 7) and step 9 (the hardened re-run with steady internet) all measured
>
> The plan below was written before the work started and its predictions are left unchanged, so
> they stay auditable. **Nothing in the plan is a result.** What has been measured since is in
> dated sections, each carrying the date it was measured - those are results. The distinction
> between the two is the point of this page. Last updated 28 Dec 2026.
>
> | | |
> | --- | --- |
> | Written 24 Oct | scope, hardening baseline, firewall GPO design, logging change, residual-gap risk register |
> | Measured since | sensor persistence (30 Oct), CIM sourcetype fix rolled out and verified (31 Oct), pre-hardening baseline verified across all five feeds and snapshotted on all seven VMs, both logging gaps closed and verified - `wazuh-vm` heartbeat with an 18th search, and the Zeek bookkeeping-file ingest (2 Nov), the benign baseline over a full 24h window (3 Nov), the guests' internet fault described (6 Nov, its cause found and repaired on 22 Dec), the before-run chain executed and measured into [`coverage-matrix.md`](coverage-matrix.md) - twelve Splunk cells, three N/E, two phases that have no Splunk rule, the Wazuh/Suricata/Zeek layers for five phases, and the week's alert history (6 Nov) - and step 5 complete: nine [case files](investigations/) (CASE-09 added 9 Nov), two [hunts](hunts/) and the [incident report](incident-report.md) (7 Nov) - then all five hardening bundles applied and measured per-bundle (9-10 Nov) and three new detection rules written (10 Nov), then the after-run chain executed and measured into [the matrix](coverage-matrix-3-step-7.md#after-run-step-7-measured-4-dec-2026---the-fresh-full-re-run) (step 7, 4 Dec), then the step 8 benign window with internet and the `#15` threshold measured (4 Dec), then what could have distorted those numbers: the firewall log's lag, lost records, and Defender's definitions (15 to 23 Dec), then step 9, the hardened re-run with steady internet - phases 8 to 12 - measured into [the matrix](coverage-matrix-4-step-9.md#step-9---hardened-kill-chain-re-run-with-steady-internet-phases-8-12---measured-25-26-dec-2026) at parity with step 7 (25-26 Dec), then the held rules deployed and [a read-only pass over the index and the hosts](coverage-matrix-5-after-the-runs.md#read-only-pass-over-the-index-and-the-hosts-26-december-2026) that filled the missing layer cells and corrected several verdicts (26 Dec), then [one change window](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026): the held rules and three new ones deployed, the honeypot, Suricata's signatures, the three settings that had not held, and the cleanup of the estate (28 Dec) |
> | Closed | 28 Dec 2026. Every item of the [closing definition](#current-structure---changes-to-the-24-october-tree) is met. What the measurements suggest for later is under *Not done* |
> | Not done | a rule for Pass-the-Ticket and one for the enumeration only Zeek sees; a notification action, without which every alert stays inside Splunk; PowerShell transcription; what [the risk register leaves open](risk-register.md#left-open-on-28-december), such as updates on the DC; and the rest of what is [still owed to the matrix](coverage-matrix-5-after-the-runs.md#still-owed-to-this-matrix) |
> | Completed labs | [v2](../v2/) and [v3](../v3/) |
>
> It is published first on purpose. v4's deliverable is a before/after detection-coverage
> matrix, and a before/after written afterwards proves nothing, so the predictions have to be
> on record first. The residual gaps below work the same way: committing to them in advance
> is what makes them a risk register instead of a list written around whatever got through.
>
> Structured to be read at three levels: **L1 triage** (`investigations/`), **L2 hunting and
> incident response** (`hunts/`, `incident-report.md`), and **detection engineering**
> (`coverage-matrix.md`, `detections/`), so a reader can enter at whichever level matches
> their role. The layer breakdown is in [Revision, 2 Nov 2026](#revision-2-nov-2026---three-readable-layers-and-the-build-sequence) at the end of this page.
>
> Repo entry point: [root README](../README.md).

v4 keeps the [v3](../v3/) five-layer detection stack and changes two things: the Windows
estate is hardened to a CIS-aligned baseline before the kill chain runs, and the
output is a set of alert-triage case files rather than an attack narrative.

The machines, what each one sends and which paths between them are open are on
[one page, with a picture](infrastructure/topology.md).

## Why

v3 ran against a near-default Windows baseline, so no attack had to work through a control.
That makes the detections easy and the result unrepresentative. v4 applies a hardened
baseline first, then re-runs the same chain, so each phase either gets blocked by a
control, or gets through a gap that is documented and deliberate.

## Hardening baseline

Applied as five GPO bundles across one domain controller and two endpoints.

| Bundle | Contents |
| ------ | -------- |
| Audit policy | Advanced audit policy across all categories, process creation with command line, SACLs on AdminSDHolder / GPO / OU |
| Credential protection | `WDigest=0`, LSA Protection (`RunAsPPL`), NTLMv2-only, LM hash disabled, Protected Users group, anonymous SAM enumeration restricted |
| Network protocols | LLMNR / NBT-NS / mDNS / WPAD disabled, SMB signing required, SMBv1 removed, LDAP signing and channel binding; host firewall replaced by one GPO (see Firewall baseline) |
| Account and Kerberos | Account lockout, 14-character minimum with complexity and history, AES-only Kerberos, `ms-DS-MachineAccountQuota=0`, LAPS, gMSA for service accounts (one legacy account excepted - see residual gaps) |
| Execution controls | PowerShell script-block / module / transcription logging, Defender ASR rules, tamper protection, Print Spooler disabled on the DC |

Plus a honeypot service account with an SPN that is never legitimately used: any Kerberos
request for it is malicious by definition.

Each control is recorded with what it was before, what it is now, and which detection it
enables or which attack phase it blocks.

> **Added 24 December.** That record is
> [`infrastructure/hardening-baseline.md`](infrastructure/hardening-baseline.md). Step 9 has now read
> the settings again: its [pre-flight](infrastructure/hardening-baseline.md#step-9-pre-flight-reading-25-december-2026)
> and [the run itself](infrastructure/hardening-baseline.md#step-9-run-25-26-december-2026---the-controls-held)
> are recorded there.

## Firewall baseline (GPO)

v3 blocked the attacker and east-west SMB with six per-host rules added by hand. Accurate
in effect, but inconsistent: the DC defaulted inbound to `Allow` while the endpoints were
`NotConfigured`, and only the DC blocked Kali on SMB (the endpoints blocked it on WMI only).
v4 replaces the six rules with one GPO, `MARVEL-Firewall-Baseline`, on all three hosts:

> **Measured 15 Dec 2026 - that GPO does not exist, and this plan item was not executed as written.**
> `Get-GPO -All` on HYDRA-DC returns five GPOs (`Disable Windows Defender`, `SOC_Visibility`,
> `Default Domain Policy`, `Default Domain Controllers Policy`, `IPv6-Prefer-IPv4`) and
> `MARVEL-Firewall-Baseline` is not among them. The east-west SMB rules that *are* in the estate are
> **local**: `Block-THEPUNISHER-SMB` on SPIDERMAN reports `PolicyStoreSource: PersistentStore` and
> `PolicyStoreSourceType: Local`. Whether the GPO was never created or was created and later removed
> is **not determined**.
>
> Two of the outcomes listed below were reached by other means and are measured: default inbound
> `Block` is set on all three profiles on both hosts checked, and east-west SMB is closed in both
> address families. The remaining items on this list - the IPsec domain-isolation gate, the WMI half
> of the workstation block - were **not** checked on 15 December and are not claimed either way. What
> is missing is the delivery mechanism rather than, as far as it was measured, the effect.
>
> Two consequences follow. **No policy modification time can date any of these rules**, which is why
> phase 11's mechanism cannot be attributed to a specific rule as of 4 December. And the coverage
> matrix inherited this page's vocabulary and described the estate as policy-driven; that was
> corrected there on the same day.

- **Default inbound = Block** on every profile - removes the DC's `Allow` gap.
- **Non-domain hosts denied inbound 445 / 135 everywhere.** The gate is domain membership,
  not an IP: Kali is blocked because it has no domain Kerberos ticket, so a new non-domain
  host is denied on its first connection instead of waiting for someone to add its address.
- **Static SMB/WMI block between the two workstations** (THEPUNISHER ↔ SPIDERMAN), kept even
  though both are domain-joined - deliberate workstation isolation.
- **WinRM (5985) left reachable east-west on purpose** - the monitored pivot the
  lateral-movement case needs (Zeek `conn.log`, Sigma rule 12). Prevention narrows the lateral
  path to the one lane the detection already watches.

**Caveat - this is a real project, not one switch.** The non-domain gate is Windows *domain
isolation*: IPsec Connection Security Rules authenticated with Kerberos, plus firewall rules
set to "allow the connection if it is secure." v4 documents the CSR configuration as part of
the baseline rather than pretending it is a checkbox.

> **Measured, 3 Nov 2026 - the v3 east-west SMB block holds on IPv4 only.** From THEPUNISHER,
> `Test-NetConnection 192.168.182.138 -Port 445` fails and the same test against SPIDERMAN's
> IPv6 address (`fd15:4ba5:5a2b:1008::/64`, the VMware NAT ULA prefix) succeeds. The per-host
> rules are scoped by a single IPv4 address (`Block-SPIDERMAN-SMB`, remote `192.168.182.138`,
> port 445), and both workstations also register an IPv6 address in DNS, so addressing a host by
> name reaches it over IPv6 past the block. It was found by accident: a 100 MB copy to
> `\\SPIDERMAN\...` succeeded while the same copy to `\\192.168.182.138\...` was refused. A block
> written per address covers that address and that address family; the GPO's default-inbound
> Block, ~~with no rule admitting 445 on the workstations~~, covers every source. The re-test after
> hardening checks both paths - by IP and by name.
>
> **Two corrections, 15 Dec 2026.** The class claim holds: the v3 rules are per-address and that is
> why IPv6 walked past them. But the rule named here is the wrong half of a mirrored pair.
> `Block-SPIDERMAN-SMB` with remote `192.168.182.138` sits on **THEPUNISHER** and is inbound, so it
> blocks SMB arriving *from* SPIDERMAN; it cannot refuse THEPUNISHER's own outbound connection. What
> refused the test above is its mirror, `Block-THEPUNISHER-SMB`, inbound on SPIDERMAN with remote
> `192.168.182.137`. Second, the last clause credits a default-inbound Block that is not delivered by
> policy and did not in fact cover every source: measured on 10 November, it
> [changed nothing about the IPv6 path](coverage-matrix-2-hardening.md#the-plans-own-prediction-about-ipv6-was-wrong-and-the-measurement-says-why),
> because Windows Firewall consults a default only when no rule matches and an enabled `File and
> Printer Sharing` allow rule was still matching. What closed IPv6 was disabling those 17 rules, not
> the default.
>
> **The struck clause was the whole load-bearing assumption, and it was false. Measured 10 Nov
> 2026.** The workstations each carried **17 enabled `File and Printer Sharing` inbound rules**, so
> 445 *was* admitted by a rule. With default-inbound Block applied, IPv4 to SPIDERMAN was refused
> (by the v3 address-scoped block) while **IPv6 and by-name were still open** - the gap reproduced
> *after* the control meant to close it. Windows Firewall consults the default only when no rule
> matches, and an allow rule is a match. The fix was to disable those 17 rules per workstation,
> which is scoped to the service rather than to an address and so covers both families. Full
> measurement in [the matrix](coverage-matrix-2-hardening.md#bundle-3b-measured-10-nov-2026---the-default-block-prediction-was-wrong-and-the-instrument-had-to-be-found-first).

## Forwarder sourcetypes and CIM

Measured on the v3 lab, so this is a known defect rather than a planned nicety. Every
Windows channel ends up under a single `WinEventLog` sourcetype at search time, with the
channel name surviving only in `source`:

```
sourcetype = WinEventLog
source     = WinEventLog:Microsoft-Windows-Sysmon/Operational
```

**The cause is not the forwarder, which was the first guess and is wrong.** Diagnosed on 31
October: the forwarder's `inputs.conf` already assigns the per-channel sourcetype
(`WinEventLog:Microsoft-Windows-Sysmon/Operational`), and `splunk btool inputs list --debug`
on the host confirms that is the effective value it sends. What collapses it is on the
indexer: the Splunk Add-on for Windows ships
`Splunk_TA_windows/default/props.conf` with a `rename = WinEventLog` directive on every
`[WinEventLog:*]` stanza, so all Windows channels are renamed into one `WinEventLog`
sourcetype by design - that add-on does its own CIM work keyed on `source` rather than on a
per-channel sourcetype. The side effect is that `TA-microsoft-sysmon`, which maps Sysmon EID 3
into `Network_Traffic` and keys on its own Sysmon sourcetype, never sees the events as that
sourcetype. Two add-ons want the same data under two different sourcetypes, and the Windows
one wins. So `Network_Traffic.All_Traffic` holds 0 events while 444 Sysmon EID 3 events sit in
the index with no `app`, `src`, `dest` or `dest_port`. `Endpoint.Processes` is populated,
because that one the Windows add-on fills from `4688`. Acceleration is also off on both data
models, so the `tstats` detections are raw scans rather than the millisecond lookups the pack
describes.

v4 fixes it on the ingest path, and the fix is larger than it first looked:

- Switch the Sysmon input to `renderXml = 1` so it arrives as
  `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, which escapes the Windows add-on's
  `rename` and reaches `TA-microsoft-sysmon` for CIM mapping.
- **This changes the on-the-wire `source` for Sysmon**, so any shipped search that filters on
  `source="WinEventLog:Microsoft-Windows-Sysmon/Operational"` has to be widened to match the
  new `XmlWinEventLog:...` form as well. Change one host first, verify both the CIM model and the
  existing searches, then roll out. (Measured scope below: it is one search, not the whole set
  the first draft of this paragraph assumed.)
- Acceleration enabled with the shipped `detections/splunk/cim-acceleration/datamodels.conf`.
- Re-run both `tstats` detections and record before and after, since "the data model is
  empty" and "the rule is wrong" look identical from the alert list.

### Canary on SPIDERMAN, 31 Oct 2026 - the fix is proven, and so is the regression

`renderXml = 1` was applied to the Sysmon input on one host and measured before rolling it
anywhere else. Every link in the chain was verified against the live index rather than
assumed:

- **It escapes the rename.** New Sysmon events arrive under `source` and `sourcetype`
  `XmlWinEventLog:...`, not the `WinEventLog` the Windows add-on collapses everything else to.
- **Fields still extract.** EID 10 events carry `SourceImage`, `TargetImage`, `GrantedAccess`
  and `CallTrace`; `EventCode` resolves. The XML format is not a loss of fields.
- **`Network_Traffic.All_Traffic` populates.** A deterministic EID 3 - a copy of PowerShell
  run from `C:\Temp` connecting to an internal host - appeared in the data model as
  `All_Traffic.app = C:\Temp\nettest.exe`. The C2-beacon CIM detection that held zero rows for
  all of v3 can now return one. That is the whole point of the change.

And the regression the canary existed to find:

- **The `source` changes from `WinEventLog:...` to `XmlWinEventLog:...`.** A search that filters on
  the old `source` stops matching the switched host. This is not a field problem - the fields
  are intact - only the `source` filter. Grepping the shipped app for the Sysmon source put the
  scope at exactly **one** search, `Purple - LSASS Access`, not the whole Windows set an earlier
  draft of this section guessed: the Security-channel rules are untouched, and the two CIM
  searches key on data models rather than `source`. That one filter is widened to
  `(source="WinEventLog:..." OR source="XmlWinEventLog:...")` so it covers historical and new events,
  and the `Purple - C2 Beacon` CIM search goes from unschedulable to enabled once
  `Network_Traffic` is populated.

The canary was reverted from its per-file `inputs.conf` backup so the lab stayed on one
consistent format while the search change was prepared.

### Rolled out and verified, 31 Oct 2026 - the CIM gap is closed

The full pass was done the same evening, in the order that leaves no blind window: the
`Purple - LSASS Access` source filter was widened to
`(source="WinEventLog:..." OR source="XmlWinEventLog:...")` and deployed first - a no-op against
the then-current classic data, confirmed by re-running it to the same 19 historical hits -
and only then was `renderXml = 1` applied to all three hosts.

Verified against the live index afterwards:

- All three hosts send Sysmon as `XmlWinEventLog:...`; the bare-`WinEventLog` Sysmon stream
  stopped at the restart, a clean cutover.
- `Purple - LSASS Access` catches both: the historical classic events and a freshly triggered
  XML-format EID 10 at `GrantedAccess 0x1f3fff` on SPIDERMAN, with `SourceImage`,
  `TargetImage` and `GrantedAccess` all intact in the XML format.
- `Network_Traffic.All_Traffic` populates - a OneDrive EID 3 from `C:\Users\...\AppData` mapped
  into the model - and the C2 beacon CIM search, dead for all of v3, runs against it without
  error.

What remains is calibration, not plumbing: the C2 beacon stays unscheduled until it has a
per-environment allowlist for the legitimate software that also beacons from `AppData`
(OneDrive, Teams, browsers), which is the same posture as the uncalibrated byte-volume
threshold rather than a new blocker. (Scheduled since 3 November, with that allowlist.)
Data-model acceleration is still off; the searches use
`summariesonly=false`, so it is a performance item, not a correctness one. The forwarder
`inputs.conf` change is the one line `renderXml = 1` on the Sysmon input, applied on each host
and backed up to `inputs.conf.bak-cim` there.

The two detections that ran in the v3 lab without becoming shipped content, the JA4 C2
beacon and a large-outbound-transfer check, were written into the
[Splunk app](../detections/splunk/purple_lab) after the run rather than being deferred to
here, and the naming is settled on `Purple - ...` across the app, the Sigma pack and the case
files. What was not done is the part that needs data.

`Purple - Large Outbound Transfer` ships **unscheduled** with a placeholder threshold of
10 MB per ten minutes. That number is a guess. Windows Update, OneDrive and ordinary browser
traffic will all cross it, so enabling it as written would bury a real exfil event in its own
false positives.

> **Scheduled 28 December 2026**, at the same 10 MB. In 60 days nothing but the attack runs, one test copy and
> [Defender's uploads of the lab's own implants](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft) crossed it.

v4 measures the baseline first: `orig_bytes` per internal host per ten-minute window across a
full week of normal operation, the 95th and 99th percentiles of that distribution, and the
threshold set from the result with the measurement recorded next to it. Then the chain is
re-run and the alert is checked against a transfer that is known to be real.

Shipping an uncalibrated threshold as an enabled alert is the same failure as shipping a rule
that cannot fire, pointed the other way: one reports coverage and never speaks, the other
speaks constantly and means nothing. v3 produced an example of each.

## Logging improvement over v3

Zeek is switched to JSON output and ingested through the Splunk Add-on for Zeek, so fields
(`id.orig_h`, `request_type`, `client`, JA4, ...) are extracted by the TA instead of parsed
positionally from `_raw`. v3 queries parse the raw TSV with `rex` to show log structure;
v4 queries run against TA-extracted fields, which is the production form and survives empty
or shifted columns.

> **Deferred, 2 Nov 2026.** This is not done in v4. By the criterion below it moves no
> matrix cell - it is pipeline robustness, not a measurement - and inserting a second
> canary-and-rollout exercise ahead of the first delivered artefact is the wrong trade. The
> **unnamed risk it leaves** is recorded instead: `Purple - Sliver C2 Beacon by JA4` (scheduled)
> and `Purple - Large Outbound Transfer` both extract Zeek fields with a **positional** `rex`
> over raw TSV, so a change in Zeek's column order or output format breaks them silently rather
> than loudly. They work today and the dependency is deliberate, but it is a dependency.

## Deliberate residual gaps

Real environments are hardened unevenly. These gaps are chosen, documented as a risk
register, and are what the kill chain works through:

| Gap | Why it is realistic | Attack phase it leaves viable |
| --- | ------------------- | ----------------------------- |
| One legacy service account stays human-managed with an SPN | Applications that cannot use gMSA are the most common real exception | Kerberoasting |
| Lockout enforced, but spray stays under the threshold | One password per account per window is what real spray does | Password spray |
| WinRM left reachable east-west between workstations | the deliberate, monitored pivot the lateral-movement detection watches | Lateral movement |
| Credential Guard on one endpoint, not both | Uneven rollout is the norm | LSASS access |
| PowerShell logging on, application allowlisting off | Extremely common combination | PowerShell execution |

> **Measured, 2 Nov 2026 - the Credential Guard row cannot be built as written, and the reason
> is the one the row itself gives.** Both Windows endpoints were checked before scoping the
> control: both run **Windows 10 Pro**, and Credential Guard ships only on Enterprise and
> Education, which settles it on its own. The firmware confirms it twice over - one host is UEFI
> with Secure Boot disabled and reports `AvailableSecurityProperties {4,5,6}`, the other is on
> legacy BIOS (`Confirm-SecureBootUEFI` → `0xC0000002`) and reports `{0}`. Neither exposes
> property `1` (hypervisor support) or `2` (Secure Boot), so VBS - which Credential Guard
> requires - is unavailable on both without an edition change and a firmware conversion.
>
> The row above stands unchanged, because this is evidence **for** it rather than against it:
> Pro editions and legacy firmware are precisely why Credential Guard is not rolled out evenly
> in real estates. What changes is which control produces the split. **`RunAsPPL` (LSA
> Protection) replaces it** - a registry and GPO setting that works on Pro and on BIOS, needing
> only a restart. `CASE-04` keeps the same design, one endpoint protected and one not, and the
> question it asks gets sharper: on the protected host, does the LSASS rule still see the
> attempt, or does the attack fail while the alert stays silent?

## Planned contents

None of the files below exist yet. This is the target structure, listed so the scope is
explicit.

> **Superseded, 2 Nov 2026.** This tree is the 24 October target and is left as written. Two of
> its files now exist, and the scope has since gained two artefacts. The current structure is in
> [Revision, 2 Nov 2026](#revision-2-nov-2026---three-readable-layers-and-the-build-sequence) at
> the end of this page.

```
v4/
├── README.md                      <- this page (the only file that exists)
├── infrastructure/
│   ├── topology.md
│   ├── hardening-baseline.md      <- before / after / why, per control
│   └── logging-config.md
├── investigations/                <- the deliverable
│   ├── CASE-01-password-spray.md
│   ├── CASE-02-kerberoasting.md
│   ├── CASE-03-lateral-movement.md
│   ├── CASE-04-lsass-false-positive.md
│   ├── CASE-05-persistence.md
│   └── CASE-06-c2-beaconing.md
├── coverage-matrix.md             <- before / after hardening, per phase
└── risk-register.md               <- the residual gaps above, with rationale
```

Each case file follows one format: what the alert showed, the questions asked, the queries
run, the finding, the verdict, and the tuning or remediation recommendation.

## Addendum - reconciled from the 30 Oct 2026 v3 re-run

Everything above was written on 24 October, before the work, and is left unchanged so the
predictions stay auditable. A full live re-run of the v3 chain on 30 October surfaced two
things that change how v4 must start, neither of which is a v4 result - they are corrections
to the starting state the plan assumed.

**The NDR sensor is not reliably up, and that is a prerequisite, not a detail.** Zeek on
`security-vm` had been dead since 24 October: its capture interface `ens37` comes up `DOWN`
after a reboot, so Zeek crashes on start with `pcap_activate: device is not up`, while
Suricata on another interface keeps the host looking healthy. v4 runs the kill chain twice,
before and after hardening, and a dead NDR sensor during either run makes the coverage matrix
worthless. So a **persistent `ens37` configuration is step zero of v4**, ahead of any
hardening, and the matrix build must verify all five sources are live at the start of each run
rather than assuming it. **Done and verified across a reboot on 30 Oct** - a netplan file for
the interface plus a systemd unit for Zeek autostart, both reboot-tested, written up in
[`infrastructure/logging-config.md`](infrastructure/logging-config.md). (The promiscuous part
turned out not to need configuring: netplan 0.106 rejects the key, and Zeek sets promiscuous
itself.) The `Purple - Telemetry Gap` search does not cover this gap - it is gated to Windows
hosts - so a cross-sensor liveness check that spans the Linux NDR hosts is added to v4's
logging work.

**The password-spray residual gap is sharper than "stays under the threshold."** The row above
is about the *attack* staying under the lockout threshold, which remains true. But the 30 Oct
re-run measured the *detection* side: this estate produces only four accounts that emit a
`4771` on a spray (`jsmith` is an unknown principal and emits none; `Guest` is now disabled and
emits none), and the rule needs five. So in v4 the spray case file's coverage cell is known in
advance: the attack is viable and the detection does **not** fire, not because hardening broke
it but because the lab is one account short of the threshold. That is recorded here so the
before/after matrix reports it as a measured estate limitation rather than a hardening effect.

## Revision, 2 Nov 2026 - three readable layers and the build sequence

A scope revision, written after the 31 October ingest work closed the CIM gap and the
pre-hardening baseline was captured. It changes how v4 is organised and adds two artefacts; it
does not revise any prediction above, which stay as written on 24 October.

The reason for the change: the plan above is a single flat scope, but the work it produces is
read by three different roles, and a reader could not tell which part was addressed to them.
v4 is therefore organised into three layers, each with its own artefacts.

### Build sequence

The artefacts have a dependency order, because two of them describe the same attack run and one
of them measures a change to it:

1. **The pre-hardening baseline is captured.** All five sources were verified live -
   `WinEventLog`, `XmlWinEventLog` (Sysmon), `zeek`, `suricata`, `wazuh`, each under 15 minutes
   stale - with `Network_Traffic` populated and 17 searches loaded / 12 scheduled. Snapshotted
   as `v4-pre-hardening` across all seven VMs. This is the clean "before" state, and it answers
   the Addendum's requirement that all five sources be verified at the start of a run rather
   than assumed.
2. **The two logging gaps are closed, before the benign window and not after it.** Both are
   listed under [Logging gaps](#logging-gaps-to-close-before-the-benign-window-step-2) below.
   The `wazuh-vm` one is the reason this is its own step rather than housekeeping: that host is
   the one sensor the cross-feed liveness rule cannot see, so if it goes dark at hour 20 of a
   48-hour window, nothing says so and the window has to be run again. This is the same
   argument the Addendum makes for `ens37` being step zero, applied to the next measurement.
   Snapshot afterwards as `v4-post-logging`.
3. **A benign baseline is measured - 24 to 48 hours with no attack.** The false-positive rate
   per rule, against normal activity. It comes before hardening because three of the five
   unscheduled searches are blocked on this measurement and nothing else. See
   [Benign baseline](#benign-baseline---the-measurement-that-comes-first).
   **Results are written into `benign-baseline.md` as they are measured, not at the end.** The
   repo lives outside the VMs and survives any rollback; the Splunk index does not. Snapshot
   afterwards as `v4-post-benign`, and that - not `v4-pre-hardening` - is the rollback target
   for the hardening work, because rolling back past the benign window would erase the
   measurement and cost another 48 hours. `v4-pre-hardening` stays as the deeper fallback.

   > **Added 26 December 2026: neither is a way back for the Windows hosts any more.** The only snapshot left
   > on the three of them, read on 22 December, is `v4-pre-step9-15dec`, which already carries what step 7 left
   > behind. Where the steps below say "back to `v4-post-benign`", they describe November.

4. **The full kill chain is run against the un-hardened estate. This is the "before" column.**
   The first draft of this sequence left it out, assuming the 30 October v3 re-run could serve
   as "before" - it cannot. That run predates the 31 October CIM fix, so `Purple - C2 Beacon`
   could not fire then (`Network_Traffic` held zero events) and can now; comparing it against a
   post-hardening run would credit hardening with a change the ingest fix made, the attribution
   error this page exists to avoid. So the before-run happens **here**: after the logging
   changes, to use the same pipeline as the "after" run, and after the benign window, so no
   implant beacons while false positives are counted.
   **Two consequences.** The Windows hosts now carry attack artefacts - the persistence task
   among them - and a scheduled task left in place would make `CASE-05` measure a pre-existing
   task rather than whether ASR blocks persistence. So the three Windows hosts are reverted to
   `v4-post-benign` before hardening begins. **Rollback scope is three hosts, never seven:**
   reverting Splunk or the sensors would erase the benign measurement and this run's own
   evidence. From the moment a measurement exists, the SIEM and the sensors are not rolled back.

   > **Measured, 9 Nov 2026 - reverting a guest while keeping the indexer has three side effects,
   > and one of them was already in the before-run column.** The revert was performed and the
   > estate measured immediately afterwards:
   >
   > | Host | Timezone | UTC offset vs DC after boot |
   > | ---- | -------- | --------------------------- |
   > | SPIDERMAN | `Central Europe Standard Time` | **-0.006 s** - fine |
   > | THEPUNISHER | `Central Europe Standard Time` | **+497,404 s = 5.76 days** |
   >
   > THEPUNISHER came up on the snapshot's clock and stayed there. Kerberos tolerates five
   > minutes, so for about an hour that host **could not authenticate to the domain at all**.
   > `w32tm /config /syncfromflags:domhier /update` then `/resync /force` brought it to +1.3 s.
   >
   > **The three side effects, in order of how long they stayed hidden.**
   >
   > **1. Kerberos skew errors.** A guest booting on a stale clock emits `KRB_AP_ERR_SKEW`
   > (`0x25`) until `w32time` converges. This is not hypothetical: the before-run recorded four
   > such errors from SPIDERMAN at 09:29 on 6 November, and the week's alert history shows
   > `Purple - Spray Success` **delivered an alert** on them at 09:40 - the false positive in
   > [`#6`](coverage-matrix-1-before.md#6---spray-success-phase-2--fires-and-one-false-positive) and [CASE-01](investigations/CASE-01-password-spray-undercount.md).
   > Its cause was recorded as "clock skew" without knowing where the skew came from. **It came
   > from this procedure.**
   >
   > **2. Backdated event injection.** The reverted guest's forwarder resumes with its old
   > `fishbucket` state and the host's stale clock, so it sends events that index today and claim
   > to be from the snapshot's date. Split by `_indextime`:
   >
   > | Indexed | `_time` claimed | Events |
   > | ------- | --------------- | ------ |
   > | 3 Nov | 3 Nov 19:00-23:00 | 40,534 - the original, legitimate |
   > | 6 Nov | 3 Nov 20:38-23:00 | 14 - the previous boot did this too |
   > | **9 Nov** | **3 Nov 20:42-20:48** | **1,986 - today's revert** |
   >
   > The 1,986 sit inside a range already indexed on 3 November, so they are duplicates, and any
   > count over a window containing 3 Nov 20:42-20:48 is inflated by them.
   >
   > **No cell in this repo is affected**, and that is luck rather than design: the benign window
   > closed at 18:40 on 3 November, two hours earlier, and every before-run measurement is on
   > 6 November. The next revert could land anywhere.
   >
   > **3. The mechanism is already documented in this pack, for a different reason.**
   > `Purple - Wazuh Sensor Health` and its two siblings key on `_indextime` rather than `_time`
   > precisely because *"a forwarder restart backfills with original timestamps and erases a
   > `_time` gap retroactively."* Same mechanism. The health rules were written to survive it;
   > the revert procedure was not written to avoid causing it.
   >
   > **So the procedure gains a step, and it is not optional for the per-bundle reverts.** Before
   > reverting a Windows guest: stop its forwarder. After boot: resync the clock, verify the
   > offset against the DC, *then* start the forwarder. Done in that order there is no skew window
   > and no backdated batch. Done as it was today, every bundle rollback reproduces all three
   > effects - and the plan calls for a snapshot per bundle plus a rollback on any bundle that
   > corrupts the baseline, so this would have happened five more times.
   >
   > One finding travels with it. `#6`'s false positive is not an estate quirk to be tuned away,
   > it is **an artefact of this lab's own methodology**, and it will appear in every after-run
   > column produced by a revert until the procedure above is followed. That reframes the owed
   > fix: excluding `0x25` from the rule would hide a signal the lab itself generates, which is a
   > worse outcome than the false positive.
5. **The IR report and the hunts are written against that before-run.** They describe and
   interrogate the chain as it fires against the un-hardened baseline, so the "before" story is
   on record before anything changes. Neither waits on hardening.
6. **Hardening is applied afterwards, bundle by bundle** - the controls that survive the
   criterion below, not the full CIS sweep, and not all at once. Each bundle is followed by a
   snapshot, a **targeted re-run of only the kill-chain phases that bundle plausibly affects**,
   and one column in `coverage-matrix.md`: what still fires, what the bundle blocked for the
   attacker, and what it broke for detection. A bundle that corrupts the baseline is rolled
   back to `v4-post-benign`. The honeypot account and
   [the rule that watches it](#the-honeypot-needs-a-rule-or-it-is-just-an-account) are created
   in this step, together.

   > **Order, decided 9 Nov 2026: `1 → 2 → 4 → 5 → 3`.**
   >
   > | # | Bundle | Why here |
   > | - | ------ | -------- |
   > | **1** | Audit policy | **A control measurement.** It only *adds* events - blocks nothing, removes nothing, and no attack phase can fail because of it. The plan predicts no cell changes verdict, so **if one does, the measurement procedure is broken**, not the estate: wrong window, contaminated index, or the chain re-run differently. Worth discovering on the harmless bundle rather than on the third, with three columns already resting on it. And it has to be first for a second reason - every later column is read through the telemetry this bundle provides, so hardening first and improving audit later makes earlier columns less complete and leaves no way to separate a control's effect from a logging change. |
   > | **2** | Credential protection | `RunAsPPL` goes on one endpoint and not the other by design, so the chain still runs on the unprotected host and the pair is the measurement. |
   > | **4** | Account and Kerberos | **Blocked on one prerequisite:** `#13` must read `4768` before AES enforcement, or the bundle measures nothing. AES-only may also break Pass-the-Ticket outright, which is this bundle's clearest prediction. **Split on 10 Nov 2026 into 4a (AES-only, `MachineAccountQuota`) and 4b (Protected Users), with a measurement between them** - both controls are predicted to break phase 6, and applied together neither could be credited for it. Prerequisite cleared and 4a applied the same day. |
   > | **5** | Execution controls | ASR can **block the payload** - a legitimate result that would leave later bundles with no implant to run. So it follows the bundles that still need the chain working. |
   > | **3** | Network protocols | **Last, on blast radius.** The firewall GPO is the only control here that can sever the forwarders' path to Splunk - a bad rule costs the evidence, not just the column. Its cell is also coupled to the step 8 threshold work, so it benefits from going last. |
   >
   > The principle, stated once: **bundles that can block an attack phase go late**, so the earlier
   > ones can still run the chain they are being measured against.

   > **Prepared, 9 Nov 2026 - the index cap was raised from 20 GB to 30 GB before bundle 1, and
   > the reason is a measurement one.** Audit policy multiplies Windows event volume, and this
   > index has already lost evidence to a size cap once: the 20 October raw data rolled off while
   > `main` was capped at 500 MB, which is why several v3 numbers [can no longer be
   > re-run](../detections/README.md). Losing the before-run the same way would void the entire
   > comparison.
   >
   > Measured first, because the obvious estimate was wrong. Dividing total index size by calendar
   > days gives ~90 MB/day, which is meaningless - the lab was powered off on 4, 5 and 8 November.
   > Per **active** day:
   >
   > | Day | Events | MB |
   > | --- | ------ | -- |
   > | 3 Nov | 985,648 | **765** |
   > | 6 Nov | 753,337 | **597** |
   >
   > So ~700 MB per active day, not 90. At 19 GB free that is 27 active days un-hardened, and 5 to
   > 9 once audit policy multiplies it - too thin for five bundles plus a full re-run.
   >
   > **The cap was raised to 30 GB and not to 60**, because the Splunk VM has 48 GB of free disk
   > and a cap above available disk is not a safety margin, it is a delayed disk-full. That is
   > precisely how the Wazuh manager failed in this lab: its disk filled, `alerts.json` went to
   > zero bytes, and sixteen hours of EDR data were lost with every health check reporting
   > healthy. 30 GB leaves 19 GB of disk unclaimed.
   >
   > **And the cap is the smaller lever.** The real one is leaving `Filtering Platform Connection`,
   > `Filtering Platform Packet Drop` and `Handle Manipulation` disabled - a deliberate deviation
   > from the 24 October plan's "across all categories", recorded here as one. No shipped rule
   > reads any of them, and on a domain controller they produce tens of thousands of events per
   > hour. With them enabled neither 30 GB nor 60 GB survives the run; without them the multiplier
   > is 2-3×, which 30 GB absorbs comfortably.
   >
   > **Still unwatched:** nothing monitors the Splunk VM's own disk. `Purple - Wazuh Sensor Health`
   > covers wazuh-vm, and the indexer that holds every measurement in this repo has no rule over
   > its own storage - the same failure mode that already cost sixteen hours. On the step 8 list.
   > (Not done by 28 December, and now [in the risk register](risk-register.md#left-open-on-28-december).)
7. **One full kill-chain re-run at the end**, with the hardening in place - the pair to the before-run at step 4. That is the clean
   "after" state, and it is the column the before/after comparison actually rests on.

8. **A second benign window, with internet.** The first was measured with no outbound egress
   from the guests, which is why `Purple - Large Outbound Transfer` ships with an uncalibrated
   placeholder and `Purple - C2 Beacon`'s allowlist rests on two OneDrive binaries. This window
   calibrates both against real egress - Windows Update, OneDrive, browser traffic - and moves
   them from "threshold lab-specific" to measured. **The root cause was found on 6 November
   and is not the NAT** - see the dated note below. Step 8 now begins with that fix rather than
   with a diagnosis. **Corrected 22 December: it is the NAT**, through one IPv6
   setting, and the fix went around the fault without ending it.
   **Measured 4 Dec 2026** - the fix was applied and `#15` measured against real egress;
   see [the matrix](coverage-matrix-4-step-9.md#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026).

9. **A third kill-chain run: after hardening, with internet.** The before-run and the after-run
   were both measured with the guests' egress broken, so those two columns share that condition
   and the pair is internally consistent; step 8 fixed egress for a benign window only. This run
   re-executes phases 8 to 12 against the hardened estate with egress working, as a **third
   column that does not touch the before/after table**. Rewriting those two against a condition
   only one of them saw would destroy the comparison they exist for.

   > **Corrected 24 December.** The egress was interrupted in both runs, not absent, and the repair
   > made for step 8 did not end that. The NAT stalled
   > [on every day with data](coverage-matrix-4-step-9.md#it-was-there-on-every-day-with-data) until it was
   > repaired on 22 December: 60% of the DC's IPv4 DNS attempts had no timely reply on 6 November, and
   > 28% on 4 December. Some traffic still got through. In one test on 6 November THEPUNISHER and
   > HYDRA-DC fetched a page over IPv4 and SPIDERMAN did not. On 4 December, between the first phase of
   > step 7 and the last, Defender loaded new definitions on both workstations. So this column sets
   > steady internet against interrupted internet, and not against none.
   >
   > The definitions have moved since as well, so a change in what Defender does cannot be put down to
   > the internet alone. The same goes for any rule that reads Defender's own events. The other layers
   > do not read the definitions, and they can still record an attempt that Defender stops, as Sysmon
   > did on 4 December with
   > [the `reg save` blocked on SPIDERMAN](coverage-matrix-3-step-7.md#phase-8---lsass-access-sharpkatz-via-execute-assembly---measured-4-dec-2026).
   > But what would have followed a stopped attempt never runs, and no layer can show it.

   **It runs IPv4-only, and that is a deliberate difference rather than a load-bearing condition.**
   `ms_tcpip6` stays disabled on all three hosts, as measured on 6 December, so this run is not a
   dual-stack replication of step 7. The difference is recorded as a condition of the third column
   and it does not change phase 11 either way.

   > **The earlier version of this paragraph was withdrawn on 15 December.** It called IPv4-only
   > "load-bearing", on the reasoning that `Block-SPIDERMAN-SMB` is scoped to one IPv4 address, that
   > IPv6 SMB to SPIDERMAN matches an enabled `File and Printer Sharing` allow rule, and that
   > re-enabling the adapter binding would therefore flip phase 11 from blocked to open.
   > **Measurement says otherwise.** On 4 December IPv6 was still enabled and phase 11 was blocked in
   > **both** families: Zeek recorded three `S0` flows per family with `resp_pkts 0`, and SPIDERMAN's
   > firewall log recorded five dropped SYNs per family. Re-enabling IPv6 would not open phase 11,
   > because the `File and Printer Sharing` inbound rules were disabled in bundle 3b and IPv6 now
   > falls through to `DefaultInboundAction: Block`. The rule name was wrong as well, and no GPO is
   > involved: the block is the local rule `Block-THEPUNISHER-SMB`, inbound on SPIDERMAN. See
   > [the matrix](coverage-matrix-3-step-7.md#two-instruments-measured-15-december-agreeing-packet-for-packet).
   > **No replacement rationale is offered**, because none is supported by anything measured.

   **Ordering.** It runs before the rule fixes held for step 8, because changing the internet
   condition and the rule definitions together leaves two variables moving and neither cell
   attributable. Estate cleanup comes after it, since a revert destroys the state being measured.

   **Prerequisites measured 6 Dec 2026.** `ms_tcpip6` disabled on all three Windows hosts; DNS
   resolver order DC-first on both workstations and loopback on the DC; `SPIDERMAN` resolves to
   an `A` record at `192.168.182.138`, which closes the v3 by-name IPv6 path; `update3.exe` is
   still on disk on THEPUNISHER, as it was at step 7, but no process runs from `C:\Temp` and
   nothing holds a connection to the Kali address, so the run starts without a live implant; all
   five feeds at zero minutes staleness. And **phase 11 now has a positive control, which it did
   not have**: a powered-off SPIDERMAN returns exactly the same "The network path was not found" as
   the block does, so the symptom on its own cannot separate prevention from an absent target.
   Measured the same day, `445` is refused while `5985` and `135` both connect, and ICMP is blocked
   so ping cannot serve. Those two ports are what make the cell falsifiable and belong recorded
   beside it. **Corrected 15 December:** this passage read *"the block is outbound on THEPUNISHER"*,
   which is wrong in both direction and host, and attributed it to a GPO. The block is inbound on
   SPIDERMAN and is a local rule. The control itself is unaffected, since every failure mode here
   presents identically.

   **Added 22 December: check the NAT before the run.** `natIp6Enable` must read `0` in
   `C:\ProgramData\VMware\vmnetnat.conf` on the host. With `1` the guests lose the internet for a
   little over a minute in every five, and a run whose point is working egress would be measuring
   that. The setting is outside every snapshot, so a revert does not touch it, but a VMware upgrade
   may. [The eleven-minute test](coverage-matrix-4-step-9.md#the-test) shows a stall directly.

   **And reboot the three Windows guests, for the firewall log rather than the clock.** That log runs
   behind by the sum of the clock corrections made since the service last started, measured 22
   December: HYDRA-DC's was **37.6 s** behind three hours after its boot that day. Through step 7 it
   was **22 days** behind, and THEPUNISHER's 6 hours by night and 17 by day. A reboot clears it, but it
   grows again while the host runs, so read it at the start and at the end of the run:
   `_indextime - _time` on `sourcetype=firewall`, whose median is 5 to 18 s when there is no lag. See
   [the matrix](coverage-matrix-4-step-9.md#the-fifteen-seconds-are-in-the-log-not-in-a-clock). And suspend no
   guest during the run: at five resumes
   [the DC wrote events that Splunk never received](coverage-matrix-4-step-9.md#which-days-this-reaches-and-which-it-does-not).

   **Added 23 December: after that reboot, check the Windows logs of each host, and the pipeline rules.**
   On 22 December THEPUNISHER's forwarder gave up on its Windows logs at boot and sent none for eight
   hours, while everything else from the host kept arriving
   ([the matrix](coverage-matrix-4-step-9.md#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026)).
   At every start the forwarder gives that input thirty seconds to answer. The host's log records it 92
   times, two of them failures, and this run begins with three reboots. The check is by channel, because
   a live channel hides a dead one of the same sourcetype:

   ```spl
   index=* (host=HYDRA-DC OR host=SPIDERMAN OR host=THEPUNISHER) (source="WinEventLog:Security" OR source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational") earliest=-15m
   | stats count, max(_indextime) AS last BY host source
   | eval seconds_ago=now()-last
   | sort host source
   ```

   The pass is six rows, each no more than a few minutes old. On 23 December, after the repair, it
   returned six, from 6 to 31 s old. Where one is missing, `Restart-Service SplunkForwarder` on that
   host brings it back, and the log is read on from where it had stopped. Then, before the start and
   after the last phase, all three pipeline rules must have run and found nothing.
   `Purple - Telemetry Gap` had raised this one within ten minutes, and its seven alerts went
   unanswered:

   ```spl
   index=_internal sourcetype=scheduler savedsearch_name IN ("Purple - Telemetry Gap*", "Purple - Sensor Feed Stale*", "Purple - Wazuh Sensor Health*") earliest=-30m
   | stats latest(result_count) AS results, max(_time) AS last_run BY savedsearch_name
   | eval last_run=strftime(last_run,"%H:%M")
   ```

   The pass is three rows, each with `results` at 0, which is what it returned on 23 December after the
   repair. A missing row means that rule did not run. After the last phase, run it again with `earliest`
   at the start of the run and `max(result_count)` in place of `latest`, so that a gap which opened and
   closed during the run is not missed.

   **Added 24 December: and just before the first phase, check that no detection is already muted.** On
   9 November, after about two days powered off, Splunk ran a slot from two days earlier and alerted on
   an attack it had already reported. Each detection mutes its own repeats for 24 hours, so
   [the live attack two hours later raised no alert](investigations/CASE-09-a-stale-alert-suppressed-a-live-one.md).
   Two rules alerted that way, and one of them, `#10`, covers phase 8, where this run starts. The cause
   was not found, and the lab has been off again since 23 December. List every `Purple` rule that fired
   in the last 24 hours, with the slot it ran for:

   ```spl
   index=_internal sourcetype=scheduler savedsearch_name="Purple*" fired>0 earliest=-24h
   | rex field=sid "_at_(?<slot>\d+)_"
   | eval late_min=round((_time-slot)/60,1), ran=strftime(_time,"%m-%d %H:%M"), slot=strftime(slot,"%m-%d %H:%M")
   | table ran slot late_min savedsearch_name result_count
   | sort ran
   ```

   The pass is no detection in the list. The three pipeline rules may be there, because they fire while
   the lab is starting. A detection that is there can stay muted for the same source or host until its
   24 hours are over. Its mark does not depend on that, because a mark is always
   [read by re-running the search](coverage-matrix.md#marks). But if it then raises no alert in this
   run, that says nothing about the alerting path. The query is built from the ones in that case and
   ~~has not been run yet~~ was run on 25 December at 19:09, after two days with the lab off. It returned two rows, each on its
   own slot: `Wazuh Sensor Health` at 18:15, while the lab was starting, and `#10` at 18:20, on
   [Sysmon's own read on the DC](coverage-matrix-4-step-9.md#phase-8---lsass-access-sharpkatz-via-execute-assembly-step-9).
   No stale slot. The second row mutes that program on that host and nothing else.

   **Added 23 December: and at the end, prove that nothing is missing.** Windows numbers the records of
   each channel in order, so
   [the query for gaps](coverage-matrix-4-step-9.md#which-days-this-reaches-and-which-it-does-not), set to the
   hours of the run, shows every record that did not arrive. The pass is no row. Step 7 passes it: its
   only gaps are at two resumes, before the first phase and between the night and the afternoon.

   **Added 23 December: and read the patch level, because the update policy had been off.**
   `NoAutoUpdate` and `AUOptions` were removed on 4 December and put back on 23 December
   ([the matrix](coverage-matrix-2-hardening.md#windows-update-frozen-11-nov-2026---declared-with-its-cost)). After
   the reboot, on each of the three hosts:

   ```powershell
   $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
   $a = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
   "{0}: {1}.{2} NoAutoUpdate={3} AUOptions={4} UseWUServer={5}" -f $env:COMPUTERNAME, $v.CurrentBuild, $v.UBR, $a.NoAutoUpdate, $a.AUOptions, $a.UseWUServer
   'wuauserv','UsoSvc','WaaSMedicSvc' | ForEach-Object { "$_=" + (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$_").Start }
   "Defender " + (Get-MpComputerStatus).AntivirusSignatureVersion
   ```

   The pass is `19045.6456` on both workstations and `20348.169` on the DC, with `NoAutoUpdate` and
   `AUOptions` at `1` on all three. `UseWUServer` is `1` on the workstations and empty on the DC, where
   all three services must read `4`. The snapshot `v4-pre-step9-15dec` was taken while the policy was
   off, so a revert to it brings that state back and the policy has to be set again first. Defender's
   definitions are a different matter. Nothing pins them, and they moved 13 times since the freeze,
   each time within about twenty minutes of a boot or a resume
   ([the history](coverage-matrix-2-hardening.md#the-cost-declared-rather-than-discovered-later)). So wait half an
   hour after the reboot, write the version down for each host, and read it again at the end. On 23
   December all three were at `1.467.123.0`.

   **Added 24 December: and read that the hardening is still in place.** This run measures the hardened
   estate, and of that hardening the steps above check only the SMB block. The settings were applied
   from 9 to 11 November, and most of them have not been read since. After the reboot, on each of the
   three hosts, paste [`preflight-step9-hardening.ps1`](infrastructure/preflight-step9-hardening.ps1)
   into an elevated PowerShell window. It changes nothing. `pass` is the value the matrix recorded,
   `CHECK` is one that differs or could not be read, and `note` is one with nothing on record to
   compare it with. The run can start when no host shows a `CHECK` that is not understood. `RunAsPPL`
   on THEPUNISHER matters most, because phase 8 rests on it. On 24 December the script was tested
   against simulated hosts, where it caught each of 46 injected faults. ~~It has not been run on the real
   ones yet.~~ It ran on all three [on 25 December](infrastructure/hardening-baseline.md#step-9-pre-flight-reading-25-december-2026)
   and found three settings that had not held.

Snapshot order: `v4-pre-hardening` (done) → `v4-post-logging` → `v4-post-benign` → one per bundle.

> **Measured, 6 Nov 2026 - why the guests cannot browse, and why two earlier descriptions of it
> were both wrong.** This page and the benign baseline recorded the condition as "no internet",
> and a check on 2 November recorded the opposite, "they have internet". Neither holds. The
> measurements:
>
> | From | Query | Result |
> | ---- | ----- | ------ |
> | Kali (Linux, same segment) | `dig @192.168.182.2` and `@8.8.8.8`, UDP | answers in 11 ms and 47 ms |
> | Windows ×3 | `Resolve-DnsName -Type A @192.168.182.2`, UDP | times out on all three |
> | Windows | `Resolve-DnsName @8.8.8.8 -TcpOnly` | returns A **and** AAAA |
> | Windows ×3 | `curl -6 https://www.google.com` | fails on all three; hung **133 s** on THEPUNISHER |
> | Windows ×3 | `curl -4 https://www.google.com` | `200` in 0.5 s (THEPUNISHER), `200` in 17 s (HYDRA-DC), fails (SPIDERMAN) |
>
> **Two faults overlap.** The VMware NAT advertises an IPv6 ULA prefix with no route out - every
> IPv6 flow in Zeek carries `resp_bytes = 0` - and Windows prefers IPv6 by default, so a browser
> resolves `AAAA`, tries it, and hangs for up to two minutes before anything else happens.
> Separately, UDP/53 from the Windows hosts is lossy rather than blocked: `nslookup` answered
> after four two-second timeouts, and the same query from Linux on the same segment answers in
> 11 ms. Outbound firewall rules were ruled out - there are none enabled on any of the three.
>
> **So the honest description is neither of the two that were recorded.** Transport to the
> internet works over IPv4; name resolution and browsing do not. That is why ICMP, a TCP connect
> and 137 MB of service traffic could all be true at once while Edge showed nothing, and it is
> why the condition looked intermittent - it is.
>
> **Conditions were not uniform across hosts during the before-run.** In one minute of testing,
> THEPUNISHER fetched a page over IPv4 in half a second, HYDRA-DC took seventeen, and SPIDERMAN
> could not at all. Any before-run cell that depends on external egress carries that unevenness.
>
> **Deliberately not repaired yet.** Fixing it mid-measurement would change the estate between
> the before and after columns, so it is left as a measured condition of the before-run and
> becomes the first action of step 8. The order there is IPv6 priority first, since the Windows
> DNS client queries `A` and `AAAA` together and some of the UDP timeouts are likely that same
> dead path; the UDP/53 loss is re-measured afterwards rather than assumed to be separate.
>
> One state change did happen on 6 Nov, after phases 1-4 and 11-12 were measured:
> `Clear-DnsServerCache -Force` was run on HYDRA-DC, so names that had been resolving from its
> cache now go through the failing forwarder path. The already-measured phases are unaffected;
> the remaining ones run in a slightly worse state than the earlier ones did.
>
> **Repaired, 4 Dec 2026.** IPv6 priority: `DisabledComponents = 0x20` by GPO on HYDRA-DC, plus
> `Disable-NetAdapterBinding -ComponentID ms_tcpip6` on all three hosts. UDP/53: `8.8.8.8` as
> secondary DNS on SPIDERMAN and THEPUNISHER. Details and verification in
> [the step 8 section of `coverage-matrix.md`](coverage-matrix-4-step-9.md#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026).
>
> **The resolver order was the reverse of what both documents record - measured 6 Dec 2026.**
> `Get-DnsClientServerAddress` on THEPUNISHER returned `{8.8.8.8, 192.168.182.135}`: the public
> resolver **first**, the DC second. So every `marvel.local` lookup left the estate before falling
> back to the DC, on a domain member, which is a misconfiguration rather than a preference. The
> line above and [`coverage-matrix.md`](coverage-matrix.md) both describe `8.8.8.8` as the
> secondary; neither was measured at the time. Corrected the same day to
> `{192.168.182.135, 8.8.8.8}` and verified: `hydra-dc.marvel.local` resolves to
> `192.168.182.135`, and an unforced `curl` to a public host returns `200` in 0.36 s. SPIDERMAN
> was powered off and has not been checked - the same fix applied there on 4 Dec, so it carries
> the same doubt.
>
> **Why the adapter-level IPv6 disable has to stay - measured 6 Dec 2026.**
> `DisabledComponents = 0x20` is prefer-IPv4 only; it does not disable IPv6. Re-enabling
> `ms_tcpip6` on THEPUNISHER brought the NAT's ULA prefix straight back
> (`fd15:4ba5:5a2b:1008::/64`, by router advertisement) and an unforced `curl` to a public host
> then returned `http=000` after 30 s, while `curl -4` returned `200` in 0.42 s and `curl -6`
> failed after 168 s. So the GPO alone does not stop Windows attempting the dead IPv6 path, and
> the binding was returned to disabled. THEPUNISHER is therefore IPv4-only on the wire, and
> HYDRA-DC was checked the same day and is too (`ms_tcpip6` disabled, and its resolver is
> `127.0.0.1`, which is what a DC running its own DNS should show - the `8.8.8.8` addition was
> only ever made on the two workstations). SPIDERMAN was powered off and remains recorded rather
> than verified, on both the binding and the resolver order.
>
> **The two faults are one, and it is the NAT - measured and repaired 22 Dec 2026.** The re-measurement
> promised above is done. With `natIp6Enable = 1` the VMware NAT service stops forwarding for a little
> over a minute in every five, for every guest measured, Linux included, and for TCP as well as DNS,
> while the host itself loses nothing. The "lossy" UDP/53 was that: the replies are late, not lost. So
> the single probes in the table above, Kali in 11 ms while the Windows hosts timed out, may have
> compared two moments rather than two systems. The 4 December fix took IPv6 off the Windows hosts and
> left it on in the NAT, so the DC's own DNS stayed 30 to 40% without a timely reply on the two days
> after it. With `natIp6Enable = 0` on the host the stalls stopped. Full measurement:
> [the matrix](coverage-matrix-4-step-9.md#the-dcs-dns-replies-arrive-late-and-the-nats-ipv6-is-the-reason---measured-22-dec-2026).

**The two axes, and where they touch.** Steps 4-7 run the hardening axis: before → bundles →
after, measuring verdicts and coverage. Step 8 runs the internet axis, which calibrates
thresholds. They are mostly independent - hardening does not move a threshold - but they are
**not fully independent**, and the exception is worth naming rather than discovering. A
volume-based verdict sitting near its own threshold couples them: the firewall GPO's cell rests
on `Purple - Large Outbound Transfer` at a placeholder threshold that step 8 may move past the
transfer it is meant to catch. That cell is therefore recorded under the Phase A threshold and
annotated with the risk, which keeps step 8 free to run before or after the hardening work.

**Resolved, 4 Dec 2026.** Step 8 measured `#15` and kept the 10 MB threshold rather than moving
it - the recurring benign outlier (12.63 MB) and the lowest true positive (14.3 MB) sit 1.7 MB
apart, so no threshold choice could have separated them anyway, and the firewall GPO's cell does
not need to be revisited on that account. See
[the step 8 section](coverage-matrix-4-step-9.md#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026).
(28 December 2026: the outlier is not benign. It is [Defender uploading the implants](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft), and the threshold stays
for the same reason.)

### Before-run detection measurement, 6 Nov 2026 - two cells closed, and a false-positive source the benign window could not see

The before-run at step 4 was executed on 6 November. Two cells were closed afterwards from the
blue side; what follows is the measurement, not the chain.

**The JA4 C2 rule fires on one endpoint and is silent on the other, and the threshold is why.**
The fingerprint hard-coded in `Purple - Sliver C2 Beacon by JA4 Fingerprint` matches the one this
run produced exactly - `t13i131000_f57a46bbacb6_e5728521abd4`, no drift from v3. Twelve TLS
handshakes carry it, every one of them to the Sliver host at `192.168.182.133` and nothing else:

| Host | Handshakes | Window | Mean interval | Jitter | Rule |
| ---- | ---------- | ------ | ------------- | ------ | ---- |
| SPIDERMAN (`.138`) | 11 | 12:04:15-12:09:15 | 30.0 s | 23.9 s | fires |
| THEPUNISHER (`.137`) | 1 | - | n/a | n/a | silent |

`where count > 5` separates them, and it is right to: one handshake has no interval, so there is
nothing to call beaconing. The distinction worth recording is that **the evidence covers both
endpoints while the alert covers one.** The v3 finding that a single JA4 links both hosts still
holds - it is visible in the fingerprint and invisible in the alert. Read off the alert alone,
half of it is lost. The fingerprint is the pivot; the rule is a threshold sitting on top of it,
and the two answer different questions.

> **Corrected 26 December 2026.** "It is right to" does not stand. THEPUNISHER's one handshake opened a session
> that held for 9.2 hours. And SPIDERMAN's 30.0 s and 23.9 s are two processes read as one, each reconnecting
> every 60.0 s. See [the matrix](coverage-matrix-5-after-the-runs.md#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session).

**`ja4` is not a field in this pipeline.** This Zeek build ships `ja4d.log` (DHCP, 1,640 events)
and `ja4ssh.log` (SSH, 69) but no `ja4.log`; the TLS fingerprint is appended as a column to
`ssl.log`, and the forwarder delivers Zeek's TSV, so Splunk extracts no `ja4` field at all. The
shipped rule works because it matches the fingerprint as a bare string in `_raw` - that is why it
is written that way rather than as a field comparison. Any search that wants to *group* by
fingerprint needs a `rex` first, which is how the table above was produced. The move to JSON
through the Splunk Add-on for Zeek, already noted in `savedsearches.conf`, is what retires that.

**LSASS access: the rule caught the dump, and the beacon was not the caller.** `SharpKatz` ran
through Sliver's `execute-assembly`, which executes in a sacrificial process, so the beacon path
`C:\Temp\GlobalProtect_Update.exe` never appears as `SourceImage`. Searching for it returns
nothing, and a cell written from that search would have read as a miss when the rule had in fact
fired. What fired:

| Time | Host | SourceImage | GrantedAccess |
| ---- | ---- | ----------- | ------------- |
| 6 Nov 17:06:07 | THEPUNISHER | `notepad.exe` | `0x1f3fff` |

One event. The paired `0x1410` read 294 ms earlier is below the rule's mask list and correctly
does not fire. **`Purple - LSASS Access` = M, detects.**

**Running the rule over a week turned up a false positive the benign baseline could not have
seen.** Over seven days it returns four rows, not one:

| Time | Host | SourceImage | GrantedAccess | Verdict |
| ---- | ---- | ----------- | ------------- | ------- |
| 30 Oct 22:59:43 | HYDRA-DC | `C:\Windows\Sysmon64.exe` | `0x1FFFFF` | benign - Sysmon itself |
| 31 Oct 19:20:12 | HYDRA-DC | `C:\Windows\Sysmon64.exe` | `0x1FFFFF` | benign - Sysmon itself |
| 31 Oct 20:52:56 | SPIDERMAN | `powershell.exe` | `0x1f3fff` | pre-dates the before-run |
| 6 Nov 17:06:07 | THEPUNISHER | `notepad.exe` | `0x1f3fff` | true positive |

`Sysmon64.exe` is not in the exclusion list, and it reads LSASS on the DC with the widest mask
there is. Both occurrences follow a Sysmon service start on HYDRA-DC by about a minute:

| HYDRA-DC Sysmon `Started` (EID 4) | LSASS read follows | Delay |
| --------------------------------- | ------------------ | ----- |
| 30 Oct 22:58:42 | yes, 22:59:43 | +61 s |
| 31 Oct 19:18:56 | yes, 19:20:12 | +76 s |
| 6 Nov 09:50:46 | no | - |

Seven starts were logged in the window; the four on SPIDERMAN and THEPUNISHER produced nothing,
so this is DC-only. **The mechanism is not pinned down.** Two of three DC starts produced a read
and the third did not, and the shipped
[Sysmon config](../config/sysmonconfig.xml) cannot be the reason - its `ProcessAccess` is an
`include` on `TargetImage` alone, with no `SourceImage` filter, so the new config logs
`Sysmon64.exe` exactly as the old one did. Correlated with a DC Sysmon start, not caused by one
as far as this measurement can say.

> **Qualified, 9 Nov 2026 - those two deltas are index time, not event time.** Both
> `Sysmon64.exe` reads and all three `Started` events dated 30-31 October arrived on the
> **pre-renderXml** source, `WinEventLog:Microsoft-Windows-Sysmon/Operational`, and the app's
> [`props.conf`](../detections/splunk/purple_lab/default/props.conf) sets
> `DATETIME_CONFIG = CURRENT` on exactly that stanza - Splunk stamps those events with the moment
> it indexed them, not the moment the host wrote them.
>
> So `+61 s` and `+76 s` are **indexing separation.** Both events travelled the same forwarder in
> sequence, so the ordering is almost certainly real; the magnitude is not evidence. The
> correlation stands, the precision does not, and "about a minute" should be read as "in the same
> forwarder batch".
>
> **Nothing measured on 6 November is affected.** `WinEventLog:Security` was never in that stanza,
> and Sysmon has arrived as `XmlWinEventLog:...` since the 31 October cutover, which the stanza does
> not match. Every before-run timestamp - the roast convergence across three sensors, the 11 ms
> between `4768` and `4769`, the 294 ms LSASS pair - is real event time.
>
> **And the stanza is now inert, which is its third state.** v3 found it
> [keyed on a sourcetype this forwarder never emits](../detections/README.md), so the fix it
> documented had never applied. It was re-keyed on `source::` in `2b070eb` and did apply. Then the
> renderXml rollout on 31 October renamed the source, and it stopped matching again - **fixed and
> obsoleted within days, for unrelated reasons.** It is not harmful: its purpose was to paper over
> clocks that drift when a VM resumes, which is the problem the revert procedure above now solves
> properly. It should be deleted rather than re-pointed, and that goes on the step 8 list.
> (28 December 2026: it is still in the file, matches nothing, and [does no harm there](../detections/README.md).)

**What this does to the benign baseline's claim.** [The baseline](benign-baseline.md) recorded
this rule as clean across 78,495 `EventCode=10` reads, and that is still true *of its window* -
2 Nov 18:40 to 3 Nov 18:40 - which is exactly the problem. That window contains no Sysmon
restart, and every occurrence of this false positive tracks one. A 24-hour sample cannot see a
reader that only appears around an administrative event it does not
contain. The measurement was honest and the number is right; the sentence
it supports is "none in twenty-four hours", not "zero false positives", and those are different
claims. The before/after comparison depends on the difference, because **the hardening bundles
will restart Sysmon and reboot the DC repeatedly** - so this row can reappear in the after-run
column, where reading it as credential theft would be a false attribution of exactly the kind
this page exists to prevent.

The fix is held rather than applied: adding `Sysmon64.exe` to the exclusion list now would change
the rule between the before and after columns. It goes in with the step 8 recalibration,
alongside the `Large Outbound` threshold, and the after-run is read with this row known.

The 31 Oct `powershell.exe` event is **not** a before-run artefact - it falls six days earlier,
on the same evening as the rollout and canary work, and **it is unexplained.** `0x1f3fff` from
PowerShell is not something to wave through, and nothing measured here says which it was: a test
trigger from that evening's verification, or a real read nobody chased. It is listed rather than
dropped so that anyone re-running this rule over a week-long window neither credits it to the
chain nor assumes it was accounted for. Resolving it needs the `CallTrace` and the parent process
from the raw event, which is a hunt for `hunts/` rather than a cell in this matrix.

(28 December 2026: it is most likely the test trigger. [The write-up of that evening](#rolled-out-and-verified-31-oct-2026---the-cim-gap-is-closed)
records a read made on purpose on SPIDERMAN with the same mask, and was committed six minutes after this event. The raw
event was not opened, so this is a match and not a proof.)

**A second-order finding: most of the exclusion list does no work.** Cross-reading the nine
`SourceImage!=` exclusions against the masks those processes were observed using since the
31 October cutover, only three can ever reach the rule's mask list at all:

| Exclusion | Masks observed | Reaches the mask list? |
| --------- | -------------- | ---------------------- |
| `wininit.exe` | `0x1000000`, `0x1fffff` | yes - load-bearing |
| `csrss.exe` | `0x1fffff` | yes - load-bearing |
| `wazuh-agent.exe` | `0x1000`, `0x1410`, `0x1fffff` | yes - load-bearing |
| `svchost.exe` | `0x1000`, `0x3000`, `0x100000`, `0x101000` | no |
| `taskmgr.exe` | `0x1000`, `0x1400`, `0x1410` | **yes - see the correction below** |
| `WmiPrvSE.exe` | `0x1000`, `0x1400`, `0x1410` | no |
| `MsMpEng.exe` | `0x1000`, `0x1010`, `0x1400`, `0x1410`, `0x1418`, `0x101000`, `0x3600` | no |
| `vmtoolsd.exe` | `0x1000`, `0x1400`, `0x1410` | no |
| `MRT.exe` | never observed | untested |

The list was tuned against a draft that did not filter on `GrantedAccess`; once the mask filter
went in, five entries stopped mattering and one was never exercised, while the one process that
demonstrably needs excluding is absent. **This is an inference from one week of observed
behaviour, not a proof.** `svchost.exe` is entitled to open LSASS with a wider mask than it
happened to use here, so the redundant entries are cheap insurance and are not being deleted -
the actionable half of this finding is the missing entry, not the surplus ones.

> **Corrected, 9 Nov 2026 - the `taskmgr.exe` entry is not surplus, it is a bypass.** The
> paragraph above classified it as redundant because across a week this estate's Task Manager
> never opened LSASS with a mask in the alert list. That was true of observed behaviour and wrong
> about the process's capability.
>
> Measured while verifying LSA Protection for bundle 2: an administrator used Task Manager's
> built-in **Create dump file** on `lsass.exe` on SPIDERMAN. It succeeded, wrote
> `lsass.DMP` to disk, and Sysmon recorded it:
>
> | `_time` | Computer | SourceImage | GrantedAccess |
> | ------- | -------- | ----------- | ------------- |
> | 9 Nov 20:30 | SPIDERMAN | `C:\Windows\system32\Taskmgr.exe` | **`0x1fffff`** ×2 |
>
> `0x1fffff` **is** in the rule's mask list. The rule was then run verbatim over that window and
> **returned nothing**, because `SourceImage!="C:\\Windows\\System32\\taskmgr.exe"` removes it
> first.
>
> So `#10` has a complete bypass. A full credential dump, using a signed in-box Windows tool, on
> a host where the rule is scheduled and enabled, produces no alert. And it is not an obscure
> path - dumping LSASS through Task Manager is a documented technique precisely because the
> binary is built in and commonly allowlisted.
>
> **The correction is about method as much as content.** The earlier classification came from
> cross-reading observed masks against the rule's list - reasoning over data rather than testing
> the control. The entry looked harmless because nothing on this estate had used Task Manager
> that way in the sample. One deliberate exercise of the capability inverted the conclusion.
>
> The fix is not simply deleting the exclusion: Task Manager polls LSASS constantly at
> `0x1000`/`0x1400`/`0x1410`, which is why it was excluded at all. It needs to be excluded by
> mask rather than by name - or the rule needs `CallTrace`, which separates a dump from a poll
> regardless of which binary made it. Held for step 8 with the rest.

**Phases 3 and 9b were not executed, and are N/E in both columns rather than silent.** The
decision rule stands: a phase runs in the before-run only if a shipped rule measures it *and* the
after-run will run it too. Dropping them from one column alone would make the comparison
asymmetric, so they are dropped from both. `Purple - SAM Hive Dump` and the LOLBin branch carry
no verdict in v4 - unmeasured, with the reason named, which is not the same as untested.

> **28 December 2026.** 9b was run after all, [in step 7](coverage-matrix-3-step-7.md#phase-9b---sam-hive-dump-thepunisher-frankcastle---measured-4-dec-2026) and
> [in step 9](coverage-matrix-4-step-9.md#phase-9b---sam-hive-dump-thepunisher-frankcastle-step-9), and `Purple - SAM Hive Dump` fired both times. What stays true is that it has no before-run
> to be compared with. Phase 3 was not run.

### Revised, 7 Nov 2026 - what the before column changed about three of the five bundles

The predictions in [the controls table](#which-hardening-controls-stay-and-the-rule-that-decides-it)
were written on 24 October against rules nobody had measured. The before-run measured them, and
three bundles now have a prediction that is wrong, incomplete, or testable in advance. Recorded
here **before** the bundles run, because discovering it mid-run would leave the comparison unable
to say whether a cell moved for the reason claimed.

**Bundle 4, Account and Kerberos - the AES prediction tests a rule that cannot see the
condition.** The table says `Purple - RC4 Anomaly (post AES enforcement)` *"goes schedulable and
returns only the legacy `SQLService` tickets"*.
[CASE-03](investigations/CASE-03-rc4-wrong-message-type.md) measured why that cannot happen: the
rule reads `EventCode=4769`, and this estate's RC4 arrives in `4768` - two tickets on the attack
path, one of them eleven milliseconds before the alert that did fire. **Enforcing AES changes
nothing this rule can observe**, before or after, so a `✗ silent → ✗ silent` row would read as a
detection failure and prove nothing.

Two consequences for this bundle:

1. The rule has to carry `4768` before its post-enforcement test means anything. That fix is
   owed and held; **it must land before this bundle, not after**, or the bundle's own column is
   uninterpretable.
2. The bundle gains a prediction it did not have, and a better one: **AES enforcement should
   break Pass-the-Ticket outright.** (**Qualified 10 Nov 2026: only at the fourth lever - the DC's
   own machine Kerberos policy. The three Active Directory levers are preferences and the KDC
   issues RC4 on demand under all of them. See [the matrix](coverage-matrix-2-hardening.md#bundle-4a-measured-10-nov-2026---the-rc4-was-never-a-misconfigured-account-it-was-the-domain-default).**) `Rubeus asktgt` presenting an RC4 key to a KDC that enforces
   AES has nothing to negotiate. So phase 6 has two questions in the after-run rather than zero -
   does a rule catch the attempt, and does the attempt still work. A phase with no coverage at all
   becomes the bundle's clearest measurement.

**Bundle 2, Credential protection - the `RunAsPPL` risk is now measurable in advance.** The table
already names it: the attack fails on the protected host, and *"the risk is that it also goes
silent, because the `GrantedAccess` a PPL-denied open returns may not be in the rule's measured
mask list."* That was the right worry and it was unquantified.

The mask list is now known exactly - `0x1438`, `0x143a`, `0x1f0fff`, `0x1f1fff`, `0x1f2fff`,
`0x1f3fff`, `0x1fffff` - and so is the full distribution of masks this estate's benign processes
produce, from [the `#10` cell](coverage-matrix-1-before.md#10---lsass-access-phase-8--fires). So the test does not have to wait for the
bundle's re-run: **apply `RunAsPPL` on the one endpoint, attempt the LSASS open, and read the
`GrantedAccess` directly.** If it is outside the list, the silence is predicted rather than
discovered, and the cell can be marked as *attack blocked, detection blind* instead of as a
regression.

**Bundle 3, Network protocols - "the rule goes silent" is wrong.** The table predicts the firewall
GPO's default-inbound Block kills the IPv6 SMB copy, so
`Purple - Large Outbound Transfer` *"goes silent"*. (**The mechanism in that prediction is also
wrong - measured 10 Nov 2026: the default-inbound Block does not kill the IPv6 copy. Disabling the
workstations' `File and Printer Sharing` inbound rules does. See
[the matrix](coverage-matrix-2-hardening.md#bundle-3b-measured-10-nov-2026---the-default-block-prediction-was-wrong-and-the-instrument-had-to-be-found-first).** The conclusion below stands either way, for a reason unrelated
to which control closes the path.)
[CASE-06](investigations/CASE-06-exfil-uncalibrated-threshold.md) measured that the rule also
fires on 12.5 MB of ordinary Microsoft HTTPS, which the GPO does not touch - it blocks inbound,
and this is outbound to a Microsoft address.

So the honest prediction is **the rule stops returning the exfiltration rows and keeps returning
the benign one.** The cell reads `fires → fires`, with different contents, and a reader comparing
only the verdicts would conclude the bundle did nothing. The cell has to record *what* fired, not
just whether something did - which is a change to how this one is written down, not to the bundle.

> **28 December 2026.** "The benign one" was [Defender uploading the implant to Microsoft](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).
> The advice in the paragraph above holds, and this is the best example of it: the cell did record what fired, and
> the name it recorded was still wrong.

**Bundles 1 and 5 stand as written.** Audit policy improves event completeness and moves no
verdict, and no ASR rule targets scheduled-task creation, so the persistence cell is unchanged
unless the prevalence rule blocks the payload. PowerShell script-block logging arrives as a second
source on the `\Updater` cradle, corroborating `#9` rather than replacing it, exactly as predicted.

**One ordering consequence, which is the practical output of this section.** The general rule in
this build sequence is that no rule changes between the before and after columns. Bundle 4 is the
exception and it has to be stated as one: `#13` needs `4768` before AES enforcement is applied, or
that bundle measures nothing. Every other owed fix still waits for step 8.

### Why the per-bundle runs are targeted, and what that costs

Targeted runs per bundle plus one full run at the end produce the same final comparison as five
full runs, and still attribute which bundle moved which cell. Two costs, recorded here rather
than discovered later:

**Un-run cells are unmeasured, not unchanged.** A phase not re-run after a bundle has a cell
that is not evidence the bundle left it alone - it is simply not measured. Two marks:

| Mark | Meaning |
| ---- | ------- |
| **M** | Measured - the phase was re-run after this bundle and the result recorded |
| **→** | Not re-measured; the value is carried forward from the previous column |

Every cell in the final full-run column is measured; a phase no bundle touches reads
`→ → → → →  M`. Without this distinction the matrix would claim more than was measured, which
for a before/after artefact is the one failure that voids it.

**Targeted runs miss cross-bundle regressions.** The most interesting result in work like this
is a bundle breaking a detection it has no obvious relationship to - SMB signing or NTLMv2-only
changing what Zeek can parse, or an ASR rule suppressing a process-creation event a rule keys
on. A targeted run does not look there, so it will not see it. The final full run does catch it,
but without attribution: the regression shows up against the baseline and has to be bisected
back to its bundle by re-running candidates. That is an accepted cost of the cheaper scheme, not
an oversight.

The coverage matrix is the only artefact that spans before and after, and it is built
incrementally rather than written at the end.

### Which hardening controls stay, and the rule that decides it

The five bundles above were scoped by what a CIS-aligned baseline contains - the right way to
describe a baseline, the wrong way to decide what this lab spends time on, because the
residual-gap register is built so that every kill-chain phase stays viable. The effect here
lands on **telemetry**, not on whether the attack succeeds, so a control earns its place only
if it changes what a detection sees.

**The criterion: a control stays if a rule can be named whose before/after cell it moves.**

Naming the rule is not enough on its own - the page's own standard is that predictions go on
record before the measurement, so each retained control also carries the direction it is
predicted to move. Writing that column is what exposed the lockout row below.

| Control | Rule whose cell it moves | Predicted outcome | Stays |
| ------- | ------------------------ | ----------------- | ----- |
| Advanced audit policy | all of them - it generates the events the rules key on | no rule changes verdict; event completeness improves and SACL telemetry becomes available with no rule yet keyed on it | yes |
| AES-only Kerberos | `Purple - RC4 Anomaly (post AES enforcement)` and Sigma rule 2 | ~~RC4 Anomaly goes schedulable and returns only the legacy `SQLService` tickets~~ - **wrong three times over; see the dated correction below.** Measured outcome: RC4 Anomaly returns **zero** rows, but only because no client asked for RC4 - the KDC still issued it on demand until the DC's own Kerberos policy was set, and rule 2's "enforced" zero-FP property only holds from that point | yes |
| Account lockout / FGPP † | `Purple - Verify Account Lockout (post FGPP)` | **does not fire** under the spray the register specifies - see below | yes † |
| `RunAsPPL` split (one endpoint, not both) | the LSASS access rules - `CASE-04` | attack fails on the protected host; the **risk is that it also goes silent**, because the `GrantedAccess` a PPL-denied open returns may not be in the rule's measured mask list | yes |
| PowerShell script-block / module logging | the PowerShell execution rules | existing rules unchanged - they key on `4688` and Sysmon; `4104` arrives as a second corroborating source | yes |
| Defender ASR rules | the persistence cell | **unchanged unless the prevalence rule blocks the payload** - no ASR rule targets scheduled-task creation | yes |
| `ms-DS-MachineAccountQuota=0` | none - kept only because it is one setting | - | no cell |
| Firewall GPO (`MARVEL-Firewall-Baseline`) | `Purple - Large Outbound Transfer` | the IPv6 SMB copy succeeds today and the rule returns it at the placeholder threshold; the GPO's default-inbound Block covers every address family, so the copy fails and the rule goes silent - **but see the threshold risk below** | yes |
| LLMNR / NBT-NS / mDNS / WPAD disabled | none - no Responder step in this chain, no rule for it | - | dropped |
| LDAP signing and channel binding | none | - | dropped |
| SMB signing required, SMBv1 removed | none | - | dropped |
| IPsec domain isolation (Connection Security Rules) | none - prevention only | - | dropped |
| LAPS | none - local-admin reuse is not a path this chain takes | - | dropped |
| gMSA for service accounts | none - the legacy SPN account is a documented exception anyway | - | dropped |

† **The lockout row is not a v4 change at all**, which is a different thing from moving no
cell. The `Strong-Users` fine-grained policy has been in force since 4 June 2026; the row and its
prediction are left as written because the correction below is what the prediction column exists
to produce. See [the dated note](#deliberate-residual-gaps).

> **Corrected 24 December: two rows marked "dropped" were applied after all, and a third is only half
> known.** The table is the plan of 24 October and is left as written; "dropped" describes that plan,
> not the estate. Bundle 3a applied two of these on 10 November, as
> [the matrix records](coverage-matrix-2-hardening.md#bundle-3a-measured-10-nov-2026---two-test-designs-failed-before-one-worked).
> After it, no LLMNR or NBT-NS came from any of the three Windows hosts, nor any mDNS that could be
> tied to them, and `wpad` resolved to a dead address. On the DC `LDAPServerIntegrity` and
> `LdapEnforceChannelBinding` were both set to `2`. The SMB row is the half-known one: SMBv1 was
> already removed from all three hosts, and signing was already required on the DC, but on the two
> workstations the matrix records signing as missing before 3a and has no reading after it. None of
> these settings has been read again since 10 November. (They were read [on 25 and 26
> December](infrastructure/hardening-baseline.md#why-the-three-did-not-hold-read-26-december-2026). Signing is required on both
> workstations. `LDAPServerIntegrity` and LLMNR had gone back, and group policy has held them since 28 December.)

One "no cell" entry remains and is labelled rather than quietly counted: `MachineAccountQuota=0`,
kept because it is one setting and leaving a known privilege-escalation path open to save thirty
seconds would be silly.

**The firewall GPO moved out of "no cell" on 5 Nov 2026**, on evidence the benign window produced
by accident. Its reason used to read "the lateral path is deliberately unchanged" - the IPv6
finding disproves that. A 100 MB copy from THEPUNISHER to `\\SPIDERMAN\BenignShare` resolved
over IPv6 and went through, while the same copy by IPv4 address was refused: the v3 rules are
scoped to single IPv4 addresses. Zeek logged it, and `Purple - Large Outbound Transfer` now
matches IPv6 sources while its `resp_h` exclusion is IPv4-only, so SPIDERMAN's IPv6 address is not
excluded and the rule returns the row. ~~The v4 GPO's default-inbound Block is not scoped to an
address or a family, so it closes the path the per-address rules missed.~~ Inbound enforcement and
egress observation sit on the same flow, so there is no direction mismatch: block the connection
and the bytes never accumulate.

> **Corrected 10 Nov 2026 - the struck sentence is false, and it was tested directly.** With
> default-inbound Block applied on all three hosts, SMB from THEPUNISHER to SPIDERMAN measured
> IPv4 **blocked**, IPv6 **open**, by name **open**. The default is consulted only when no rule
> matches; the 17 enabled `File and Printer Sharing` inbound rules matched, and an allow rule is
> still a match. **A default cannot close a path that an allow rule holds open.** Disabling those
> rules - scoped to the service, so family-agnostic by construction - closed all three paths while
> leaving WinRM 5985 open, which is the lane the lateral-movement case needs. The cell's outcome is
> unchanged; the control that produces it is not the one named here.

**The risk this cell carries, stated beside it.** The threshold is still the uncalibrated 10 MB
placeholder, and two effects push the same way:

- **Phase B may calibrate it above this transfer.** Real Windows Update or OneDrive traffic can
  put hundreds of megabytes into a ten-minute bucket. If the measured threshold lands above
  53.5 MB, volume detection misses this exfil whatever the GPO does, and the cell flips for a
  reason that has nothing to do with hardening.
- **Zeek under-reads these bursts by about a third.** The same copy carried 26.9 MB of
  `missed_bytes` against 53.5 MB counted - 80.4 MB observed of a 100 MB file. A threshold
  calibrated from Zeek counts and applied to Zeek counts is internally consistent, but its
  effective real-world trigger point is roughly **1.9× its nominal value**: 10 MB nominal needs
  about 19 MB of actual traffic.

The cell is recorded under the Phase A placeholder threshold and carries both caveats. The rule
is also still `enableSched = 0` (scheduled since 28 December 2026); that does not empty the cell,
because every measurement in this
lab is made by re-running the search over the window rather than by reading alert history - the
benign baseline was measured exactly that way. So the with-internet window is **not** a
prerequisite for this cell and the ordering stays free.

**Attribution is settled before the run, not during it.** The workstations' IPv6 source addresses
rotate - THEPUNISHER sent from `...:5cc0` and thirteen minutes later from `...:91d0`, both temporary
addresses - so the transfer cannot be tied to a host by address the way the IPv4 rules do. The
before-run and after-run both attribute by the `fd15:4ba5:5a2b:1008::/64` prefix plus correlation
with the host's `4624`/`5140` on the Windows side, and the same method is used in both columns.

**The lockout row needs its own correction, and it is the reason the prediction column exists.**
An earlier version of this table justified keeping lockout by naming
`Purple - Verify Account Lockout (post FGPP)` as the rule whose cell it moves. That checked only
that the rule exists, not that it would fire. The search is `EventCode=4740` - *account was
locked out* - and the residual-gap register above commits to a spray that "stays under the
threshold." Under that spray no account locks, no `4740` is written, and the cell reads
unchanged both before and after. Naming a rule is not the same as moving its cell.

The fix turns it into a measurement rather than dropping it: the **after-run adds a deliberate
spray burst that crosses the threshold**, on one account, alongside the under-threshold spray
the register specifies. Then the register's claim is measured instead of asserted - at N-1
attempts the spray is invisible and at N the account locks and `4740` fires - and the matrix
carries the boundary rather than a blank. The under-threshold case stays exactly as predicted:
viable and undetected.

> **Measured, 2 Nov 2026 - the lockout is already in force, so it is not a hardening change.**
> A fine-grained password policy, `Strong-Users`, has existed since 4 June 2026 (v2 era) and
> applies to `Domain Users`: minimum length 14, lockout after 5 failures in 30 minutes for 30
> minutes, maximum password age 42 days. So the over-threshold burst would lock the account and
> write `4740` in the **before**-run too. The lockout cell does not move between the columns,
> `Purple - Verify Account Lockout (post FGPP)` is mis-described as "absent pre-hardening", and
> the register's "lockout enforced" row is the current state rather than a planned one. The
> burst stays in both runs, as a measured boundary, not as a hardening effect.
>
> The 42-day maximum age was checked against every account the chain depends on: `SQLService`,
> `pparker` and `fcastle` all have `PasswordNeverExpires`, so no attack step can fail on an
> expired password mid-v4.

The dropped controls are all prevention whose effect no shipped rule measures. They are correct
hardening in a real estate; here they would cost the most, carry the most risk, and change
nothing that can be shown. This cuts the hardening work from roughly 10-14 hours to about 6
without giving up a cell.

**AES-only does not make Sigma rule 2 an anomaly detector - it already is one.** Over 30 days
this domain issued 1,649 service tickets, every one of them `0x12` (AES-256), and zero RC4, so
the rule fires on nothing benign today. What AES-only changes is narrower:

- **Prevention:** an explicit RC4 downgrade currently succeeds - the v3 Pass-the-Ticket step
  obtained a `4768` TGT at `0x17`. ~~Under AES-only it is refused everywhere except the legacy
  account.~~ **Corrected 10 Nov 2026: there is no RC4 legacy account.** See below.
- **Detection:** rule 2's zero-false-positive property moves from accidental to enforced. Today
  nothing happens to use RC4; afterwards policy forbids it. A baseline can drift, a policy
  cannot.
- **And one rule becomes schedulable at all:** `Purple - RC4 Anomaly (post AES enforcement)`
  counts every `0x17` regardless of SPN ownership, which is not a usable alert while RC4 is
  permitted. Its own description is "after AES enforcement every `0x17` is an anomaly -
  threshold inverts."

**Corrected 10 Nov 2026, on applying bundle 4a - this row was wrong three times over, and the
third error was mine rather than the register's.**

1. **Wrong message type.** [CASE-03](investigations/CASE-03-rc4-wrong-message-type.md) found the
   rule read `4769` while this estate's RC4 arrives in `4768`. Fixed and verified on the running
   instance before 4a was applied, since otherwise the bundle measured nothing.
2. **Wrong account model.** "Refused everywhere except the legacy account" assumed `SQLService`
   was an RC4 exception. **It was not - it already held `msDS-SupportedEncryptionTypes = 16`,
   AES256 only, before the 6 November run.** `SQLService` is this estate's legacy exception in the
   *gMSA* sense, a human-managed account with an SPN; it was never an RC4 exception. The two were
   conflated. There is no RC4 exception in this domain.

   The RC4 came from `krbtgt` holding `0` against an absent `DefaultDomainSupportedEncTypes`, so
   the built-in `0x27` default applied - and `0x27` permits RC4. One DC registry value, not an
   account property, and invisible in every per-account listing.

   That correction produced a replacement prediction - **`#13` returns zero after enforcement,
   not "only the legacy tickets"** - and on 10 November that is what it returned, against a control
   showing 56 tickets in the same window, all `0x12`. **That reading is superseded by item 3 and
   is kept here only so the sequence of errors is legible.**

3. **And that zero was wrong too - the third error on this one row, found the same day.** The 56
   tickets proved the population existed. They did not prove RC4 was refused, **because not one of
   those 56 requests had asked for RC4.** The zero measured what Windows clients prefer, not what
   the KDC permits.

   With a client pinned to RC4-only as a test rig, the KDC **issued nine RC4 tickets** - six TGTs
   and three service tickets, every one `Result_Code 0x0` - *after* `DefaultDomainSupportedEncTypes`
   was set to `0x18`. Setting `msDS-SupportedEncryptionTypes = 24` on `krbtgt` changed nothing
   either. **The Active Directory attributes are preferences, not prohibitions.** Only the fourth
   lever - `SupportedEncryptionTypes = 0x18` in the DC's **own machine Kerberos policy** - actually
   refuses RC4, and when it does the authentication falls back to NTLM and succeeds while the
   Kerberos evidence stops existing entirely.

   > **Corrected 28 December 2026.** The first of these levers [was not tested after
   > all](coverage-matrix-2-hardening.md#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour): its
   > value was written where the KDC does not look for it, and the `0x27` above belongs to an update this DC does
   > not have. That the DC's own policy refuses RC4 stands, and step 7 measured it again.

**So the schedulability claim in the bullet above does not survive as stated.** It is true only
from lever 4 onward, and for a different reason than "there is no exception to allowlist": after
lever 4 the rule is silent because the condition is **prevented**, not because it is anomalous, and
a silence that means "prevented" cannot be told from one that means "not looked for". Before lever
4 the rule is not schedulable at all - RC4 remains obtainable by anyone who asks for it, so every
`0x17` is still a live finding rather than an anomaly against an enforced baseline.

**The full measurement, all four levers and what lever 4 cost, is in
[the matrix](coverage-matrix-2-hardening.md#bundle-4a-measured-10-nov-2026---the-rc4-was-never-a-misconfigured-account-it-was-the-domain-default).** The first reading of bundle 4a is left on that page struck
through rather than deleted, because the error it makes - reading an absence as a control - is the
one this whole column exists to guard against.

### Benign baseline - the measurement that comes first

Every detection in this repo has been tested against an attack. **None has been measured
against normal activity**, which is the first question anyone running a SOC asks, because alert
fatigue is what kills detection programmes.

So before the hardening work: let the lab run **24-48 hours with no attack at all** - then run
all scheduled searches over that window and count how many times each fired. The output is a
false-positive rate per rule, which is a table this kind of portfolio almost never has.

**The benign activity has to be generated, not waited for.** Seven VMs left powered on and idle
produce near-silence, and a window of silence measures nothing - it just returns zero for every
rule and invites exactly the wrong conclusion.

And the activity list cannot be generic, because under the convention below a rule whose
false-positive source was never touched is reported as unmeasured however long the window ran.
So the list is derived per rule, from what that rule actually keys on:

| Rule being calibrated | Its false-positive source | What has to run during the window |
| --------------------- | ------------------------- | --------------------------------- |
| `Purple - C2 Beacon from User-Writable Path` | processes sending traffic from `Temp` / `AppData` / `ProgramData` / `Users\Public` | OneDrive sync, browser auto-updaters (Chrome and Edge both live in `AppData`), any updater left enabled |
| `Purple - Kerberoasting User-SPN Ticket (etype-agnostic)` | legitimate service tickets for SPNs held by user accounts | **repeated, periodic authentication to `SQLService` from a user account** - see below |
| `Purple - Large Outbound Transfer` | legitimate bulk **egress** - the search sums `orig_bytes`, what an internal host sends | uploads to the share or to cloud storage, and the initial sync of a sizeable folder. **Not a download:** that is almost all `resp_bytes` and never touches this rule's source |

The first and third happen by themselves once the machines are genuinely in use. **The middle
one does not**, and it is the trap: a `4769` for a user-held SPN will not occur spontaneously in
a quiet lab, so if nobody touches that service the rule reads zero after 48 hours and is
reported as unmeasured. That is the rule the zero/unmeasured distinction was introduced for.
Worse, its blocker is specifically "an allowlist of routinely requested SPNs" - an allowlist
that cannot be built from a window in which no SPN was routinely requested. The baseline would
run successfully and leave the rule exactly as unschedulable as before.

Three things about that middle row are easy to get wrong:

- **The requestor has to be a user principal.** The rule excludes machine requestors twice
  over, `Account_Name!="*$"` and `Account_Name!="*$@*"`, because on `4769` the requestor arrives
  as `principal@REALM`. Authenticating from a machine or service context produces events the
  rule filters out, which is indistinguishable from having generated nothing at all.
- **A natural rate cannot be measured for an SPN with no real consumer.** `SQLService` is the
  human-managed legacy account from the residual-gap register; whatever frequency the window
  shows is the frequency that was deliberately generated, not the domain's own. So the allowlist
  for it is built on **identity** - which principals legitimately request which SPNs, and what
  the event looks like when they do - and not on a rate threshold. `benign-baseline.md` records
  that those tickets were generated rather than observed, because citing a self-chosen number as
  an environment's normal rate is the error this section exists to prevent.
What runs during the window is recorded in `benign-baseline.md` next to the counts, because the
counts only mean something in terms of what was exercised. (The honeypot SPN, created later at
step 6, is the one documented exception to the zero/unmeasured convention - see
[the honeypot rule](#the-honeypot-needs-a-rule-or-it-is-just-an-account).)

**Window length, reconciled.** The 24 October text specifies "a full week" for the
outbound-transfer percentiles; this revision specifies 24 to 48 hours, and the cost is stated
rather than hidden. 48 hours gives roughly 288 ten-minute windows per host, so a p99 sits two or
three samples from the maximum - a near-maximum, not a tail estimate. The threshold is therefore
set from the **95th** percentile with the sample count beside it, shipping in the
"threshold lab-specific" state. A week would give a defensible p99 and is not worth five more
days ahead of the first artefact.

The app ships 18 searches with 13 scheduled, and **none of the five unscheduled ones is blocked
on a missing idea** - each is blocked on a measurement or a setting. A sixth is missing entirely:

> **Resolved, 3 Nov 2026.** The benign window closed and two of these were unblocked by it, so
> the live app now runs **18 searches with 15 scheduled**. `C2 Beacon` and the etype-agnostic
> `Kerberoasting` rule are scheduled with the allowlists the window measured. Three remain
> unscheduled: `Large Outbound Transfer`, `Verify Account Lockout (post FGPP)` and
> `RC4 Anomaly (post AES enforcement)`.
>
> **One row below is wrong and is left as written.** `Verify Account Lockout` is listed as
> blocked on "the lockout policy not being applied yet". It was already applied - the
> `Strong-Users` fine-grained policy has been in force since 4 June 2026, which the window
> found. That rule is schedulable now and its cell does not move between the before and after
> columns at all. See the dated note under [Deliberate residual gaps](#deliberate-residual-gaps).
>
> **A second row below is now stale, 4 Dec 2026.** `Large Outbound Transfer`'s row says it is
> unblocked by "a measured byte threshold, not the placeholder 10 MB" - as if measuring it would
> produce a different number to schedule on. Step 8 measured it and kept the placeholder value:
> the recurring benign outlier (12.63 MB) and the lowest true positive (14.3 MB) sit 1.7 MB apart,
> so no threshold choice separates them, and the rule stays `enableSched = 0` on purpose - a row
> needs destination attribution, not just the number, before it can be judged. See
> [the step 8 section of `coverage-matrix.md`](coverage-matrix-4-step-9.md#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026).
>
> Results and allowlists: [`benign-baseline.md`](benign-baseline.md).
>
> **All of them are scheduled, 28 Dec 2026.** The app ships and the instance runs
> [24 searches, 24 scheduled](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026). The target below, "19 searches shipped, 19 scheduled", is met with five more
> than it counted on, and each one has [its end state](coverage-matrix-5-after-the-runs.md#the-end-state-of-every-search). The
> "recurring benign outlier" above was [Defender uploading this lab's implants](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).

| Unscheduled rule | Blocked on | Unblocked by |
| ---------------- | ---------- | ------------ |
| `Purple - C2 Beacon from User-Writable Path` | an allowlist of legitimate `AppData` egress | benign baseline |
| `Purple - Kerberoasting User-SPN Ticket (etype-agnostic)` | an allowlist of routinely requested SPNs | benign baseline |
| `Purple - Large Outbound Transfer` | a measured byte threshold, not the placeholder 10 MB | benign baseline |
| `Purple - Verify Account Lockout (post FGPP)` | the lockout policy not being applied yet | hardening (lockout) |
| `Purple - RC4 Anomaly (post AES enforcement)` | RC4 still being permitted | hardening (AES-only) |
| `Purple - Honeypot SPN Ticket Request` | the rule does not exist yet, and neither does the account | hardening (honeypot) - see below |

The benign baseline calibrates the first three; the two cheap Kerberos/account settings unblock
the next two; the last is written with the honeypot it watches. Taken together the target for v4
is explicit and measurable: **19 searches shipped, 19 scheduled**, with none left in the
ship-but-never-fire state that v3 produced two examples of. Each rule ends in one of three
states, not two:

| End state | Meaning |
| --------- | ------- |
| Scheduled, threshold measured | the benign window exercised this rule's false-positive source and the number holds |
| Scheduled, threshold lab-specific | calibrated here, but the window could not represent a real estate - carries a note saying so, and saying what to re-measure |
| Deleted | the rule is wrong, not merely uncalibrated |

The middle state exists on purpose. Deleting a conceptually sound detection because a seven-VM
lab could not calibrate it would be a loss dressed up as discipline.

#### The honeypot needs a rule, or it is just an account

The hardening baseline above adds "a honeypot service account with an SPN that is never
legitimately used: any Kerberos request for it is malicious by definition." **No such rule
exists** - `detections/` has nothing keyed on a honeypot or decoy SPN, in any of the three
formats. An account created without the rule is a decoy nobody watches, which is worse than not
setting the trap: it reads as coverage and provides none. So it is scoped now as the nineteenth
search, `4769` where `Service_Name` is the honeypot SPN, and three things make it unlike every
other rule in the pack:

- **No threshold** - one hit is the alert; the legitimate rate is zero by construction.
- **No exclusions.** The Kerberoasting rule filters machine requestors because there a machine
  asking for a service ticket is ordinary. Here a computer account requesting the honeypot SPN
  is as suspect as a user, so the rule excludes nothing.
- **An unexercised zero is its measurement** - silence is the expected result, which is why the
  zero/unmeasured convention does not apply to it.

It belongs to step 6, since it cannot exist before the account does. The two are created
together and neither ships without the other.

> **Built 28 December 2026, account and rule together**, in the change window and not in step 6. The account is
> `svc_sqlreport`, the rule has no threshold and no exclusions, and
> [a test request for its ticket raised the alert](coverage-matrix-5-after-the-runs.md#the-honeypot-exists-and-so-does-its-rule). It was not in place during any of the runs,
> so no cell of the matrix can claim it.

#### What this measurement cannot claim

A false-positive rate measured here is **not** one measured in production, for a specific
reason rather than as a disclaimer: three Windows hosts and a handful of accounts generate a
fraction of a real estate's benign noise. `Purple - C2 Beacon` is the clearest case - its false
positives come from legitimate `AppData` egress (OneDrive, Teams, browsers), so with few users
and almost no SaaS traffic an allowlist derived from this window is **incomplete by
construction**. The same holds for `Purple - Large Outbound Transfer`, whose threshold reflects
this segment and nothing else.

So **a zero means one of two different things** and they must not be collapsed: the rule had the
opportunity to fire and did not, or nothing exercised its false-positive source at all. The
second is not a clean rule but an unmeasured one - the distinction the matrix draws with `M` and
`→`. The baseline table therefore records, per rule, whether the window exercised what that rule
keys on, and a rule whose source was never exercised does not graduate to "threshold measured"
on the strength of a zero.

This repo has paid for that distinction once. `Purple - Spray Success` shipped with two claims
that were "reasoned about rather than executed," and running the query on 29 October showed both
were wrong - the rule had been passing on a coin flip, and a quiet day measured it at 1 true
positive and 4 false where the reasoning predicted none. An unexercised zero is the same failure
pointed the other way: a number that looks measured, from a process that never tested what it is
cited for. Stating the limit beside the table rather than after it is the difference between a
measurement and a claim.

No new attack techniques are added in v4. The chain already covers spray, Kerberoasting, LSASS
access, lateral movement, persistence, C2 and exfil; another technique would add volume, not
argument. One item is noted as optional and last: `T1003.006` (DCSync) sits at score 50 in the
[ATT&CK layer](../detections/attack_navigator_layer.json) because the SharpKatz attempt failed
at the DRS bind with RPC 1825, and the `4662` detection for it is already written in
[v2's playbook](../v2/03_detection_playbook.md). Making that attempt succeed would convert a
scored-50 cell to a measured one, but it is RPC troubleshooting rather than new detection work,
so it ranks below everything above.

### Logging gaps to close before the benign window (step 2)

Both are defects this repo found and recorded itself, and leaving them recorded-but-open is
worse than not having found them:

- **~~`wazuh-vm` is not covered by the cross-sensor liveness rule.~~ Closed, 2 Nov 2026 - and the
  remedy written here was wrong.** This gap gated the benign window: a 48-hour measurement is
  only worth the wait if a sensor going dark inside it is noticed while it happens, and
  `wazuh-vm` was the one host where it would not be. The fix prescribed above was "a second
  heartbeat feed brings it under the rule." **It does not.** A 60-second timer feed cross-checked
  against an event-driven one makes legitimate quiet look like an outage, and the measurement is
  concrete: with `wazuh-manager` active and healthy, `alerts.json` was observed going **431
  seconds** without a write, against readings of 0-8 seconds minutes earlier. At the shipped
  20-minute threshold a longer quiet stretch would eventually fire that rule with nothing wrong.
  The feed was the right idea and the cross-check the wrong instrument. So the heartbeat got its
  own search, `Purple - Wazuh Sensor Health (single-feed host)`, **verified by trigger across all
  three states** - empty on a healthy stack, `manager=inactive` at `hb_age_min=0.7` with the
  manager stopped (which is the proof it separates a dead manager from a dead host), clear again
  on restart. Its `alerts_age_sec` branch is deliberately **not** a firing condition: one sample
  is not a threshold, so the benign window measures the natural quiet distribution first.
- **~~The `security-vm` forwarder ingests Zeek's bookkeeping files.~~ Closed, 2 Nov 2026.**
  Measured before touching it: 141 distinct sources in 24 hours, about **70 of them not logs** - under 1% of events but half the source cardinality. And `*.log` alone was **not** the right
  filter: `.rotated.*` carry no extension so a whitelist drops them, but `stdout.log` and
  `stderr.log` do end in `.log` and are process output, so the stanza needs a blacklist too.
  `stderr.log` is routed to its own `zeek:stderr` sourcetype rather than discarded - it is where
  the `pcap_activate` message from the six-day Zeek outage sat unread. **Verified by probe with
  a positive control:** of three files written at once, `probe_control.log` arrived and the two
  junk-pattern files did not; without that control two absences would equally have meant the
  forwarder had stopped scanning. Details in
  [`infrastructure/logging-config.md`](infrastructure/logging-config.md).

Both are configuration changes inside the VMs, so they are made **before** `v4-post-logging`.
Made after it, a rollback would silently undo them.

### Layer 1 - triage (`investigations/`)

The case-file format above stands, with three elements made mandatory in every file:

| Element | What goes in it |
| ------- | --------------- |
| TP/FP decision | True positive or false positive, with the evidence that decided it |
| Severity | The severity assigned, and why it was raised or lowered from the alert default |
| Escalation | What L1 hands to L2: the open questions, the artefacts collected, the scope still unknown |

The Escalation section is the one that matters. The format above ends at the verdict and the
remediation, which is where most written triage stops; the handoff is the part of the L1 role
hardest to demonstrate on paper.

**Three case files, not six.** The 24 October tree lists `CASE-01` to `CASE-06` - six new
narratives about a chain [v3](../v3/) already documents in seven. The Escalation format is a
different demonstration from those files, not a duplicate, but three demonstrate it in full.
Named here so the scope is not left to interpretation:

| File | Why this one |
| ---- | ------------ |
| `CASE-02-kerberoasting.md` | AES-only Kerberos plus the legacy-account exception - the clearest policy-driven change in the set |
| `CASE-04-lsass-false-positive.md` | `RunAsPPL` on one endpoint and not the other is a measurable split (Credential Guard was scoped first and [is not available on these hosts](#deliberate-residual-gaps)), and the LSASS rule's benign reads are already measured (`WmiPrvSE.exe`, `wazuh-agent.exe`), so the TP/FP decision has real evidence behind it rather than a staged one |
| `CASE-05-persistence.md` | persistence is one of only two phases with no row in the residual-gap register. The uncertainty is narrower than an earlier draft of this table claimed: no ASR rule targets scheduled-task creation, so the cell is predicted unchanged unless the prevalence rule blocks the payload the task launches - which is the thing the case file measures |

Dropped: password spray (the Addendum establishes its detection outcome in advance, so there is
nothing to find), lateral movement (deliberately unchanged - WinRM stays open), and C2
beaconing, whose interesting work is the benign-baseline calibration below rather than a triage
narrative.

### Layer 2 - hunting and incident response

The layer the plan above does not cover at all. Two new artefacts.

**`v4/hunts/` - two to three hunt files.** Hypothesis-driven, not alert-driven: each starts from
a claim about attacker behaviour that can be proven or disproven, and states the hypothesis, the
query and why that source, the finding including a negative one, and the recommendation - a
rule, a hardening change, or "no action, hypothesis disproven."

**The selection rule is to hunt the gaps, not the wins.** A hunt that re-describes an alert that
already fired is triage in reverse; Kerberoasting and the JA4 fingerprint both fired in v3 and
are already case files. The two gaps this page has measured are the real material:

- **Spray detection by a signal other than the `4771` count.** The Addendum establishes that the
  shipped rule cannot fire here - the estate is one account short of the threshold - so that
  question is closed and is not the hunt. The open question is whether the spray is detectable
  at all by a different signal: source-address correlation across multiple accounts within a
  window, or `4625` failure patterns, neither of which depends on the account count. If a signal
  exists, it is a rule; if none does, the negative result is what makes the matrix cell honest.
- **C2 beaconing from an allowlisted path.** `Purple - C2 Beacon` ships unscheduled because
  legitimate software beacons from `AppData` too. The hypothesis is that a beacon there is
  separable from OneDrive, Teams and browser traffic by behaviour rather than by location -
  JA4 fingerprint rarity, connection-interval regularity, bytes-out to bytes-in ratio. The
  finding is the allowlist the rule needs before it can be scheduled.

A hunt that disproves its hypothesis, or proves a gap is real, is a complete hunt file: a
negative result naming a concrete gap beats a positive one repeating a rule already known to
work.

**`v4/incident-report.md` - one IR timeline for the before-run.** One narrative, not a set of
alerts: an executive summary for someone who will not read the rest; a timeline correlated
across all five sources; blast radius, separating what was compromised from what was reached but
not compromised and what was never touched; which single source would have been insufficient
alone; containment, in the order done and what that order cost; and the gaps found, including
the two hunted above. This is incident scoping, not triage, and it must not restate the case
files - a case file answers "is this real," the IR report answers "how far did it go."

### Layer 3 - detection engineering

Unchanged in content. `detections/` and the Sigma pack stay as they are, plus the nineteenth
search below. `coverage-matrix.md` is produced by steps 4, 6 and 7, not before them, and carries
the `M` / `→` marks so a reader can tell a measured cell from a carried-forward one. No CI
pipeline - the matrix carries the argument on its own.

### Current structure - changes to the 24 October tree

Rather than restate it: `README.md` and `infrastructure/logging-config.md` now **exist**;
`investigations/` holds **three** files (`CASE-02`, `CASE-04`, `CASE-05`) instead of six; and
three paths are **added** - `hunts/` (L2, 2-3 files), `incident-report.md` (L2, one correlated
timeline) and `benign-baseline.md` (the FP rate per rule, what the window exercised, and what it
cannot claim). Everything else in that tree stands as written.

> **Added 24 December.** `infrastructure/topology.md` exists now, and so does
> `infrastructure/hardening-baseline.md`; step 9's readings are now recorded in it. The last file of that
> tree, `risk-register.md`, was written at the end of step 9.

Three case files, two to three hunt files, one IR report, one benign baseline. Three clean
layers beat three half-finished ones; once these exist, all 19 searches have reached one of the
three end states above, and the matrix is filled through the hardening run, v4 is closed.

> **Built, 7 Nov 2026 - eight case files rather than three, and the numbering is fresh.** The
> prediction above is left as written. What step 5 actually produced:
>
> | Planned | Built |
> | ------- | ----- |
> | `investigations/`, 3 files, reusing the v3 numbers `CASE-02`/`04`/`05` | **8 files, numbered `CASE-01`-`CASE-08` from scratch** |
> | `hunts/`, 2-3 files | 2 files |
> | `incident-report.md` | as planned |
>
> **Why eight.** The plan sized `investigations/` by the three v3 case files whose techniques the
> chain repeats. The before-run produced eight cells with a finding worth a file, and five of
> them are about defects the v3 cases could not have anticipated because the rules did not exist
> yet - a rule pointed at the wrong Kerberos message, an alert that cannot name the account it
> fired on, two C2 rules that each cover one endpoint, a scheduled rule in no inventory, and
> three consecutive chain steps with no alert between them. Writing three would have meant
> dropping findings to match a count.
>
> **Why fresh numbering.** Reusing `CASE-02`/`04`/`05` would tie a v4 file to the v3 file for the
> same technique, and none of the eight is a continuation of its v3 counterpart -
> [`CASE-01`](investigations/CASE-01-password-spray-undercount.md) is about telemetry that cannot
> count, where v3's spray case was about a threshold. A reader following `CASE-05` across versions
> would find two unrelated arguments. The v3 set stays [where it is](../v3/investigations/) and is
> linked from the cases that build on it.
>
> The end-state claim above still holds: every shipped search now has a measured cell, a case
> file, or a stated reason it has neither.

> **Read against the definition, 28 December 2026.** "Once these exist, all 19 searches have reached one of the three
> end states above, and the matrix is filled through the hardening run, v4 is closed."
>
> | Asked for | State |
> | --------- | ----- |
> | three case files | nine, [`investigations/`](investigations/) |
> | two to three hunt files | two, [`hunts/`](hunts/) |
> | one IR report, one benign baseline | [`incident-report.md`](incident-report.md), [`benign-baseline.md`](benign-baseline.md) |
> | every search in one of three end states | [24 of 24](coverage-matrix-5-after-the-runs.md#the-end-state-of-every-search): nine measured, fourteen with values that belong to this lab and a note on what to measure again, the honeypot as the exception named above, and none deleted |
> | the matrix filled through the hardening run | [three runs, side by side](coverage-matrix.md#consolidated-verdicts---before-step-7-step-9-side-by-side). Phases that were not run read `N/E`, and the reasons are written beside the table |
>
> Met, then, on every line, and **v4 is closed**. What that does not promise is that nothing is left to do: phase 3 never ran in v4, the
> firewall policy was never built as one policy, and [the matrix](coverage-matrix-5-after-the-runs.md#what-this-day-does-not-show) lists what the last
> day did not show. Those are recorded as gaps and not counted as done.
