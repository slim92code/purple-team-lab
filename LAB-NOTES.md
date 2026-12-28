# Lab notes - the long version of the front page

> This was the front page until 28 December 2026. It is kept whole, with its dates, its corrections and the notes on
> method. The short version is [README.md](README.md).

I built an Active Directory lab (`MARVEL.LOCAL`), ran each attacker technique against it, and
then tested whether the detection could actually fire. Several could not. One was bound to a
rule group that does not exist. One waited for an event this domain never produces. One
filtered on a field whose format it had guessed wrong, and one correlated two event types
whose address field is written two different ways. Each is written up as a finding rather
than quietly fixed.

Detection-as-code lives at the repo root. Each lab iteration has its own folder.

Status: [v2](v2/), [v3](v3/) and [v4](v4/) complete. v4 was closed on 28 December 2026: its
[predictions are on record](v4/README.md), all five hardening bundles are applied and measured
per-bundle, and the kill chain was run and measured three times: before hardening (6 November),
after it (4 December), and, for phases 8 to 12, again with steady internet (25 and 26 December). The rule
changes held back for that comparison are deployed.

Built and measured by me. Details in [Notes](#notes).

**Short on time?** [CASE-05](v3/investigations/CASE-05-lsass-access.md) follows one alert to
the end and finds five separate reasons the EDR stayed silent.
[The v3 findings](v3/README.md#findings) are the rules that did not work and how each was
measured.

## Detection-as-Code

| Asset | What it is |
| ----- | ---------- |
| [`detections/sigma/`](detections/sigma) | 13 vendor-agnostic Sigma rules: 10 host, 3 network/Zeek |
| [`detections/wazuh/local_rules.xml`](detections/wazuh/local_rules.xml) | 7 Wazuh rules: LSASS detection, built-in false-positive tuning, scheduled-task gap, and pipeline-health (alert-delivery) monitoring |
| [`detections/splunk/purple_lab/`](detections/splunk/purple_lab) | Deployable Splunk app, 24 saved searches, all scheduled (deployed to the instance 28 Dec 2026, which `\| rest` confirms at 24/24 - [see detections/README.md](detections/README.md) for the count over time and the sourcetype breakdown). Scheduled detections ship with alert trigger and throttle settings; add your own notification action |
| [`detections/attack_navigator_layer.json`](detections/attack_navigator_layer.json) | MITRE ATT&CK Navigator coverage layer, 15 techniques across v2 and v3 |
| [`config/`](config/) | Sysmon config including the `NetworkConnect` gap fix, and what the hosts actually run |

## Lab iterations

| Version | Detection stack | Status |
| ------- | --------------- | ------ |
| [v2](v2/) | Sysmon + Splunk SIEM | Complete. [Playbooks and screenshots](v2/README.md) |
| [v3](v3/) | + Zeek/Suricata NDR, Wazuh EDR | Complete. [Summary](v3/README.md), [technical report, 32 pp. (EN)](v3/Purple_Team_Report_v3_EN.pdf) |
| [v4](v4/) | v3 stack on a hardened, CIS-aligned baseline | Complete. [Plan and measurements](v4/README.md), [before/after matrix](v4/coverage-matrix.md), [case files](v4/investigations/), [incident report](v4/incident-report.md) |

### v2 - baseline

Domain controller plus two domain-joined Windows 10 endpoints. Sysmon and a Splunk Universal
Forwarder on each host, audit policy enforced via GPO. Eight-phase kill chain with Defender
enabled throughout.

Main finding: default Sysmon did not log `NetworkConnect` for a bare `C:\Temp`, so a C2
beacon from that path went unrecorded. Closed with a behavioral detection keyed on process
location rather than filename.

### v3 - network and host detection layers

Zeek + Suricata for network detection and Wazuh for host EDR, added on top of the v2 stack.
The kill chain was re-run and each phase checked against all five sources.

Findings:

- Zeek recorded a spray attempt the Windows log never did, because an unknown-principal
  attempt produces no `4771`.
- One JA4 TLS fingerprint linked Sliver C2 beacons across both endpoints.
- Four separate Wazuh problems: scheduled-task creation scored the same for a malicious and
  a benign task; a Sysmon ingestion gap left the EDR blind on two of three hosts (since
  closed), one of them a DC whose own Sysmon log holds 43,683 events the agent never reads;
  the built-in credential-access rule fired 32 times at level 12 with all 32 benign; and the
  console itself stopped indexing behind a single corrupted shard, and stayed blind for
  about ten hours of running time while every health check it has reported healthy.

The custom rule written to close the second one bound to a Wazuh group that does not exist,
so it loaded, reported as coverage, and was discarded. `wazuh-analysisd -t` had been printing
the warning the whole time. The replacement rules are tuned against 935 real LSASS reads
sampled from the host, which took a draft that would have alerted 90 times (89 benign) down
to one. Each rule is verified by a targeted trigger, with two negative tests.

Auditing the repo afterwards turned up three more of the same kind, this time in the
shipped content rather than in the lab:

- The [Sysmon config](config/) here shipped `ProcessAccess` as an empty `include`, which logs
  nothing. The host that produced the LSASS evidence was the one that had been hand-edited;
  the host documented as a blind spot was running this baseline correctly.
- The [Zeek Kerberoasting rule](detections/sigma/v3_ndr.yml) excluded machine accounts with
  `endswith: '$'`, but Zeek writes `THEPUNISHER$/MARVEL.LOCAL`, so the filter never matched.
  The field format was visible in a screenshot already in the write-up.
- The Splunk app's `props.conf` was keyed on a sourcetype this lab's forwarder never emits,
  so the timestamp fix it documents was never applied.

All three are fixed and described where they happened. None were found by reading the rule.

Seven [alert-triage case files](v3/investigations/) cover the chain phase by phase: the
alert, the questions asked, the queries run, the verdict, and the tuning that follows. Three
of them are about detections that did not work.

### v4 - the same chain on a hardened baseline

[`v4/README.md`](v4/README.md) scopes a rebuild of the v3 stack on a
hardened baseline (advanced audit policy, credential protection, network-protocol hardening,
account and Kerberos policy, execution controls), after which the same kill chain was re-run
to produce a before/after detection-coverage matrix. The deliverable is a set of alert-triage
case files rather than an attack narrative.

The plan was committed before the work. The deliverable is a before/after comparison, so the
predictions and the residual-gap list had to be on record first.

What was done is both halves of the comparison. Before hardening: the NDR sensor made
reboot-durable, a CIM sourcetype defect found and fixed on the ingest path, the pre-hardening
baseline verified across all five sources and snapshotted, a 24-hour benign window measured per
rule, and the kill chain run against the un-hardened estate with each detection cell measured.
**All five bundles have since been applied and measured** - audit policy, credential protection,
account and Kerberos, execution controls and network protocols, three of them split in two so that
controls predicted to break the same thing could be told apart. The full kill-chain re-run and the
second benign window followed on 4 December. In both runs the internet kept dropping out, for a
reason found and repaired on 22 December, so phases 8 to 12 were run a third time on 25 and 26
December, with steady internet, and every verdict came out the same. On 28 December everything held
back for the comparison [was applied in one day](v4/coverage-matrix.md#change-window-28-december-2026).
Each measurement is in its own dated section on that page, kept separate from the 24 October predictions.

**Three of the five bundles turned out to be substantially already applied**, which changes what
this project measures. The "before" column was not describing an un-hardened domain but a
partly-hardened one whose hardening nobody had inventoried. The useful question it answers is
therefore not "does hardening improve detection" but **"what does an estate actually run, versus
what its own documentation says it runs"** - and every instance of the gap was found by measuring
rather than by reading a plan.

The [before/after coverage matrix](v4/coverage-matrix.md) has a column for each run. The first covers fifteen
attack-facing searches, twelve measured against the un-hardened estate and three not executable,
each cell carrying the query that produced it and the raw result. The second was measured on 4
December, after hardening, and the third on 25 and 26 December. Written against the first: nine
[alert-triage case files](v4/investigations/), two [hunts](v4/hunts/), and one
[incident report](v4/incident-report.md) that scopes how far the intrusion got rather than
re-litigating each alert.

The headline from the incident report is not a detection gap. Six attacker actions raised correct
alerts within minutes; none produced a response, because the pack ships alert tracking and no
notification action - so the estate detected the intrusion in thirty-seven minutes and let it run
for another six hours. (That is Splunk. Wazuh raised a level 10 alert eight minutes earlier, and nobody read that one
either.) The second finding, as first written, was that the chain alerted at its ends and
not its middle: a stolen ticket, a lateral session and an internal data pull fired nothing. A second
reading of the same logs on 26 December changed that. The lateral session had raised an alert in Wazuh at
a level nobody reads, the data pull was an implant being delivered and Defender removed it, and of the
three only the stolen ticket had no alert in any layer. The same reading found a real gap in its place: both C2 rules count reconnects, and
[three live C2 sessions of 9 to 14 hours](v4/coverage-matrix.md#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) were seen by neither.
Since 28 December one of those two rules needs only a single connection.

~~Seven~~ Eight of the twelve fire. The useful number is that **four of those ~~seven~~ eight are defective in ways a
tick in the column would have hidden** - one cannot say which account was locked, one fires on
benign clock skew, one has a gap in its allowlist, one is on an uncalibrated threshold ~~a single
Windows download clears~~. (28 December: what cleared it was not a download but
[Defender sending the implant itself to Microsoft](v4/coverage-matrix.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).)
~~None of the five silent cells is silent because the rule is wrong, which
is the opposite of the v3 result: these fail by being imprecise rather than broken, and that is
harder to see from a verdict alone.~~ One of the four silent cells is silent because the rule is wrong: `#13`
[read the wrong Kerberos message](v4/investigations/CASE-03-rc4-wrong-message-type.md). The rest is imprecise rather than
broken, and that is harder to see from a verdict alone. (Counts corrected 28 December 2026.)

~~Three of the four~~ Two of the three false positives share a cause worth naming on its own. Each is
triggered by a condition the 24-hour benign window did not contain - a Sysmon restart, a fourth
OneDrive binary, ~~real internet egress~~ - so the baseline that measured "zero false positives across
78,495 reads" measured that correctly and still supports a narrower claim than it was read as making.

**One finding recurs across the hardening work and is worth stating on its own.** Repeatedly, across
different products (the [matrix](v4/coverage-matrix.md) enumerates the instances), a control
reported success and held no state: a Splunk rule correct on disk and
stale in memory until reloaded; a domain-wide Kerberos setting that ~~turns out to be a *preference*
the KDC overrides on request~~ was written where the domain controller [does not look for
it](v4/coverage-matrix.md#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour) (corrected 28 December
2026); `Add-MpPreference` storing ASR rules nowhere and returning no error;
three Windows services that cannot be configured even by an administrator; and a firewall log
enabled on every profile, watched by the forwarder, writing into a directory that does not exist.
**The interface that reports success is not the interface that holds the state** - and in every
case the only way to tell was to measure the effect rather than read the setting.

## Notes

**On method.** I built the lab, ran the chain, ran every query and deployed every fix.
Auditing the content afterward surfaced several detection bugs, kept here as findings rather
than quietly fixed: the Zeek filter that could never match, the correlation that split on an
IPv6-mapped address, and the empty `ProcessAccess` include.

The same audit also argued for things that were false - that an AES Kerberoast cannot trip an
event named `weak_encryption`, and that one host's Sysmon events could not have come from a
deploy that had not run. Both were well argued and both were wrong. What settled them was counting
the events by timestamp and reading `sysmon64 -c` off the host, and both reversals are written
up where they happened ([Suricata](v3/README.md#what-weak_encryption-actually-fires-on),
[Sysmon](config/README.md)). A review is a hypothesis; the estate is what decides it.

**On the commit history.** The work came first and the repository second. The v2 lab was
built and run in June 2026: the Splunk screenshots in [`v2/`](v2/) carry 1 June timestamps,
and the [walkthrough](https://www.youtube.com/playlist?list=PLL1zKaMLDyG24fX3g8Ck42y_e6nPrRU4-)
was recorded and uploaded that month, which is a date stamped by someone other than me. The
v3 kill chain was run on 20 October 2026. This repository was created in June 2026 but the
files were only uploaded that October, so the history begins at that import rather than at
the lab, and the first bulk commit is it. Everything after it is ordinary work, including the
corrections, which are kept rather than squashed because several of them are the point.

**Video.** A [ten-part walkthrough](https://www.youtube.com/playlist?list=PLL1zKaMLDyG24fX3g8Ck42y_e6nPrRU4-)
covers the v2 chain end to end.

---

Stevan Mrkšić, self-taught, Belgrade. [LinkedIn](https://www.linkedin.com/in/stevan92mrksic/)

**Training, all TCM Security.** Completed: SOC 101, SOC 201, Detection Engineering for
Beginners, Practical Windows Forensics, Practical Ethical Hacking. In progress: Practical
Malware Analysis and Triage.
