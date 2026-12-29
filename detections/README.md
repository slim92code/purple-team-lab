# Detections - Detection-as-Code

Vendor-agnostic detections (Sigma) + a deployable Splunk pack, version-controlled.
Shared across the whole lab and grown per iteration: v2 added the host rules, v3 added
network (Zeek) rules and Wazuh custom rules.

```
detections/
├── sigma/
│   ├── sigma_rules.yml              # 10 host rules (Windows/Sysmon), source of truth
│   └── v3_ndr.yml                   # v3 - 3 network rules (Zeek: krb5, conn, ssl/JA4)
├── wazuh/
│   └── local_rules.xml             # v3 - 7 rules: LSASS access + 92900 tuning + 60228 gap + pipeline-health
└── splunk/
    ├── purple_lab/                  # deployable Splunk app -> copy to etc/apps/
    │   ├── default/
    │   │   ├── app.conf
    │   │   ├── savedsearches.conf   # 24 searches, all scheduled, macro-free (2 CIM, 16 Windows, 3 Zeek, 3 pipeline health); the instance runs the same since 28 Dec 2026
    │   │   ├── props.conf           # Sysmon timestamp fix (lab_issues.md #10), keyed on source::
    │   │   └── transforms.conf      # windows_hosts lookup used by the Telemetry Gap search
    │   ├── lookups/windows_hosts.csv
    │   └── metadata/default.meta
    └── cim-acceleration/            # apply to Splunk_SA_CIM (see Install below)
        ├── datamodels.conf          # accelerate Endpoint + Network_Traffic
        └── macros.conf              # point CIM index allowlists at index=main
```

## Install (works out-of-the-box)

Alerting is an Enterprise feature. On Splunk Free the app installs and every search runs on demand, but
[alerting is not available](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configure-splunk-licenses/about-splunk-free),
so nothing alerts on its own. That is the difference between the two lab versions: v2 ran on Free and is
documented as queries, v3 runs on Enterprise and its alerts fire on schedule. Check which you have
with `| rest /services/licenser/groups | table title, is_active`.

The lab's own licence is Splunk Developer Personal, valid to **29 March 2027**. Without a new one after that
date the instance can only go on as Splunk Free, and no rule here raises an alert.

**Search count - the one source of truth (updated 28 Dec 2026; other files link here).** This app
ships **24 searches, all 24 scheduled**, and the running Splunk **instance** carries the same: after the deployment of
28 December, version 1.1.1, `| rest` reads back **24 searches, 24 scheduled**. Every one of them has
[an end state in the v4 matrix](../v4/coverage-matrix-5-after-the-runs.md#the-end-state-of-every-search).

What changed that day: the four that were still unscheduled (`Verify Account Lockout`, `RC4 Anomaly`,
`Large Outbound Transfer`, `NTLM Authentication Path`) were scheduled, each after a measurement over 60 days; `C2 Beacon` lost its minimum of six connections; `DCSync from non-DC` was
[repaired](../v4/coverage-matrix-5-after-the-runs.md#8-could-not-have-matched-even-with-its-input), because it could never have matched; and three were added, for
[WinRM between workstations](../v4/coverage-matrix-5-after-the-runs.md#the-other-rules-over-60-days), for [a decoy account](../v4/coverage-matrix-5-after-the-runs.md#the-honeypot-exists-and-so-does-its-rule), and for
[Defender uploading a file it does not know](../v4/coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft).

Before that, from 26 to 28 December, the count was 21 and 17: the three rules of 10 November had just been deployed, and
`NTLM Authentication Path` was held back until [the source of its background rows](../v4/coverage-matrix-5-after-the-runs.md#the-ntlm-source-is-the-dcs-own-screen-being-unlocked) was known.

It now covers every alert that
ran in the v3 lab: the JA4 C2 beacon and the large-outbound-transfer check were written ad hoc during
the run and had no Splunk search here until they were added afterwards. Screenshot 11 in
[`v3/README.md`](../v3/README.md) maps the lab's six against what ships.

```bash
# 1. Prereq apps (Splunkbase): Splunk_TA_windows, Splunk_TA_microsoft_sysmon, Splunk_SA_CIM
# 2. Deploy the detections app
cp -r detections/splunk/purple_lab "$SPLUNK_HOME/etc/apps/"
# 3. Accelerate the two CIM data models used by the tstats headliners
cp detections/splunk/cim-acceleration/datamodels.conf "$SPLUNK_HOME/etc/apps/Splunk_SA_CIM/local/"
cp detections/splunk/cim-acceleration/macros.conf     "$SPLUNK_HOME/etc/apps/Splunk_SA_CIM/local/"
# 4. Restart
"$SPLUNK_HOME/bin/splunk" restart
```

### This is the app, not what the lab's Splunk runs

Read off the search head with `| rest /servicesNS/-/-/saved/searches` on 29 Oct 2026, the
same way the Sysmon configs in [`config/`](../config/) were read off the hosts rather than
assumed:

| | Searches | Scheduled |
| --- | --- | --- |
| Shipped in this app | 16 | 11 |
| Loaded in the lab's `purple_lab` | **12** | **10** |

Four searches in `savedsearches.conf` have never been loaded into the running app:
the etype-agnostic Kerberoasting companion, the JA4 C2 beacon, the large outbound transfer
and the telemetry gap. Two of them do run, under other names in Splunk's default `search`
app - `V3 - Sliver C2 JA4 Fingerprint` and `V3 - Suspicious Large Outbound Transfer`, the ad hoc pair
described above, still live where they were written. The telemetry-gap search runs in no
instance at all, which is the same thing its own description says.

The fourth is the one worth reading twice. The deployed Kerberoasting search is
`Purple - Kerberoasting RC4 Service Ticket`, the rule
[finding 5](../v3/README.md#findings) shows has never had an input on this domain, and the
companion written to cover that is exactly the one that was not deployed. The live
`V3 - Kerberoasting SQLService` does catch the AES case, but it hardcodes
`host=HYDRA-DC` and the string `SQLService`, so it covers this lab's one roast rather than
the technique.

So this directory now carries the same caveat as [`config/`](../config/README.md), one layer
up: the file is the intent, the instance decides. Both gaps come from editing the repo
without redeploying, which is the undramatic way coverage gets lost.

Two things were checked on the same pass and were fine, which is worth recording so the note
is not read as worse than it is. The live searches key on `sourcetype=WinEventLog`, and that
sourcetype does exist here with 981,067 events, so they match. They also use `src_ip`, which
the Windows TA does alias from `Client_Address`, so that resolves too - and it carries both
`192.168.182.133` and `::ffff:192.168.182.133` as separate values, which is the same
inconsistency the
[spray-success rule](splunk/purple_lab/default/savedsearches.conf) was corrected for, seen
from a third direction. The one real defect in the live set is cosmetic:
`V3 - Persistence Scheduled Task` ends `| table _time host user Messagee`, so the alert fires
and its last column is always empty.

#### Deployed and re-measured, 30 Oct 2026

The gap was wider than the table above says, and the file dates gave it away. Every file in
the running app was stamped `1 Jun 2026`, the day v2 was run, and its `savedsearches.conf` was
7,808 bytes against this repo's 26,682. The app had been installed once, before v3 existed,
and never again. The four missing searches were not drift. They were the whole of v3's
detection-as-code never reaching the SIEM it was written for, while this repository described
it as deployed.

Installed from this repo and read back the same way:

| | Searches | Scheduled |
| --- | --- | --- |
| Shipped here (3 Nov) | 18 | 15 |
| Loaded, 29 Oct | 12 | 10 |
| Loaded, 30 Oct | 16 | 11 |
| Loaded, 31 Oct | 17 | 12 |
| Loaded, 3 Nov | **18** | **15** |

The twelve that run are the twelve this file schedules and the five that do not are the five
it leaves alone, `| inputlookup windows_hosts` returns its three rows so `transforms.conf`
came with it, and running the telemetry-gap search by name completes against 537,698 events
with no error. `splunk btool check` flagged nothing in this app. The 31 Oct redeployment added
`Purple - Sensor Feed Stale`, verified by trigger the same evening (fires at a 2-minute
threshold with a stopped Zeek, empty at the shipped 20); `| rest` confirms 17 loaded with 12
scheduled, and the identical query runs clean ad hoc against the current feeds. The 2 Nov pass added `Purple - Wazuh Sensor Health (single-feed host)` with its own scripted-input heartbeat on wazuh-vm, verified by trigger across all three states (empty on a healthy stack; `manager=inactive` at `hb_age_min=0.7` with wazuh-manager stopped, which is what separates a dead manager from a dead host; clear again on restart). That verification was run as ad-hoc SPL rather than as a deployed saved search, so until the 3 Nov deployment below the running instance still reported 17 loaded with 12 scheduled. The Splunk host has no outbound internet, so the app is updated there by hand rather than by `git pull`. (28 December 2026: it has internet now. The app is still updated by hand.) **Deployed 3 Nov 2026** as an app upgrade through Splunk Web (Install app from file, app packaged from this repo at `485811a`, no `local/` overrides on the host, previous app backed up on the Splunk VM as `~/purple_lab.bak-pre-benign`); `| rest` reads back 18 searches with 15 scheduled. That deployment carries the alert tracking and throttling, the three rule fixes verified against the 30 Oct run, the Wazuh Sensor Health search, and the two allowlists measured in the [v4 benign baseline](../v4/benign-baseline.md).

**One thing went wrong on the way and is worth more than the deployment.** The old app was
backed up to `/opt/splunk/etc/apps/purple_lab.bak-20261030` - inside the apps directory.
Splunk loads every directory under `etc/apps/` as an app, so the backup came up as a second
live one and its twelve stale searches were scheduled alongside the sixteen new ones. `| rest`
returned 28 rows: the June version of Spray Success and Scheduled Task Persistence firing on
the exact logic this repo documents as broken, next to the corrected versions, both on
schedule. A backup that stays inside the directory it is backing up is not a backup, it is a
fork. Moving it out of `etc/apps/` and restarting returned the count to 16.

That one is worth stating plainly because of when it happened: it was introduced during the
deployment that existed to close this same class of defect, and it was caught by the same
`| rest` check that found the original.

#### The searches that were in no app at all

The `| rest` check above reported six `V3 - ...` searches in Splunk's default `search` app, and
the section before this treated them as the ad hoc pair still living where they were written.
Grepping the filesystem instead of asking Splunk found thirteen:

| Location | Stanzas |
| -------- | ------- |
| `etc/users/admin/search/local/savedsearches.conf` | 5 |
| `etc/users/splunk/search/local/savedsearches.conf` | 7 |
| `etc/apps/search/local/savedsearches.conf` | 1 |

Every one had `enableSched = 1`. Two accounts each held a private copy of nearly the same five
detections, so LSASS access, Kerberoasting, scheduled-task persistence and the byte-volume
check were each running twice on a five-minute cron, next to the sixteen the app had just
gained.

**`| rest` reported six because `| rest` answers as whoever asks it.** A saved search in a
user's private namespace is invisible to every other user, an administrator reviewing coverage
included. `V3 - Pass-the-Ticket EC4768` was scheduled, running, and absent from every listing
made from the admin account. An inventory that changes with the login is not an inventory, and
nothing about the lab looked wrong from either side of it.

> **Re-measured, 7 Nov 2026 - and the same trap caught the re-measurement.** The v4 before-run
> needed to confirm that Pass-the-Ticket really had no coverage before writing that down as a
> gap, which meant asking the question the way this paragraph says to:
> `| rest /servicesNS/-/-/saved/searches`. `V3 - Pass-the-Ticket EC4768` has since been deleted
> and exists nowhere, so the gap is real. What the wider query found instead:
>
> | State, outside `purple_lab` | Count |
> | --------------------------- | ----- |
> | enabled **and** scheduled | **1** |
> | scheduled but `disabled = 1` | 6 |
> | enabled but `is_scheduled = 0` | 16 |
>
> Twenty-three saved searches named like detections, twenty-two of them inert. **An inventory
> that counted titles would report 38 detections where 16 run** - so the v3 lesson generalises
> past namespaces: neither the login nor the title count tells you what fires. The only
> expression that did was `disabled=0 AND is_scheduled=1` over a namespace wildcard, cross-checked
> against `index=_audit action=alert_fired`.
>
> The one live rule, `Kerberoasting Detection - TGS Source Anomaly`, **fired 28 times in seven
> days - more than every rule in this pack combined, which managed eight** - with no `actions` set,
> so none of it reached anyone. Its design is better than this pack's equivalent in one respect, a
> lookup mapping accounts to expected source hosts rather than an allowlist hard-coded in the
> search, and it depends on two lookup tables that exist on the instance and in no file here.
> Written up in [CASE-07](../v4/investigations/CASE-07-the-loudest-rule-is-not-in-the-repo.md).
>
> **And the re-measurement walked into the same trap one query later.**
> `| rest /services/alerts/fired_alerts` returned zero rows for that rule while the audit log
> showed twenty-eight, because `/services/` resolves in the caller's namespace - the exact failure
> this paragraph documents, repeated by someone who had just used the correct form for
> `saved/searches`. The lesson is not that the trap exists. It is that knowing about it does not
> prevent walking into it, which argues for a committed inventory query rather than for care.

One duplicate matters more than the others. This app ships
`Purple - Large Outbound Transfer` at a 10 MB threshold with `enableSched = 0`, and its own
description says why: the threshold is an uncalibrated placeholder, and shipping one as an
enabled alert is how a queue fills with noise. Two copies of
`V3 - Suspicious Large Outbound Transfer` were running that check at **50 KB**, enabled, every
five minutes. The decision not to ship it had been made, written down, and quietly overtaken
by two copies that could not be seen from one account. (The threshold was measured on 4 December
2026 and the rule is scheduled since 28 December.)

All thirteen now carry `disabled = 1`. They are left on disk rather than deleted because the
case files cite those names as what the analyst saw during the run, and that provenance is
worth more than the tidiness. The lab then ran only the scheduled searches this app defined (eleven at
the time; thirteen in this repo as of 2 Nov) and nothing else.

The detections use `summariesonly=false`, so they return results immediately (raw scan)
even before acceleration finishes building summaries, then speed up automatically once it does.

## Why this is built on TAs + CIM (and not raw `rex field=Message`)

The teaching playbook (`03_detection_playbook.md`) shows hand-parsed `rex field=Message`
queries so the raw event structure is visible. The deployed detections do not parse the raw
Message. They use the Splunk Technology Add-ons, which extract the fields at index and
search time:

| Source | Add-on | Gives you (no rex) |
|---|---|---|
| Windows Security | Splunk Add-on for Microsoft Windows | `Account_Name`, `Service_Name`, `Ticket_Encryption_Type`, `Client_Address`, `Logon_Type`, `Process_Command_Line`, `New_Process_Name`, `Creator_Process_Name`, ... |
| Sysmon | Splunk Add-on for Sysmon | `Image`, `ParentImage`, `CommandLine`, `TargetFilename`, `DestinationIp`, `DestinationPort`, `GrantedAccess`, `SourceImage`, `TargetImage`, `Initiated`, ... |

Two detections run via `tstats` against CIM data models rather than raw events. How well
that works in this lab was measured rather than assumed, and the answer is mixed.

| | State in this lab |
| --- | --- |
| `Endpoint.Processes` | populated; the LOLBin detection works against it |
| `Network_Traffic.All_Traffic` | was **empty**; **fixed 31 Oct 2026** (below), now populates |
| Acceleration | **off** on both models, so `tstats` here is a raw scan |

The cause was not the forwarder's configured sourcetype, which was the first guess. The
forwarder assigns `WinEventLog:Microsoft-Windows-Sysmon/Operational` and `btool` confirms it
sends that, but `Splunk_TA_windows` ships `rename = WinEventLog` on every `[WinEventLog:*]`
props stanza and collapses them all to a bare `WinEventLog` at search time:

```
sourcetype = WinEventLog                                      (after the add-on's rename)
source     = WinEventLog:Microsoft-Windows-Sysmon/Operational (the channel, preserved)
```

`TA-microsoft-sysmon` keys its CIM mappings on `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`,
so under the renamed bare `WinEventLog` it never saw Sysmon as its own sourcetype, nothing
tagged EID 3 into `Network_Traffic`, and the model stayed at zero even though the 444 EID 3
events across the three hosts in seven days were in the index.

**Fixed 31 Oct 2026** by switching the Sysmon input to `renderXml = 1` on all three hosts, so
it arrives as `XmlWinEventLog:...`, escapes the Windows add-on's rename and reaches the Sysmon
TA. Verified live: a OneDrive EID 3 from `C:\Users\...\AppData` mapped into
`Network_Traffic.All_Traffic`, and the C2 beacon search ran against the populated model
without error. The one shipped search that filtered the old Sysmon `source`,
`Purple - LSASS Access`, was widened to match both forms; the fields extract identically from
the XML format, so nothing else changed. ~~The C2 beacon stays unscheduled pending a per-env
AppData allowlist - the model is no longer the blocker, the false-positive calibration is.~~ (Scheduled since 3 Nov 2026,
with that allowlist.)
The full write-up is in [v4/README.md](../v4/README.md).

The other eleven detections (sixteen since 28 December 2026) filter on `source=` rather than `sourcetype=`, which is why they
work on this configuration. That was not a deliberate choice at the time; it is the reason
the pack mostly survives a forwarder setup the add-ons were not expecting.

The fix was a forwarder change, not a rule change (`renderXml = 1` in `inputs.conf`, done
31 Oct, above); acceleration with the shipped `cim-acceleration/datamodels.conf` is the
remaining step. Note the knock-on in `props.conf`: its timestamp stanza was keyed on the old
`source::WinEventLog:Microsoft-Windows-Sysmon/Operational` and no longer matches Sysmon after
the switch, so since 31 Oct Sysmon is stamped with event time, not index time. That is left
as it is on purpose. Re-adding the `XmlWinEventLog:` form would stamp Sysmon with index time
again, which hides delivery lag and backfill (both measured in the v4 benign window) and puts
Sysmon on a different time base from the Security channel. It is decided by measuring whether
the clock drift in lab_issues.md #10 still exists, not by default.

The one remaining `rex` is in the scheduled-task rule, which parses the task XML embedded in
the `4698` event body. That XML is data inside the event rather than the event wrapper, so a
targeted extraction there is correct.

## Compile Sigma → Splunk

```bash
pip install sigma-cli pysigma-backend-splunk
sigma convert -t splunk -p sysmon -p windows-audit detections/sigma/sigma_rules.yml
```

The `-p sysmon` / `-p windows-audit` pipelines map the Sigma taxonomy to the same
TA-extracted field names used in `savedsearches.conf`. Same logic, two formats: Sigma is
the portable source of truth, the `.conf` is the deployed instance.

## Compile the v3 network rules (Zeek)

```bash
pip install sigma-cli pysigma-backend-splunk pysigma-pipeline-zeek
sigma convert -t splunk -p zeek detections/sigma/v3_ndr.yml
```

The Wazuh rules are deployed directly:

```bash
cp detections/wazuh/local_rules.xml /var/ossec/etc/rules/
/var/ossec/bin/wazuh-analysisd -t        # MUST print no WARNING and no ERROR
/var/ossec/bin/wazuh-control restart

# Never skip the -t step. The bug these rules document was a rule that loaded,
# counted as coverage, and was silently ignored, and -t had been saying so.
```

## Coverage

**Host rules (Windows/Sysmon), `sigma/sigma_rules.yml`**

| # | Rule | MITRE | Source |
|---|---|---|---|
| 1 | InstallUtil LOLBin from user path | T1218.004 | Sysmon EID 1 |
| 2 | Kerberoasting RC4 ticket | T1558.003 | 4769 |
| 3 | Password spray (multi-user/source) | T1110.003 | 4771 |
| 4 | reg save SAM/SYSTEM/SECURITY | T1003.002 | Sysmon EID 1 |
| 5 | DCSync from non-machine account | T1003.006 | 4662 |
| 6 | Scheduled-task persistence | T1053.005 | 4698 |
| 7 | C2 beacon from user path (behavioral) | T1071.001 / T1572 | Sysmon EID 3 |
| 8 | LSASS access mask | T1003.001 | Sysmon EID 10 |
| 9 | Kerbrute userenum (4768 0x6) | T1087.002 | 4768 |
| 10 | Kerberoasting by user-SPN, etype-agnostic | T1558.003 | 4769 |

Rule 10 was added after the v3 run. Rule 2 keys on RC4, which is the canonical
Kerberoasting signal, and here it has never had an event to match: 30 days of `4769` traffic
is 1,649 tickets, every one of them `0x12` (AES-256), zero RC4. Rule 10 keys on the SPN
owner instead of the encryption type, which is what survives a domain on AES. It is noisier
and ~~ships unscheduled in the Splunk pack until a per-environment SPN allowlist exists~~ **is
scheduled on the instance (`enableSched = 1`), turned on once the SPN allowlist was in place -
corrected 3 Dec 2026**.

Rule 2 is kept rather than deleted, and not only as a reference for older domains. RC4 is
~~not blocked~~ **no longer obtainable** on `MARVEL.LOCAL` - but only since 10 Nov 2026 and only by
one specific control. The service account still holds an RC4 key, and the
Pass-the-Ticket step of the v3 run obtained a `4768` TGT for it at `0x17`.

> **Dated, 10 Nov 2026.** Three documented AES-only levers were applied and measured, and all three
> are **preferences rather than prohibitions**: with a client pinned to RC4-only, the KDC issued
> nine RC4 tickets after `DefaultDomainSupportedEncTypes = 0x18`, and more after
> `msDS-SupportedEncryptionTypes = 24` on `krbtgt`. Only `SupportedEncryptionTypes = 0x18` in the
> **DC's own machine Kerberos policy** refuses an explicit downgrade. So rule 2 covered a live
> condition for the whole project up to that date, and the condition closed by one registry value
> on one host, not by the account properties any of this pack's notes point at. Measurement in
> [the v4 matrix](../v4/coverage-matrix-2-hardening.md#bundle-4a-measured-10-nov-2026---the-rc4-was-never-a-misconfigured-account-it-was-the-domain-default). (Corrected 28 December 2026: the first of the three
> [was not tested](../v4/coverage-matrix-2-hardening.md#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour),
> because its value was written where the KDC does not look for it. The rest stands.) The roast came
back AES because `GetUserSPNs` requested no specific etype and the KDC issued the strongest
one both sides shared. Rule 2 therefore still covers the explicit downgrade, which this
domain ~~would honour~~ **honoured until 10 Nov 2026** (lever 4 now makes the KDC refuse RC4 - see
the matrix); what it cannot see is the default-etype roast, which is what a current
toolchain produces. The two rules cover different halves of the same technique, so it is
worth knowing which half your environment exposes before trusting either alone.

**Network rules (Zeek), `sigma/v3_ndr.yml`**

| # | Rule | MITRE | Source |
|---|---|---|---|
| 11 | Kerberoasting by user-SPN, etype-agnostic | T1558.003 | Zeek `kerberos.log` |
| 12 | WinRM lateral movement east-west (5985) | T1021.006 | Zeek `conn.log` |
| 13 | Sliver C2 via JA4 TLS fingerprint | T1071.001 | Zeek `ssl.log` |

Rule 12 carries an approved-source list that has to be filled in per environment. Zeek
`conn.log` cannot tell a jump host from a workstation, so without that list the rule matches
every WinRM session rather than only east-west ones. Since 28 December 2026 it has a Splunk counterpart,
`Purple - WinRM Lateral Movement (workstation to workstation, Zeek)`, which names the two workstations instead of
excluding a list, and does not filter on the connection state.

Rule 13 needs the **FoxIO JA4 package** (`zkg install zeek/foxio/ja4`). `ja4` is not a base
Zeek field, so without the package `ssl.log` has no such column and the rule cannot fire. Its
Splunk counterpart is `Purple - Sliver C2 Beacon by JA4 Fingerprint`, which adds the beacon
interval and jitter the Sigma form cannot express.

### Three rules added 10 Nov 2026 for events nothing here read

Written during the v4 hardening run, from conditions the bundles themselves produced. All three
shipped `enableSched = 0` and were held until the before, step 7 and step 9 runs were done, for the
reason `#13`'s fix was: enabling a new detection between the before and after columns changes what the
after column can see. They were deployed on 26 December (see the search-count note above); `5007` and
`1116/1117` are scheduled, and `NTLM Authentication Path` stays `enableSched = 0` until its background
`administrator` NTLM successes are attributed by source, which happened the same evening. Since 28 December
it is scheduled too.

| Rule | Reads | Why it exists |
| ---- | ----- | ------------- |
| `Purple - NTLM Authentication Path (fallback success and policy denial)` | `4776` | Bundle 4a made the KDC refuse RC4 and the authentication **moved to NTLM and succeeded** - no Kerberos event of any kind was written. Bundle 4b then refused that NTLM with `0xC000006E`. One event number carries the hole and the fix; nothing in this pack read `4776`, `4625` or `0xC000006E` before. |
| `Purple - Defender Protection Setting Weakened (5007)` | `5007`, old/new value parsed | Weakening a protection setting is a standard post-compromise step and Microsoft's own event text says to treat an unexpected one as possible malware. It caught an unintended `PUAProtection` change on the DC within minutes of the channel being forwarded. It parses **direction** rather than counting, because `5007` also carries signature-update noise - 425 events on the DC alone. |
| `Purple - Defender Threat Detected or Remediated (1116/1117)` | `1116` / `1117`, body parsed with `rex` | Defender has been the most consistently effective control in this estate across the whole project and had no rule and no column. The channel has no TA extractions here, so `Threat_Name`, `Severity_Name` and `Action_Name` are present and **empty** on every event - `Behavior:Win32/DumpLsass.C!attk` was readable on the console and not searchable in the index. |

All three were verified against their known events on the day they were written, and the third
returned a row nobody looked for: a detection with **no** remediation, which is the case it keeps
`1116` and `1117` grouped in order to expose.

### Three rules added 28 Dec 2026, after the last run

Held back for the same reason, or found on the last day. Each was run over 60 days before it was scheduled.

| Rule | Reads | Why it exists |
| ---- | ----- | ------------- |
| `Purple - WinRM Lateral Movement (workstation to workstation, Zeek)` | Zeek `conn.log`, port 5985 | Rule 12 above had matched the data in two runs and nothing ran it. In 60 days: 19 connections, 17 of them the attack and 2 a firewall test |
| `Purple - Honeypot SPN Ticket Request` | `4769` for the decoy, and any logon as the decoy | An account that nothing uses, with an SPN. One request is the alert. No threshold and no exclusions, so silence is the normal result and proves nothing. Tested with `klist get` |
| `Purple - Defender Uploaded an Unknown File (2050)` | Defender `2050` | Defender had no verdict on a file and sent it to Microsoft. In 60 days it happened four times, and all four files were implants of this lab. One of them ran for nine hours on 6 November with no scheduled rule seeing it |

**The decoy's name is public here.** Choose another one in your own estate, and change it in both places in the search. Of the three
only the first has a Sigma form. `2050` and the decoy are one-line matches on fields that this instance parses itself.

## The pipeline-health search, and the one bug found by reading

`Purple - Telemetry Gap` watches the collection path rather than the attacker: it fires when a
host is still sending data while its Windows event logs have gone stale. It exists because
that failure happened here. Every `WinEventLog` channel on THEPUNISHER stopped for 68 minutes
while Perfmon kept arriving, and nothing noticed.

> **Added 23 December 2026.** It happened again on 22 December, and this time the search found it ten
> minutes after the boot and raised seven alerts before the repair, eight hours later. None was answered:
> [the matrix](../v4/coverage-matrix-4-step-9.md#thepunisher-sent-no-windows-logs-for-eight-hours-and-seven-alerts-went-unanswered---22-dec-2026).

The first version of it could not detect the worst case it was written for. It opened with
`index=main earliest=-4h`, so a host whose Windows logs had been dead longer than the window
produced no `win` row at all, the `chart` left that column null, and `isnotnull(win)` dropped
the host. The effective range was a gap between roughly 20 minutes and 4 hours old. A
four-hour outage alerted; a five-hour one did not, and a host that had never sent a Windows log
in the window, total silence and the most severe case there is, was filtered out rather than
escalated.

Modelled across scenarios before and after:

| Scenario | First version | Shipped version |
| -------- | ------------- | --------------- |
| Windows logs 10 min stale | no alert (correct) | no alert (correct) |
| 68 min - the real incident | alert | alert |
| 3 hours | alert | alert |
| 5 hours | **no alert** | alert |
| 3 days | **no alert** | alert |
| No Windows log at all | **no alert** | alert, ranked highest |
| Host fully offline | no alert (correct) | no alert (correct) |

Two changes. The window moved from raw events over 4 hours to `tstats` over index metadata
across 7 days, which is both wider and cheaper because it never touches the raw events. And a
null `win` is now scored as more severe than any measurable gap instead of being excluded,
which is the part that mattered: widening the window alone would not have fixed total silence,
because a host with no Windows log in the lookback has a null `win` whatever the lookback is.

**This is the only defect in this repo that was found by reading a rule rather than by running
it**, and it is worth being precise about why that worked here when it has not elsewhere. It
was not spotted by reading the SPL for intent. It was spotted by asking what each command does
when a value is missing, and walking the null through `chart`, `eval` and `where` one stage at
a time. Every other dead rule documented here looked correct under that kind of reading too -
what they needed was execution. The difference is that this search had never run, so modelling
it was the only option available.

**It was run for the first time on 29 Oct 2026, and the modelling held on its own terms while
missing two other things.** Every row of the table above is still right. What the scenarios
did not cover was the field the rule measures and the hosts it measures it on.

*The field.* The search read `max(_time)`, the newest event timestamp. The incident it was
written for is invisible in `_time`, because `Restart-Service SplunkForwarder` made the
forwarder backfill from its checkpoint and backfilled events carry their original timestamps,
so the gap closes retroactively. Reconstructed from `_indextime`, which a backfill cannot
rewrite: the last Security event THEPUNISHER delivered arrived at `00:17:55`, nothing arrived
for 67 minutes 22 seconds, and at `01:25:17` roughly 2,270 events landed at once with delivery
lags of up to 61 minutes. Keyed on `_indextime` the rule returns that host at a 62-minute gap.
Keyed on `_time` it returns nothing. For pipeline health the question was never how old the
newest event is, it is when the host last delivered anything - and a rule that is only
checkable while the failure is still running is a rule nobody can audit afterwards.

*The hosts.* The null-`win` branch, the one the modelling added and scored above every
measurable gap, cannot tell "this Windows host has gone silent" from "this is not a Windows
host". The lab has two of the latter: `security-vm` carries 1,219 non-Windows sources and has
never produced one `WinEventLog:` source, and `wazuh-vm` carries one and the same zero. Both
sat permanently in the highest-scored branch and alerted whenever either had ingested in the
previous ten minutes. Gating that branch on [`lookups/windows_hosts.csv`](splunk/purple_lab/lookups/windows_hosts.csv)
drops both and keeps the real one.

So the claim above is qualified rather than withdrawn. Modelling found the defect that reading
a rule is capable of finding. Both of the ones it missed are about what the rule is pointed at
rather than what it computes, and neither is visible without data.

**There is no Sigma rule for the byte-volume exfiltration search**, and that is deliberate
rather than an omission. `Purple - Large Outbound Transfer` is a threshold over a sum across a
time bucket; Sigma expresses single-event matches well and aggregations poorly, so writing it
as Sigma would produce something that does not survive the conversion to any backend. The SPL
is the right form for that one.
The Zeek deployment here is otherwise stock, which is why no sensor config ships in this
repo; Suricata is stock too, and the Suricata evidence cited in v3 is its built-in protocol
logging and anomaly events rather than signatures written for this lab. It could not have been anything
else: the sensor [has never had a signature loaded](../v4/coverage-matrix-5-after-the-runs.md#suricata-has-never-had-a-signature-loaded) (measured 26 December
2026). It has them [since 28 December](../v4/coverage-matrix-5-after-the-runs.md#suricata-has-signatures-now-and-what-they-cost), from the stock rule file, and
none of them written for this lab.

Rule 11 had the same defect as the Wazuh rule documented in [v3](../v3/README.md): a filter
that could not match. Its machine-account exclusion was written `client|endswith: '$'`, but
Zeek writes the client as `principal/REALM`, so a machine account reads
`THEPUNISHER$/MARVEL.LOCAL` and does not end in `$`. The exclusion did nothing and the rule
alerted on every machine account's service ticket. Caught by reading the lab's own
`kerberos.log` screenshot, where the clients are `Administrator/MARVEL.LOCAL`,
`pparker/MARVEL.LOCAL` and so on. It uses `contains` now. The host-side `4769` rule can use a
suffix test because Windows supplies the bare account name; the same expression is wrong on
the wire.

**v3 - Wazuh custom rules, `wazuh/local_rules.xml` (EDR tuning + pipeline health)**

| id | Level | Rule | MITRE |
|---|---|---|---|
| 100200 | 12 | Dump-capable `GrantedAccess` mask on `lsass.exe` | T1003.001 |
| 100201 | 0 | Suppress measured platform LSASS readers (child of 100200) | - |
| 100205 | 0 | Suppress the same readers under built-in `92900` directly | - |
| 100210 | 12 | Scheduled task with a PowerShell download cradle | T1053.005 / T1059.001 |
| 100211 | 10 | Scheduled task with obfuscated/hidden-window launcher | T1053.005 / T1027 |
| 100300 | 12 | Filebeat → Wazuh indexer delivery failing (pipeline health, added 30 Oct) | - |
| 100301 | 14 | Delivery failing for ≥5 min - console blind, escalation of `100300` | - |

#### Why `100200` exists

It replaces an earlier attempt bound to
`<if_group>sysmon_event10</if_group>`. The real group is `sysmon_event_10`, one underscore
away, so the rule was loaded, counted as coverage, and silently ignored. `wazuh-analysisd -t`
had been printing `WARNING: (7610): Group 'sysmon_event10' was not found ... Rule '100200'
will be ignored.` the whole time.

A second draft bound to `<if_sid>92900</if_sid>` and could not fire either: `92900` filters
on `grantedAccess` being `0x1010` or `0x40`, so a child requiring a full-access mask is
mutually exclusive with its own parent. Caught by running it, not by reading it. The shipped
rule binds to `<if_group>sysmon_event_10</if_group>`, the group the eventchannel decoder
assigns to every EID 10 event.

#### Why the mask list is short

Measured against 935 real `ProcessAccess` reads of
`lsass.exe` from THEPUNISHER's Sysmon log, a draft that also matched `0x1010`/`0x1410` would
have alerted 90 times with 89 benign (79 from `WmiPrvSE.exe`; `wazuh-agent.exe` itself reads
LSASS at `0x1fffff`). The shipped version alerts once on the same sample.

#### Why the exclusions anchor the full path

The ~~nine~~ ten excluded readers are listed as full paths, not as `\svchost.exe`. A filename-suffix
exclusion also suppresses `C:\Temp\svchost.exe`, which is how a masquerading implant would
hide from the rule that is supposed to catch it. The Sigma rule and the Splunk search both
matched on suffix until this was checked, and the Sigma list also carried `wininit.exe` and
`csrss.exe` that the other two did not. All three now use the same ~~nine~~ ten anchored paths
(the tenth, `C:\Windows\Sysmon64.exe`, since 26 December 2026), and
the Wazuh pattern is tested against both the real paths and a fake `svchost.exe` in a
user-writable directory, which still alerts.

What none of the three catch: code injected into the genuinely signed `svchost.exe` or
`MsMpEng.exe` inherits a legitimate `SourceImage` and is suppressed. Separating that needs
`CallTrace`, and this lab has no sample to test such a pattern against.

#### Why `100205` is separate

Built-in `92900` fires at level 12 for any read-permission
LSASS access. In this lab it fired 32 times and all 32 were benign. `100205` hangs off
`92900` itself so that existing false positive is suppressed whether or not `100200` matches.

#### Verification, 24 Oct 2026

Every rule was deployed and fired by a targeted trigger.
Times UTC.

| Rule | Trigger | Result |
|---|---|---|
| - | `wazuh-analysisd -t` | clean (previous version raised `7610`) |
| `100200` | PowerShell `OpenProcess(lsass, 0x1FFFFF)` | level 12, 11:42:39 |
| `100201` | 20 platform reads forced through the chain | 0 alerts |
| `100205` | `MsMpEng.exe` on LSASS at `0x1010` | 0 alerts (was level 12, 32/32) |
| `100210` | task with `IEX` + `DownloadString` | level 12, 11:48:57 |
| `100211` | task with `-nop -w hidden -enc` | level 10, 11:49:04 |
| negative | task running `defrag.exe` | stays `60228` level 4 |
| negative | task running `powershell.exe -ExecutionPolicy Bypass -File ...` | stays `60228` level 4 |

#### Verification, 30 Oct 2026 - pipeline health

| Rule | Trigger | Result |
|---|---|---|
| - | `wazuh-analysisd -t` | clean |
| `100300` | `systemctl stop wazuh-indexer` | level 12 at 14:18:18.998, 0.5 s after the log line |
| `100300` | localfile pointed at the configured name while filebeat wrote elsewhere | **0 alerts** - see below |
| `100300` | localfile pointed at `filebeat*` | **196 alerts in one second**, all replayed from 6 Oct |

Two of those rows are failures and they are the useful ones. The first version watched
`/var/log/filebeat/filebeat` because that is what `filebeat.yml` configures, while the running
process held `filebeat.2` open - rotate-on-startup had renamed the file out from under a live
descriptor. `/proc/<pid>/fd` is the only thing that reports this; the config, the service
status and `wazuh-analysisd -t` all look correct.

The second version replaced the path with a glob, which produced no `Analyzing file` line in
`ossec.log` and so read as silently ignored. It was not ignored. It was reading every rotated
file from the start and raising a level 12 alert per historical error line: 196 of them in one
second, each stamped with the current time and carrying its real 6 October date only inside
`full_log`. Over the whole exercise the rule fired 197 times, 196 of them false, and all 196
came from the glob. A wildcard over a rotated log directory is a replay, not a wider net.

Not covered: an LSASS read from code injected into an already-excluded signed process.
That needs `CallTrace`, and this lab has no sample to test a pattern against.

**Coverage limit, lifted 29 Oct 2026.** Wazuh originally received Sysmon from 1 of the lab's
3 Windows agents, so `100200` could only fire on THEPUNISHER: the other two agents had no
`Microsoft-Windows-Sysmon/Operational` block in `ossec.conf`. Adding it and restarting the
agents produced the first `100200` alerts from SPIDERMAN and HYDRA-DC, both at level 12 on
`powershell.exe` reading `lsass.exe` at `0x1f3fff`. The `4698` task rules were never affected,
since the Security channel was configured on all three. Full write-up in
[`v3/README.md`](../v3/README.md#known-gaps-carried-into-v4).

**And those alerts still did not reach anyone.** Checked the same evening from the dashboard
rather than from `alerts.json`: the Wazuh console had indexed nothing since 25 October,
because a corrupted translog left one shard unassigned and every filebeat bulk bound for that
index failed in a retry loop that never drained. `wazuh-analysisd -t`, `filebeat test output`
and `systemctl is-active` all reported healthy throughout. Fixed by reallocating the shard
with accepted data loss, after which the whole backlog landed in under two minutes. See
[CASE-05](../v3/investigations/CASE-05-lsass-access.md#45-and-the-alerts-never-reached-the-console).

Two rules key on behaviour rather than an indicator. Rule 7 keys on
process location + egress (a renamed binary still trips it), and rules 10 and 11 key on the SPN
pattern rather than the ticket encryption type (AES Kerberoasting trips it, where an
RC4-only rule would miss it). The Wazuh task rules score the task's *command*, which is what
the built-in rule 60228 ignores, and `100201` builds its exclusion list from the sources
actually observed in this lab rather than from a generic allowlist.
