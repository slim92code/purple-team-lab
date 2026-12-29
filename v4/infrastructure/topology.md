# v4 topology - the estate as built

The `MARVEL.LOCAL` estate as v4 runs it: the machines, what each one sends, and which paths between
them are open. It sits beside the [logging configuration](logging-config.md), and it replaces the
[v3 diagram](../../v3/topology.svg) as the description of the estate.

![Topology of the v4 lab. Three Windows hosts send their logs to Splunk and to Wazuh, and Wazuh and the network sensor send theirs to Splunk. Between the two workstations SMB is closed and WinRM is open.](topology.svg)

No credentials are recorded here. What each control does to a detection is measured and dated in
[`coverage-matrix.md`](../coverage-matrix.md) and not repeated.

## Machines

One domain, one forest, one subnet behind a VMware NAT: `192.168.182.0/24`. Seven machines, two more
than v2: the network sensor and the Wazuh manager arrived in v3.

| Host | Address | OS | Role |
| ---- | ------- | -- | ---- |
| HYDRA-DC | `.135` | Windows Server 2022, build 20348 | Domain controller and DNS for `MARVEL.LOCAL` |
| THEPUNISHER | `.137` | Windows 10 22H2, build 19045 | Workstation in the domain |
| SPIDERMAN | `.138` | Windows 10 22H2, build 19045 | Workstation in the domain, where the chain gets in |
| Splunk | `.131` | Linux | Splunk 10.2, the SIEM every source ends in |
| Wazuh | `.150` | Linux | Wazuh 4.12 manager, with an agent on each Windows host |
| security-vm | `.151` | Linux | Network sensor: Zeek and Suricata (Suricata [had no signatures](../coverage-matrix-5-after-the-runs.md#suricata-has-never-had-a-signature-loaded) until 28 December) |
| Kali | `.133` | Linux | Attacker |

The Windows builds were last read on 23 December. The Splunk and Wazuh versions are the ones recorded
for v3 and were not read again in v4.

HYDRA-DC is set to UTC+2, the workstations to UTC+1 and security-vm to UTC. On 15 December the three Windows
clocks agreed in UTC, so a local time taken from the DC reads
[an hour ahead](../coverage-matrix-2-hardening.md#the-instrument-that-works-is-on-the-sensor-not-the-host).

## What each machine sends

| From | What | By | To |
| ---- | ---- | -- | -- |
| the three Windows hosts | Security, System, Sysmon, PowerShell, Defender, and the firewall log | Splunk forwarder | Splunk, `.131:9997` |
| the three Windows hosts | Windows events, Sysmon among them | Wazuh agent | Wazuh, `.150:1514` |
| Wazuh | its alerts, and a heartbeat every minute | Splunk forwarder | Splunk |
| security-vm | the Zeek logs and Suricata's events | Splunk forwarder | Splunk |

Zeek captures on a second interface, `ens37`, which has no address of its own
([details](logging-config.md)).

**The channels, as they arrived in Splunk on 28 December 2026,** read twice, a quarter of an hour each time. The three
Windows hosts send the same eight event logs: `Security`, `System`, `Application`, and the `Operational` logs of Sysmon,
PowerShell, Windows Defender, Task Scheduler and WMI-Activity. All three send the text files in `C:\Windows\Temp` as well.
The firewall log came from both workstations, and the DC's [was quiet](../coverage-matrix-5-after-the-runs.md#what-this-day-does-not-show). THEPUNISHER alone
sends performance counters. It has an AppLocker log too, which was quiet.

This is what arrives. A list of what should arrive, one that could notice a channel that never started,
[is still owed](../coverage-matrix-5-after-the-runs.md#still-owed-to-this-matrix).

Three rules watch the flows themselves: `Purple - Telemetry Gap` for the Windows hosts,
`Purple - Sensor Feed Stale` for security-vm, and `Purple - Wazuh Sensor Health` for the manager.

## Which paths are open

| Path | State | What decides it |
| ---- | ----- | --------------- |
| THEPUNISHER to SPIDERMAN, SMB 445 | closed in IPv4 and in IPv6, measured 4 December | a local rule on SPIDERMAN for IPv4; for IPv6 the default inbound Block, once the `File and Printer Sharing` rules were off |
| SPIDERMAN to THEPUNISHER, SMB 445 | closed by the mirrored rule and the same default, not measured | the same pair, on THEPUNISHER |
| between the workstations, WinRM 5985 | open both ways, on purpose | left as the monitored lane; ~~its rule exists only as Sigma and [is not deployed](../coverage-matrix-3-step-7.md#phase-7---winrm-lateral-movement-logic-matches-still-not-deployed---parity), so nothing in Splunk alerts on it.~~ a Splunk rule [watches it](../coverage-matrix-5-after-the-runs.md#the-other-rules-over-60-days) since 28 December. Wazuh's own `92110` does too, [at level 4](../coverage-matrix-5-after-the-runs.md#winrm-was-alerted-on-in-both-runs-at-level-4) |
| to HYDRA-DC, SMB, LDAP and Kerberos | open, measured 10 November after the default Block | ordinary domain traffic |
| Kali to the Windows hosts, SMB and WMI | closed at v3. In v4 only SMB to HYDRA-DC was tried again, and it was closed [on 4 December](../coverage-matrix-3-step-7.md#phase-4a---kerberoast-3--silent-by-design--4--fires--13--silent---parity-on-detection-delta-on-execution) | per-host rules from v3, and since 10 November the default inbound Block |
| the Windows hosts outbound | open | no outbound rule was enabled on any of them on 6 November; the C2 traffic leaves this way |

The SMB block is the path whose mechanism was corrected most often. No domain policy is involved, and
the IPv6 half closed only when the `File and Printer Sharing` rules were disabled. The full account is
in [bundle 3b](../coverage-matrix-2-hardening.md#bundle-3b-measured-10-nov-2026---the-default-block-prediction-was-wrong-and-the-instrument-had-to-be-found-first)
and [phase 11](../coverage-matrix-3-step-7.md#phase-11---smb-exfil-attempt-blocked-by-a-local-host-firewall-rule---measured-4-dec-2026-mechanism-measured-15-dec-2026).

**IPv6 has been off on the three Windows hosts since 4 December**, apart from one test on THEPUNISHER on
6 December. The NAT advertises an IPv6 prefix with no route out, and Windows prefers IPv6, so
`ms_tcpip6` was turned off as part of that day's repair. It did not end the outages. The NAT went on
stalling until its own IPv6 was switched off on the VMware host on 22 December. Step 9 runs with
`ms_tcpip6` still off, which [the README](../README.md#build-sequence) records as a condition of the run
and does not justify.

## What changed since v3

One label on the [v3 diagram](../../v3/topology.svg) is now false: `EID10 BLIND` on SPIDERMAN. The other
changes are things it does not show.

| Before | Now | Changed |
| ------ | --- | ------- |
| SPIDERMAN and HYDRA-DC logged no access to `lsass.exe` | both log it, through Sysmon `ProcessAccess` | 25 Oct 2026, [`config/README.md`](../../config/README.md) |
| Wazuh read Sysmon from one of its three agents | it reads Sysmon from all three | 29 Oct 2026, [`config/README.md`](../../config/README.md) |
| Zeek did not come back after a reboot of security-vm | the capture interface and Zeek start on their own | 30 Oct 2026, [`logging-config.md`](logging-config.md) |
| no rule watched the Linux machines | one rule for security-vm and one for the Wazuh manager | 31 Oct and 2 Nov 2026, [`logging-config.md`](logging-config.md) |
| Defender's log came from THEPUNISHER only | it comes from all three Windows hosts | 10 Nov 2026 |
| the DC's default for inbound traffic was `Allow`, and the workstations had none set | an explicit Block on all three | 10 Nov 2026 |
| SMB between the workstations was blocked in IPv4 only | blocked in both | 10 Nov 2026 |
| Suricata looked for its rules in the wrong directory and had none | 52,795 rules loaded, with Kali counted as external | 28 Dec 2026, [the matrix](../coverage-matrix-5-after-the-runs.md#suricata-has-signatures-now-and-what-they-cost) |
| no account existed only to be asked for | `svc_sqlreport`, a decoy with an SPN and nothing else | 28 Dec 2026, [the matrix](../coverage-matrix-5-after-the-runs.md#the-honeypot-exists-and-so-does-its-rule) |
