# v4 topology - the estate as built

This is the `MARVEL.LOCAL` estate as it runs in v4: the machines, what each one sends, and the
segmentation the kill chain has to work through. It sits beside the
[hardening baseline](../README.md#hardening-baseline) and the
[logging configuration](logging-config.md), and it supersedes the
[v3 diagram](../../v3/topology.svg), which is now wrong in several places (see the last section).

No credentials are recorded here. Where a host's hardened state matters to a detection, it is
measured and dated in [`coverage-matrix.md`](../coverage-matrix.md) and not restated here.

## Machines

Single domain, single forest, one subnet behind a VMware NAT: `192.168.182.0/24`. Seven machines,
two more than v2: the NDR sensor and the EDR manager arrived in v3.

| Host | Address | OS | Role |
| ---- | ------- | -- | ---- |
| HYDRA-DC | `.135` | Windows Server 2022 (`10.0.20348`) | Domain controller, AD DS, DNS for `MARVEL.LOCAL` |
| THEPUNISHER | `.137` | Windows 10 22H2 (`10.0.19045`) | Domain-joined endpoint |
| SPIDERMAN | `.138` | Windows 10 22H2 (`10.0.19045`) | Domain-joined endpoint, the initial-access host |
| Splunk | `.131` | Linux | Splunk 10.2 SIEM, the one place every source lands |
| Wazuh | `.150` | Linux | Wazuh 4.12 manager, three Windows agents |
| security-vm | `.151` | Linux | NDR sensor: Zeek and Suricata |
| Kali | `.133` | Linux | Attacker |

## Telemetry flows

Everything lands in Splunk on `.131:9997`, by three paths.

```
 Windows hosts (.135 .137 .138)                  security-vm (.151)
   Security, System                                Zeek (conn, dns, kerberos,
   Sysmon                                                ssl, ldap, dce_rpc, smb)
   PowerShell (4103, 4104)                         Suricata (eve.json)
   Windows Defender/Operational                         |
   firewall (pfirewall.log)                             | Splunk forwarder
      |            |                                    v
      |            +-- Wazuh agent --> Wazuh .150:1514 --> forwarder --> Splunk .131:9997
      |                                                                       ^
      +-- Splunk forwarder ---------------------------------------------------+
```

- **The three Windows hosts** each run a Splunk universal forwarder and a Wazuh agent. The
  forwarder sends the Windows channels to `.131:9997`; the agent sends to the manager on
  `.150:1514`.
- **security-vm** runs Zeek and Suricata and a forwarder of its own. Zeek captures on a second NIC,
  `ens37`, which has no address and is opened in promiscuous mode; see
  [`logging-config.md`](logging-config.md).
- **The Wazuh manager** writes `alerts.json`, which a forwarder on `.150` sends to Splunk, so Wazuh
  alerts are searchable beside everything else. A timer-driven heartbeat input on the same host lets
  a quiet manager be told apart from a dead one.

The flows have rules of their own: `Purple - Telemetry Gap` for a Windows channel that stops while
its host keeps reporting, `Purple - Sensor Feed Stale` for security-vm, and
`Purple - Wazuh Sensor Health` for the manager.

## Network segmentation

The edges that matter to the kill chain:

| Edge | State | How |
| ---- | ----- | --- |
| Kali to the Windows hosts, SMB 445 and WMI | blocked | a per-host rule blocks WMI on every host and SMB on the DC; SMB to the workstations fell to the inbound default in v3, which is now an explicit Block |
| THEPUNISHER and SPIDERMAN to each other, SMB 445 | blocked, in IPv4 and IPv6 | a local rule per address, plus the `File and Printer Sharing` inbound rules disabled so IPv6 falls to the default Block |
| THEPUNISHER and SPIDERMAN to each other, WinRM 5985 | open, on purpose | the lateral-movement lane the detection is built to see |
| Either workstation to HYDRA-DC, SMB, LDAP, Kerberos | open | ordinary domain membership |
| Windows hosts to the internet | IPv4 only | `ms_tcpip6` disabled on the hosts, by decision for step 9 |

The east-west SMB block is the edge whose mechanism was corrected most often. It is enforced by
local rules and the default inbound action, not by a domain policy, and its IPv6 half closed only
when the `File and Printer Sharing` inbound rules were disabled. The full account is in
[bundle 3b of the matrix](../coverage-matrix.md#bundle-3b-measured-10-nov-2026---the-default-block-prediction-was-wrong-and-the-instrument-had-to-be-found-first).
The internet path is IPv4 only because the NAT's IPv6 was the cause of the five-minute stalls,
repaired on the host on 22 December; the hosts stay IPv4 only so step 9 does not change two things
at once.

## What changed since the v3 diagram

The [v3 diagram](../../v3/topology.svg) was drawn for the v3 run and stays with that version. It is
wrong for v4 in these ways, each fixed and dated in the repo:

| v3 diagram shows | v4 | When |
| ---------------- | -- | ---- |
| SPIDERMAN `EID10 BLIND` | Sysmon `ProcessAccess` for `lsass.exe` is on, and the host produces EID 10 | 25 Oct 2026, [`config/README.md`](../../config/README.md) |
| Wazuh reading Sysmon from one of three agents | the Sysmon block is in `ossec.conf` on all three, and `100200` fires on all three | 29 Oct 2026 |
| security-vm as a steady feed | Zeek had been dead six days after a reboot; made reboot-durable | 30 Oct 2026, [`logging-config.md`](logging-config.md) |
| no pipeline-health layer | `Purple - Sensor Feed Stale`, then the Wazuh heartbeat and `Purple - Wazuh Sensor Health` | 31 Oct and 2 Nov 2026 |
| no Defender feed | `Microsoft-Windows-Windows Defender/Operational` forwarded from all three Windows hosts | 10 Nov 2026 |
| six per-host firewall rules, east-west SMB closed in IPv4 only | an explicit default inbound Block, and east-west SMB closed in both address families | 10 Nov 2026 |

One thing the v3 diagram has right and v4 keeps: WinRM 5985 stays open east-west.

> **A redrawn diagram is owed.** This page is the topology for v4; an SVG to replace the v3 one has
> not been drawn.
