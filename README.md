# Purple Team Home Lab

**I attack my own Active Directory domain and check whether my detections really fire.** When one does not, I find out
why, fix it and test it again.

I am Stevan Mrkšić, from Belgrade, looking for my first SOC analyst role, in Belgrade or remote.

[LinkedIn](https://www.linkedin.com/in/stevan92mrksic/) ·
[10 incident reports](https://github.com/slim92code/letsdefend-soc-reports)

![Splunk search result: notepad.exe on THEPUNISHER opened lsass.exe twice on 20 October 2026, once rated CRITICAL and once HIGH](v3/screenshots/07_lsass_sysmon_ec10.png)

*One of the detections at work. `notepad.exe` has no reason to open the process that holds Windows passwords. An attack
tool was running inside it.*

## What I did, and where to see it

| What | Where |
| ---- | ----- |
| Triaged alerts to a verdict | 16 case files, from [v3](v3/investigations/) and [v4](v4/investigations/) |
| Wrote detections and tested them against real attacks | [24 Splunk searches, 13 Sigma rules, 7 Wazuh rules](detections/) |
| Reported an incident from start to finish | [Incident report](v4/incident-report.md) |
| Hunted without an alert to start from | [Two hunts](v4/hunts/) |
| Hardened the domain and measured what changed | [Before and after, side by side](v4/coverage-matrix.md#consolidated-verdicts---before-step-7-step-9-side-by-side) |

## Four things I found

1. **The domain Administrator's password was saved on both workstations.** Windows had used it by itself 79 times in two
   months, and none of my rules noticed. I found it while checking one sentence of my own report.
   ([how I found out](v4/coverage-matrix-5-after-the-runs.md#the-password-of-the-domain-administrator-was-saved-on-both-workstations))
2. **The traffic I had called harmless was the attack.** Since November I had a 12 MB upload to Microsoft marked as
   normal. It was Windows Defender sending my own test malware in for analysis, four times out of four.
   ([how I found out](v4/coverage-matrix-5-after-the-runs.md#the-126-mb-upload-was-defender-sending-the-labs-implants-to-microsoft))
3. **A rule can be loaded and never fire.** My Wazuh rule for password theft was tied to a group that does not exist. It
   counted as coverage, and Wazuh had been printing the warning all along. ([the case](v3/investigations/CASE-05-lsass-access.md))
4. **Blocking an attack can hide it.** With LSA Protection on, the password theft failed, and the rule that had caught it
   before saw nothing at all.
   ([the measurement](v4/coverage-matrix-2-hardening.md#bundle-2-measured-9-nov-2026---lsa-protection-blocks-the-attack-and-erases-the-evidence))

## The lab

A domain controller, two Windows 10 workstations, Splunk, Wazuh, a sensor with Zeek and Suricata, and Kali as the
attacker ([diagram](v4/infrastructure/topology.md)). It runs on my own virtual machines, on a private network. The
accounts, passwords and hashes in these pages belong to that lab.

| Version | What it added |
| ------- | ------------- |
| [v2](v2/) | Sysmon and Splunk, and the first full attack |
| [v3](v3/) | Zeek, Suricata and Wazuh. Also as a [36-page report](v3/Purple_Team_Report_v3_EN.pdf) |
| [v4](v4/) | The same attack before and after hardening, with the predictions written down first |

## Where to start

- **Five minutes:** [the incident report](v4/incident-report.md)
- **Ten minutes:** [one alert, and five reasons the EDR stayed silent](v3/investigations/CASE-05-lsass-access.md)
- **To use the rules:** [how to install them](detections/README.md)
- **Everything else:** [the long version of this page](LAB-NOTES.md), with dates and corrections

**Training (TCM Security):** SOC 101, SOC 201, Detection Engineering for Beginners, Practical Windows Forensics,
Practical Ethical Hacking. In progress: Practical Malware Analysis and Triage.
