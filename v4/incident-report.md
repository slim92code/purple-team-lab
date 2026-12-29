# Incident report - MARVEL.LOCAL, 6 November 2026

| | |
| --- | --- |
| Severity | **Critical** |
| Verdict | True positive. The whole domain has to be treated as compromised |
| Time | 6 November 2026, 11:03 to 17:37, six hours and 34 minutes |
| Attacker address | 192.168.182.133 |
| Nature | An exercise in my own lab. I ran the attack and then investigated it from the logs |

## Summary

At 11:32 the attacker guessed the password of `fcastle`. That account is a Domain Admin, so **from that minute the attacker
could control every machine in the domain**, the domain controller included.

In the next six hours they cracked the password of a second administrator account, moved from one workstation to the other,
read the memory where Windows keeps passwords, installed a scheduled task and sent out 85 MB.

The first alert came in the same minute, at 11:32. **Nobody acted on it, or on any that followed**, because the alerts were
recorded and not sent to anyone.

## What happened

| Time | What the attacker did | Where it was seen | Alert |
| ---- | --------------------- | ----------------- | ----- |
| 11:03 | Tried 58 account names to see which exist | Zeek | none |
| **11:32** | **Tried one password on seven accounts. It worked for `fcastle`** | Windows, Zeek, Wazuh | Wazuh 11:32, Splunk 11:40 |
| 11:32 | Tried several passwords on `tstark`, and the account locked | Windows, Zeek, Wazuh | Wazuh |
| 11:48 | Asked for a ticket to `SQLService`, and cracked its password offline | Windows, Zeek, Suricata | Splunk 11:50 |
| 12:04 | An implant on SPIDERMAN started calling the attacker. It got through at 12:09 | Zeek, Sysmon | Splunk 12:10 |
| 12:21 | Used a Kerberos ticket of `SQLService` from SPIDERMAN | Windows, Zeek | none |
| 12:23 | Opened a remote session from SPIDERMAN to THEPUNISHER | Zeek, Wazuh | Wazuh, at a level nobody reads |
| 16:24 | Copied an implant to THEPUNISHER. Defender removed it at 16:25 | Zeek, Wazuh, Defender | Wazuh |
| 16:47 | Wrote a second implant, which stayed connected for nine hours | Wazuh, Sysmon | Wazuh, at a low level |
| 17:06 | Read the memory where Windows keeps passwords, on THEPUNISHER | Sysmon | Splunk 17:10, Wazuh |
| 17:19 | Installed a scheduled task that runs as SYSTEM | Windows | Splunk 17:20, Wazuh |
| 17:27 | Sent out 15 MB, and 70 MB more by 17:37 | Zeek, Suricata | none, the rule was not switched on |

## How far it went

| What | State | Why |
| ---- | ----- | --- |
| `fcastle` | compromised | Password guessed. [Domain Admin](coverage-matrix-5-after-the-runs.md#both-stolen-accounts-are-domain-admins) |
| `SQLService` | compromised | Password cracked. [Domain Admin and Enterprise Admin](coverage-matrix-5-after-the-runs.md#both-stolen-accounts-are-domain-admins) |
| **`Administrator` of the domain** | **treat as compromised** | Its password [was saved on both workstations](coverage-matrix-5-after-the-runs.md#the-password-of-the-domain-administrator-was-saved-on-both-workstations), and the memory of one was read |
| SPIDERMAN, THEPUNISHER | compromised | Implants, memory read, scheduled task |
| Other accounts used on THEPUNISHER | treat as compromised | What was read from memory was not recorded |
| **HYDRA-DC and the domain** | **treat as compromised** | The attacker held two accounts that control them |
| `tstark` | password not guessed | The account locked before any password matched |
| Splunk, Wazuh, network sensor | not touched | No connection from the attacker was seen |

**The logs of the domain controller [were searched](coverage-matrix-5-after-the-runs.md#what-the-dc-recorded-that-day)**, from 11:00 that day to 03:00 the next:

- `fcastle` logged on once, at 11:48, to ask for the ticket. `SQLService` did not.
- No account was created, no password was reset and nobody was added to a group. The log does record such changes, so this can
  be trusted.
- `Administrator` logged on three times from the two workstations. Windows does that by itself with the saved password, on
  other days too, so they are not proof of the attacker.

This does not prove that nothing was taken. The log that records password copying from a domain controller
[was switched off](coverage-matrix-5-after-the-runs.md#8-could-not-have-matched-even-with-its-input) that day.

## What has to be done, in this order

1. Cut SPIDERMAN and THEPUNISHER off the network, and block 192.168.182.133.
2. Disable `fcastle` and `SQLService`, and reset the passwords of all administrators, the domain `Administrator` first.
3. Reset the `krbtgt` password twice. The second time only after every domain controller has the first change and the old
   tickets have expired, ten hours by default.
4. Search HYDRA-DC for logons by these accounts, new accounts, group changes, new services and tasks. Done, see above.
5. Rebuild both workstations. Cleaning them is not enough. Do not save an administrator's password on them again.
6. Reset the passwords of everyone who used THEPUNISHER.

In the lab the rest was left undone on purpose, because the same attack had to be measured again after hardening. The three
Windows machines were put back to a clean snapshot on 9 November.

## Why it was possible

- **A Domain Admin had a guessable password.** Without that, the first step gives an ordinary user.
- **A service account was an administrator.** Any user in the domain can ask for its ticket and try to crack it.
- **The password of the domain `Administrator` was saved on both workstations.** Whoever gets into that session has the domain
  controller within reach, with nothing to guess.
- **Remote management was open between workstations.** Nobody here needs it.
- **Alerts reached nobody.** The first one came at 11:32, six hours before the last step.

## What the detection missed

| Gap | State on 29 December 2026 |
| --- | ------------------------- |
| No alert is sent to a person | open |
| No rule for a stolen Kerberos ticket | open |
| Windows records the use of a saved password, and no rule reads it | open |
| Guessing of account names is visible only in Zeek, and no rule reads it | open |
| Remote session between workstations | [rule added](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026) |
| An implant that connects once and stays connected | [rule changed](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026) |
| Large transfers out | [rule switched on](coverage-matrix-5-after-the-runs.md#change-window-28-december-2026) |

## More

- [Case files](investigations/), one alert at a time
- [Coverage matrix](coverage-matrix.md), every rule, with the queries and results behind this page
- [First version of this report](incident-report-first-version.md), with the seven corrections that led to this one
