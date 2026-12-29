# v4 Coverage Matrix, part 2 - the hardening, 9 to 11 November 2026

[The verdicts](coverage-matrix.md) · before: [part 1, before hardening](coverage-matrix-1-before.md) · next: [part 3, the same attack again](coverage-matrix-3-step-7.md)

Five bundles of changes, each measured on its own, so that a rule that stops firing can be traced to one of them.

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
shipped search, which is [stated as the method](coverage-matrix.md#marks) and remains correct: `#6`'s search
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
> [a `4771` with `0xE`](coverage-matrix-3-step-7.md#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence), not as a failed `4768`.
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
> in the open: on 4 December the same policy wrote [a `4771` with `0xE`](coverage-matrix-3-step-7.md#phase-6---pass-the-ticket-no-coverage-same-as-before---and-a-clean-three-step-trace-behind-the-silence).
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
> [the DC's DNS replies arrive late](coverage-matrix-4-step-9.md#the-dcs-dns-replies-arrive-late-and-the-nats-ipv6-is-the-reason---measured-22-dec-2026).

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
> [Phase 11](coverage-matrix-3-step-7.md#phase-11---smb-exfil-attempt-blocked-by-a-local-host-firewall-rule---measured-4-dec-2026-mechanism-measured-15-dec-2026),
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
> [the correction in the Defender section](coverage-matrix-1-before.md#defender-the-fifth-layer-nobody-counted---measured-9-nov-2026).

So Defender forwarding is a **prerequisite for 5b**, and it collides with its own step-8
classification. The collision is resolved the way `#13`'s was for bundle 4: a narrow, declared
exemption, because a fix applied afterwards cannot recover the measurement. The difference from
`#13` is worth noting - that was a rule change, this is a new source, which is the more invasive of
the two. It is justified only for the hosts 5b is measured on.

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
> traffic into [the step 8 window](coverage-matrix-4-step-9.md#step-8-benign-window-with-internet---rule-15-measured-4-dec-2026),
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
