# Incident report: Harbourline Logistics, 15 December 2026

This is a simulated incident. All times are UTC.

| Severity | First sign of attack | First real alert | Position at 10:55 |
| --- | --- | --- | --- |
| High | 09:06, fake invoice email | 09:16 | Attacker still connected |

## Summary

An attacker sent a fake invoice by email. Priya in Finance opened it, and it secretly installed malware on Priya's laptop. A security rule saw the attack, but it was set to record only, so it did not stop it.

The malware then looked in the part of Windows that holds password secrets. Soon after, an IT admin account was used from the same laptop to enter the file server. There the attacker created a hidden administrator account, packed up the Finance folder and probably sent it out.

Two devices were still talking to the attacker, so the first action is to isolate both.

## Timeline

| Time | Device | What happened | Query | ATT&CK |
| --- | --- | --- | --- | --- |
| 08:41 | hl-fin-lt07 | Tom from IT signs in with the admin account `t.okafor-adm` to fix a printer | Background | |
| 09:06 | Email | A fake invoice is delivered to Priya, Dan and Helen, and blocked for Sam | [05](kql/05-email-scope.kql) | T1566.001 |
| 09:14 | hl-fin-lt07 | Priya opens a shortcut disguised as a PDF, and PowerShell saves and starts `DocSyncHelper.exe` | [03](kql/03-parent-process.kql), [04](kql/04-initial-access.kql) | T1204.002, T1059.001 |
| 09:15 | hl-fin-lt07 | The malware sets itself to start again, with a scheduled task and a Run key | [12](kql/12-run-key.kql), [13](kql/13-scheduled-task.kql) | T1053.005, T1547.001 |
| 09:27 | hl-ops-ws11 | Dan opens the same file, and an ASR rule blocks it | [06](kql/06-who-opened-it.kql), [07](kql/07-asr-events.kql) | T1027 |
| 09:48 | hl-fin-lt07 | The malware opens LSASS memory. The alert follows at 09:50 | [02](kql/02-lsass-evidence.kql) | T1003.001 |
| 10:19 | hl-dc01 | Three sign-ins with `t.okafor-adm` fail | [08](kql/08-lateral-movement.kql) | T1078 |
| 10:22 | hl-file01 | The same account signs in successfully | [08](kql/08-lateral-movement.kql) | T1021.002 |
| 10:26 | hl-file01 | The attacker tries to turn off Defender, and it is blocked | [09](kql/09-file-server-commands.kql) | T1562.001 |
| 10:28 | hl-file01 | The attacker creates `svc_backup2` and makes it an administrator. No alert fires | [09](kql/09-file-server-commands.kql) | T1136.001 |
| 10:33 | hl-file01 | The attacker starts packing the Finance folder into one file | [09](kql/09-file-server-commands.kql) | T1560.001 |
| 10:41 | hl-file01 | `curl` is run to upload that file | [09](kql/09-file-server-commands.kql) | T1048 |
| 10:52 | hl-file01 | A command is run to delete the Windows backup copies | [09](kql/09-file-server-commands.kql) | T1490 |
| 10:53 | hl-file01 | Last call to the attacker at `203.0.113.47` | [10](kql/10-beaconing.kql) | T1071.001 |

## Evidence

Screenshots of my own query results.

**The program behind the LSASS alert** ([query 02](kql/02-lsass-evidence.kql))

![DocSyncHelper.exe on hl-fin-lt07 at 09:50](evidence/02-lsass-evidence.png)

**PowerShell started the malware from the user's own folder** ([query 03](kql/03-parent-process.kql))

![DocSyncHelper.exe started by powershell.exe at 09:14:20](evidence/03-parent-process.png)

**The malware starts again when Priya signs in** ([query 12](kql/12-run-key.kql))

![Five normal Microsoft Edge entries, and one called DocSync on hl-fin-lt07 at 09:15:10](evidence/12-run-key.png)

**It also starts again every hour, through a scheduled task** ([query 13](kql/13-scheduled-task.kql))

![DocSyncHelper.exe creates the task DocSync Update at 09:15:02](evidence/13-scheduled-task.png)

**Two people opened the attachment** ([query 06](kql/06-who-opened-it.kql))

![PowerShell started by priya.nair at 09:14 and dan.whitlock at 09:27](evidence/06-who-opened-it.png)

**The root cause: the same rule only recorded the attack on one device, and blocked it on the other** ([query 07](kql/07-asr-events.kql))

![AsrObfuscatedScriptAudited on hl-fin-lt07 and AsrObfuscatedScriptBlocked on hl-ops-ws11](evidence/07-asr-events.png)

**The admin account fails on the domain controller, then signs in to the file server** ([query 08](kql/08-lateral-movement.kql))

![t.okafor-adm fails three times on hl-dc01, then signs in to hl-file01 at 10:22:02](evidence/08-lateral-movement.png)

**What the attacker ran on the file server, including the hidden administrator account** ([query 09](kql/09-file-server-commands.kql))

![Seven commands on hl-file01, from the malware starting to the backup copies being deleted](evidence/09-file-server-commands.png)

**Both devices still calling the attacker** ([query 10](kql/10-beaconing.kql))

![Two devices calling 203.0.113.47, last at 10:50 and 10:53](evidence/10-beaconing.png)

**The detection rule finds both real cases and no normal activity** ([query 11](kql/11-detection-rule.kql))

![The rule returns two rows, priya.nair and dan.whitlock](evidence/11-detection-rule.png)

## Alerts that were not the attack

Two of the 8 alerts were normal IT work. I would close both as "Informational, expected activity".

| Alert | What it really was | How I know | Query |
| --- | --- | --- | --- |
| 14 Dec, 15:12: remote command with PsExec | Tom from IT installing label printer software | It came from the IT computer, and it installed `LabelPrinter.msi` | [14](kql/14-it-remote-install.kql) |
| 15 Dec, 07:07: PowerShell with an encoded command | The company inventory tool, `InventoryAgent.exe` | It runs on all 7 devices at about 07:05 each day, as `system` | [15](kql/15-inventory-tool.kql) |

![t.okafor-adm runs PsExec on hl-it-ws02, and LabelPrinter.msi installs on hl-ops-ws11](evidence/14-it-remote-install.png)

The attacker used the same admin account the next day. The difference is that it came from a Finance laptop, not the IT computer.

## Who and what was affected

| Name | How it was affected | Action |
| --- | --- | --- |
| hl-fin-lt07 | Infected | Isolate, save evidence, rebuild |
| hl-file01 | Controlled by the attacker | Isolate, save evidence, rebuild |
| `priya.nair` | Malware ran under this account | Disable, reset password, sign out everywhere |
| `t.okafor-adm` | Used by the attacker | Disable, reset password, sign out everywhere |
| `svc_backup2` | Created by the attacker | Disable, then delete after saving evidence |
| hl-ops-ws11 | Attack blocked | Delete the attachment and check the device |
| hl-hr-lt03 | Attachment saved, no sign it was opened | Delete the attachment |

## Root cause

1. **The ASR rule was in Audit mode for Finance.** It had been changed after it broke a spreadsheet. Audit mode records a threat and lets it run.
2. **An admin account was used on an ordinary laptop.** This can leave password secrets in memory, where malware can take them.

## Response, in order

1. Isolate hl-fin-lt07 and hl-file01, because both are still talking to the attacker.
2. Disable `t.okafor-adm`, `priya.nair` and `svc_backup2`.
3. Collect an investigation package from both devices before cleaning anything.
4. Block the malware file and the attacker's addresses.
5. Remove the email from every mailbox, and delete saved copies.
6. Rebuild both devices. Deleting only the malware file is not enough, because the Run key and the scheduled task would stay behind.
7. Check that backups can be restored.

## What we do not know

- **Whether the data left.** The logs show the archive, the upload command and a connection, but not how much was sent. Firewall logs would help.
- **Exactly how the admin password was taken.** The timing strongly suggests LSASS, but no log shows the password being copied.
- **Whether hl-dc01 is safe.** We saw only failed sign-ins from Priya's laptop. That is no evidence of access, which is not the same as proof that it is safe.

## Recommendations

| Recommendation | What it would have stopped | Priority |
| --- | --- | --- |
| Set the ASR rule to Block for Finance, with a narrow exception for the spreadsheet | The malware running at all | High |
| Do not use admin accounts on staff laptops | The move to the file server | High |
| Alert when a new local administrator is created | The hidden account going unnoticed | High |
| Turn on [the detection rule](kql/11-detection-rule.kql) | Slow discovery of the hidden script | Medium |
| Train staff to check sender addresses and file endings | The first click | Medium |
