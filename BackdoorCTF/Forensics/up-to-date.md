# "Up To Date" — Forensics CTF Write-up

**Flag:** `flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}`

## Challenge

AcmeCorp has been compromised. Reconstruct the timeline and recover the flag:

```
flag{ SHA256( CVE + removal_time + secret + real_creation_time + encoded_config ) }
```

No separators. Timestamps are in `YYYY-MM-DDTHH:MM:SSZ` format.

| # | Value |
|---|---|
| 1 | `CVE-2025-15556` |
| 2 | `2026-12-16T22:31:47Z` |
| 3 | `S3cr3t_LNK` |
| 4 | `2026-12-16T19:56:03Z` |
| 5 | `MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====` |

```bash
echo -n "CVE-2025-155562026-12-16T22:31:47ZS3cr3t_LNK2026-12-16T19:56:03ZMVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====" | sha256sum
# c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e
```

## Evidence

`uptodate.zip` contains:

- `v2/victim.ova`: a VirtualBox export of a Windows 10 VM (one 50 GB streamOptimized VMDK)
- `v2/proxy-access.log`: a TSV proxy log for host `192.168.56.102`

Preparation:

```bash
unzip -p uptodate.zip v2/victim.ova | tar -xf -          # victim.ovf + windows-disk001.vmdk
qemu-img convert -O raw windows-disk001.vmdk disk.raw
mmls disk.raw                                            # main NTFS volume at sector 104448
fls -o 104448 -r -m C: -p disk.raw > body.txt            # MFT timeline
mactime -b body.txt -d -y -z UTC > timeline.csv
```

Tools used: The Sleuth Kit (`fls`, `istat`, `icat`, `ifind`, `mactime`), `qemu-img`, `objdump`, Python with `evtx`, `regipy` and `pyscca`, plus a small custom parser for `$UsnJrnl:$J` and a raw scanner for `$LogFile` and unallocated space.

---

## 1. Initial access: Notepad++ update hijack → `CVE-2025-15556`

Filtering ad and telemetry noise out of the proxy log leaves a short Notepad++ update sequence:

```
22:31:16Z GET notepad-plus-plus.org /nppRoot.crt                                  301
22:31:39Z GET notepad-plus-plus.org /update/getDownloadUrl.php?version=8.87&param=x64  196 B
22:31:42Z GET notepad-plus-plus.org /repository/npp.8.8.9.Installer.exe           126464 B  (not TLS-inspected)
```

A real Notepad++ 8.8.9 installer is several MB. This one is 126 KB.

The updater config, `%LOCALAPPDATA%\Notepad++\updater\gupOptions.xml` (created 22:31:30), sends WinGUp through an attacker proxy:

```xml
<GUPOptions><Proxy><server>192.168.56.1</server><port>8080</port></Proxy></GUPOptions>
```

The installed version was 8.8.7 (`NPP887.EXE` prefetch; `version=8.87` in the update request). Before 8.8.9, WinGUp did not verify the signature or certificate of downloaded installers. An attacker in the update path could therefore serve any binary. This is **CVE-2025-15556**, the Notepad++ WinGUp update-hijack flaw. It is in CISA's Known Exploited Vulnerabilities catalogue and was fixed in 8.8.9.

Other host artefacts support this. Prefetch shows `curl`/`certutil` installing a `mitmproxy` CA certificate on 12-13. `GUP.EXE` and `NPP.8.8.9.INSTALLER.EXE` prefetch files exist, and the installer ran from `%LOCALAPPDATA%\Temp\npp.8.8.9.Installer.exe`.

## 2. Dropper actions and removal → `2026-12-16T22:31:47Z`

I parsed the USN journal (`$Extend\$UsnJrnl:$J`, MFT entry 102521) to get exact file activity:

```
22:31:41.516  CREATE         npp.8.8.9.Installer.exe        (Temp)
22:31:43.692  CREATE         WebDAV\cache\sys_update.lnk
22:31:43.701  STREAM         sys_update.lnk                 ← alternate data stream added
22:31:43.701  CREATE         task_setup.bat                 (Local\Microsoft)
22:31:45.156  CREATE         System32\Tasks\AcmeCorp_TelemetrySync
22:31:45.172  DELETE         task_setup.bat
22:31:47.824  DELETE|CLOSE   npp.8.8.9.Installer.exe        ← dropper removes itself
```

The fake installer, the artefact the challenge asks about, deleted itself at **22:31:47Z**. The cmd.exe prefetch (runs at 22:31:43 and 22:31:46, referencing `TASK_SETUP.BAT`) and the `cmd`/`schtasks`/`timeout`/`ping` access times agree. The `ping`/`timeout` pair is the usual self-delete delay.

Persistence was a scheduled task, also logged as Security event 4698 at 22:31:45:

```xml
<URI>\AcmeCorp_TelemetrySync</URI>
<TimeTrigger><StartBoundary>2026-12-16T23:01:00</StartBoundary></TimeTrigger>
<UserId>S-1-5-18</UserId>  <RunLevel>HighestAvailable</RunLevel>
<Command>C:\Users\analyst\AppData\Local\Microsoft\host.exe</Command>
```

## 3. Hidden secret in an ADS → `S3cr3t_LNK`

`sys_update.lnk` (MFT 110957) has two `$DATA` streams:

```
Type: $DATA (128-4)  Name: N/A     size: 2047
Type: $DATA (128-5)  Name: secret  size: 10   → 63 53 7d 5f 7a dd f1 dc 41 d9
```

**Decoys:** the LNK's visible content runs PowerShell with a fake flag, `flag{c0ngr4ts_y0u_f0und_th3_pwn_ch4ll3ng3}`, plus a prompt-injection string aimed at AI analysts. Both are noise.

`host.exe` shows how the stream is used. Its strings include `%s\WebDAV\cache\sys_update.lnk:secret`, `sys_update_salt`, `SOFTWARE\Microsoft\Cryptography` and `MachineGuid`, and it imports CryptoAPI. Disassembly gives:

- **Key derivation** (`0x140001650`): read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, then `CryptCreateHash(CALG_SHA_256 = 0x800c)`. `CryptHashData` is called on the GUID, then on the salt. The 32-byte digest is the key.
- **Cipher** (`0x140001480`): a 256-byte S-box built with SSE, a KSA loop over the key, then a PRGA XOR. This is **RC4**.

MachineGuid from the SOFTWARE hive: `984d0b4c-1521-4911-8098-c2519f5b6975`

```python
key = sha256(b"984d0b4c-1521-4911-8098-c2519f5b6975" + b"sys_update_salt").digest()
rc4(key, ads)  # -> b'S3cr3t_LNK'
```

## 4. Real creation time of the timestomped payload → `2026-12-16T19:56:03Z`

`host.exe` (MFT 109087) and `acme_telemetry.dll` (MFT 109085) are fully timestomped:

```
$STANDARD_INFORMATION  Created 2025-12-13 20:22:39.000000000
$FILE_NAME             Created 2025-12-13 20:22:39.000000000
```

The `.000000000` sub-seconds point to an API-set value. Because `$FILE_NAME` is stomped too, the usual SI-vs-FN comparison fails. The attacker used two techniques.

### a) SetFileTime from PowerShell, then clock rollback and a rename round-trip

The USN journal has a block with 2025 timestamps sitting between 2026-12-16 records:

```
2026-12-16T22:24:55.785  ... (real time)
2025-12-13T20:22:45.148  CREATE   \temp_move               (root of C:)
2025-12-13T20:22:45.194  RENAME   host.exe  -> temp_move\host.exe -> back
2025-12-13T20:22:45.194  RENAME   acme_telemetry.dll -> temp_move\acme.dll -> back
2025-12-13T20:22:45.257  DELETE   temp_move
2025-12-13T20:22:48.9xx  System.evtx / Security.evtx / Sysmon evtx truncated (cleared)
2026-12-16T22:25:00.679  ... (real time again)
```

Security event 1102 (log cleared) is stamped `2025-12-13T20:22:49`. Event 4616 shows VirtualBox Guest Additions re-syncing the clock:

```
PreviousTime 2025-12-13T20:22:49.8187471Z  →  NewTime 2026-12-16T22:25:00.628Z  (VBoxService.exe)
```

So at about 22:24:55 real time, PowerShell (prefetch run at 22:24:51) set the system clock back to 2025-12-13. It then moved both files out to a temp folder and back, so NTFS copied the faked SI times into `$FILE_NAME`. Finally it cleared the event logs. The time sync undid the clock change about 5 seconds later.

The rollback changed the files' metadata, but it did not create them. The USN journal holds no `CREATE` record for either file because its oldest retained record is 20:32:57. A `$LogFile` undo record of the parent directory index still showed an older `$FILE_NAME` "MFT modified" value of `2026-12-16T20:31:27.087`. That is when the timestamps were stomped, not when the file was created. Submitting that value gave a wrong flag.

### b) Recovering the original value from leftover Sysmon records

Sysmon Operational was cleared at 23:05:18 (`wevtutil cl "Microsoft-Windows-Sysmon/Operational"`). That only resets the live log; old EVTX chunks stay on disk until overwritten. A raw UTF-16LE scan of the volume for `PreviousCreationUtcTime` and `Microsoft\host.exe` found an orphaned Sysmon **Event ID 2 (file creation time changed)**:

```
RuleName:                 T1099
UtcTime:                  2026-12-16 20:31:27.070
Image:                    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
TargetFilename:           C:\Users\analyst\AppData\Local\Microsoft\host.exe
CreationUtcTime:          2025-12-13 20:22:39.000   ← forged
PreviousCreationUtcTime:  2026-12-16 19:56:03.540   ← real
User:                     DESKTOP-Q8AJVJU\analyst
```

This matches the other evidence. PowerShell ran at 20:31:11 (prefetch), and the stomp at 20:31:27.07 lines up with the `$LogFile` value of 20:31:27.087.

**The real on-disk creation time of `host.exe` is `2026-12-16T19:56:03Z`.**

The same leftover chunks also record the 23:01:00 execution:
- **Event 1:** `host.exe` starts as `NT AUTHORITY\SYSTEM`.
- **Event 7:** `host.exe` loads `acme_telemetry.dll` (SHA256 `ab8bd194…`).

## 5. Encoded C2 configuration → `MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====`

`acme_telemetry.dll` strings: `SOFTWARE\Microsoft\Cryptography`, `MachineGuid`, `c2_config_salt`. In `DllMain` (attach), it derives a key with the same routine and builds a 48-byte blob from six 64-bit immediates:

```
0xecf615fbc69fdafc 0xa41d441611332d02 0x1b129901be574a9c
0x5aff2ac7e0ac6ff4 0x4396d591d0b90557 0xbc04ec1c8483d6b7
```

It RC4-decrypts the blob into a global buffer:

```python
key = sha256(machine_guid + b"c2_config_salt").digest()
rc4(key, blob)  # -> b'MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A===='
```

The result is an uppercase Base32 string, the encoded configuration. Decoded, it is the C2 host:

```
base32 -> edge-sync.cdn-analytics.net
```

**Decoy:** `%LOCALAPPDATA%\AcmeCorp\agent_config.ini` belongs to the legitimate asset agent. It also holds an uppercase Base32 value, `endpoint_b32=NB2HI4DT…`, which decodes to `https://inventory.acmecorp.local/v1/checkin`. It is not malicious.

---

## Full timeline (UTC)

| Time | Event |
|---|---|
| 2026-12-13 ~19:02–19:18 | `curl`/`certutil`: mitmproxy CA cert installed; Notepad++ 8.8.7 and VLC downloaded |
| 2026-12-16 19:11:04 | Legitimate `AcmeAssetAgent_v2.1.exe` downloaded from `updates.acmecorp.local` |
| **19:56:03** | **`host.exe` created** (real creation time, from Sysmon EID 2) |
| 20:30:53 | Boot |
| 20:31:11 | PowerShell launched |
| 20:31:27 | PowerShell timestomps `host.exe`/`acme_telemetry.dll` to 2025-12-13 20:22:39 (Sysmon EID 2) |
| 22:24:31 | Boot |
| 22:24:51 | PowerShell launched |
| ~22:24:55 | Clock set back to 2025-12-13; `temp_move` rename round-trip copies fake times into `$FILE_NAME`; Security/System/Sysmon logs cleared (EID 1102) |
| 22:25:00 | VBoxService restores clock (EID 4616) |
| 22:31:30 | `gupOptions.xml` sets WinGUp proxy to 192.168.56.1:8080 |
| 22:31:39 | Update check from v8.8.7 |
| 22:31:41–42 | Malicious 126 KB `npp.8.8.9.Installer.exe` downloaded |
| 22:31:43 | Installer runs; drops `sys_update.lnk` with `:secret` ADS and `task_setup.bat` |
| 22:31:45 | Scheduled task `AcmeCorp_TelemetrySync` created (EID 4698); `task_setup.bat` deleted |
| **22:31:47** | **Installer deletes itself** |
| 23:01:00 | Task runs `host.exe` as SYSTEM; it reads the ADS and loads `acme_telemetry.dll`, which decrypts the C2 config |
| 23:05:16 | `ConsoleHost_history.txt` deleted |
| 23:05:18 | `wevtutil cl` clears Sysmon Operational |

## IOCs

| Type | Value |
|---|---|
| File | `C:\Users\analyst\AppData\Local\Microsoft\host.exe`: SHA256 `0c96ea95f5f2bb1e788f629c08f9a626de5ce1b535c7824d1a65578a5814dc0c` |
| File | `C:\Users\analyst\AppData\Local\Microsoft\acme_telemetry.dll`: SHA256 `ab8bd194262b82fca792aff4657368c1c40cc2b19e53a261ed3fe2ce5c0cfa56` |
| File | `%LOCALAPPDATA%\Microsoft\WebDAV\cache\sys_update.lnk` (ADS `:secret`) |
| Task | `\AcmeCorp_TelemetrySync` → `host.exe`, SYSTEM, 2026-12-16 23:01 |
| Network | Update proxy `192.168.56.1:8080`; C2 `edge-sync.cdn-analytics.net` |
| Crypto | RC4, key = SHA-256(MachineGuid ‖ salt); salts `sys_update_salt`, `c2_config_salt` |

## Lessons

- **Timestomping:** a forged `$FILE_NAME` timestamp doesn't prove the file is clean. A rename made while the clock is rolled back copies the forged times into it. Check the USN journal for non-monotonic timestamps, and look for event 4616 / VBoxService time-sync records.
- **Log clearing:** `wevtutil cl` doesn't wipe the disk. Carving orphaned EVTX chunks for Sysmon EID 2 (`PreviousCreationUtcTime`) recovered the real timestamp after every live artefact had been altered.
- **Decoys:** the LNK's fake flag, the embedded prompt injection, and the legitimate agent's Base32 endpoint were all planted to mislead analysts and AI tools.
