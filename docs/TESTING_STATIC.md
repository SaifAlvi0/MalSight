# Testing the static-analysis part

Phase 1 of the MalSight evaluation: does the static analysis work, file by
file, the way an analyst would use it? This guide has two halves: the
automated acceptance test, and the checks to do by hand so you can see it
yourself.

## The test set

`tests/static_corpus/src/` holds eight small C programs. Each one contains a
single kind of malware behaviour as **real compiled code**, so the native
tools (capa, FLOSS, Ghidra, DIE) have something genuine to analyse:

| File | Behaviour inside | What MalSight should report |
|---|---|---|
| `t_keylog.exe` | `GetAsyncKeyState` polling and a low-level keyboard hook | keylogging (T1056.001), family *Keylogger / spyware*, suspicious |
| `t_inject.exe` | `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` | process injection (T1055), family *Process injector*, suspicious |
| `t_persist.exe` | Run key, Windows service, scheduled task | T1547.001, T1543.003, T1053.005, suspicious |
| `t_ransom.exe` | recursive file walk, AES encryption, shadow-copy deletion, ransom note | T1486 + T1490, family *Ransomware*, **malicious** |
| `t_net.exe` | WinINet beacon, `URLDownloadToFile`, raw TCP socket | T1105; the URL, domain and User-Agent as indicators; suspicious |
| `t_evasion.exe` | debugger checks, timing, CPUID, VM-artefact strings | T1497, suspicious |
| `t_strings.exe` | a stack-built command line and XOR-encoded URL, mutex, key | FLOSS recovers all of them; the hidden URL becomes an indicator; suspicious |
| `t_net_upx.exe` | `t_net.exe` packed with UPX | DIE names UPX; T1027.002; not benign |
| `t_benign.exe` | an ordinary word-count utility | **benign** |
| `r_*.exe` | truncated, corrupted, empty, text, junk | analysed or rejected cleanly - never a crash |

**They are inert.** Every behaviour sits behind a `volatile` flag that is
always 0, so the code is present for analysis but never runs; addresses use
reserved test ranges (`.example`, 198.51.100.0/24) and names are
`MalSightTest...`. They are built inside a throwaway Docker container and
shipped only as an encrypted zip, `inbox/static-testset.zip` (password
`infected`), so no loose executable sits on Windows.

Rebuild them with:

```bash
docker run --rm -v E:/Malsight/tests/static_corpus:/corpus:ro -v malsight_corpus:/out alpine:3.20 sh /corpus/build.sh
```

## 1. The automated acceptance test

```bash
docker exec malsight python tests/static_corpus/evaluate.py /data/inbox/static-testset.zip
```

It submits every file through MalSight's normal path and checks what was
recorded against the table above: tool by tool, every capa rule, ATT&CK
technique, indicator, FLOSS count, packer, family and verdict. It ends with
a score such as `71/71 checks passed (100.0%)` and writes a full scorecard
to `/data/reports/static_acceptance_<time>.md`.

The same test runs on the Windows host (capa and FLOSS through the
container, Ghidra locally):

```bash
./.python312/python.exe tests/static_corpus/evaluate.py inbox/static-testset.zip
```

## 2. Checking it yourself in the web interface

Open MalSight (Docker: http://localhost:8000, VS Code: http://127.0.0.1:8001).

1. **Upload.** Go to **Submit**, choose `E:\Malsight\inbox\static-testset.zip`,
   keep the password `infected`, and press **Analyse**. You land on
   **Investigations** with a notice: 12 files accepted, and three rejected by
   name - the empty file, the text file and the `SHA256SUMS` checksum list,
   none of which is a Windows program. Nothing else in the archive is lost.
2. **Wait** about five minutes (Ghidra is the slow tool), then refresh.
   Every row should have a verdict; none should say *failed*.
3. **Open `t_ransom.exe`.** Check:
   - the verdict is **malicious** and the family **Ransomware**;
   - **Evidence** lists *encrypt data using AES via WinAPI* and
     *delete volume shadow copies* from capa, and the ransom-note and
     shadow-deletion YARA rules;
   - **ATT&CK** shows T1486 and T1490 under *Impact*;
   - **Narrative** explains that independent tools agree on two harmful
     behaviours.
4. **Open `t_keylog.exe`.** **Evidence** shows *log keystrokes via polling*
   and *log keystrokes via application hook*; the family is
   *Keylogger / spyware*.
5. **Open `t_strings.exe` -> Evidence.** FLOSS reports the stack-built
   `cmd.exe /c whoami /all` and the decoded strings. **Indicators** shows
   `hxxp://decoded[.]malsight-c2[.]example/beacon`, defanged.
6. **Open `t_net.exe` -> Indicators.** The gate URL, the domain
   `update[.]malsight-c2[.]example` and the User-Agent are listed.
7. **Open `t_net_upx.exe`.** Detect It Easy names **UPX**.
8. **Open `t_benign.exe`.** The verdict is **benign** with a low score.
9. **Open any file -> Tooling tab.** Every tool says *native* or *library*,
   status *completed*.
10. **Intelligence -> ATT&CK coverage** now shows the techniques found across
    the set; **Intelligence -> Indicators** lists every indicator with the
    samples it came from.
11. **Search**: type `malsight-c2` in the top bar - it finds the indicators
    and the samples they came from.

If any of these does not match, note the file and the tab and tell me.

## 3. Real malware (needs your supervisor's approval)

The test set proves the analysis on known behaviour. Real samples are the
final check. With approval, download a handful of well-known samples from
MalwareBazaar as their encrypted zips (do not unzip them), put them in
`E:\Malsight\inbox`, and upload them the same way. Expect malicious or
suspicious verdicts with families and techniques that match the sample's
public description.
