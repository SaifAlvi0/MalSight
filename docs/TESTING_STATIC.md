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
   status *completed*, with the command it ran.
   **Agent trace tab:** the pipeline step lists the planned tools and the ones
   left out with the reason; every tool says why it ran, the exact command,
   its version and its strongest findings; each *Choose the next tools* step
   shows every open gap, the tool that could close it and whether it was
   chosen. While a file is still being analysed, its page shows this trace
   live, with the running tool on the *Now* line.
10. **Intelligence -> ATT&CK coverage** now shows the techniques found across
    the set; **Intelligence -> Indicators** lists every indicator with the
    samples it came from.
11. **Search**: type `malsight-c2` in the top bar - it finds the indicators
    and the samples they came from.

If any of these does not match, note the file and the tab and tell me.

## 3. Office documents and PDFs

Malicious documents are the commonest way malware reaches a workstation, so
the static part also has an **Office pipeline** (oletools: VBA and Excel 4.0
macros, auto-run triggers, VBA stomping, DDE, remote templates, embedded
objects, RTF exploits, encryption) and a **PDF pipeline** (pypdf object walk
plus a pdfid-style keyword scan: JavaScript and exploit APIs, heap sprays,
auto-run and launch actions, attachments, hex-obfuscated names, object
streams, encryption). Neither runs the PE-only tools, so a document takes
about two seconds.

### The document test sets

| Set | Contents | Built by |
|---|---|---|
| `inbox/office-testset.zip` | 14 files from oletools' own test suite (pinned commit) + 3 crafted | `tests/doc_corpus/build.py` |
| `inbox/pdf-testset.zip` | 6 real-world PDFs from Mozilla pdf.js' test suite (pinned commit) + 17 crafted | `tests/pdf_corpus/build.py` |

Both are encrypted zips (password `infected`), built inside the MalSight
container. **Everything in them is inert**: the oletools files are that
project's harmless test documents; the crafted DDE field and PDF launch action
only run `echo`; PDF scripts only show an alert; exploit API names sit in code
that is never called; the "invoice.exe" attachment is a line of text.

What MalSight should conclude:

| Kind of file | Examples | Expected verdict |
|---|---|---|
| Clean documents, forms with calculation scripts, links, a .txt attachment | `c_clean.docx`, `o_clean.doc`, `p_js_form.pdf`, `w_paper.pdf`, `w_form.pdf` | **benign** |
| Active content an analyst should review | auto-run VBA (`o_vba_macros.ppt`), Excel 4.0 macros (`o_xlm_macros.xls/.xlsm`), remote template (`c_remote_template.docx`), embedded calc.exe (`o_embedded_calc.doc`), OpenAction JavaScript (`p_js_openaction.pdf`), `invoice.exe` attachment | **suspicious** |
| Decisive malicious techniques | DDE running cmd (`o_dde.docx`, `o_dde.xlsx`), reader-exploit APIs (`p_js_exploit.pdf`), heap spray (`p_heap_spray.pdf`), auto-run `eval(unescape(...))` (`p_js_obfuscated.pdf`), launch of `cmd.exe` (`p_launch_cmd.pdf`) | **malicious** |
| Contents MalSight could not read | Office or PDF encrypted with an unknown password, a PDF too broken to parse | **unknown** - never "benign" |

### Automated

```bash
docker compose run --rm app python tests/doc_corpus/evaluate.py /data/inbox/office-testset.zip
docker compose run --rm app python tests/pdf_corpus/evaluate.py /data/inbox/pdf-testset.zip
```

or on Windows, `./.python312/python.exe tests/doc_corpus/evaluate.py inbox/office-testset.zip`
(and the same for `pdf_corpus`). Expected: `134/134` and `175/175` checks.

### By hand in the web interface

1. **Submit** `inbox\pdf-testset.zip` (password `infected`). 23 PDFs are
   accepted; `SHA256SUMS` is rejected by name.
2. Within a minute every row has a verdict. Check the table above, e.g.
   `p_js_exploit.pdf` is **malicious**, `p_js_form.pdf` is **benign**,
   `p_encrypted_unknown.pdf` is **unknown**.
3. **Open `p_js_exploit.pdf` -> Evidence.** It names *util.printf
   (CVE-2008-2992)* and *Collab.getIcon (CVE-2009-0927)* and the
   `/OpenAction -> JavaScript` trigger. **Narrative** says *"The sample is a
   PDF document"*, and the **Tooling** tab shows no PE tools (no capa, FLOSS,
   Ghidra).
4. **Open `p_objstm_js.pdf`.** The script is hidden inside a compressed
   object stream - a byte scan cannot see it - yet Evidence shows
   *JavaScript* and the automatic trigger.
5. **Open `p_submit_form.pdf` -> Indicators.** The form's target
   `login[.]malsight-test[.]example` is listed.
6. **Submit** `inbox\office-testset.zip` the same way. `o_dde.xlsx` is
   **malicious** (Evidence: `cmd /c calc.exe`), `o_encrypted_autostart.xlsm`
   shows it was opened with Excel's default password *VelvetSweatshop*, and
   `c_clean.docx` is **benign** with "no active content".

## 4. Scripts

`inbox/script-testset.zip` (password `infected`, built by
`tests/script_corpus/build.py`) holds 24 inert scripts: each exits before its
interesting lines, hosts use `.example`, and the "embedded program" is a header
with no code.

```bash
docker compose run --rm app python tests/script_corpus/evaluate.py /data/inbox/script-testset.zip
```

Expected: `195/195`. By hand, **Submit** the zip and check:

1. `s_nested.ps1` is **malicious**: base64 inside base64 hid a downloader, and
   its address appears under **Indicators**.
2. `s_ticks.ps1`, `s_format.ps1`, `s_carets.bat`, `s_encoded.ps1`: the same
   downloader behind four other disguises, all **malicious**.
3. `c_comment_only.ps1` is **benign**: it names those commands only in comments.
4. `c_installer.ps1` is **suspicious**, not malicious: it downloads and runs
   something openly, as real installers do.
5. `s_embedded.ps1`: Evidence gives the SHA-256 of the program hidden inside.

## 5. Real malware (needs your supervisor's approval)

The test set proves the analysis on known behaviour. Real samples are the
final check. With approval, download a handful of well-known samples from
MalwareBazaar as their encrypted zips (do not unzip them), put them in
`E:\Malsight\inbox`, and upload them the same way. Expect malicious or
suspicious verdicts with families and techniques that match the sample's
public description. For documents, MalwareBazaar's `doc`, `xls`, `docm` and
`pdf` file types work the same way: upload the zip, never open the document.
