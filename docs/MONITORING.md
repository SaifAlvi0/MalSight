# Behaviour monitoring: file integrity + ransomware detection

MalSight has two modes:

- **Mode A, sample analysis**: upload a file; the agent analyses it (static tools, ML, ATT&CK,
  report).
- **Mode B, monitoring** (this guide): a **sensor** watches folders on a machine in real time.
  MalSight's own **FIM engine** and **ransomware engine** decide whether what happens there is an
  attack. When a program or script is dropped, the sensor hands it to the agent for a Mode A
  investigation. *The monitor detects, the agent explains.*

Both engines are MalSight's own code (`malsight/monitor/`). They are not wrappers around another
tool.

```
 monitored machine                               MalSight server (Docker)
┌─────────────────────────────┐   HTTPS/JSON    ┌───────────────────────────────────────┐
│ sensor (python main.py      │  token header   │ /api/monitor/*                         │
│   sensor <folders>)         ├────────────────►│  ├─ event store (ECS-style JSON)       │
│  • decoy files planted      │                 │  ├─ ransomware engine (per sensor)     │
│  • HMAC-signed baseline     │                 │  ├─ FIM location rules → ATT&CK        │
│  • inotify / ReadDirectory- │                 │  ├─ baseline digest check (tamper)     │
│    ChangesW via watchdog    │                 │  └─ alerts ──► /monitor, /alert/{id}   │
│  • periodic full rescan     │   hand-off      │                     │                  │
│  • script content check     ├────────────────►│ vault (SC-1) ──► agent investigation   │
└─────────────────────────────┘ dropped files   └───────────────────────────────────────┘
```

## 1. The FIM engine (`malsight/monitor/fim.py`)

For every file under a watched folder the baseline records the path, SHA-256, size, mtime,
permissions and owner, **Shannon entropy** (whole file, and separately the first 4 KB), and the
**real type from the magic bytes** (a PDF must start with `%PDF`, whatever its name).

- **Signed baseline.** The baseline is HMAC-SHA-256 signed and stored *outside* the watched
  folders (`~/.malsight-sensor/`, mode 0600). If the stored baseline is edited, for example by an
  intruder hiding a changed file, it fails verification and the sensor refuses to start.
- **Second check on the server.** The sensor sends the baseline digest when it registers. If the
  digest changes without an approved `--rebaseline`, the server raises a *baseline tamper* alert
  (ATT&CK T1562.001). A forged baseline therefore has to beat two separate checks.
- **Decoys.** Two realistic documents (`!0000_Finance_Records_2026.xlsx`,
  `zzzz_Backup_Keys.docx`) are planted in each folder. Their names sort first and last, so
  ransomware that walks folders in order reaches one early. No user has a reason to touch them.
- **Real time, plus a safety net.** Changes are reported by the operating system (inotify on
  Linux, ReadDirectoryChangesW on Windows, through `watchdog`). A full rescan every 5 minutes
  catches anything the live watcher missed.
- **Sensitive locations are mapped to ATT&CK:**

| Location | Technique |
|---|---|
| Windows Startup folders, Run-key exports | T1547.001 Boot or Logon Autostart |
| Scheduled Tasks folder | T1053.005 Scheduled Task |
| `/etc/cron*`, `/var/spool/cron` | T1053.003 Cron |
| `/etc/systemd/system`, `~/.config/systemd/user` | T1543.002 Systemd Service |
| `System32\drivers` | T1543.003 Windows Service |
| `hosts` file | T1565.001 Stored Data Manipulation |
| `~/.ssh/authorized_keys` | T1098.004 SSH Authorized Keys |
| `.bashrc`, `.profile` | T1546.004 Unix Shell Configuration Modification |
| a web root (`--web-root`) with a new script | T1505.003 Web Shell |

## 2. The ransomware engine (`malsight/monitor/ransomware.py`)

The engine computes a weighted score over a 10-second sliding window. **No single signal decides,
except a touched decoy.**

| Signal | Weight | Full weight when |
|---|---|---|
| Files became encrypted: an existing file of a known type **lost its header** and became random (entropy ≥ 7.2, whole file or first 4 KB) | 0.45 | 5 files |
| Mass modification: existing files modified, renamed or deleted | 0.20 | 20 files |
| Many files renamed to the **same unknown extension** | 0.15 | 5 files |
| The same note-like file dropped in many folders | 0.15 | 3 folders |
| Recovery inhibition (T1490): `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit … recoveryenabled no`, `wbadmin delete catalog`, `Win32_ShadowCopy … Delete`, `reagentc /disable` | 0.30 | seen once |
| A decoy changed or vanished | 0.70 | once |

The engine alerts at **0.60** and marks the alert critical at 0.85. Each alert records:

- the evidence behind each signal;
- the **time to detect** (from the first suspicious change to the alert);
- the **files lost before the alert**.

ATT&CK techniques that appear later in the incident (T1490, T1485) are added to the open alert.

**Research point: why not just entropy?** ZIP, 7-Zip, gzip, JPEG and every `.docx` / `.xlsx` are
high-entropy too. MalSight therefore requires *header loss*: a file that was a PDF and is now random
data with no known format. Partial ("intermittent") encryption, as used by LockBit and BlackCat,
encrypts only the start of each file. The entropy of the first 4 KB catches it. The evaluation
below runs every scenario against an entropy-only detector as well, to measure the difference.

## 3. Running it

The server needs `MALSIGHT_SENSOR_TOKEN` in `.env` (already generated on this machine). Docker
passes it to the app. Then:

```bash
cd ~/MalSight
python main.py monitor-lab ~/malsight-lab            # 1. a lab of 120 realistic dummy documents
python main.py sensor ~/malsight-lab                 # 2. start the sensor (leave it running)
```

Open **http://localhost:8000/monitor**. The sensor is listed as *online*, with its baseline and
decoys. In a second terminal:

```bash
python main.py ransim ~/malsight-lab --skip-decoys --inhibit --payload   # 3. harmless attack
```

Within about a second, the Monitor page shows a **Ransomware behaviour** alert. Open it to see:

- the score breakdown;
- the encrypted files, with their header and entropy before and after;
- time to detect and files lost;
- T1486 and T1490;
- the dropped `svc_update.exe`, handed to the agent as a new investigation.

Then undo everything:

```bash
python main.py ransim ~/malsight-lab --restore       # 4. decrypts and removes notes/drops
```

Other demonstrations:

```bash
python main.py benign ~/malsight-lab gzip            # benign: should NOT alert
python main.py benign ~/malsight-lab cleanup
echo '* * * * * root /tmp/x' | sudo tee /etc/cron.d/demo   # only if /etc/cron.d is watched
```

To watch persistence locations, give the sensor more folders, for example
`python main.py sensor ~/malsight-lab ~/.ssh ~/.config/systemd/user`. Rebuilding the baseline
on purpose is `--rebaseline`; the server records it, and does not raise a tamper alert for it.

**The simulator is harmless by construction.**

- It only acts inside a folder that `monitor-lab` created and marked (`.malsight-lab`). It
  refuses every other folder.
- It encrypts with AES-256-CTR and keeps the keys in the lab, so `--restore` gives back
  byte-identical files.
- The shadow-copy script it writes is never executed.
- The dropped executable is the inert test fixture `samples/ransomware_sim.exe`, whose entry
  point is a single `ret`.

## 4. Measuring it

```bash
python main.py monitor-eval --repeats 5
```

Each scenario runs on a fresh lab, with the real sensor and the real engine. The results are
written to `data/reports/monitor_evaluation_<time>.md` and `.json`.

- **Ransomware scenarios:**
  - whole-file, first-4-KB and every-other-16-byte (LockFile) encryption;
  - fast (no rate limit) and slow (2 files/s, evasive);
  - avoiding the decoys;
  - no rename and no notes (encrypting in place);
  - with a shadow-copy script and a dropped executable.
- **Benign workloads:** zip archive, gzip in place, saving Office files, photo import, bulk
  rename, bulk delete, backup copy, software install.
- **Metrics:** detection rate, false alarms, median and maximum time to detect, files lost before
  the alert. The same metrics are also computed for an entropy-only detector.

Measured on this machine (13 Dec 2026, 5 repeats per scenario, 120-file lab, with the
intermittent-encryption rule, report `data/reports/monitor_evaluation_20261213-092447.md`; the
8 Dec run without the LockFile scenario gave 35/35 and 0/40 with the same times):

| | MalSight | Entropy only |
|---|---|---|
| Ransomware runs detected | 40/40 | 40/40 |
| False alarms on benign work | **0/40** | 30/40 |

| Scenario | Median time to detect | Median files lost |
|---|---|---|
| Whole-file, 20 files/s (decoy hit) | 0.30 s | 7 |
| Intermittent (first 4 KB), 20 files/s | 0.30 s | 7 |
| Every other 16 bytes (LockFile), no decoys, in place, no notes | 1.05 s | 22 |
| Avoids decoys, 20 files/s | 0.59 s | 13 |
| Avoids decoys, no rename, no notes | 1.04 s | 22 |
| Avoids decoys, shadow-copy script + dropper | 0.45 s | 10 |
| Avoids decoys, slow (2 files/s) | 2.24 s | 5 |
| Unthrottled (all 132 files in ~0.1 s) | 0.27 s | 132 |

The LockFile scenario is caught in this lab with or without the new rule, because most lab files
are compressed formats that still look random after intermittent encryption. On text/CSV data the
rule decides: 60 records encrypted LockFile-style scored 0.20 without it (no alert) and alerted
after 15 files with it (`docs/DYNAMIC_RANSOMWARE.md`, section 1).

**How the times are measured.** Time to detect runs from the moment the first suspicious file was
written (its modification time) to the wall-clock moment of the alert, so it includes the operating
system, the watcher and the engine. Files lost is ground truth from the simulator's manifest: the
files already encrypted on disk when the alert fired.

**What the numbers say.**

- Both detectors catch everything. The difference is the false alarms: entropy alone flags
  archiving, Office saves, photo imports, backups and installs. The header-loss requirement removes
  all of them.
- Decoys roughly halve the loss (7 files instead of 12).
- Without decoys, the hardest case is ransomware that neither renames files nor drops notes. It is
  still caught (encryption plus mass modification), only later.
- A small lab encrypted at full speed is gone before any detector can react. Detection limits the
  damage of realistic, disk-bound attacks; it cannot replace containment or backups.

## 5. Limits (say them at the defence)

- **The file system only, for now.** The sensor sees files, not processes. It cannot say *which*
  process encrypted them; on Windows that needs Sysmon (event IDs 1, 11, 23), which is the
  fileless-engine work.
- **A shared token.** Sensors authenticate with one shared token over HTTP on localhost. A sensor
  on another machine needs the server reachable from it (bind to the host-only network) and TLS
  in front.
- **Fast ransomware still costs files.** Detection comes after the first encrypted files by
  definition, and the files-lost metric measures exactly how many. Unthrottled encryption of a
  small folder finishes in about 0.1 s, before the alert. Containment (suspending the writing
  process, which needs process attribution) is future work.
- **Clocks.** Times are measured on one machine. A sensor on another machine needs synchronised
  clocks (NTP) for cross-machine time to detect.
