# Running MalSight on Ubuntu

Tested on Ubuntu 26.04.1 LTS (Docker Engine 29, Python 3.14 system / 3.12 venv)
in December 2026. Everything below was run and checked on that machine.

There are two ways to run MalSight. **Docker is the main one** (and the one to
use at the defence). The local mode is for development: faster restarts, and
tests run without rebuilding an image.

---

## 1. One-time setup

```bash
# Docker Engine (get.docker.com), then let your user talk to it - log out and in afterwards
sudo usermod -aG docker $USER
docker run --rm hello-world                     # must print "Hello from Docker!"

git clone https://github.com/SaifAlvi0/MalSight.git ~/MalSight
cd ~/MalSight
cp /mnt/e/Malsight/.env .env                    # optional on Linux; see section 4

python3 tools_fetch.py                          # native tools + YARA-Forge rules, SHA-256 checked
```

`tools_fetch.py` downloads capa, FLOSS, Detect It Easy, Ghidra and UPX into
`.toolcache/` and refuses any file whose SHA-256 differs from `tools.sha256`.
To check the cache by hand: `cd .toolcache && sha256sum -c ../tools.sha256`.

Machine-specific files that git does not carry - copy them from the Windows drive:

| File | From | Why |
|---|---|---|
| `rules/reputation/*.tsv` | `/mnt/e/Malsight/rules/reputation/` | known-good hash lists (built on Windows with `reputation-build`) |
| `inbox/*.zip` | `/mnt/e/Malsight/inbox/` | encrypted acceptance test sets (password `infected`); never unzip them on the host |

## 2. Docker (main way)

```bash
cd ~/MalSight
docker compose up -d --build                    # MalSight + PostgreSQL 16
docker compose ps                               # both must say (healthy)
```

Open <http://localhost:8000>. The port is bound to 127.0.0.1 only (there is no
login, by design).

**The trained model** lives in the named volume `malsight-data` (mounted at
`/data`), so it survives rebuilds; copy it once:

```bash
docker cp /mnt/e/Malsight/data/models/malsight_xgboost_v1-ember.joblib malsight:/data/models/
docker cp /mnt/e/Malsight/data/models/malsight_xgboost_v1-ember_card.json malsight:/data/models/
docker compose restart app
```

Only `docker compose down -v` deletes the volume (and with it the model, the
database, the quarantine vault and its key `/data/.defang.key`). Never use `-v`
unless you mean it.

**After changing code** (not requirements or tools), the fast rebuild:

```bash
docker build -q -f Dockerfile.update -t malsight:1.0 . && docker compose up -d
```

**Check that no tool is in fallback mode:**

```bash
curl -s http://localhost:8000/api/tools | python3 -c "import json,sys; [print(t['name'], t['implementation']) for t in json.load(sys.stdin)['catalog']]"
```

Every tool must say `native` or `library`, never `fallback`.

## 3. Tests

Acceptance tests (inside the container, on the encrypted zips):

```bash
docker exec malsight python tests/static_corpus/evaluate.py /data/inbox/static-testset.zip   # 124/124
docker exec malsight python tests/doc_corpus/evaluate.py    /data/inbox/office-testset.zip   # 134/134
docker exec malsight python tests/pdf_corpus/evaluate.py    /data/inbox/pdf-testset.zip      # 175/175
docker exec malsight python tests/script_corpus/evaluate.py /data/inbox/script-testset.zip   # 195/195
```

Each evaluator only knows its own corpus. Giving the static evaluator the
Office, PDF or script zip scores 1/22 - that is a wrong command, not a fault.

Unit tests (pytest). The production image has no pytest, so run them in a
throwaway container from the same image (the running app is not touched):

```bash
docker run --rm --user malsight -v "$PWD":/src:ro --entrypoint sh malsight:1.0 -c '
  mkdir /tmp/ms && cd /src && tar --exclude=./.env --exclude=./.toolcache --exclude=./.tools \
    --exclude=./.venv --exclude=./.git --exclude=./.pytest_tmp -cf - . | tar -xf - -C /tmp/ms && cd /tmp/ms
  pip install -q --target /tmp/pt pytest==8.3.4 && export PYTHONPATH=/tmp/pt MALSIGHT_DATA_DIR=/tmp/d
  python tests/make_fixtures.py && python -m pytest -q -rs'
```

or in the local environment (section 4): `python tests/make_fixtures.py && python -m pytest -q`.

Expected on Linux: **410 passed, 6 skipped** (34 of them are the monitoring engine, `tests/test_monitor.py`, which runs the real inotify watcher). The 6 skips are false-positive
guards that need real Microsoft files (notepad.exe, kernel32.dll, advapi32.dll,
ws2_32.dll). Copy those four from a Windows `C:\Windows\System32` into a folder
and point the tests at it to run them too:

```bash
export MALSIGHT_WIN_SYSTEM32=/mnt/e/Malsight/data/win_system32
```

## 4. Local mode (development, no Docker for the app)

Ubuntu 26.04's Python is 3.14; MalSight's pinned packages need 3.12. `uv`
provides it without touching the system Python:

```bash
cd ~/MalSight
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt pytest==8.3.4 py-tlsh==5.0.0
python3 tools_fetch.py --install-linux          # needs JDK 21: sudo apt install openjdk-21-jdk-headless
source .venv/bin/activate
python main.py status                           # every static tool: native
python main.py serve --host 127.0.0.1 --port 8001
```

`--install-linux` unpacks capa, FLOSS, UPX and Ghidra into `.tools/linux/`
(checksums verified first), finds the host JDK for Ghidra, and writes the
paths into `.env` (only MalSight's tool keys; other lines are kept, Windows
line endings removed, mode 600).

**Detect It Easy** is the exception: its Linux build needs Qt 5, which Ubuntu
26.04 no longer ships. In local mode it therefore runs from the `malsight:1.0`
image in a throwaway container with no network, a read-only filesystem and no
capabilities - the same route capa and FLOSS used on Windows. Build the image
first (`docker compose build`). Inside Docker, DIE runs natively as before.

The local mode uses SQLite and keeps its data in `data/` (git-ignored), or
wherever `MALSIGHT_DATA_DIR` points. Its database is separate from Docker's.

## 5. Memory ceiling for the analysis tools

On Linux every native tool except Ghidra runs under an address-space ceiling
(`prlimit --as`, default 6 GB, `MALSIGHT_TOOL_MEMORY_MB`; 0 disables). Measured
reason: FLOSS took 27 GB in 28 s on the corrupted test file `r_badsections.exe`
before the kernel killed it, which on a 32 GB laptop can take PostgreSQL or the
web app down too. With the ceiling it stops at about 4 GB after 10 s and the
internal parser answers. Ghidra caps its own Java heap (MAXMEM 2 GB).

## 6. Behaviour monitoring (FIM + ransomware), the Linux-native part

The sensor uses **inotify**, the Linux kernel's own file-change notification,
so Mode B runs fully on Ubuntu, with no VM needed:

```bash
python main.py monitor-lab ~/malsight-lab                            # dummy documents
python main.py sensor ~/malsight-lab                                 # terminal 1, leave running
python main.py ransim ~/malsight-lab --skip-decoys --inhibit --payload   # terminal 2: harmless attack
python main.py ransim ~/malsight-lab --restore                       # undo
python main.py monitor-eval --repeats 5                              # the measured results
```

Watch it on http://localhost:8000/monitor. The full guide, the scoring and the
evaluation are in [MONITORING.md](MONITORING.md). The token the sensor and the
server share is `MALSIGHT_SENSOR_TOKEN` in `.env`.

Each sensor uses one inotify watch per folder. Ubuntu's default limit is high
(`cat /proc/sys/fs/inotify/max_user_watches`); if you ever watch a very large
tree and the sensor logs a limit error, raise it yourself with
`sudo sysctl fs.inotify.max_user_watches=524288`.

## 7. What does not run on Linux, and why

| Item | Status |
|---|---|
| `main.py reputation-build` | Windows only: it uses Windows' own signature verifier (catalog signing). Build the lists on Windows and copy the `.tsv` files. The command says so and exits. |
| `training/lab/finish_pe.ps1` | Windows-only helper; the Ubuntu training steps are in `docs/TRAINING_ML.md` Part 7b. |
| Dynamic analysis in the VM | Needs a hypervisor on Ubuntu (VMware Workstation for Linux, or KVM). Until then MalSight shows its labelled projection, as before. |
| Report builder | Works on Linux with environment variables (see `docs/report-builder/README.md`); it needs the FYP-I Word template, which is on the Windows D: drive. |
