# Training the ML models, from scratch

Run every command in **PowerShell**, in `E:\Malsight`, in order, unless it says
otherwise. Nothing here changes the website's model until Part 6.
The steps below were first written for Windows; on Ubuntu use Part 7b.

## Which computer does what

| Machine | Job | Never |
|---|---|---|
| Windows laptop | All training. All CPU cores and memory are here | Run malware |
| Ubuntu VM | Backup training machine, if Windows blocks a library | Join the malware network |
| Kali VM | Fake internet (INetSim) and Wireshark in the dynamic phase | Train models (slower, no benefit) |
| Windows 10 VM | The only place a sample may run, after approval | Have internet when a sample runs |

The datasets hold measurements of files, not files. There is no malware in them,
so training needs no isolation and no approval.

## Part 1 - Baseline on EMBER 2018 (already on this laptop)

1. Turn 800,000 records into number tables (about 7 minutes, once):
   `.\.python312\python.exe training\prepare_ember2018.py data\datasets\ember2018 data\ml_lab\tables\ember2018`
   Expect `train (600000, 51)` and `test (200000, 51)`.
2. Quick check (under a minute, not a result):
   `.\.python312\python.exe training\train_compare.py data\ml_lab\tables\ember2018 data\ml_lab\runs\quick --quick`
3. Real run (about 3 minutes):
   `.\.python312\python.exe training\train_compare.py data\ml_lab\tables\ember2018 data\ml_lab\runs\ember2018`
4. Open `data\ml_lab\runs\ember2018\results.csv`.

Measured on this laptop, 513,586 rows learned, 86,414 validation, 200,000 later
test files, 51 features:

| Model | ROC AUC | F1 | Malware caught at 1% false alarms | Real false alarms |
|---|---|---|---|---|
| Logistic regression | 0.8516 | 0.782 | 28.0% | 0.99% |
| Neural network | 0.9731 | 0.920 | 72.6% | 0.78% |
| Random forest | 0.9858 | 0.932 | 81.8% | 0.84% |
| **XGBoost** | **0.9890** | **0.952** | **86.3%** | 0.94% |

From a new computer: `python tools_fetch.py ember2018` downloads the dataset
(1.7 GB), then `tar -xjf data/datasets/ember_dataset_2018_2.tar.bz2 -C data/datasets`.

## Part 2 - The training environment (adds LightGBM and graphs)

1. `py -3.11 -m venv data\ml_lab\venv`
2. `data\ml_lab\venv\Scripts\python.exe -m pip install --no-cache-dir scikit-learn==1.6.0 xgboost "git+https://github.com/FutureComputing4AI/EMBER2024.git" "signify==0.7.1"`
   (XGBoost 3.4.1 needs Python 3.12; on Python 3.11 pip installs 3.2. Pin `signify==0.7.1`:
   newer releases renamed a class that EMBER2024 imports.)

   **If Smart App Control blocks a DLL here** (it blocked scikit-learn's `_hashing_fast` and
   PyMuPDF on this laptop), keep the protection on and use the Docker lab image instead, which
   is how the reported results were produced: build `data/ml_lab/image/Dockerfile` as
   `fyp-lab:1` and run the same scripts inside it (see `data/ml_lab/finish_pe.ps1`).
3. Check: `data\ml_lab\venv\Scripts\python.exe -c "import thrember, lightgbm, xgboost; print('ready')"`
4. Repeat Part 1 step 3 with `data\ml_lab\venv\Scripts\python.exe` to get all
   five models and the graphs.

If step 3 says a file was blocked, keep the protection on and use Part 7.

## Part 3 - EMBER2024 pilot (.NET, 1.2 GB)

1. `$env:HF_HOME = "E:\Malsight\data\hf_cache"`
2. `mkdir data\datasets\ember2024_dotnet`
3. `data\ml_lab\venv\Scripts\python.exe -c "import thrember; thrember.download_dataset(r'E:\Malsight\data\datasets\ember2024_dotnet', file_type='Dot_Net')"`
4. `data\ml_lab\venv\Scripts\python.exe training\prepare_ember2024.py data\datasets\ember2024_dotnet data\ml_lab\tables\dotnet --types Dot_Net`
5. `data\ml_lab\venv\Scripts\python.exe training\train_compare.py data\ml_lab\tables\dotnet data\ml_lab\runs\dotnet`

## Part 4 - EMBER2024 main run (Win32, Win64 and .NET)

About 23 GB to download and 46 GB unpacked. Quit Docker Desktop first to free
memory.

1. `$env:HF_HOME = "E:\Malsight\data\hf_cache"`
2. `mkdir data\datasets\ember2024`
3. `data\ml_lab\venv\Scripts\python.exe -c "import thrember; thrember.download_dataset(r'E:\Malsight\data\datasets\ember2024', file_type='PE')"`
4. `data\ml_lab\venv\Scripts\python.exe training\prepare_ember2024.py data\datasets\ember2024 data\ml_lab\tables\pe --max-train 400000 --max-test 150000`
5. `data\ml_lab\venv\Scripts\python.exe training\train_compare.py data\ml_lab\tables\pe data\ml_lab\runs\pe`

If memory runs out, use `--max-train 200000` in step 4. On these wide tables
logistic regression and the neural network learn from 100,000 rows; the
`rows_learned` column says so.

## Part 5 - Reading the results

| Column | Meaning |
|---|---|
| `roc_auc` | Ranking quality; 0.5 is guessing, 1.0 is perfect |
| `precision` | Of the files called malware, how many were |
| `recall` | Of the malware, how much was caught |
| `recall_at_1pct` | Malware caught when about 1 clean file in 100 is wrongly flagged. The main number |
| `real_false_alarms_1pct` | The false alarms actually seen on the later test files |
| `challenge_caught_at_1pct` | Share of the challenge malware caught (meaningful for Part 4) |

Rules for an honest thesis: rows are split by time, never shuffled together;
thresholds come from validation, not the test set; tune on validation, then run
the test once; never quote a `--quick` result.

## Part 6 - Putting the winner into MalSight (done, Dec 2026)

The app scores every uploaded PE file with the EMBER2024 model once its two
files are in the models folder. The code is `malsight/ml/ember2024.py`; it uses
the same feature extractor as the training data (vendored from thrember, in
`malsight/ml/vendor/thrember`), the 1% false-alarm threshold from
`results.json`, and XGBoost's own TreeSHAP values for the explanation.
Training stays on Ubuntu; the model file is simply copied into the server.

Install the model in the Docker app (Ubuntu terminal, in `~/MalSight`):

1. `docker build -q -f Dockerfile.update -t malsight:1.0 .` (adds the small
   `signify` package the extractor needs), then `docker compose up -d`.
2. `docker exec malsight mkdir -p /data/models/ember2024`
3. `docker cp ~/runs/pe_tuned/xgboost.joblib malsight:/data/models/ember2024/`
4. `docker cp ~/runs/pe_tuned/results.json malsight:/data/models/ember2024/`
5. `docker restart malsight`, then open **System**: the model card says
   `xgboost-ember2024`, 2,568 features, threshold 0.8616.

`~/runs/pe_tuned` is the tuned model (`training/tune_xgboost.py`, run once
overnight on 12-13 Dec 2026: 4 settings compared on validation only, the best,
depth 8 / rate 0.05 / colsample 0.5, scored once on test: ROC AUC 0.9970, 94.4%
caught at 0.84% real false alarms, challenge 53.4%; the first model from
`~/runs/pe` had 0.9968 / 94.3% / 0.88% / 54.0%).

**Challenge scope (audit, 19 Dec 2026).** The challenge download mixes APK, ELF and PDF
files with Windows programs, and `prepare_ember2024.py` used to keep all of them, so the
53.4% above scores a PE model on files it cannot read. On the 4,868 PE rows only (Win32,
Win64, .NET) the tuned model catches **50.4%** (Win32 46.6%, Win64 37.0%, .NET 78.3%).
`training/eval_challenge_scope.py` writes this per type and per family to
`challenge_scope.json`; the preparation script now keeps only the chosen types
(`--all-challenge` restores the old behaviour). EMBER2024 files also hold every sample
twice (the copies differ only in capa annotations), so the tables have exact duplicate
rows, always inside one split: rates are unaffected, unique files are half the row counts. To repeat the tuning:
`~/mlenv/bin/python training/tune_xgboost.py ~/tables/pe ~/runs/pe ~/runs/pe_tuned`
(about 5 hours on 12 threads, 11 GB RAM). Use `~/runs/pe` in steps 3-4 to go
back to the first model.

`MALSIGHT_ML_ENGINE` chooses the model: `auto` (default) uses EMBER2024 when
the files are there, `ember2018` goes back to the old 51-feature model without
deleting anything. Non-PE files are never scored (no MZ header = no score).
Live demo: `docker exec -i malsight python - < training/ml_live.py`.

Measured before switching (11 Dec 2026, 32 files, same container setup): all
13 real signed Windows binaries benign (scores <= 0.002); the inert malware-like
test programs scored 0.93-1.00 (old model 0.02-0.98). Known limitation: small
unsigned benign programs built with MinGW score high (t_benign.exe 0.96,
benign_tool.exe 0.94), so the acceptance negative control `t_benign.exe` turns
"suspicious". EMBER2024's benign files are mostly mainstream signed software;
treat this as a dataset bias to report, not something to tune away.

## Part 7 - Training in the Ubuntu VM (only if Windows blocks a library)

1. Quit Docker Desktop. With the VM powered off: *VM > Settings*, Memory 12 GB,
   Processors 6. Network stays NAT. Take a snapshot.
2. In Ubuntu: `python3 --version` must be 3.10 or newer, and `df -h /` should
   show 10 GB free for the pilot. The whole PE set does not fit comfortably in
   this VM's 86 GB disk; use one file type at a time.
3. `sudo apt update && sudo apt install -y git python3-venv`
4. `git clone https://github.com/SaifAlvi0/MalSight.git && cd MalSight`
5. `python3 -m venv ~/mlenv && source ~/mlenv/bin/activate`
6. `pip install scikit-learn==1.6.0 xgboost==3.4.1 "git+https://github.com/FutureComputing4AI/EMBER2024.git" "signify==0.7.1"`
   (XGBoost 3.4.1 needs Python 3.12; on older Python leave out its version pin.)
7. `mkdir -p ~/ember2024 && python -c "import os, thrember; thrember.download_dataset(os.path.expanduser('~/ember2024'), file_type='Dot_Net')"`
8. `python training/prepare_ember2024.py ~/ember2024 ~/tables --types Dot_Net --workers 4`
9. `python training/train_compare.py ~/tables ~/runs`
10. Copy `~/runs` back to `E:\Malsight\data\ml_lab\runs\`.

The virtual machine cannot use the laptop's NVIDIA card for training, and these
models do not need it.

## Part 7b - Native Ubuntu 24.04 (dual boot, 200 GB): the full EMBER2024 run

The dataset goes on Ubuntu's own disk (about 105 GB unpacked for Win32, Win64,
.NET and the challenge set); E: is mounted at `/mnt/e` for copying results back.

1. `sudo apt update && sudo apt install -y python3-venv python3-dev build-essential git tmux`
2. `python3 -m venv ~/mlenv && source ~/mlenv/bin/activate && pip install --upgrade pip`
3. `pip install scikit-learn==1.6.0 xgboost==3.4.1 lightgbm==4.7.0 matplotlib huggingface_hub "git+https://github.com/FutureComputing4AI/EMBER2024.git" "signify==0.7.1"`
4. Check: `python -c "import thrember, sklearn, xgboost, lightgbm, matplotlib; print('ready')"`
5. In `tmux new -s ember` (detach with Ctrl+B then D, return with `tmux attach -t ember`):
   `mkdir -p ~/ember2024 && python training/download_ember2024.py ~/ember2024 Dot_Net Win64 Win32 challenge`
   A finished part is skipped on a re-run, so run the same command again after an interruption.
6. Pilot: `python training/prepare_ember2024.py ~/ember2024 ~/tables/dotnet --types Dot_Net --workers 10`
   then `python training/train_compare.py ~/tables/dotnet ~/runs/dotnet`
7. Main run: `python training/prepare_ember2024.py ~/ember2024 ~/tables/pe --types Win32 Win64 Dot_Net --max-train 400000 --max-test 150000 --workers 10`
   then `python training/train_compare.py ~/tables/pe ~/runs/pe`
8. Copy back: `cp -r ~/runs/pe /mnt/e/Malsight/data/ml_lab/runs/pe_mine`

Run the commands from the project folder (`~/MalSight`). Use `--max-train 200000` if memory runs out.

## Part 8 - The VMs in the dynamic phase

Follow [VM_SETUP.md](VM_SETUP.md), after written approval from the supervisor.
The Windows 10 VM and, optionally, Kali sit together on the isolated VMnet3.
Ubuntu stays out of that network.
