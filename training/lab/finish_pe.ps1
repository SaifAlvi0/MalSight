# Train on the EMBER2024 Windows programs (Win64 + .NET, and Win32 if it has
# downloaded), then rebuild the FYP-II Word chapters with the new results.
# Run in PowerShell from E:\Malsight after `docker logs ember-dl` shows the
# parts you want as "unpacked". Docker Desktop must be running.

$ErrorActionPreference = "Stop"
$types = @("Win64", "Dot_Net")
if (Test-Path "E:\Malsight\data\datasets\ember2024\.done\Win32_train.zip") { $types += "Win32" }
Write-Host "Preparing EMBER2024 for: $($types -join ', ')"

docker rm -f ember-prep-pe 2>$null | Out-Null
docker run --rm --name ember-prep-pe `
  -v E:/Malsight/training:/code:ro -v E:/Malsight/data/datasets/ember2024:/data:ro `
  -v E:/Malsight/data/ml_lab:/lab -e PYTHONUNBUFFERED=1 fyp-lab:1 `
  python /code/prepare_ember2024.py /data /lab/tables/pe --types @types --max-train 400000 --max-test 150000 --workers 6

docker run --rm --name ember-train-pe `
  -v E:/Malsight/training:/code:ro -v E:/Malsight/data/ml_lab:/lab -e PYTHONUNBUFFERED=1 fyp-lab:1 `
  python /code/train_compare.py /lab/tables/pe /lab/runs/pe

& E:\Malsight\data\ml_lab\venv\Scripts\python.exe E:\Malsight\data\ml_lab\report\build.py
Write-Host "Done. The chapters in D:\FYP approved\FYP-II now include the Windows PE results."
