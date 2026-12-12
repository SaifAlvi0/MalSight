# FYP-II report builder

Builds Chapters 1-6 of the FYP-II report as Word files, plus one combined
report, on top of the approved FYP-I Word template.

| File | Content |
|---|---|
| `docbuild.py` | Word styles, numbering, tables, figures, captions, contents field |
| `ch1_2.py` | Chapters 1-2 and the reference list |
| `ch3.py` ... `ch6.py` | Chapters 3-6. Chapter 6 reads the ML results from `runs/*/results.json` |
| `build.py` | Title page, contents, all chapters, references |
| `diagrams/` | PlantUML / Graphviz sources and the rendered PNGs |
| `shots/` | Screenshots of the running system |

Needs `python-docx` and `Pillow`. Paths can be changed with environment variables:

| Variable | Default |
|---|---|
| `MALSIGHT_REPORT_TEMPLATE` | `D:\FYP approved\approved\Chapter 01 & 02 for FYP-I.docx` |
| `MALSIGHT_REPORT_OUT` | `D:\FYP approved\FYP-II` |
| `MALSIGHT_RUNS` | `E:\Malsight\data\ml_lab\runs` |
| `MALSIGHT_IMAGES` | `E:\Malsight\docs\images` (screenshots used in Chapter 6) |

On Ubuntu, for example:

```bash
pip install python-docx pillow
export MALSIGHT_REPORT_TEMPLATE="/mnt/d/FYP approved/approved/Chapter 01 & 02 for FYP-I.docx"
export MALSIGHT_REPORT_OUT=~/report && mkdir -p ~/report
export MALSIGHT_RUNS=~/MalSight/data/report-runs   # links ember2018, dotnet, pe
export MALSIGHT_IMAGES=/mnt/e/Malsight/docs/images
python docs/report-builder/build.py
```

Diagrams are rendered with PlantUML (`PLANTUML_LIMIT_SIZE=8192`) and Graphviz.
`training/lab/Dockerfile` is the image (`fyp-lab:1`) used for training and rendering on Windows.
