# FYP-II report builder

Builds the full FYP-II report and each of its nine chapters as Word files,
in the plain layout of the department's final report template
(FYP-grandFinal): US Letter, 1 inch margins, Times New Roman 12, the project
title in the header, "Department of Computer Science, Air University Multan"
and the page number in the footer, and figures and tables numbered through
the whole report. No Word template file is needed any more.

| File | Content |
|---|---|
| `docbuild.py` | Page layout, styles, tables, figures, global captions, contents lists |
| `front.py` | Front pages: title pages, approval and proposal forms, defence sheet, attestation, completion certificate, binding form, plagiarism notice, dedication, acknowledgement, abstract. Student details are at the top |
| `ch1_2.py` | Chapters 1-2 and the reference list |
| `ch3.py` ... `ch9.py` | Chapters 3-9 (7 Business Plan, 8 Testing & Evaluation, 9 Conclusion) |
| `build.py` | Builds the full report and the separate chapters |
| `assets/` | University logo and Bismillah image, taken from the template |
| `diagrams/` | PlantUML / Graphviz sources and the rendered PNGs |
| `shots/` | Screenshots of the running system |

Needs `python-docx` and `Pillow`. LibreOffice and `pdftotext` (poppler) are
optional: with them `--pdf` writes PDFs and the contents lists get their page
numbers; without them, open the Word file, right-click each list and choose
Update Field.

| Variable | Default |
|---|---|
| `MALSIGHT_REPORT_OUT` | `D:\FYP approved\FYP-II` |
| `MALSIGHT_IMAGES` | `E:\Malsight\docs\images` (screenshots used in Chapter 6) |

```bash
pip install python-docx pillow
export MALSIGHT_REPORT_OUT=~/report && mkdir -p ~/report
python docs/report-builder/build.py --pdf          # full report and all chapters
python docs/report-builder/build.py 3 8 --pdf      # only Chapters 3 and 8
python docs/report-builder/build.py --full --pdf   # only the full report
```

Diagrams are rendered with PlantUML (`PLANTUML_LIMIT_SIZE=8192`) and Graphviz.
`training/lab/Dockerfile` is the image (`fyp-lab:1`) used for training and rendering on Windows.
