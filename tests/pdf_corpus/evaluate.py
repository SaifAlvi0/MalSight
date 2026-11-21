"""
MalSight :: PDF acceptance test.

Submits every PDF of the test set through MalSight's normal path and checks
what was recorded against what each file is known to contain: the crafted
files are described in build.py, the w_* files are Mozilla pdf.js test
documents (a paper, forms, document actions, attachments). Expected results
are written from those descriptions, not from MalSight's output.

    python tests/pdf_corpus/evaluate.py inbox/pdf-testset.zip
    docker compose run --rm app python tests/pdf_corpus/evaluate.py /data/inbox/pdf-testset.zip
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "doc_evaluate", ROOT / "tests" / "doc_corpus" / "evaluate.py")
harness = importlib.util.module_from_spec(_spec)
sys.modules["doc_evaluate"] = harness
_spec.loader.exec_module(harness)

FLAGGED, CLEAN = harness.FLAGGED, harness.CLEAN
NOT_MALICIOUS = ("benign", "suspicious")
# JavaScript alone is not an alarm: forms use it to calculate fields.
ALARMS = ("pdf.autoaction", "pdf.js_exploit", "pdf.heap_spray", "pdf.js_obfuscation",
          "pdf.launch", "pdf.launch_command", "pdf.embedded_executable", "pdf.export_launch",
          "pdf.name_obfuscation", "pdf.flash")

EXPECTED = {
    # ---- clean controls -------------------------------------------------
    "p_clean.pdf": dict(what="One page of text (crafted)", format="pdf",
                        verdict=CLEAN, max_score=25, clean=True),
    "p_link.pdf": dict(what="A text page with one web link", format="pdf", keys=["pdf.uri"],
                       verdict=CLEAN, max_score=25, clean=True),
    "p_embedded_txt.pdf": dict(what="Attaches notes.txt", format="pdf",
                               keys=["pdf.embedded_file"], verdict=CLEAN, max_score=25,
                               clean=True),
    "p_js_form.pdf": dict(what="Form field with a calculation script (AFSimple_Calculate)",
                          format="pdf", keys=["pdf.javascript"], verdict=CLEAN, max_score=25,
                          clean=True),
    "w_paper.pdf": dict(what="pdf.js: TraceMonkey research paper (14 pages)", format="pdf",
                        verdict=CLEAN, max_score=25, clean=True),
    "w_form_calculation.pdf": dict(what="pdf.js: AcroForm calculation-order test", format="pdf",
                                   verdict=CLEAN, max_score=25, clean=True),
    "w_form.pdf": dict(what="pdf.js: interactive form", format="pdf", verdict=CLEAN,
                       max_score=25),
    "w_links.pdf": dict(what="pdf.js: link and popup annotations", format="pdf", verdict=CLEAN,
                        max_score=25, clean=True),
    "w_attachment.pdf": dict(what="pdf.js: a file attachment", format="pdf", verdict=CLEAN,
                             max_score=25),
    "w_doc_actions.pdf": dict(
        what="pdf.js: scripts on document close/save/print events", format="pdf",
        keys=["pdf.javascript"], verdict=NOT_MALICIOUS),
    # ---- JavaScript -----------------------------------------------------
    "p_js_openaction.pdf": dict(
        what="OpenAction JavaScript (an alert)", format="pdf",
        keys=["pdf.javascript", "pdf.autoaction"], attack=["T1059.007", "T1204.002"],
        verdict=FLAGGED),
    "p_js_exploit.pdf": dict(
        what="Auto-run JavaScript naming util.printf and Collab.getIcon (never called)",
        format="pdf", keys=["pdf.js_exploit", "pdf.autoaction"], attack=["T1203"],
        verdict=("malicious",)),
    "p_heap_spray.pdf": dict(
        what="Click-run JavaScript building a %u0c0c spray string", format="pdf",
        keys=["pdf.heap_spray"], attack=["T1203"], verdict=("malicious",)),
    "p_js_obfuscated.pdf": dict(
        what="Document-level eval(unescape(...)) of a percent-encoded alert", format="pdf",
        keys=["pdf.js_obfuscation", "pdf.autoaction"], attack=["T1027"],
        verdict=("malicious",)),
    "p_objstm_js.pdf": dict(
        what="OpenAction JavaScript hidden in a compressed object stream", format="pdf",
        keys=["pdf.javascript", "pdf.autoaction"], verdict=FLAGGED),
    "p_name_obfuscated.pdf": dict(
        what="OpenAction /J#61vaScript - a hex-escaped name", format="pdf",
        keys=["pdf.name_obfuscation", "pdf.autoaction"], attack=["T1027"], verdict=FLAGGED),
    # ---- launch, attachments, forms -------------------------------------
    "p_launch_cmd.pdf": dict(
        what="OpenAction /Launch cmd.exe /c echo", format="pdf",
        keys=["pdf.launch_command", "pdf.autoaction"], attack=["T1059"],
        verdict=("malicious",)),
    "p_launch_app.pdf": dict(
        what="Page-open /Launch of readme.txt", format="pdf",
        keys=["pdf.launch", "pdf.autoaction"], attack=["T1204.002"], verdict=FLAGGED),
    "p_embedded_exe.pdf": dict(
        what="Attachment named invoice.exe (contents: one line of text)", format="pdf",
        keys=["pdf.embedded_executable"], attack=["T1027.009"], verdict=FLAGGED),
    "p_submit_form.pdf": dict(
        what="Sign-in button submitting to an .example URL", format="pdf",
        keys=["pdf.submit_form"],
        iocs=[("url", "login.malsight-test.example/collect.php")], verdict=NOT_MALICIOUS),
    # ---- structure and encryption ---------------------------------------
    "p_header_offset.pdf": dict(
        what="176 junk bytes before %PDF (clean content)", format="pdf",
        keys=["pdf.header_offset"], verdict=NOT_MALICIOUS),
    "p_encrypted_empty.pdf": dict(
        what="OpenAction JavaScript, AES-encrypted with an empty user password", format="pdf",
        keys=["pdf.encrypted", "pdf.javascript", "pdf.autoaction"], verdict=FLAGGED),
    "p_encrypted_unknown.pdf": dict(
        what="The same, encrypted with a password MalSight does not know", format="pdf",
        keys=["pdf.encrypted"], verdict=("unknown", "suspicious")),
    # ---- robustness (generated) -----------------------------------------
    "r_truncated.pdf": dict(what="A PDF cut off half way", robust=True),
    "r_garbage.pdf": dict(what="A %PDF header followed by noise", format="pdf",
                          keys=["pdf.malformed"], verdict=("unknown",)),
    "r_text_as_pdf.pdf": dict(what="Plain text renamed to .pdf", reject=True),
}


def robustness(members: dict) -> dict:
    clean = members.get("p_clean.pdf", b"")
    noise = bytes((i * 131 + 7) % 251 for i in range(6000))
    return {
        "r_truncated.pdf": clean[: max(64, len(clean) // 2)],
        "r_garbage.pdf": b"%PDF-1.7\n" + noise,
        "r_text_as_pdf.pdf": b"Dear colleague, the quarterly figures are below.\r\n" * 40,
    }


if __name__ == "__main__":
    raise SystemExit(harness.main(
        expected=EXPECTED, robustness=robustness, tool="pdf", alarms=ALARMS,
        title="PDF documents", prefix="pdf_acceptance", description=__doc__.split("\n\n")[1]))
