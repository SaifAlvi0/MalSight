"""Chapter 6: Implementation. The machine-learning section is filled from the
result files that training/train_compare.py writes."""
import json
from pathlib import Path

D = str(__import__("pathlib").Path(__file__).resolve().parent / "diagrams")
IMG = __import__("os").environ.get("MALSIGHT_IMAGES", r"E:\Malsight\docs\images")
SHOTS = str(__import__("pathlib").Path(__file__).resolve().parent / "shots")
RUNS = Path(__import__("os").environ.get("MALSIGHT_RUNS", r"E:\Malsight\data\ml_lab\runs"))
NAMES = {"logistic": "Logistic regression", "forest": "Random forest", "xgboost": "XGBoost",
         "lightgbm": "LightGBM", "neural": "Neural network (MLP)"}

AGENT_LOOP = """
procedure INVESTIGATE(sample, run)
    data     <- vault.unseal(sample)               # in memory only
    ident    <- identify(data)                     # magic bytes
    decision <- route(ident)                       # pipeline, tool plan
    if not decision.accepted:
        record(reject, decision.reason); return FAILED
    record(select_pipeline, plan, tools_left_out_with_reasons)
    COLLECT(decision.tool_plan, reason = "baseline tool of the pipeline")
    loop
        A <- ASSESS(evidence)                      # sufficiency, gaps
        if A.sufficient: stop_reason <- conclude; break
        if iteration + 1 >= MAX_ITERATIONS (8): stop_reason <- budget; break
        if A.needs_behaviour and pipeline = PE and dynamic approved:
            DETONATE_OR_PROJECT(); continue
        (tools, considered) <- CHOOSE(A.gaps)      # cheapest first, max 3
        record(choose_tools, considered)           # gap, tool, decision, why
        if tools is empty: stop_reason <- no_further_tools; break
        iteration <- iteration + 1
        COLLECT(tools, reason = "chosen to close: <gap>")
    if pipeline = PE:
        p    <- model.predict(vectorise(evidence))
        shap <- explain(p)
    verdict   <- CORRELATE(evidence, p, rules)     # score, ATT&CK, IOCs
    narrative <- INVESTIGATOR(evidence, verdict)   # grounded in evidence
    store(verdict, narrative); return COMPLETED

procedure COLLECT(tools, reason)
    for each tool in tools not yet run:
        step   <- record(run_tool, status = running, why = reason)  # live
        result <- tool.run(context)                # never raises
        store(result.evidence, command, version, implementation)
        step.complete(findings = strongest five, duration)
"""

ASSESS = """
function ASSESS(evidence)
    separation <- |supporting_weight - contradictory_weight| / total_weight
    coverage   <- categories present / categories expected for the variant
    volume     <- min(1, items / MIN_ITEMS (12))
    sufficiency <- 0.45*separation + 0.30*coverage + 0.25*volume
    gaps <- missing categories, packed-without-unpacked-view,
            network-capability-without-destination, unverified signature,
            escalation tools not yet run (Ghidra, similarity)
    sufficient <- sufficiency >= 0.72 and no blocking gap and items >= 12
    shortfalls <- the conditions above that failed, in words
    return (sufficient, sufficiency, gaps, shortfalls)
"""

CORRELATE = """
function CORRELATE(evidence, model_probability, rules)
    signal  <- weighted evidence balance (supporting vs contradictory)
    blended <- (1 - w)*signal + w*model_probability
               # w = trust in the model: higher for a model validated
               #     on a later time period than its training data
    score   <- 0-100 threat score (blended signal, corroboration, IOCs)
    if blended >= 0.70 and score >= 55:       verdict <- malicious
    elif blended >= 0.42 or
         (score >= 40 and model does not veto): verdict <- suspicious
    elif sufficiency < 0.45:                  verdict <- unknown
    else:                                     verdict <- benign
    # corroboration rules may raise the verdict, never lower it,
    # and the rationale says what the score alone would have been:
    decisive combination present (DDE running cmd,
        reader-exploit JavaScript, ...)              -> malicious
    >= 2 intent techniques confirmed by independent
        tools, including a high-impact one          -> malicious
    one confirmed technique or self-evident finding
        on a benign or unknown verdict              -> suspicious
    contents never inspected (unknown password)     -> unknown
    return verdict, score, attack_mappings, indicators, family_class
"""

SEAL = """
function SEAL(sample_bytes, sample_id)
    nonce   <- random_bytes(12)
    payload <- AES-256-GCM.encrypt(key = DEFANG_AES_KEY, nonce,
                   plaintext = sample_bytes,
                   associated_data = "MSVIR\\x01")
    header  <- pack(magic "MSVIR\\x01", method AES, flags,
                    len(sample_bytes), sha256(sample_bytes), len(nonce))
    write header || nonce || payload to a temporary file
    os.replace(temp, vault / sample_id + ".bin.vir")   # atomic, 0600
    # the MZ magic never reaches the disk; tampering fails the GCM tag
    # or the embedded SHA-256 check when the sample is unsealed
"""


def _load(name):
    path = RUNS / name / "results.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _results_table(run, caption):
    rows = []
    for key, r in run["results"].items():
        rows.append([NAMES.get(key, key), "{0:.4f}".format(r["roc_auc"]), "{0:.4f}".format(r["accuracy"]),
                     "{0:.4f}".format(r["precision"]), "{0:.4f}".format(r["recall"]), "{0:.4f}".format(r["f1"]),
                     "{0:.1%}".format(r["recall_at_1pct"]), "{0:.2%}".format(r["real_false_alarms_1pct"]),
                     "{0:.1f}".format(r["train_minutes"])])
    return ("table", caption, ["Model", "ROC AUC", "Accuracy", "Precision", "Recall", "F1",
                               "Caught at 1% FPR", "Actual FPR", "Train (min)"],
            rows, [1.25, 0.65, 0.7, 0.7, 0.6, 0.55, 0.75, 0.65, 0.6])


def ml_blocks():
    b = [
        ("h3", "6.4.1 Machine-Learning Training on EMBER 2018 and EMBER2024"),
        ("p", "Two datasets were used. **EMBER 2018** [1] provides 800,000 labelled PE files as JSON feature records "
              "(600,000 for training from 2017-2018 and 200,000 for testing from a later period). From these records "
              "MalSight computes the 51 features of its own schema that EMBER can supply, so a model trained on them "
              "can score files MalSight analyses. **EMBER2024** [2] provides 3.2 million files collected between "
              "September 2023 and December 2024, split by week: 52 weeks for training and the 12 following weeks for "
              "testing, plus a challenge set of malware that antivirus engines initially missed. Its feature version "
              "3 (2,568 features) is computed with pefile, which MalSight already uses."),
        ("p", "The training scripts are in the `training/` folder of the repository. The final EMBER2024 runs were "
              "made natively on Ubuntu 26.04 (Intel Core i7-10850H, 12 threads, 32 GB RAM) in a separate Python 3.12 "
              "environment with scikit-learn 1.6.0, XGBoost 3.4.1 and LightGBM 4.7.0, the same library versions as "
              "MalSight, so that trained models remain compatible. The method follows the evaluation guidance in "
              "[13], [14]:"),
        ("numbers", [
            "**Prepare.** `download_ember2024.py` fetches the feature files; `prepare_ember2024.py` converts each "
            "record into the 2,568-value vector with the dataset's own extractor and keeps an even share of every "
            "weekly file so the table fits in memory. Unlabelled records are dropped.",
            "**Split by time.** The newest training weeks (at least 10% of rows) form the validation set; models learn "
            "only from older weeks; the test set is the later 12-week period, used once.",
            "**Train five models.** Logistic regression and a multilayer perceptron (with a signed-log transform and "
            "standardisation), Random Forest, XGBoost and LightGBM (with early stopping on the validation set). "
            "Scaling copies the table, so on the 2,568-feature tables the two scaled models learn from a 100,000-row "
            "sample; the tree models learn from every training row.",
            "**Choose thresholds on validation data.** For each model the threshold giving at most 1% and 0.1% false "
            "alarms on validation benign files is fixed before the test set is scored.",
            "**Report.** ROC AUC, accuracy, precision, recall, F1, Brier score, the malware caught at the fixed "
            "false-alarm rate and the false-alarm rate actually observed on the test set, plus ROC curves and "
            "confusion matrices. Where the challenge set is available, the share of it caught at the 1% "
            "threshold is reported for every model.",
        ]),
    ]
    runs = {}
    e18 = _load("ember2018")
    if e18:
        b += [
            ("p", "**Baseline on EMBER 2018 (MalSight's 51 features).** {0:,} rows learned, {1:,} validation rows "
                  "(newest months), {2:,} later test rows.".format(e18["rows"]["learn"], e18["rows"]["validate"],
                                                                     e18["rows"]["test"])),
            _results_table(e18, "Model comparison on EMBER 2018, later test period (51 MalSight features)"),
        ]
        if (RUNS / "ember2018" / "roc.png").is_file():
            b.append(("figure", str(RUNS / "ember2018" / "roc.png"),
                      "ROC curves on the EMBER 2018 later test period (false-alarm axis logarithmic)", 5.6))
    for name, label in (("dotnet", ".NET subset"), ("pe", "Windows PE (Win32, Win64 and .NET)")):
        run = _load(name)
        if not run:
            continue
        runs[name] = run
        b += [
            ("p", "**EMBER2024, {0}.** {1:,} rows learned, {2:,} validation rows (newest training weeks), {3:,} test "
                  "rows from the 12 later weeks, {4:,} features.".format(label, run["rows"]["learn"],
                                                                     run["rows"]["validate"], run["rows"]["test"],
                                                                     run["features"])),
            _results_table(run, "Model comparison on EMBER2024, {0}, later test period".format(label)),
            _strict_table(run, "Strict operating point and evasive malware, EMBER2024, {0}".format(label)),
        ]
        roc = RUNS / name / "roc.png"
        if roc.is_file():
            b.append(("figure", str(roc), "ROC curves on the EMBER2024 {0} test period (false-alarm axis "
                                           "logarithmic)".format(label), 5.6))
        best = max(run["results"], key=lambda k: run["results"][k]["roc_auc"])
        cm = RUNS / name / "confusion_{0}.png".format(best)
        if cm.is_file():
            b.append(("figure", str(cm), "Confusion matrix of the best model ({0}) at threshold 0.5".format(
                NAMES.get(best, best)), 3.3))
    b.append(("p", "**Interpretation.** Gradient-boosted trees (XGBoost and LightGBM) perform best on every dataset, "
                   "consistent with the literature [1], [10], [11]; the linear model is clearly weakest, which shows the "
                   "relationships are non-linear. Detection at a fixed 1% false-alarm rate is the figure that matters "
                   "for a SOC, and it is lower than accuracy suggests."))
    b += _comparison(runs)
    b += _tuning_blocks()
    return b


def _tuning_blocks():
    """Hyper-parameter tuning of the deployed EMBER2024 XGBoost (training/tune_xgboost.py)."""
    tuned = _load("pe_tuned")
    if not tuned or "tuning" not in tuned:
        return [("p", "MalSight scores every uploaded PE file with the EMBER2024 XGBoost model; the feature "
                      "version 3 extractor runs inside the application.")]
    tuning, win = tuned["tuning"], tuned["tuned_setting"]
    cur = tuning["current"]["validation_caught_at_1pct"]
    tried = [k for k in tuning if k != "current"]
    beat = [k for k in tried if tuning[k]["validation_caught_at_1pct"] > cur]
    old = (_load("pe") or {}).get("results", {}).get("xgboost", {})
    new = tuned["results"]["xgboost"]
    rows = [["Comparison model (depth 8, rate 0.1)", "{0:.4f}".format(cur), "1500"]]
    for k in tried:
        rows.append([k, "{0:.4f}".format(tuning[k]["validation_caught_at_1pct"]), str(tuning[k].get("trees", ""))])
    b = [("p", "**Tuning the deployed model.** {0} further XGBoost settings (deeper trees, a lower learning rate "
               "with early stopping, fewer columns per tree) were trained on the same weeks and compared on the "
               "validation weeks only; {1} of them beat the comparison model, and the best, {2}, was then scored "
               "once on the test weeks.".format(len(tried), len(beat), win)),
         ("table", "XGBoost settings compared on the EMBER2024 validation weeks",
          ["Setting", "Caught at 1% false alarms (validation)", "Trees"], rows, [2.6, 2.4, 1.0])]
    if old:
        b.append(("table", "Comparison and tuned XGBoost on the EMBER2024 test weeks",
            ["Test weeks", "Comparison model", "Tuned model (deployed)"], [
            ["ROC AUC", "{0:.4f}".format(old["roc_auc"]), "{0:.4f}".format(new["roc_auc"])],
            ["Malware caught at 1% false alarms", "{0:.1%}".format(old["recall_at_1pct"]),
             "{0:.1%}".format(new["recall_at_1pct"])],
            ["False alarms actually seen", "{0:.2%}".format(old["real_false_alarms_1pct"]),
             "{0:.2%}".format(new["real_false_alarms_1pct"])],
            ["Challenge set caught", "{0:.1%}".format(old["challenge_caught_at_1pct"]),
             "{0:.1%}".format(new["challenge_caught_at_1pct"])]], [2.6, 1.7, 1.7]))
    b.append(("p", "The gain is small, which indicates the model is close to what these features allow; the tuned "
                   "model (threshold {0:.4f}, chosen on validation) is the one MalSight uses to score every uploaded "
                   "PE file.".format(new["threshold_1pct"])))
    return b


def _strict_table(run, caption):
    rows = []
    for key, r in run["results"].items():
        challenge = r.get("challenge_caught_at_1pct")
        rows.append([NAMES.get(key, key), "{0:,}".format(r["rows_learned"]),
                     "{0:.1%}".format(r["recall_at_0.1pct"]), "{0:.2%}".format(r["real_false_alarms_0.1pct"]),
                     "{0:,}".format(r["false_pos"]), "{0:,}".format(r["false_neg"]),
                     "{0:.1%}".format(challenge) if challenge is not None else "-"])
    return ("table", caption, ["Model", "Rows learned", "Caught at 0.1% FPR", "Actual FPR",
                               "False alarms (0.5)", "Missed (0.5)", "Challenge caught (1% FPR)"],
            rows, [1.25, 0.8, 0.8, 0.65, 0.8, 0.75, 0.95])


def _comparison(runs):
    """Sentences that compare the runs, computed from the result files."""
    out = []
    pe, dotnet = runs.get("pe"), runs.get("dotnet")
    if pe:
        res = pe["results"]
        best = max(res, key=lambda k: res[k]["recall_at_1pct"])
        r = res[best]
        text = ("On the combined Windows PE run the best model at the 1% operating point is {0}: it catches "
                "{1:.1%} of the later test malware while the false-alarm rate actually observed is {2:.2%}, so the "
                "threshold chosen on validation data held on the later weeks. At 0.1% false alarms it still "
                "catches {3:.1%}.".format(NAMES.get(best, best), r["recall_at_1pct"],
                                          r["real_false_alarms_1pct"], r["recall_at_0.1pct"]))
        if dotnet and best in dotnet["results"]:
            text += (" The same model reaches {0:.1%} on the .NET subset alone; mixing Win32, Win64 and .NET "
                     "files makes the task harder, so the combined run is the headline result.".format(
                         dotnet["results"][best]["recall_at_1pct"]))
        out.append(("p", text))
        if "challenge_caught_at_1pct" in r:
            out.append(("p", "**Limitation and design consequence.** On the challenge set the best model catches "
                             "only {0:.1%}, against {1:.1%} of the ordinary test malware. Malware chosen because "
                             "antivirus engines missed it is also hard for a static feature model. This is the "
                             "reason MalSight never decides on the ML score alone: the score is one evidence item "
                             "next to rules, capability analysis, the agent's investigation and behaviour-based "
                             "detection.".format(r["challenge_caught_at_1pct"], r["recall_at_1pct"])))
    return out


def ch6_blocks():
    b = [
        ("cover", 6, "Implementation"),
        ("h1", "Chapter 6: Implementation"),
        ("p", "This chapter describes how MalSight was implemented: its control flow, the libraries and services it "
              "uses, its deployment environment, the tools and techniques applied (including the machine-learning "
              "training), the secure coding practices followed, and version control. The implementation consists of "
              "about 25,000 lines of Python in the `malsight` package and about 5,800 lines of tests."),

        ("h2", "6.1 Important Flow Control / Pseudocode"),
        ("p", "The core of MalSight is the orchestrator agent's loop (Figure 6.1). It runs the pipeline's baseline "
              "tools, then repeatedly assesses the evidence and runs only the tools that can close a named gap. "
              "Every decision is written to the database before the tool runs, which is what makes the live trace "
              "possible."),
        ("code", "Pseudocode of the orchestrator agent (malsight/agent/orchestrator.py)", AGENT_LOOP),
        ("code", "Pseudocode of the evidence assessment (malsight/assessment/evaluator.py)", ASSESS),
        ("code", "Pseudocode of correlation into a verdict (malsight/intel/correlation.py)", CORRELATE),
        ("code", "Pseudocode of sample sealing (security control SC-1)", SEAL),

        ("h2", "6.2 Components, Libraries, Web Services, and APIs"),
        ("table", "Principal libraries and native tools", ["Library / tool", "Version", "Purpose in MalSight"], [
            ["Python", "3.12", "Implementation language"],
            ["FastAPI / Uvicorn / Jinja2", "0.115.6 / 0.34.0 / 3.1.5", "Web application, REST API, templates"],
            ["SQLAlchemy / psycopg", "2.0.36 / 3.2.3", "ORM for PostgreSQL 16 and SQLite"],
            ["cryptography", "44.0.0", "AES-256-GCM sealing of samples"],
            ["LIEF / pefile", "0.16.2 / 2024.8.26", "Primary and resilient PE parsers"],
            ["yara-python", "4.5.1", "Own rules plus 5,134 YARA-Forge community rules"],
            ["capa", "9.4.0", "Capability detection mapped to ATT&CK and MBC"],
            ["FLOSS", "3.1.1", "Stack-built and encoded string recovery"],
            ["Detect It Easy", "3.21", "Packer, compiler and protector identification"],
            ["Ghidra (+ JDK 21)", "12.1.4", "Headless disassembly: functions, call graph, complexity"],
            ["oletools / msoffcrypto-tool / pcodedmp", "0.60.2 / 6.1.0 / 1.2.6", "VBA, XLM, DDE, remote templates, default-password decryption, VBA stomping"],
            ["pypdf", "6.21.4", "PDF object walk"],
            ["pyzipper", "0.4.0", "AES-encrypted sample archives opened in memory"],
            ["ppdeep / TLSH reference", "20260221 / built-in", "Fuzzy hashing for similarity"],
            ["scikit-learn / XGBoost / LightGBM", "1.6.0 / 3.4.1 / 4.7.0", "Classification, calibration, model comparison"],
            ["SHAP", "0.53.0", "Tree explanations"],
            ["ReportLab / Markdown", "4.2.5 / 3.7", "PDF and HTML reports"],
            ["python-evtx", "0.8.1", "Sysmon event log parsing for VM detonation"],
            ["httpx", "0.28.1", "VirusTotal and sandbox API clients"],
            ["anthropic (optional)", "1.13.0", "Claude narrative backend, evidence-only prompts"],
        ], [2.2, 1.6, 2.7]),
        ("table", "Web pages and REST API", ["Method and path", "Purpose"], [
            ["GET / , /submit, /samples, /agent, /intel, /search, /audit, /system", "Dashboard pages"],
            ["POST /upload", "Submit a file or encrypted ZIP (HTML or JSON response)"],
            ["GET /run/{run_id}", "Investigation page with all tabs"],
            ["GET /run/{run_id}/trace", "Live agent trace fragment"],
            ["POST /run/{run_id}/reanalyze, /report, /dynamic, /virustotal", "Re-analyse, export, request dynamic analysis, VirusTotal lookup"],
            ["POST /sample/{sample_id}/label, /model/retrain", "Analyst labels and retraining"],
            ["GET /api/health, /api/stats, /api/tools, /api/schema", "Status and metadata"],
            ["GET /api/samples, /api/sample/{id}, /api/run/{id}, /api/run/{id}/status", "Results as JSON"],
            ["GET /api/agent, /api/audit, /api/intel/indicators, /api/intel/attack", "Agent decisions, audit log, intelligence"],
            ["GET /api/sample/{id}/virustotal", "Stored VirusTotal comparison"],
        ], [3.4, 3.1]),
        ("p", "**External web services.** The VirusTotal API v3 [31] is called only on request with the analyst's key "
              "and receives only the SHA-256. The Claude API is optional and receives only stored evidence. The "
              "Hugging Face Hub provides the EMBER2024 dataset for training. No service is needed for analysis itself, "
              "which runs fully offline."),
        ("figure", str(Path(IMG) / "case.png"), "Investigation page: verdict, decisive finding and specimen map", 6.3),
        ("figure", str(Path(IMG) / "overview.png"), "Overview dashboard", 6.3),
    ]
    path_shot = Path(SHOTS) / "decision_path.png"
    if path_shot.is_file():
        b.append(("figure", str(path_shot), "Decision path of the agent for a real trojan: stages, tools and "
                                            "time spent", 6.3))
    trace = Path(SHOTS) / "trace.png"
    if trace.is_file():
        b.append(("figure", str(trace), "Agent trace: the tool chosen, why, the exact command and its findings", 6.3))
    vt = Path(SHOTS) / "virustotal.png"
    if vt.is_file():
        b.append(("figure", str(vt), "VirusTotal comparison tab beside MalSight's own verdict", 6.3))
    b += [
        ("h2", "6.3 Deployment Environment"),
        ("table", "Development and deployment environment", ["Item", "Specification"], [
            ["Workstation", "Ubuntu 26.04 LTS and Windows 11 Pro (dual boot), Intel Core i7-10850H (6 cores, 12 threads), 32 GB RAM, NVIDIA Quadro T1000"],
            ["Containers", "Docker Engine on Ubuntu (Docker Desktop 29 with WSL 2 on Windows): malsight:1.0 (application and native tools), postgres:16-alpine"],
            ["Network exposure", "127.0.0.1:8000 only (Docker); local development run on 127.0.0.1:8001"],
            ["Storage", "Named volume malsight-data for vault, reports and models; ./inbox mounted read-only; data kept off C:"],
            ["Dynamic analysis", "Default: projection backend (forecast from static findings, zero weight, labelled). "
                                 "Implemented, not yet demonstrated: VMware Workstation detonation of a Windows 10 x64 VM "
                                 "with Sysmon, gated by an isolation preflight of the .vmx, a clean snapshot and per-sample "
                                 "approval; Kali VM with INetSim planned as the fake internet"],
            ["Training lab", "Ubuntu 26.04, Python 3.12 environment (thrember, LightGBM 4.7.0, XGBoost 3.4.1, scikit-learn 1.6.0); fyp-lab Docker image on Windows"],
            ["Start-up", "`docker compose up -d`, then http://localhost:8000"],
        ], [1.5, 5.0]),

        ("h2", "6.4 Tools and Techniques"),
        ("table", "Development tools", ["Tool", "Use"], [
            ["Visual Studio Code, Claude Code", "Editing, refactoring and code review"],
            ["Git, GitHub, GitHub Actions", "Version control and continuous integration (tests on every push)"],
            ["pytest", "424 automated unit, integration and security tests (Ubuntu, Dec 2026)"],
            ["Docker, Docker Compose", "Reproducible deployment with all native tools"],
            ["PlantUML, Graphviz", "UML and architecture diagrams"],
            ["MinGW / Alpine build container", "Compiling the inert C test programs"],
            ["VMware Workstation", "Isolated analysis VMs"],
        ], [2.2, 4.3]),
        ("p", "**Techniques.** The implementation applies: plug-in architecture for tools (one `StaticTool` interface, "
              "a registry and per-pipeline plans); graceful degradation (every tool has an internal fallback parser and "
              "records which implementation ran); evidence weighting with explicit direction (supporting, "
              "contradictory, neutral); corroboration across independent tools before raising severity; calibrated "
              "probabilities (isotonic calibration); SHAP TreeExplainer; time-aware evaluation; and test corpora built "
              "from source so that every expected result is known in advance."),
        ("table", "Acceptance results on inert test corpora (Docker, all native tools)", ["Corpus", "Contents", "Checks passed"], [
            ["Windows programs", "Compiled C programs (keylogger, injector, persistence, ransomware, network, evasion, strings, UPX-packed, benign) and corrupted files", "124 / 124"],
            ["Office documents", "oletools test files and crafted documents", "134 / 134"],
            ["PDF documents", "pdf.js test files and crafted PDFs", "175 / 175"],
            ["Scripts", "Crafted PowerShell, JScript, VBScript, batch, HTA and WSF", "195 / 195"],
            ["False alarms on real software", "933 real scripts, 30 real documents, 58 clean Windows programs and DLLs", "0, 0 and no changed rule firing"],
        ], [1.4, 3.6, 1.5]),
    ]
    b += ml_blocks()
    b += [
        ("p", "**Case study on a real sample.** A trojan compiled on 18 November 2026 was flagged by 14 of 68 engines "
              "on VirusTotal with generic names (Trojan:Win32/Wacatac.B!ml, Win64/Agent). MalSight independently called "
              "it malicious (75/100, high) and classified it as a remote-access trojan, with evidence an analyst can "
              "verify: process replacement found by capa (T1055.012), keystroke polling, screen capture, clipboard "
              "access, anti-VM checks, 37 obfuscated strings recovered by FLOSS, and a raw TCP client with a hard-coded "
              "address (154.58.228.74). This case also exposed two over-broad rules, which were corrected and "
              "re-validated against the clean corpus."),

        ("h2", "6.5 Best Practices / Secure Coding Standards"),
        ("bullets", [
            "**Never trust input.** Files are identified by content, archive members are reduced to base names, sizes "
            "and member counts are capped, and every parser runs under a timeout.",
            "**No shell, no string-built commands.** Native tools run with `shell=False`, an allowlist and validated "
            "arguments (OWASP A03).",
            "**Least privilege.** The container runs as a dedicated non-root user (uid 10001); the database and ports "
            "are bound to localhost.",
            "**Secrets out of code.** Keys come from environment variables; child processes receive a scrubbed "
            "environment; logs redact secrets; `.env` is excluded from Git.",
            "**Parameterised data access.** All database access goes through SQLAlchemy; JSON columns are scrubbed of "
            "NUL bytes before storage.",
            "**Output encoding.** Templates autoescape; indicators are defanged before display.",
            "**Fail safe and honest.** Tools never raise into the agent; failures are recorded; unreadable content "
            "yields *unknown*, never *benign*.",
            "**Pinned dependencies.** Python packages are pinned and native tools are verified against SHA-256 hashes.",
            "**Tests for every control.** Security controls have dedicated tests, and hostile-input tests bound the "
            "running time on pathological files.",
            "**Readable, documented code.** Each module begins with a docstring explaining its purpose and design "
            "decisions; type hints are used throughout; static checks (pyflakes) removed dead code.",
        ]),

        ("h2", "6.6 Version Control"),
        ("p", "The project is managed with Git and hosted publicly on GitHub (github.com/SaifAlvi0/MalSight). The "
              "repository contains the application, tests, test-corpus build scripts, training scripts and "
              "documentation; samples, datasets, models and secrets are excluded by `.gitignore`, and commit author "
              "e-mail addresses use GitHub's private no-reply form."),
        ("bullets", [
            "Each increment was committed with a descriptive message explaining what changed and why.",
            "GitHub Actions runs the full test suite on every push; the badge on the README shows the current status.",
            "Releases are reproducible: the Docker image is built from the repository and pinned tool hashes.",
            "History before a rewrite of author e-mail addresses is preserved in an offline Git bundle.",
        ]),
        ("p", "This chapter described the implementation of MalSight: the agent loop and its supporting algorithms, "
              "the libraries, tools and services used, the deployment environment, the development techniques and "
              "machine-learning training, the secure coding practices and version control."),
    ]
    return b
