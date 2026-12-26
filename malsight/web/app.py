"""
MalSight :: Component 15 - web application (FastAPI + Jinja2).

Serves both the analyst dashboard and a JSON API over the same handlers, so a
future SPA or an automation client can use every capability the UI has.

Security posture of this layer
------------------------------
* ``data/`` is **never** mounted. Only ``malsight/web/static`` is served by
  StaticFiles. Samples and reports leave the server exclusively through
  handlers that resolve a database record and re-validate the path (SC-3).
* Sample ids and run ids are validated against their format before they reach
  a query or a filesystem call.
* Uploads are size-capped during the read, not after it.
* Every mutating route records an audit entry with the actor and source IP.
* Templates autoescape, and indicators are additionally defanged before they
  are rendered - a report is read in a browser, and a live URL in one is a
  click away from an infection.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from malsight.agent.runner import get_runner
from malsight.config import settings
from malsight.core.exceptions import MalformedSampleError, MalSightError
from malsight.core.exec_guard import tool_inventory
from malsight.core.ids import is_valid_sample_id
from malsight.core.logging_conf import get_logger
from malsight.core.security import purge_abandoned, resolve_within
from malsight.db import repository as repo
from malsight.db.base import SessionLocal, get_session, healthcheck, init_db
from malsight.db.models import AnalysisRun, RunStatus
from malsight.dynamic import sandbox
from malsight.dynamic.sandbox import backend_status
from malsight.features.schema import schema_dict
from malsight.ingest.archive import DEFAULT_PASSWORD, extract_members, is_archive
from malsight.ingest.pipeline import ingest_sample, read_upload
from malsight.ml.classifier import get_classifier, sklearn_available
from malsight.ml.explain import global_importances
from malsight.ml.ember2024 import active_engine as active_ember2024
from malsight.reporting import service as report_service
from malsight.reporting.renderers import available_formats, classification_view
from malsight.router.analysis_router import describe_pipelines
from malsight.tools.base import tool_catalog
from malsight import presentation, specimen
from malsight.web.library import register_routes as register_library_routes
from malsight.web.monitor_routes import register_routes as register_monitor_routes

log = get_logger("malsight.web")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

CONFIRMED_TAGS = {"confirmed-malicious", "confirmed-benign"}
INTEL_VIEWS = ("indicators", "attack", "similar", "families")
_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


def cross_site_reason(headers) -> str | None:
    """Why a state-changing request looks cross-site, or None if it does not."""
    fetch_site = (headers.get("sec-fetch-site") or "").lower()
    # "same-site" is refused too: http://localhost:8001 is the same site as
    # :8000 although it is a different origin (and a different program).
    if fetch_site and fetch_site not in ("same-origin", "none"):
        return "Sec-Fetch-Site is " + fetch_site
    origin = headers.get("origin")
    if origin:
        host = (headers.get("host") or "").lower()
        if origin.lower() == "null" or origin.split("://", 1)[-1].rstrip("/").lower() != host:
            return "Origin {0} does not match host {1}".format(origin, host or "(none)")
    return None


def host_allowed(host: str | None) -> bool:
    """Is the Host header a name MalSight is known by? (stops DNS rebinding)"""
    if "*" in settings.ALLOWED_HOSTS:
        return True
    name = (host or "").strip().lower()
    if name.startswith("["):                                  # [::1]:8000
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:
        name = name.split(":", 1)[0]
    return name in settings.ALLOWED_HOSTS


def oversized_reason(headers) -> str | None:
    """Refuse a body by its declared size before anything parses it."""
    kind = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    length = headers.get("content-length") or ""
    size = int(length) if length.isdigit() else None
    if kind == "application/x-www-form-urlencoded" and (size is None or size > MAX_FORM_BYTES):
        return "Form too large"
    if kind == "multipart/form-data" and size is not None \
            and size > settings.MAX_UPLOAD_BYTES + 1024 * 1024:
        return "Upload is larger than the {0} MiB limit".format(settings.MAX_UPLOAD_BYTES // 1048576)
    return None


MAX_FORM_BYTES = 64 * 1024
_SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; "
                               "form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}


def create_app() -> FastAPI:
    app = FastAPI(
        title="{0} - {1}".format(settings.APP_NAME, settings.APP_TAGLINE),
        version=settings.VERSION,
        docs_url="/api/docs",
        redoc_url=None,
    )

    @app.middleware("http")
    async def same_origin_only(request: Request, call_next):
        """Refuse state-changing requests sent by another website.

        MalSight has no login: it relies on listening on 127.0.0.1 only. That
        does not stop a page the analyst opens in the same browser from
        submitting a form to http://localhost:8000 (cross-site request forgery),
        which could upload a file, approve a detonation or retrain the model.
        Browsers label every request with Sec-Fetch-Site and, for POSTs, Origin;
        a request from another site is refused. Clients that are not browsers
        (the sensor, curl, the test client) send neither header and are let
        through; the sensor API keeps its own token check.
        """
        if not host_allowed(request.headers.get("host")):
            log.warning("Refused unknown host name", extra={"host": request.headers.get("host", "")[:200]})
            return JSONResponse({"detail": "Unknown host name. Open MalSight as http://localhost, or add "
                                           "this name to MALSIGHT_ALLOWED_HOSTS."}, status_code=421)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            reason = cross_site_reason(request.headers)
            if reason:
                log.warning("Refused cross-site request",
                            extra={"path": request.url.path, "reason": reason})
                return JSONResponse({"detail": "Cross-site request refused: " + reason},
                                    status_code=403)
            too_big = oversized_reason(request.headers)
            if too_big:
                return JSONResponse({"detail": too_big}, status_code=413)
        response = await call_next(request)
        # No other site may show MalSight in a frame: a click on a hidden page
        # could otherwise approve a detonation.
        for name, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["human_bytes"] = _human_bytes
    templates.env.filters["short"] = _short
    templates.env.filters["duration"] = presentation.duration
    templates.env.filters["tidy"] = presentation.tidy
    templates.env.filters["insight_blocks"] = presentation.insight_blocks
    templates.env.globals.update(
        app_name=settings.APP_NAME, app_tagline=settings.APP_TAGLINE,
        version=settings.VERSION, decision_stages=presentation.decision_stages,
        stage_of=presentation.stage_of, step_title=presentation.step_title, step_activity=presentation.step_activity, command_of=presentation.command_of,
        specimen_paths=specimen.svg_paths,
        specimen_labels=specimen.LABELS,
        static_version=_static_version(),
    )

    @app.on_event("startup")
    def _startup() -> None:
        init_db()
        purged = purge_abandoned()
        if purged:
            log.warning("Shredded unsealed samples left by a killed run",
                        extra={"folders": purged, "control": "SC-1"})
        # Runs a previous server left queued or mid-tool would otherwise show
        # "running" forever; close them honestly so they can be re-analysed.
        closed = 0
        try:
            with SessionLocal() as session:
                closed = repo.recover_interrupted_runs(session)
                session.commit()
        except Exception:  # noqa: BLE001 - housekeeping must never stop the server
            log.exception("Could not close interrupted analyses")
        if closed:
            log.warning("Closed analyses interrupted by a restart", extra={"runs": closed})
        log.info("MalSight web layer ready", extra=settings.describe())

    @app.on_event("shutdown")
    def _shutdown() -> None:
        get_runner().shutdown(wait=False)

    @app.exception_handler(MalSightError)
    async def _malsight_error(request: Request, exc: MalSightError):
        # Honour the Accept header as well as the path: an automation client
        # POSTing to /upload asked for JSON and should not be handed a styled
        # error page it has to scrape.
        if request.url.path.startswith("/api/") or _wants_json(request):
            return JSONResponse(status_code=exc.http_status, content=exc.to_dict())
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "error": exc.to_dict(), "status": exc.http_status},
            status_code=exc.http_status,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        # A browser following a stale link should land on the styled error
        # page, not a bare JSON body. API and JSON clients are unchanged.
        if request.url.path.startswith("/api/") or "text/html" not in \
                request.headers.get("accept", ""):
            return await http_exception_handler(request, exc)
        error = {"error": "not_found" if exc.status_code == 404 else "request_error",
                 "message": str(exc.detail), "detail": None}
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "error": error, "status": exc.status_code},
            status_code=exc.status_code,
        )

    # ==================================================================
    # Pages
    # ==================================================================
    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        # Browsers ask for this path whatever the page declares.
        return RedirectResponse("/static/favicon.svg", status_code=301)

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, session: Session = Depends(get_session)):
        runs = repo.list_runs(session, limit=60)
        featured = presentation.featured_run(runs)
        featured = repo.get_run_full(session, featured.run_id) if featured else None
        # One row per sample: its latest run, and how often it was analysed.
        latest, run_counts = [], {}
        for run in runs:
            run_counts[run.sample_pk] = run_counts.get(run.sample_pk, 0) + 1
            if run_counts[run.sample_pk] == 1:
                latest.append(run)
        dynamic_ready, _ = sandbox.get_backend().available()
        return templates.TemplateResponse("dashboard.html", {
            "request": request,
            "stats": repo.dashboard_stats(session),
            "runs": latest[:10],
            "run_counts": run_counts,
            "dynamic_backend": settings.DYNAMIC_BACKEND,
            "dynamic_ready": dynamic_ready and not sandbox.get_backend().simulated,
            "featured": featured,
            "featured_finding": presentation.decisive_finding(featured.evidence, featured.verdict)
            if featured else None,
            "specimen": specimen.for_sample(featured.sample) if featured else None,
            "allowed": sorted(settings.ALLOWED_EXTENSIONS),
            "max_mb": settings.MAX_UPLOAD_BYTES // 1048576,
            "active_jobs": get_runner().active(),
            "nav": "dashboard",
        })

    @app.get("/submit", response_class=HTMLResponse)
    def submit_page(request: Request, session: Session = Depends(get_session)):
        recent, _ = repo.list_samples(session, limit=8)
        return templates.TemplateResponse("submit.html", {
            "request": request,
            "allowed": sorted(settings.ALLOWED_EXTENSIONS),
            "max_mb": settings.MAX_UPLOAD_BYTES // 1048576,
            "recent": recent,
            "dynamic_backend": settings.DYNAMIC_BACKEND,
            "nav": "submit",
        })

    @app.get("/dynamic", response_class=HTMLResponse)
    def dynamic_page(request: Request, session: Session = Depends(get_session)):
        """Dynamic analysis section: upload a file and run it in the isolated VM.
        Ticking the confirmation and pressing Start is the analyst's approval."""
        backend = sandbox.get_backend()
        ready, reason = backend.available()
        recent = (session.query(AnalysisRun).filter(AnalysisRun.dynamic_requested.is_(True))
                  .order_by(AnalysisRun.id.desc()).limit(8).all())
        return templates.TemplateResponse("dynamic.html", {
            "request": request,
            "allowed": sorted(settings.ALLOWED_EXTENSIONS),
            "max_mb": settings.MAX_UPLOAD_BYTES // 1048576,
            "backend": backend, "vm_ready": ready and not backend.simulated,
            "vm_reason": reason if not ready else (
                "The '{0}' backend never runs files; set MALSIGHT_DYNAMIC_BACKEND=vmware "
                "and restart MalSight.".format(backend.name) if backend.simulated else ""),
            "timeout": settings.DYNAMIC_TIMEOUT_SECONDS,
            "recent": recent,
            "dynamic_mode": True,
            "nav": "dynamic",
        })

    @app.get("/agent", response_class=HTMLResponse)
    def agent_page(request: Request, session: Session = Depends(get_session)):
        return templates.TemplateResponse("agent.html", {
            "request": request,
            "active_jobs": get_runner().active(),
            "overview": repo.agent_overview(session),
            "runs": repo.recent_runs_with_steps(session, limit=15),
            "max_iterations": settings.AGENT_MAX_ITERATIONS,
            "sufficiency_threshold": settings.AGENT_EVIDENCE_SUFFICIENCY,
            "nav": "agent",
        })

    @app.get("/intel", response_class=HTMLResponse)
    def intel_page(request: Request, view: str = "indicators", q: str = "",
                   type: str = "", benign: str = "", page: int = 1,
                   session: Session = Depends(get_session)):
        if view not in INTEL_VIEWS:
            view = "indicators"
        page = max(1, page)
        per_page = 50
        context = {"request": request, "view": view, "q": q, "type": type,
                   "benign": benign == "1", "page": page, "pages": 1,
                   "type_counts": repo.ioc_type_counts(session), "nav": view}
        if view == "indicators":
            rows, total = repo.ioc_rollup(
                session, search=_refang(q), ioc_type=type, include_benign=benign == "1",
                limit=per_page, offset=(page - 1) * per_page)
            context.update(indicators=rows, total=total,
                           pages=max(1, (total + per_page - 1) // per_page))
        elif view == "attack":
            context.update(coverage=repo.attack_coverage(session))
        elif view == "similar":
            context.update(pairs=repo.similar_pairs(session))
        else:
            context.update(families=repo.family_rollup(session))
        return templates.TemplateResponse("intel.html", context)

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, action: str = "", page: int = 1,
                   session: Session = Depends(get_session)):
        page = max(1, page)
        per_page = 50
        rows, total = repo.list_audit(session, action=action, limit=per_page,
                                      offset=(page - 1) * per_page)
        return templates.TemplateResponse("audit.html", {
            "request": request, "entries": rows, "total": total,
            "action": action, "actions": repo.audit_action_counts(session),
            "page": page, "pages": max(1, (total + per_page - 1) // per_page),
            "nav": "audit",
        })

    @app.get("/search", response_class=HTMLResponse)
    def search_page(request: Request, q: str = "",
                    session: Session = Depends(get_session)):
        """The top-bar search: jumps straight to a sample when the term names
        exactly one, otherwise lists matching samples and indicators."""
        term = q.strip()[:256]
        if not term:
            return RedirectResponse("/samples", status_code=303)
        if is_valid_sample_id(term.upper()) and repo.get_sample(session, term.upper()):
            return RedirectResponse("/sample/{0}".format(term.upper()), status_code=303)

        needle = _refang(term)
        samples, total = repo.list_samples(session, search=needle, limit=25)
        if _HASH_RE.match(needle) and total == 1:
            return RedirectResponse("/sample/{0}".format(samples[0].sample_id),
                                    status_code=303)
        iocs = repo.search_iocs(session, needle) if len(needle) >= 3 else []
        if not iocs and "://" in needle:
            # A pasted URL with no exact match: try its host, which is how the
            # same infrastructure is usually recorded in other samples.
            host = needle.split("://", 1)[1].split("/")[0].split(":")[0]
            iocs = repo.search_iocs(session, host) if len(host) >= 3 else []
        return templates.TemplateResponse("search.html", {
            "request": request, "q": term, "samples": samples, "sample_total": total,
            "iocs": iocs, "nav": "",
        })

    @app.get("/samples", response_class=HTMLResponse)
    def samples_page(request: Request, q: str = "", status: str = "",
                     verdict: str = "", page: int = 1, accepted: int = 0,
                     rejected: str = "",
                     session: Session = Depends(get_session)):
        page = max(1, page)
        per_page = 25
        rows, total = repo.list_samples(
            session, search=q, status=status, verdict=verdict,
            limit=per_page, offset=(page - 1) * per_page,
        )
        return templates.TemplateResponse("samples.html", {
            "request": request, "samples": rows, "total": total,
            "q": q, "status": status, "verdict": verdict,
            "page": page, "pages": max(1, (total + per_page - 1) // per_page),
            "upload_accepted": max(0, accepted),
            "upload_rejected": [n.strip() for n in rejected.split(",") if n.strip()][:20],
            "nav": "samples",
        })

    @app.get("/sample/{sample_id}", response_class=HTMLResponse)
    def sample_redirect(sample_id: str, session: Session = Depends(get_session)):
        sample = _require_sample(session, sample_id)
        run = repo.latest_run_for_sample(session, sample)
        if run is None:
            return RedirectResponse("/samples?q={0}".format(sample_id), status_code=303)
        return RedirectResponse("/run/{0}".format(run.run_id), status_code=303)

    @app.get("/run/{run_id}", response_class=HTMLResponse)
    def investigation(run_id: str, request: Request,
                      session: Session = Depends(get_session)):
        run = repo.get_run_full(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")

        classification = run.classifications[0] if run.classifications else None
        assessment = run.assessments[-1] if run.assessments else None
        evidence = sorted(run.evidence, key=lambda e: e.weight * e.confidence,
                          reverse=True)
        return templates.TemplateResponse("investigation.html", {
            "request": request, "run": run, "sample": run.sample,
            "classification": classification,
            "shap": classification.shap_values if classification else [],
            "assessment": assessment,
            "finding": presentation.decisive_finding(evidence, run.verdict),
            "specimen": specimen.for_sample(run.sample),
            "supporting": [e for e in evidence if e.direction == "supporting"],
            "contradictory": [e for e in evidence if e.direction == "contradictory"],
            "context_evidence": [e for e in evidence if e.direction == "neutral"],
            "attack_matrix": _attack_by_tactic(run.attack_mappings),
            "actionable_iocs": [i for i in run.iocs
                                if not i.is_benign_known and i.confidence >= 0.6],
            "benign_iocs": [i for i in run.iocs if i.is_benign_known],
            "dynamic": run.dynamic_runs[0] if run.dynamic_runs else None,
            "formats": available_formats(),
            "job": get_runner().status(run.run_id),
            "mc_view": classification_view(run.malware_classification.payload
                                           if run.malware_classification is not None else None),
            "nav": "samples",
        })

    @app.get("/run/{run_id}/trace", response_class=HTMLResponse)
    def run_trace(run_id: str, session: Session = Depends(get_session)):
        """The agent's trace so far; the investigation page polls it while a
        run is in flight, so each tool shows up as it starts."""
        run = repo.get_run(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")
        macro = templates.env.get_template("_trace.html").module.trace
        steps = sorted(run.steps, key=lambda s: s.step_index)
        return HTMLResponse(str(macro(steps, live=True)), headers={"Cache-Control": "no-store"})

    @app.get("/run/{run_id}/ai-case", response_class=HTMLResponse)
    def ai_case(run_id: str, session: Session = Depends(get_session)):
        """Report of the AI prompts, replies and actions of a run."""
        run = repo.get_run_full(session, run_id)
        case_id = ""
        for dynamic in (run.dynamic_runs if run else []):
            case_id = str(((dynamic.artifacts or {}).get("llm") or {}).get("case_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", case_id):
            raise HTTPException(status_code=404, detail="This run has no AI case")
        path = resolve_within(settings.DATA_DIR / "llm_cases", case_id, "report.html")
        if not path.is_file():
            raise HTTPException(status_code=404, detail="The AI case file is missing")
        # The report quotes the sample's own text: no scripts, no outside requests.
        return HTMLResponse(path.read_bytes(), headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff"})

    @app.get("/system", response_class=HTMLResponse)
    @app.get("/tools", response_class=HTMLResponse, include_in_schema=False)
    def tools_page(request: Request):
        classifier = get_classifier()
        ember2024 = active_ember2024()
        if ember2024 is not None:
            model_card = ember2024.model_card()
            importances = ember2024.importances(top_k=15)
        else:
            model_card = classifier.model_card()
            importances = global_importances(classifier, top_k=15)
        return templates.TemplateResponse("tools.html", {
            "request": request,
            "catalog": tool_catalog(),
            "native": tool_inventory(),
            "pipelines": describe_pipelines(),
            "dynamic_backends": backend_status(),
            "settings": settings.describe(),
            "schema": schema_dict(),
            "model_card": model_card,
            "importances": importances,
            "sklearn": sklearn_available(),
            "nav": "system",
        })

    # ==================================================================
    # Actions
    # ==================================================================
    @app.post("/upload")
    def upload(request: Request, file: UploadFile,
               analyze: str = Form("1"),
               archive_password: str = Form(""),
               dynamic: str = Form("0"),
               confirm_vm: str = Form(""),
               session: Session = Depends(get_session)):
        # Not ``async``: opening the archive, hashing and sealing are CPU work,
        # so FastAPI runs this in a worker thread and the site stays responsive.
        # From the Dynamic analysis page: the ticked confirmation is the
        # analyst's approval to run the file in the isolated VM.
        approved_by = None
        if dynamic == "1":
            if confirm_vm != "1":
                raise HTTPException(status_code=400, detail=(
                    "Tick the confirmation to run the file in the isolated VM"))
            approved_by = "{0} (dynamic analysis page)".format(_actor(request))
            analyze = "1"
        data = read_upload(file.file)
        filename = file.filename or "unnamed"

        # An encrypted malware archive is opened in memory and each member is
        # sealed directly; the plain executable never lands on disk.
        if is_archive(filename):
            members = [(m.name, m.data) for m in extract_members(
                data, archive_password or DEFAULT_PASSWORD)]
            channel = "web-archive"
        else:
            members = [(filename, data)]
            channel = "web"

        # Each archive member is judged on its own: one empty or non-PE file in
        # a malware zip must not throw away the samples next to it.
        accepted, rejected = [], []
        for name, blob in members:
            try:
                accepted.append(_ingest_and_queue(session, request, name, blob, channel,
                                                  analyze == "1", approved_by))
            except MalSightError as exc:
                if len(members) == 1:
                    raise
                session.rollback()
                rejected.append({"filename": name, "error": exc.to_dict()["error"],
                                 "message": str(exc)})
        if not accepted:
            raise MalformedSampleError(
                "None of the {0} files in the archive could be accepted: {1}".format(
                    len(members), "; ".join("{0} ({1})".format(r["filename"], r["message"])
                                            for r in rejected[:5])))

        if _wants_json(request):
            if len(accepted) == 1 and not rejected:
                result, run_id = accepted[0]
                return JSONResponse({**result.to_dict(), "run_id": run_id})
            return JSONResponse({"samples": [{**r.to_dict(), "run_id": rid}
                                             for r, rid in accepted],
                                 "rejected": rejected})
        if len(accepted) > 1 or rejected:
            return RedirectResponse("/samples?{0}".format(urlencode({
                "accepted": len(accepted),
                "rejected": ", ".join(r["filename"] for r in rejected)[:300],
            })), status_code=303)
        result, run_id = accepted[0]
        if run_id:
            return RedirectResponse("/run/{0}".format(run_id), status_code=303)
        return RedirectResponse("/sample/{0}".format(result.sample.sample_id),
                                status_code=303)

    def _ingest_and_queue(session: Session, request: Request, name: str, blob: bytes,
                          channel: str, analyze: bool, approved_by: str | None = None):
        result = ingest_sample(
            session, filename=name, data=blob,
            submitted_by=_actor(request), source_ip=_client_ip(request),
            channel=channel,
        )
        session.commit()

        run_id = None
        if analyze:
            latest = repo.latest_run_for_sample(session, result.sample)
            if not approved_by and result.is_duplicate and latest is not None \
                    and latest.status == RunStatus.COMPLETED:
                run_id = latest.run_id
            else:
                run = repo.create_run(session, result.sample,
                                      config_snapshot=settings.describe())
                if approved_by:
                    run.dynamic_requested = True
                    repo.audit(session, action="dynamic.request", actor=_actor(request),
                               target_type="run", target_id=run.run_id,
                               source_ip=_client_ip(request),
                               detail={"origin": "dynamic page", "approved": True,
                                       "backend": settings.DYNAMIC_BACKEND})
                session.commit()
                get_runner().submit(result.sample.sample_id, run.run_id,
                                    approved_by=approved_by)
                run_id = run.run_id
        return result, run_id

    @app.post("/run/{run_id}/report")
    def generate_report(run_id: str, request: Request, fmt: str = Form("html"),
                        session: Session = Depends(get_session)):
        report = report_service.generate(session, run_id, fmt,
                                         actor=_actor(request))
        return RedirectResponse("/report/{0}".format(report.report_id), status_code=303)

    @app.get("/report/{report_id}")
    def download_report(report_id: str, session: Session = Depends(get_session)):
        blob, content_type, name = report_service.read_report(session, report_id)
        disposition = "inline" if content_type.startswith("text/html") else "attachment"
        return Response(
            content=blob, media_type=content_type,
            headers={"Content-Disposition": '{0}; filename="{1}"'.format(
                disposition, name)},
        )

    @app.get("/run/{run_id}/preview", response_class=HTMLResponse)
    def preview_report(run_id: str, session: Session = Depends(get_session)):
        blob = report_service.render_inline(session, run_id, "html")
        return HTMLResponse(content=blob.decode("utf-8"))

    @app.post("/run/{run_id}/dynamic")
    def request_dynamic(run_id: str, request: Request,
                        approve: str = Form(""),
                        session: Session = Depends(get_session)):
        """Analyst-triggered dynamic analysis.

        The approval string is recorded verbatim. For a real (non-simulated)
        backend the agent refuses to detonate without it - that is the
        human-in-the-loop gate the architecture requires.
        """
        run = repo.get_run(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")

        actor = _actor(request)
        # Pressing the button is the approval; the note, if any, is kept with it.
        approved_by = "{0} ({1})".format(
            actor, approve.strip() or "requested from the investigation page")
        new_run = repo.create_run(session, run.sample,
                                  config_snapshot=settings.describe())
        new_run.dynamic_requested = True
        repo.audit(session, action="dynamic.request", actor=actor,
                   target_type="run", target_id=new_run.run_id,
                   source_ip=_client_ip(request),
                   detail={"origin_run": run_id, "approved": bool(approved_by),
                           "backend": settings.DYNAMIC_BACKEND})
        session.commit()
        get_runner().submit(run.sample.sample_id, new_run.run_id,
                            approved_by=approved_by)
        return RedirectResponse("/run/{0}".format(new_run.run_id), status_code=303)

    @app.post("/run/{run_id}/reanalyze")
    def reanalyze(run_id: str, request: Request,
                  session: Session = Depends(get_session)):
        run = repo.get_run(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")
        new_run = repo.create_run(session, run.sample,
                                  config_snapshot=settings.describe())
        repo.audit(session, action="run.reanalyze", actor=_actor(request),
                   target_type="run", target_id=new_run.run_id,
                   source_ip=_client_ip(request), detail={"origin_run": run_id})
        session.commit()
        get_runner().submit(run.sample.sample_id, new_run.run_id)
        return RedirectResponse("/run/{0}".format(new_run.run_id), status_code=303)

    @app.post("/sample/{sample_id}/label")
    def label_sample(sample_id: str, request: Request, label: str = Form(...),
                     session: Session = Depends(get_session)):
        """Record an analyst's ground-truth label.

        These tags are the training labels for model retraining - the path off
        the synthetic bootstrap corpus.
        """
        sample = _require_sample(session, sample_id)
        label = label.strip().lower()
        if label not in CONFIRMED_TAGS and label != "clear":
            raise HTTPException(status_code=400, detail="Unknown label")

        tags = [t for t in (sample.tags or []) if t not in CONFIRMED_TAGS]
        if label != "clear":
            tags.append(label)
        sample.tags = tags
        repo.audit(session, action="sample.label", actor=_actor(request),
                   target_type="sample", target_id=sample_id,
                   source_ip=_client_ip(request), detail={"label": label})
        session.commit()
        return RedirectResponse("/sample/{0}".format(sample_id), status_code=303)

    @app.post("/model/retrain")
    def retrain(request: Request, session: Session = Depends(get_session)):
        classifier = get_classifier()
        try:
            metrics = classifier.retrain_from_corpus(session)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        repo.audit(session, action="model.retrain", actor=_actor(request),
                   target_type="model", target_id=classifier.model_name,
                   outcome=metrics.get("status", "unknown"), detail=metrics)
        session.commit()
        return JSONResponse(metrics)

    # ==================================================================
    # JSON API
    # ==================================================================
    @app.get("/api/health")
    def api_health():
        return {
            "status": "ok", **settings.describe(), **healthcheck(),
            "sklearn": sklearn_available(),
            "report_formats": available_formats(),
            "active_jobs": len(get_runner().active()),
            "time": dt.datetime.now(dt.timezone.utc).isoformat(),
        }

    @app.get("/api/stats")
    def api_stats(session: Session = Depends(get_session)):
        return repo.dashboard_stats(session)

    @app.get("/api/samples")
    def api_samples(q: str = "", status: str = "", verdict: str = "",
                    limit: int = 50, offset: int = 0,
                    session: Session = Depends(get_session)):
        rows, total = repo.list_samples(session, search=q, status=status,
                                        verdict=verdict, limit=limit, offset=offset)
        return {
            "total": total, "count": len(rows),
            "samples": [
                {**s.to_dict(),
                 "latest_run": s.latest_run.to_dict() if s.latest_run else None}
                for s in rows
            ],
        }

    @app.get("/api/sample/{sample_id}")
    def api_sample(sample_id: str, session: Session = Depends(get_session)):
        sample = _require_sample(session, sample_id)
        return {**sample.to_dict(),
                "runs": [r.to_dict() for r in sample.runs]}

    @app.get("/api/run/{run_id}")
    def api_run(run_id: str, tier: str = "full",
                session: Session = Depends(get_session)):
        from malsight.reporting.builder import build_payload

        run = repo.get_run_full(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")
        return build_payload(run, tier=tier)

    @app.get("/api/run/{run_id}/status")
    def api_run_status(run_id: str, session: Session = Depends(get_session)):
        """Polled by the investigation page while an analysis is in flight."""
        run = repo.get_run(session, run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="No such analysis run")
        job = get_runner().status(run_id)
        steps = len(run.steps) if run.status == RunStatus.RUNNING else None
        return {
            "run_id": run_id, "status": run.status, "verdict": run.verdict,
            "threat_score": run.threat_score, "severity": run.severity,
            "iterations": run.iterations, "steps": steps,
            "current": _current_step(run),
            # Changes whenever a step is added or a running tool finishes.
            "trace": "{0}-{1}".format(len(run.steps),
                                      sum(1 for st in run.steps if st.status == "running")),
            "job": job.to_dict() if job else None,
            "done": run.status in (RunStatus.COMPLETED, RunStatus.FAILED,
                                   RunStatus.CANCELLED),
        }

    @app.get("/api/tools")
    def api_tools():
        return {"catalog": tool_catalog(), "native": tool_inventory(),
                "pipelines": describe_pipelines(),
                "dynamic_backends": backend_status()}

    @app.get("/api/schema")
    def api_schema():
        return schema_dict()

    @app.get("/api/audit")
    def api_audit(limit: int = 50, action: str = "", offset: int = 0,
                  session: Session = Depends(get_session)):
        rows, total = repo.list_audit(session, action=action, limit=limit, offset=offset)
        return {"total": total, "entries": [a.to_dict() for a in rows]}

    @app.get("/api/agent")
    def api_agent(session: Session = Depends(get_session)):
        return {"active_jobs": get_runner().active(), **repo.agent_overview(session)}

    @app.get("/api/intel/indicators")
    def api_indicators(q: str = "", type: str = "", include_benign: bool = False,
                       limit: int = 100, offset: int = 0,
                       session: Session = Depends(get_session)):
        rows, total = repo.ioc_rollup(session, search=_refang(q), ioc_type=type,
                                      include_benign=include_benign,
                                      limit=limit, offset=offset)
        return {"total": total, "indicators": rows}

    @app.get("/api/intel/attack")
    def api_attack(session: Session = Depends(get_session)):
        return repo.attack_coverage(session)

    # Monitoring console and sensor API (FIM, ransomware, alerts).
    register_monitor_routes(app, templates, actor=_actor, client_ip=_client_ip)
    # Detections, Reports, Rules, ML model, indicator exports.
    register_library_routes(app, templates)

    return app


# ==========================================================================
# Helpers
# ==========================================================================
def _require_sample(session: Session, sample_id: str):
    if not is_valid_sample_id(sample_id):
        raise HTTPException(status_code=400, detail="Malformed sample id")
    sample = repo.get_sample(session, sample_id)
    if sample is None:
        raise HTTPException(status_code=404, detail="No such sample")
    return sample


def _current_step(run) -> dict | None:
    """The step in progress (a tool that is running), else the latest step."""
    steps = sorted(run.steps, key=lambda s: s.step_index)
    if not steps:
        return None
    step = next((s for s in reversed(steps) if s.status == "running"), steps[-1])
    delta = step.state_delta if isinstance(step.state_delta, dict) else {}
    return {"title": presentation.step_activity(step), "running": step.status == "running",
            "why": delta.get("why") or "",
            "source": step.target if step.action == "run_tool" else "",
            "started": step.created_at.isoformat() if step.created_at else None}


def _wants_json(request: Request) -> bool:
    """Does this caller want JSON rather than a rendered page?"""
    accept = request.headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept


def _actor(request: Request) -> str:
    """Identify the submitter.

    MalSight ships without a login: it listens on this computer only. Behind
    an authenticating proxy, list the proxy in MALSIGHT_TRUSTED_PROXIES and
    its identity header is recorded. From anyone else the header is ignored,
    because a client could otherwise sign the audit log with any name.
    """
    if not _from_trusted_proxy(request):
        return "analyst"
    for header in ("x-forwarded-user", "x-remote-user", "x-auth-request-user"):
        value = request.headers.get(header)
        if value:
            return value[:120]
    return "analyst"


def _from_trusted_proxy(request: Request) -> bool:
    return request.client is not None and request.client.host in settings.TRUSTED_PROXIES


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded and _from_trusted_proxy(request):
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else None


def _refang(term: str) -> str:
    """Undo common defanging so a pasted ``hxxp://evil[.]com`` still matches."""
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", term.strip())
    text = text.replace("[:]", ":").replace("[@]", "@")
    return re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)


def _attack_by_tactic(mappings) -> list:
    buckets: dict[str, dict] = {}
    for mapping in mappings:
        bucket = buckets.setdefault(mapping.tactic_id, {
            "tactic_id": mapping.tactic_id,
            "tactic": mapping.tactic_name,
            "techniques": [],
        })
        bucket["techniques"].append(mapping)
    return sorted(buckets.values(), key=lambda b: b["tactic_id"])


def _static_version() -> str:
    """Changes whenever the stylesheet does, so browsers never use a stale copy."""
    try:
        return hashlib.sha256((STATIC_DIR / "malsight.css").read_bytes()).hexdigest()[:10]
    except OSError:
        return settings.VERSION


def _human_bytes(value) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return "{0:,.1f} {1}".format(size, unit) if unit != "B" \
                else "{0:,.0f} B".format(size)
        size /= 1024
    return "{0:,.1f} GiB".format(size)


def _short(value, length: int = 16) -> str:
    text = str(value or "")
    return text if len(text) <= length else text[:length] + "..."


app = create_app()
