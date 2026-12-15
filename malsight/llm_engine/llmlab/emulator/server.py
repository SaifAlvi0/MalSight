import json
import os
import threading
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from llmlab.evidence.store import EvidenceStore, sha256_bytes
from llmlab.emulator.providers import providers_from_env
from llmlab.emulator.responders import (  # noqa: F401 (prompt_key stays importable here)
    SCRIPTED_TEXT,
    build_responder_from_env,
    prompt_key,
)


def redact_key(auth: str) -> dict:
    """Short prefix + SHA-256 of the credential. The full key is never stored."""
    value = (auth or "").strip()
    key = value[7:].strip() if value.lower().startswith("bearer ") else value
    return {
        "key_redacted": (key[:6] + "...") if key else "",
        "key_sha256": sha256_bytes(key.encode("utf-8")) if key else "",
    }


def _server_port(request) -> int:
    """Port the emulator listens on (8443 behind the 443 redirect, 11434 for Ollama)."""
    server = request.scope.get("server")
    if server and server[1]:
        return int(server[1])
    return request.url.port or (443 if request.url.scheme == "https" else 80)


def create_app(store=None, text=SCRIPTED_TEXT, responder=None, providers=None):
    if store is None:
        store = EvidenceStore(os.environ.get("LLMLAB_EVIDENCE", "data/evidence"))
    if responder is None:
        responder = build_responder_from_env(text)
    if providers is None:
        providers = providers_from_env()

    seen = set()
    for provider in providers:
        for route in (*provider.routes, *provider.probes):
            if route in seen:
                raise ValueError(f"duplicate route {route} (provider {provider.name})")
            seen.add(route)

    lock = threading.Lock()
    app = FastAPI()
    print(f"[emulator] response source: {responder.source}")
    print("[emulator] providers: " + ", ".join(sorted({p.name for p in providers})))

    def request_meta(request: Request, req_id: str) -> dict:
        return {
            "request_id": req_id,
            "host": request.headers.get("host", ""),
            "method": request.method,
            "path": request.url.path,
            "client_ip": request.client.host if request.client else "",
            "user_agent": request.headers.get("user-agent", ""),
            "scheme": request.url.scheme,
            "server_port": _server_port(request),
            **redact_key(request.headers.get("authorization", "")),
        }

    def provider_meta(provider) -> dict:
        # OpenAI records keep the exact pre-1.7 meta: "no provider key" means OpenAI.
        return {} if provider.name == "openai" else {"provider": provider.name}

    def serve(provider, parsed, raw):
        if hasattr(responder, "respond_for"):
            return responder.respond_for(provider, parsed)
        return responder.respond(raw)  # legacy responder: OpenAI-shaped, non-stream

    def reply(provider, parsed, body):
        media = provider.media_type(parsed)
        if parsed.stream:
            return StreamingResponse(
                iter(provider.chunks(body, parsed)),
                media_type=media,
                headers={"Cache-Control": "no-cache"},
            )
        return Response(content=body, media_type=media)

    def make_prompt_handler(provider):
        async def handle(request: Request):
            raw = await request.body()
            request_id = str(uuid.uuid4())
            parsed = provider.parse(raw)
            key = parsed.prompt_key
            metadata = {**request_meta(request, request_id), **provider_meta(provider)}

            with lock:
                prompt_entry = store.add(raw, "prompt", "recorder", {**metadata, "prompt_key": key})

            body, response_meta = serve(provider, parsed, raw)

            if body is None:  # replay miss: never fall back to a scripted answer
                error_body = json.dumps(
                    {"error": {"message": "Replay miss: prompt not recorded", "type": "replay_miss"}},
                    sort_keys=True,
                ).encode("utf-8")
                with lock:
                    store.add(
                        error_body,
                        "replay-miss",
                        "emulator-replay",
                        {
                            "request_id": request_id,
                            "prompt_key": key,
                            "prompt_entry_id": prompt_entry["id"],
                            "prompt_sha256": prompt_entry["sha256"],
                            "replay_from": response_meta.get("replay_from", ""),
                        },
                    )
                return Response(content=error_body, media_type="application/json", status_code=404)

            with lock:
                store.add(body, "response", responder.source,
                          {"prompt_key": key, **metadata, **response_meta})
            return reply(provider, parsed, body)

        return handle

    def make_probe_handler(body, ctype):
        async def probe(request: Request):
            raw = await request.body()
            with lock:
                store.add(raw, "request-probe", "recorder",
                          request_meta(request, str(uuid.uuid4())))
            return Response(content=body, media_type=ctype)

        return probe

    for provider in providers:
        for method, path in provider.routes:
            app.add_api_route(path, make_prompt_handler(provider),
                              methods=[method], include_in_schema=False)
        for (method, path), (body, ctype) in provider.probes.items():
            app.add_api_route(path, make_probe_handler(body, ctype),
                              methods=[method], include_in_schema=False)

    # Anything else is recorded too: it shows endpoints we don't emulate yet.
    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
    async def unmatched(request: Request, path: str):
        raw = await request.body()
        with lock:
            store.add(raw, "request-unmatched", "recorder",
                      request_meta(request, str(uuid.uuid4())))
        return JSONResponse({"error": "not emulated"}, status_code=404)

    return app
