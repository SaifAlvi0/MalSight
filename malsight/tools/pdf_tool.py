"""
MalSight :: PDF document analysis.

Malicious PDFs work in a handful of ways: JavaScript that exploits the
reader (util.printf, Collab.getIcon, heap sprays), an action that launches a
program, an embedded executable the victim is told to open, or a link to a
phishing page. This tool looks for each, two ways:

* a raw keyword scan of the file, in the manner of Didier Stevens' pdfid:
  counts /JS, /OpenAction, /Launch, /EmbeddedFile ... directly in the bytes.
  It survives files too broken to parse, and it sees names written with hex
  escapes (/J#61vaScript), which no legitimate producer emits;
* an object walk with pypdf (pure Python), which reaches objects inside
  compressed object streams that a byte scan cannot see, extracts the
  JavaScript source, resolves what /OpenAction and /AA actually run, and
  reads embedded files' names and first bytes.

PDFs encrypted with an empty user password open silently in every reader,
so they are decrypted first. Nothing is executed or rendered.
"""
from __future__ import annotations

import io
import re
import time

from malsight.core.logging_conf import get_logger
from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.strings_extract import ExtractedString, StringHarvest

log = get_logger("malsight.tools.pdf")

try:  # pragma: no cover - availability depends on the install
    import pypdf
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject
    _PYPDF = True
except Exception:  # noqa: BLE001
    _PYPDF = False

MAX_OBJECTS = 20000
WALK_BUDGET_SECONDS = 60
MAX_JS_BYTES = 2 * 1024 * 1024

# Names counted by the raw scan (pdfid's list, minus layout-only names).
_KEYWORDS = ("/JS", "/JavaScript", "/AA", "/OpenAction", "/Launch", "/EmbeddedFile",
             "/EmbeddedFiles", "/XFA", "/RichMedia", "/JBIG2Decode", "/AcroForm", "/ObjStm",
             "/URI", "/SubmitForm", "/ImportData", "/GoToR", "/GoToE", "/Encrypt")
_NAME = re.compile(rb"/[A-Za-z0-9#_.\-]{1,64}")

# Reader APIs with public exploits; matching one in a PDF's JavaScript is
# decisive. (CVE numbers are for Adobe Reader / Acrobat.)
_EXPLOIT_APIS = (
    (re.compile(r"util\s*\.\s*printf\s*\(", re.I), "util.printf (CVE-2008-2992)"),
    (re.compile(r"Collab\s*\.\s*collectEmailInfo", re.I), "Collab.collectEmailInfo (CVE-2007-5659)"),
    (re.compile(r"Collab\s*\.\s*getIcon", re.I), "Collab.getIcon (CVE-2009-0927)"),
    (re.compile(r"media\s*\.\s*newPlayer", re.I), "media.newPlayer (CVE-2009-4324)"),
    (re.compile(r"spell\s*\.\s*customDictionaryOpen", re.I),
     "spell.customDictionaryOpen (CVE-2009-1493)"),
    (re.compile(r"printSeps\s*\(", re.I), "printSeps (CVE-2010-4091)"),
)
_HEAP_SPRAY = re.compile(r"(%u[0-9a-f]{4}){16,}|(?:%u0c0c|%u0a0a|%u9090){2,}|"
                         r"(?:\\x0c){16,}|0c0c0c0c0c0c0c0c", re.I)
_JS_OBFUSCATION = re.compile(r"\beval\s*\(|\bunescape\s*\(|String\s*\.\s*fromCharCode|"
                             r"\batob\s*\(|\[\s*['\"]\w+['\"]\s*\]\s*\(", re.I)
_JS_NETWORK = re.compile(r"app\s*\.\s*launchURL|\bgetURL\s*\(|submitForm\s*\(|"
                         r"SOAP\s*\.\s*request|Net\s*\.\s*HTTP", re.I)
_EXPORT_LAUNCH = re.compile(r"exportDataObject\s*\([^)]*nLaunch\s*:\s*[12]", re.I | re.S)
_COMMAND = re.compile(r"\b(cmd(\.exe)?|powershell|pwsh|mshta|wscript|cscript|rundll32|"
                      r"regsvr32|certutil|bitsadmin)\b", re.I)
_RISKY_NAME = re.compile(r"\.(exe|dll|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|"
                         r"jar|msi|cpl|docm|xlsm|iso|img)$", re.I)
_EXECUTABLE_MAGIC = (b"MZ", b"\x7fELF", b"#!")
# /AA triggers that fire without the user doing anything: page open (/O),
# annotation page-open/visible (/PO /PV) and document will-close/save/print.
_AUTO_TRIGGERS = frozenset({"/O", "/PO", "/PV", "/WC", "/WS", "/DS", "/WP", "/DP"})

# Findings that count as active content (anything else is a plain document).
_ACTIVE = frozenset({
    "pdf.javascript", "pdf.autoaction", "pdf.js_exploit", "pdf.heap_spray",
    "pdf.js_obfuscation", "pdf.launch", "pdf.launch_command", "pdf.embedded_executable",
    "pdf.export_launch", "pdf.submit_form", "pdf.remote_goto", "pdf.xfa", "pdf.flash",
    "pdf.jbig2", "pdf.name_obfuscation", "pdf.js_network",
})


class PdfTool(StaticTool):
    name = "pdf"
    label = "PDF analyser (pypdf + keyword scan)"
    component = "static"
    description = ("JavaScript, auto-run and launch actions, embedded files and exploit-prone "
                   "features in PDF documents.")
    cost = 2

    def is_available(self) -> bool:
        return True                     # the keyword scan needs nothing

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY if _PYPDF else ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        result = StaticToolResult(tool=self.name, implementation=self.implementation(),
                                  version="pypdf {0}".format(
                                      pypdf.__version__ if _PYPDF else "-"))
        data = ctx.data
        summary: dict = {"keywords": {}, "javascript": [], "uris": [], "embedded": [],
                         "actions": [], "encrypted": False, "decrypted": None}
        strings: list[str] = []

        self._keyword_scan(data, result, summary)
        offset = data.find(b"%PDF-", 0, 1024)
        if offset > 0:
            result.add(_ev("pdf.header_offset", offset, "medium", 1.0, "T1027",
                           "{0} bytes precede the %PDF header. Readers still open the file; "
                           "magic-byte filters that expect %PDF at offset 0 do not "
                           "recognise it.".format(offset)))

        walked = False
        if _PYPDF:
            try:
                walked = self._walk(data, result, summary, strings)
            except Exception as exc:  # noqa: BLE001 - hostile files break parsers
                summary["parse_error"] = str(exc)[:200]
        if not walked and "parse_error" in summary:
            result.add(_ev("pdf.malformed", summary["parse_error"][:120], "low", 0.6, None,
                           "pypdf could not parse the file ({0}); the keyword scan above is "
                           "all that was read. Malformed structure is common in malicious "
                           "PDFs, though damaged legitimate files exist too.".format(
                               summary["parse_error"][:120])))

        undecryptable = summary["encrypted"] and summary["decrypted"] is None
        self._inspection_record(result, summary, undecryptable, walked)

        harvest = ctx.cache.get("string_harvest") or StringHarvest()
        harvest.static.extend(ExtractedString(value=s[:2000], offset=0, encoding="ascii",
                                              note="Recovered from the PDF object graph.")
                              for s in strings if s and s.strip())
        ctx.cache["string_harvest"] = harvest

        summary["backend"] = "pypdf" if walked else "keyword-scan"
        result.summary = summary
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _keyword_scan(self, data: bytes, result: StaticToolResult, summary: dict) -> None:
        counts: dict[str, int] = {}
        obfuscated: set[str] = set()
        for match in _NAME.finditer(data):
            raw = match.group(0).decode("latin-1")
            name = _unescape_name(raw)
            if name in _KEYWORDS:
                counts[name] = counts.get(name, 0) + 1
                if "#" in raw:
                    obfuscated.add("{0} as {1}".format(name, raw))
        summary["keywords"] = counts
        if obfuscated:
            result.add(_ev(
                "pdf.name_obfuscation", "; ".join(sorted(obfuscated)[:5]), "high", 2.4, "T1027",
                "PDF names written with hex escapes to hide them from keyword scanners: "
                "{0}. Legitimate PDF producers do not do this.".format(
                    "; ".join(sorted(obfuscated)[:5]))))

    def _walk(self, data: bytes, result: StaticToolResult, summary: dict,
              strings: list) -> bool:
        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            summary["encrypted"] = True
            try:
                if reader.decrypt(""):
                    summary["decrypted"] = "empty user password"
            except Exception as exc:  # noqa: BLE001
                summary["decrypt_error"] = str(exc)[:200]
            if summary["decrypted"] is None:
                result.add(_ev(
                    "pdf.encrypted", "unknown password", "medium", 1.4, "T1027",
                    "The PDF is encrypted with a user password MalSight does not know, so "
                    "its objects could not be read."))
                return True
            result.add(_ev(
                "pdf.encrypted", "empty user password", "low", 0.4, "T1027",
                "Encrypted with an empty user password: readers open it without asking, "
                "but scanners that do not decrypt see only ciphertext. Decrypted for "
                "analysis."))

        found = {"js": [], "auto": [], "launch": [], "embedded": [], "uris": [],
                 "submit": [], "remote": [], "xfa": False, "flash": False, "jbig2": False}
        deadline = time.monotonic() + WALK_BUDGET_SECONDS
        objects = parsed = 0
        for ref in _object_refs(reader):
            if objects >= MAX_OBJECTS or time.monotonic() > deadline:
                summary["walk_truncated"] = True
                break
            objects += 1
            try:
                obj = reader.get_object(ref)
            except Exception:  # noqa: BLE001
                continue
            if obj is not None:
                parsed += 1
            if isinstance(obj, DictionaryObject):
                self._inspect_object(obj, found)
        summary["objects"] = parsed
        if parsed == 0:
            # Nothing was read, so nothing can be said to be absent.
            summary["parse_error"] = "no PDF objects could be read"
            return False
        self._findings(found, result, summary, strings)
        return True

    def _inspect_object(self, obj, found: dict) -> None:
        action = _name(obj.get("/S"))
        if action:
            self._action(obj, action, found, auto=None)
        elif "/JS" in obj:
            found["js"].append(_text(obj.get("/JS")))
        # A link's or widget's action (/A) is usually a direct object, which
        # the walk over indirect objects never visits on its own.
        inline = obj.get("/A")
        if inline is not None and not isinstance(inline, IndirectObject):
            target = _resolve(inline)
            if isinstance(target, DictionaryObject) and _name(target.get("/S")):
                self._action(target, _name(target.get("/S")), found, auto=None)
        for key in ("/OpenAction",):
            target = _resolve(obj.get(key))
            if isinstance(target, DictionaryObject) and _name(target.get("/S")):
                self._action(target, _name(target.get("/S")), found, auto="/OpenAction")
        additional = _resolve(obj.get("/AA"))
        if isinstance(additional, DictionaryObject):
            is_page = _name(obj.get("/Type")) == "/Page"
            for trigger, value in additional.items():
                target = _resolve(value)
                if not (isinstance(target, DictionaryObject) and _name(target.get("/S"))):
                    continue
                # Field triggers (keystroke, format, validate, calculate, mouse,
                # focus) fire on interaction and are everyday form logic; page
                # open/close and document events fire by themselves.
                automatic = str(trigger) in _AUTO_TRIGGERS or (is_page and str(trigger) == "/C")
                self._action(target, _name(target.get("/S")), found,
                             auto="/AA " + str(trigger) if automatic else None)
        # Document-level JavaScript (the catalog's /Names /JavaScript tree)
        # runs as soon as the document opens.
        names = _resolve(obj.get("/Names")) if "/Pages" in obj or "/JavaScript" in obj else None
        tree = _resolve(names.get("/JavaScript")) if isinstance(names, DictionaryObject) else \
            (_resolve(obj.get("/JavaScript")) if "/JavaScript" in obj else None)
        for leaf in _name_tree_values(tree):
            if isinstance(leaf, DictionaryObject) and _name(leaf.get("/S")):
                self._action(leaf, _name(leaf.get("/S")), found, auto="document-level JavaScript")
        if _name(obj.get("/Type")) == "/EmbeddedFile" and isinstance(obj, StreamObject):
            try:
                head = obj.get_data()[:8]
            except Exception:  # noqa: BLE001
                head = b""
            found["embedded"].append({"name": "", "head": head})
        if _name(obj.get("/Type")) == "/Filespec" or "/EF" in obj:
            name = _text(obj.get("/UF") or obj.get("/F"))
            if name:
                found["embedded"].append({"name": name[:200], "head": b""})
        if "/XFA" in obj:
            found["xfa"] = True
        if "/RichMedia" in obj or _name(obj.get("/Subtype")) in ("/RichMedia", "/Flash"):
            found["flash"] = True
        filters = _resolve(obj.get("/Filter"))
        names = [_name(f) for f in filters] if isinstance(filters, ArrayObject) \
            else [_name(filters)]
        if "/JBIG2Decode" in names:
            found["jbig2"] = True

    def _action(self, action, kind: str, found: dict, auto) -> None:
        if kind == "/JavaScript":
            code = _text(action.get("/JS"))
            if auto:
                found["auto"].append((auto, "JavaScript"))
            if code and (auto is None or code not in found["js"]):
                found["js"].append(code)
        elif kind == "/Launch":
            target = _resolve(action.get("/Win"))
            parts = [_text(action.get("/F"))]
            if isinstance(target, DictionaryObject):
                parts += [_text(target.get("/F")), _text(target.get("/P"))]
            command = " ".join(p for p in parts if p).strip()
            found["launch"].append(command or "(no target)")
            if auto:
                found["auto"].append((auto, "Launch"))
        elif kind == "/URI":
            uri = _text(action.get("/URI"))
            if uri:
                found["uris"].append(uri[:500])
        elif kind == "/SubmitForm":
            found["submit"].append(_text(action.get("/F"))[:300])
        elif kind in ("/GoToR", "/GoToE", "/ImportData"):
            found["remote"].append("{0} {1}".format(kind, _text(action.get("/F")))[:300])
        next_action = _resolve(action.get("/Next"))
        if isinstance(next_action, DictionaryObject) and _name(next_action.get("/S")):
            self._action(next_action, _name(next_action.get("/S")), found, auto)

    def _findings(self, found: dict, result: StaticToolResult, summary: dict,
                  strings: list) -> None:
        scripts = [js for js in dict.fromkeys(found["js"]) if js and js.strip()]
        summary["javascript"] = [js[:4000] for js in scripts[:5]]
        summary["actions"] = ["{0}: {1}".format(t, k) for t, k in found["auto"][:10]]
        summary["uris"] = list(dict.fromkeys(found["uris"]))[:50]
        strings.extend(scripts)
        strings.extend(found["uris"] + found["submit"] + found["remote"] + found["launch"])

        if scripts:
            joined = "\n".join(scripts)
            result.add(_ev(
                "pdf.javascript", "{0} script(s), {1} bytes".format(len(scripts), len(joined)),
                "medium", 1.2, "T1059.007",
                "The PDF carries JavaScript. Forms use it legitimately for field "
                "calculation; it is also how every reader exploit is delivered."))
            exploits = [label for pattern, label in _EXPLOIT_APIS if pattern.search(joined)]
            if exploits:
                result.add(_ev(
                    "pdf.js_exploit", "; ".join(exploits), "critical", 3.4, "T1203",
                    "The JavaScript calls reader APIs with public exploits: {0}. These "
                    "calls have no place in an ordinary document.".format("; ".join(exploits))))
            if _HEAP_SPRAY.search(joined):
                result.add(_ev(
                    "pdf.heap_spray", "shellcode-style %u / 0x0c0c sequences", "critical",
                    3.2, "T1203",
                    "The JavaScript builds long runs of %u-escaped or 0x0c0c bytes - the "
                    "pattern of a heap spray preparing memory for an exploit."))
            obfuscation = sorted({m.group(0).split("(")[0].strip()
                                  for m in _JS_OBFUSCATION.finditer(joined)})
            longest = max((len(t) for t in re.findall(r"[A-Za-z0-9+/=%\\]{400,}", joined)),
                          default=0)
            if (len(obfuscation) >= 2) or longest >= 2000:
                result.add(_ev(
                    "pdf.js_obfuscation", ", ".join(obfuscation) or
                    "{0}-character encoded string".format(longest), "high", 2.0, "T1027",
                    "The JavaScript decodes or evaluates code at run time ({0}), hiding "
                    "what it does from a reader of the source.".format(
                        ", ".join(obfuscation) or "a long encoded blob")))
            network = sorted({m.group(0).split("(")[0].strip()
                              for m in _JS_NETWORK.finditer(joined)})
            if network:
                result.add(_ev(
                    "pdf.js_network", ", ".join(network), "medium", 1.0, "T1071",
                    "The JavaScript opens URLs or sends data ({0}).".format(", ".join(network))))
            if _EXPORT_LAUNCH.search(joined):
                result.add(_ev(
                    "pdf.export_launch", "exportDataObject nLaunch", "high", 2.4, "T1204.002",
                    "The JavaScript extracts an embedded attachment and asks the reader to "
                    "open it (exportDataObject with nLaunch)."))

        if found["auto"]:
            triggers = sorted({"{0} -> {1}".format(t, k) for t, k in found["auto"]})
            result.add(_ev(
                "pdf.autoaction", "; ".join(triggers[:5]), "high", 2.0, "T1204.002",
                "An automatic trigger runs an action without the reader clicking anything: "
                "{0}.".format("; ".join(triggers[:5]))))

        for command in dict.fromkeys(found["launch"]):
            dangerous = bool(_COMMAND.search(command))
            result.add(_ev(
                "pdf.launch_command" if dangerous else "pdf.launch", command[:200],
                "critical", 3.2 if dangerous else 3.0, "T1059" if dangerous else "T1204.002",
                "A /Launch action starts a program from the document: '{0}'.{1}".format(
                    command[:200], " It names a command interpreter." if dangerous else "")))
            break

        named = [e["name"] for e in found["embedded"] if e["name"]]
        executable = [n for n in named if _RISKY_NAME.search(n)]
        if any(e["head"].startswith(_EXECUTABLE_MAGIC) for e in found["embedded"]):
            executable.append("(executable content)")
        summary["embedded"] = list(dict.fromkeys(named))[:20]
        if executable:
            result.add(_ev(
                "pdf.embedded_executable", ", ".join(dict.fromkeys(executable))[:200],
                "critical", 3.0, "T1027.009",
                "The PDF carries an attached executable or script ({0}); the reader can "
                "save or open it from the document.".format(
                    ", ".join(dict.fromkeys(executable))[:200])))
        elif named or found["embedded"]:
            result.add(_ev(
                "pdf.embedded_file", len(named) or len(found["embedded"]), "low", 0.5, None,
                "Attached file(s): {0}.".format(", ".join(named[:5]) or "unnamed"),
                direction=Direction.NEUTRAL))

        if found["submit"]:
            result.add(_ev(
                "pdf.submit_form", "; ".join(found["submit"][:3]), "medium", 1.0, "T1071",
                "A form submits its fields to '{0}' - the way PDF phishing collects what "
                "the victim typed, though real forms submit too.".format(found["submit"][0])))
        if found["remote"]:
            result.add(_ev(
                "pdf.remote_goto", "; ".join(found["remote"][:3]), "medium", 1.0, None,
                "Actions open or import another document: {0}.".format(
                    "; ".join(found["remote"][:3]))))
        if found["xfa"]:
            result.add(_ev("pdf.xfa", "XFA form", "medium", 1.0, None,
                           "An XFA form - a large, exploit-prone part of the reader, though "
                           "used by some government and enterprise forms."))
        if found["flash"]:
            result.add(_ev("pdf.flash", "RichMedia / Flash", "high", 2.0, "T1203",
                           "Embedded Flash (RichMedia). Flash is end-of-life; inside a PDF it "
                           "served almost only as an exploit vector."))
        if found["jbig2"]:
            result.add(_ev("pdf.jbig2", "JBIG2Decode", "medium", 1.0, None,
                           "A JBIG2-compressed image - the decoder behind several reader and "
                           "OS exploits (CVE-2009-0658, CVE-2021-30860)."))
        if found["uris"]:
            result.add(_ev(
                "pdf.uri", len(set(found["uris"])), "informational", 0.0, None,
                "{0} link(s); destinations are listed as indicators.".format(
                    len(set(found["uris"]))), direction=Direction.NEUTRAL))

    def _inspection_record(self, result: StaticToolResult, summary: dict,
                           undecryptable: bool, walked: bool) -> None:
        how = ("the keyword scan only (the content is encrypted with an unknown password)"
               if undecryptable else "a keyword scan and a walk of {0} objects".format(
                   summary.get("objects", 0)) if walked else "the keyword scan only")
        result.add(_ev("pdf.inspected", summary.get("objects", 0), "informational", 0.0, None,
                       "Inspected with {0}: JavaScript, automatic actions, launch actions, "
                       "embedded files, forms and exploit-prone features.".format(how),
                       direction=Direction.NEUTRAL))
        keys = {e["key"] for e in result.evidence}
        if walked and not undecryptable and not keys & _ACTIVE:
            result.add(_ev(
                "pdf.no_active_content", "none", "informational", 1.0, None,
                "No JavaScript, automatic or launch actions, attachments that run, or "
                "exploit-prone features - the PDF holds no active content.",
                direction=Direction.CONTRADICTORY))


# --------------------------------------------------------------------------
def _ev(key: str, value, severity: str, weight: float, technique, description: str,
        direction: str = Direction.SUPPORTING) -> dict:
    return evidence(
        "document", key, value, description=description, confidence=0.85,
        weight=0.0 if direction == Direction.NEUTRAL else weight,
        direction=direction, severity=severity if direction == Direction.SUPPORTING
        else "informational", attack_technique=technique,
        source_tool="pdf", implementation=ToolImplementation.LIBRARY if _PYPDF
        else ToolImplementation.FALLBACK)


def _unescape_name(raw: str) -> str:
    return re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), raw)


def _object_refs(reader) -> list:
    refs = set()
    for generation, table in (getattr(reader, "xref", None) or {}).items():
        for number in table:
            refs.add((int(number), int(generation)))
    for number in (getattr(reader, "xref_objStm", None) or {}):
        refs.add((int(number), 0))
    return [IndirectObject(n, g, reader) for n, g in sorted(refs)]


def _name_tree_values(tree, depth: int = 0) -> list:
    """Leaf values of a PDF name tree (/Names pairs, /Kids recursion)."""
    tree = _resolve(tree)
    if not isinstance(tree, DictionaryObject) or depth > 8:
        return []
    values = []
    pairs = _resolve(tree.get("/Names"))
    if isinstance(pairs, ArrayObject):
        values += [_resolve(v) for v in list(pairs)[1:400:2]]
    kids = _resolve(tree.get("/Kids"))
    if isinstance(kids, ArrayObject):
        for kid in list(kids)[:100]:
            values += _name_tree_values(kid, depth + 1)
    return values


def _resolve(value):
    try:
        return value.get_object() if value is not None else None
    except Exception:  # noqa: BLE001
        return None


def _name(value) -> str:
    value = _resolve(value)
    return str(value) if value is not None else ""


def _text(value) -> str:
    value = _resolve(value)
    if value is None:
        return ""
    if isinstance(value, StreamObject):
        try:
            return value.get_data()[:MAX_JS_BYTES].decode("latin-1", "replace")
        except Exception:  # noqa: BLE001
            return ""
    if isinstance(value, DictionaryObject):          # a file specification
        return _text(value.get("/UF") or value.get("/F"))
    if isinstance(value, bytes):
        return value.decode("latin-1", "replace")
    return str(value)


register(PdfTool())
