"""
MalSight :: Office document analysis (oletools).

Malicious Office documents are the most common way malware reaches a
workstation: a macro that runs when the document opens, a DDE field that
launches a command, a template fetched from an attacker's server. This tool
runs the oletools suite (github.com/decalage2/oletools) over OLE2 (.doc .xls
.ppt), OOXML (.docx .docm .xlsm ...) and RTF documents:

* olevba     - extracts VBA and Excel 4.0 (XLM) macros, flags auto-run
               triggers, suspicious keywords and encoded strings, and
               detects VBA stomping (source and compiled p-code disagree);
* mraptor    - the classic maldoc test: an auto-run trigger combined with
               code that writes files or executes something;
* oleid      - encryption, external relationships, macros, Flash;
* msodde     - DDE / DDEAUTO fields that run commands;
* oleobj     - external relationships (remote template injection) and
               embedded OLE Package objects (an .exe or script inside).

Documents encrypted with Office's built-in default passwords are opened
first, as Office itself would open them silently.

Nothing is executed: oletools parses the file structure and decompresses the
macro source. The macro text and recovered strings feed indicator extraction.
"""
from __future__ import annotations

import io
import re
import time
import zipfile

from malsight.core.security import vault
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

log = get_logger("malsight.tools.office")

try:  # pragma: no cover - availability depends on the install
    from oletools import mraptor, msodde, oleid, oleobj, olevba
    import olefile
    _OLETOOLS = True
except Exception:  # noqa: BLE001
    _OLETOOLS = False

# Passwords Office applies or accepts without asking: Excel's built-in
# "VelvetSweatshop" opens without a prompt, so malware uses it to hide macros
# from scanners while the victim never sees a password box.
DEFAULT_PASSWORDS = ("VelvetSweatshop", "infected", "1234", "password")

_EXECUTE = re.compile(r"\b(Shell|ShellExecute|WScript\.Shell|Run|Exec|CreateProcess|"
                      r"powershell|pwsh|cmd\.exe|cmd\s+/[ck]|mshta|rundll32|regsvr32|"
                      r"MacScript|CallByName|ExecuteExcel4Macro|Win32_Process|"
                      r"ShellExecuteA?)\b", re.IGNORECASE)
_DOWNLOAD = re.compile(r"\b(URLDownloadToFile|XMLHTTP|ServerXMLHTTP|WinHttp|"
                       r"Net\.WebClient|DownloadFile|DownloadString|InternetOpen|"
                       r"bitsadmin|certutil)\b", re.IGNORECASE)
_RISKY_EMBEDDED = re.compile(r"\.(exe|dll|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|"
                             r"lnk|jar|msi|cpl)$", re.IGNORECASE)
# Relationship types that pull content from outside the document when it opens.
_TEMPLATE_RELS = {"attachedTemplate"}
_ACTIVE_RELS = {"oleObject", "frame", "subDocument", "externalLinkPath", "attachedTemplate"}


class OfficeTool(StaticTool):
    name = "oletools"
    label = "oletools (Office documents)"
    component = "static"
    description = ("VBA/XLM macros, auto-run triggers, DDE, remote templates and embedded "
                   "objects in Office documents.")
    cost = 2

    def is_available(self) -> bool:
        return _OLETOOLS

    def implementation(self) -> str:
        return ToolImplementation.LIBRARY if _OLETOOLS else ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        result = StaticToolResult(tool=self.name, implementation=self.implementation(),
                                  version="oletools {0}".format(
                                      getattr(olevba, "__version__", "?") if _OLETOOLS else "-"))
        if not _OLETOOLS:
            result.status = "failed"
            result.error = "oletools is not installed"
            return result

        data, decrypted_with = self._decrypt(ctx.data, result)
        strings: list[str] = []
        summary: dict = {"encrypted": decrypted_with is not None or _is_encrypted(ctx.data),
                         "decrypted_with": decrypted_with}

        undecryptable = summary["encrypted"] and decrypted_with is None
        self._oleid(data, result, summary)
        self._macros(data, ctx, result, summary, strings)
        self._macro_sheets(data, result, summary, strings)
        if not undecryptable:
            with vault.materialize_bytes(data, "{0}-doc".format(ctx.sample_id),
                                         suffix=_suffix(ctx)) as path:
                self._dde(str(path), result, summary, strings)
                self._relationships(str(path), data, result, summary, strings)
        self._embedded(data, result, summary)
        if data.startswith(b"{\\rt"):
            self._rtf(data, result, summary)

        harvest = ctx.cache.get("string_harvest") or StringHarvest()
        harvest.static.extend(ExtractedString(value=s[:2000], offset=0, encoding="ascii",
                                              note="Recovered by oletools.")
                              for s in strings if s and s.strip())
        ctx.cache["string_harvest"] = harvest

        self._inspection_record(ctx, result, summary, undecryptable)
        summary["backend"] = "oletools"
        result.summary = summary
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _inspection_record(self, ctx: ToolContext, result: StaticToolResult, summary: dict,
                           undecryptable: bool) -> None:
        """What was inspected - recorded even when nothing was found, so a clean
        document reads as 'looked and found nothing', not 'never looked'."""
        checked = ["VBA and Excel 4.0 macros", "auto-run triggers", "embedded objects"]
        if not undecryptable:
            checked[2:2] = ["DDE fields", "external relationships"]
        if summary.get("rtf_objects") is not None:
            checked.append("RTF objects")
        result.add(_ev(
            "office.inspected", ctx.identification.label if ctx.identification else "document",
            "informational", 0.0, None,
            "Inspected: {0}.{1}".format(", ".join(checked),
                                       " The content is encrypted with an unknown password, "
                                       "so only the container was read." if undecryptable
                                       else ""),
            direction=Direction.NEUTRAL))
        active = [e for e in result.evidence
                  if e["direction"] == Direction.SUPPORTING and e["weight"] > 0]
        if not active and not undecryptable:
            result.add(_ev(
                "office.no_active_content", "none", "informational", 1.0, None,
                "No macros, auto-run triggers, DDE fields, external links or executable "
                "objects - the document holds no active content.",
                direction=Direction.CONTRADICTORY))

    def _decrypt(self, data: bytes, result: StaticToolResult):
        if not _is_encrypted(data):
            return data, None
        try:
            import msoffcrypto

            for password in DEFAULT_PASSWORDS:
                try:
                    office = msoffcrypto.OfficeFile(io.BytesIO(data))
                    office.load_key(password=password)
                    out = io.BytesIO()
                    office.decrypt(out)
                    plain = out.getvalue()
                    if plain:
                        result.add(_ev(
                            "office.encrypted", password, "medium", 1.4, "T1027",
                            "The document is encrypted with the password '{0}'. Office "
                            "{1}; encrypting a document hides its macros from scanners "
                            "that do not decrypt. It was decrypted for analysis.".format(
                                password, "opens 'VelvetSweatshop' files without asking"
                                if password == "VelvetSweatshop" else "asks for it")))
                        return plain, password
                except Exception:  # noqa: BLE001 - wrong password, try the next
                    continue
        except Exception as exc:  # noqa: BLE001
            log.debug("Decryption unavailable", extra={"error": str(exc)})
        result.add(_ev(
            "office.encrypted", "unknown password", "medium", 1.4, "T1027",
            "The document is encrypted with a password that is not one of Office's "
            "defaults, so its content could not be examined. Phishing mails often "
            "give the password in the message body to defeat gateway scanning."))
        return data, None

    def _oleid(self, data: bytes, result: StaticToolResult, summary: dict) -> None:
        try:
            indicators = oleid.OleID(data=data).check()
        except Exception as exc:  # noqa: BLE001
            summary["oleid_error"] = str(exc)[:200]
            return
        summary["indicators"] = {
            str(i.id): {"value": str(i.value)[:120], "risk": str(i.risk)} for i in indicators}

    def _macros(self, data: bytes, ctx: ToolContext, result: StaticToolResult,
                summary: dict, strings: list) -> None:
        try:
            parser = olevba.VBA_Parser("{0}{1}".format(ctx.sample_id, _suffix(ctx)), data=data)
        except Exception as exc:  # noqa: BLE001 - not an Office container olevba knows
            summary["olevba_error"] = str(exc)[:200]
            return
        try:
            has_vba = parser.detect_vba_macros()
            has_xlm = bool(parser.detect_xlm_macros())
            summary.update(vba_macros=bool(has_vba), xlm_macros=has_xlm)
            if not has_vba and not has_xlm:
                return

            modules, code = [], []
            for _, stream, name, source in parser.extract_all_macros():
                if source and source.strip() and "No VBA or XLM macros found" not in source:
                    modules.append(name or stream)
                    code.append(source)
            summary["modules"] = modules[:40]
            all_code = "\n".join(code)
            strings.extend(line.strip() for line in all_code.splitlines() if line.strip())

            findings = parser.analyze_macros(show_decoded_strings=True)
            grouped: dict[str, list] = {}
            for kind, keyword, description in findings:
                grouped.setdefault(kind, []).append((keyword, description))
            summary["olevba"] = {k: [kw for kw, _ in v][:30] for k, v in grouped.items()}
            for kind in ("Hex String", "Base64 String", "Dridex string", "VBA string"):
                strings.extend(str(kw) for kw, _ in grouped.get(kind, []))

            if has_vba:
                result.add(_ev(
                    "office.vba_macros", len(modules), "low", 0.6, "T1059.005",
                    "{0} VBA module(s): {1}. Macros alone are common in legitimate "
                    "spreadsheets; what they do is what matters.".format(
                        len(modules), ", ".join(str(m) for m in modules[:6]))))
            if has_xlm:
                result.add(_ev(
                    "office.xlm_macros", "present", "high", 2.6, "T1059",
                    "Excel 4.0 (XLM) macros are present. They predate VBA, are rarely "
                    "used legitimately today, and are favoured by malware because many "
                    "tools never inspected them."))

            autoexec = [kw for kw, _ in grouped.get("AutoExec", [])]
            suspicious = [kw for kw, _ in grouped.get("Suspicious", [])]
            iocs = [kw for kw, _ in grouped.get("IOC", [])]
            if autoexec:
                result.add(_ev(
                    "office.autoexec", ", ".join(autoexec[:6]), "high", 2.0, "T1204.002",
                    "Macro code runs automatically ({0}) when the document is opened or "
                    "closed - the user only has to enable content.".format(
                        ", ".join(autoexec[:6]))))
            execute = sorted({kw for kw in suspicious if _EXECUTE.search(str(kw))})
            download = sorted({kw for kw in suspicious + iocs if _DOWNLOAD.search(str(kw))})
            if execute:
                result.add(_ev(
                    "office.macro_execute", ", ".join(execute[:8]), "high", 2.2, "T1059.005",
                    "The macro can launch programs or commands ({0}).".format(
                        ", ".join(execute[:8]))))
            network = [kw for kw in iocs if re.match(r"(?i)^(https?|ftp)://|^\d+\.\d+\.\d+\.\d+$",
                                                     str(kw))]
            if download or network:
                result.add(_ev(
                    "office.network", ", ".join((download + network)[:6]), "high", 2.6,
                    "T1105",
                    "The macro reaches out to the network ({0}) - in a document this is "
                    "how the second stage is fetched.".format(
                        ", ".join(str(x) for x in (download + network)[:6]))))
            encoded = sum(len(grouped.get(k, [])) for k in
                          ("Hex String", "Base64 String", "Dridex string"))
            if encoded or any(re.search(r"(?i)\b(StrReverse|ChrW?|Xor)\b", str(k))
                              for k in suspicious):
                result.add(_ev(
                    "office.obfuscation", encoded, "high", 2.0, "T1027",
                    "The macro hides its strings ({0} encoded string(s); string "
                    "reversal, Chr() assembly or XOR). olevba decoded what it could; the "
                    "results feed indicator extraction.".format(encoded)))

            if code:
                raptor = mraptor.MacroRaptor(all_code)
                raptor.scan()
                summary["mraptor"] = {"flags": raptor.get_flags(),
                                      "suspicious": bool(raptor.suspicious)}
                if raptor.suspicious:
                    result.add(_ev(
                        "office.autoexec_execute", raptor.get_flags(), "critical", 3.2,
                        "T1204.002",
                        "MacroRaptor: the macro runs automatically AND writes files or "
                        "executes code (flags {0}). This combination is the defining "
                        "behaviour of a malicious document; legitimate macros almost "
                        "never auto-run a payload.".format(raptor.get_flags())))
            try:
                if has_vba and parser.detect_vba_stomping():
                    result.add(_ev(
                        "office.vba_stomping", "p-code differs", "critical", 3.0, "T1564.007",
                        "VBA stomping: the compiled p-code Office would run does not match "
                        "the visible source. The source was replaced to fool analysis "
                        "tools that read it."))
            except Exception:  # noqa: BLE001 - p-code parsing is best effort
                pass
        finally:
            try:
                parser.close()
            except Exception:  # noqa: BLE001
                pass

    def _macro_sheets(self, data: bytes, result: StaticToolResult, summary: dict,
                      strings: list) -> None:
        """Excel 4.0 macro sheets in an OOXML workbook (xl/macrosheets/).

        olevba finds XLM in binary .xls/.xlsb files but not in .xlsm, where
        the macro sheet is plain XML - so a .xlsm of pure XLM looked clean.
        """
        if summary.get("xlm_macros") or not zipfile.is_zipfile(io.BytesIO(data)):
            return
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                sheets = [n for n in zf.namelist()[:2000] if n.startswith("xl/macrosheets/")]
                workbook = zf.read("xl/workbook.xml").decode("utf-8", "replace") \
                    if "xl/workbook.xml" in zf.namelist() else ""
                for name in sheets[:10]:
                    info = zf.getinfo(name)
                    if info.file_size < 8 * 1024 * 1024:
                        strings.extend(re.findall(r"<f>([^<]{4,500})</f>",
                                                  zf.read(name).decode("utf-8", "replace")))
        except Exception:  # noqa: BLE001
            return
        if not sheets:
            return
        summary["xlm_macros"] = True
        summary["macro_sheets"] = sheets[:10]
        result.add(_ev(
            "office.xlm_macros", ", ".join(sheets[:5]), "high", 2.6, "T1059",
            "Excel 4.0 (XLM) macro sheet(s): {0}. XLM predates VBA, is rarely used "
            "legitimately today, and is favoured by malware because many tools never "
            "inspected it.".format(", ".join(sheets[:5]))))
        auto = re.findall(r'name="_xlnm\.(Auto_Open|Auto_Close|Auto_Activate)[^"]*"', workbook,
                          re.IGNORECASE)
        if auto:
            result.add(_ev(
                "office.autoexec", ", ".join(sorted(set(auto))), "high", 2.0, "T1204.002",
                "The workbook defines {0}, so the macro sheet runs as soon as the workbook "
                "opens.".format(", ".join(sorted(set(auto))))))

    def _rtf(self, data: bytes, result: StaticToolResult, summary: dict) -> None:
        """Objects embedded in RTF (rtfobj) - including the Equation Editor and
        other OLE classes whose parsers have known exploits."""
        try:
            from oletools import rtfobj

            parser = rtfobj.RtfObjParser(data)
            parser.parse()
        except Exception as exc:  # noqa: BLE001
            summary["rtfobj_error"] = str(exc)[:200]
            return
        objects = [{"ole": bool(o.is_ole), "class": str(o.class_name or "")[:60],
                    "clsid_desc": str(o.clsid_desc or "")[:120],
                    "package": bool(o.is_package), "filename": str(o.filename or "")[:200]}
                   for o in parser.objects]
        summary["rtf_objects"] = objects[:20]
        exploits = [o for o in objects if "CVE" in o["clsid_desc"].upper()
                    or o["class"].lower().startswith("equation")]
        risky = [o for o in objects if o["package"] and _RISKY_EMBEDDED.search(o["filename"])]
        if exploits:
            result.add(_ev(
                "office.rtf_exploit", "; ".join(o["class"] or o["clsid_desc"] for o in exploits),
                "critical", 3.4, "T1203",
                "The RTF embeds {0} - an OLE class whose parser has a known exploit ({1}). "
                "Opening the document is enough to run the attacker's code.".format(
                    ", ".join(o["class"] for o in exploits if o["class"]) or "an OLE object",
                    "; ".join(o["clsid_desc"] for o in exploits if o["clsid_desc"]) or
                    "Equation Editor, CVE-2017-11882 / CVE-2018-0802")))
        elif risky:
            result.add(_ev(
                "office.embedded_executable", ", ".join(o["filename"] for o in risky[:5]),
                "critical", 3.0, "T1027.009",
                "The RTF packages executable or script content ({0}).".format(
                    ", ".join(o["filename"] for o in risky[:5]))))
        elif objects:
            result.add(_ev(
                "office.rtf_object", len(objects), "low", 0.5, None,
                "{0} object(s) embedded in the RTF ({1}).".format(
                    len(objects), ", ".join(o["class"] or "raw data" for o in objects[:5])),
                direction=Direction.NEUTRAL))

    def _dde(self, path: str, result: StaticToolResult, summary: dict, strings: list) -> None:
        try:
            text = msodde.process_maybe_encrypted(
                path, field_filter_mode=msodde.FIELD_FILTER_DDE) or ""
        except Exception as exc:  # noqa: BLE001
            summary["msodde_error"] = str(exc)[:200]
            return
        links = [line.strip() for line in str(text).splitlines() if line.strip()]
        summary["dde"] = links[:10]
        if not links:
            return
        strings.extend(links)
        commands = [link for link in links if _EXECUTE.search(link)]
        result.add(_ev(
            "office.dde_command" if commands else "office.dde", "; ".join(links[:3])[:200],
            "critical" if commands else "high",
            3.0 if commands else 2.0, "T1559.002",
            "Dynamic Data Exchange field(s): {0}. {1}".format(
                "; ".join(links[:3])[:300],
                "DDE runs the named program when the document updates its links - code "
                "execution without any macro." if commands else
                "DDE links pull data from another application when the document opens.")))

    def _relationships(self, path: str, data: bytes, result: StaticToolResult,
                       summary: dict, strings: list) -> None:
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return
        try:
            found = list(oleobj.find_external_relationships(oleobj.XmlParser(path)))
        except Exception as exc:  # noqa: BLE001
            summary["relationships_error"] = str(exc)[:200]
            return
        summary["external_relationships"] = [
            {"type": str(kind), "target": str(target)[:300]} for kind, target in found[:20]]
        for kind, target in found:
            strings.append(str(target))
            if kind in _TEMPLATE_RELS:
                result.add(_ev(
                    "office.remote_template", str(target)[:300], "critical", 3.2, "T1221",
                    "Remote template injection: the document loads its template from "
                    "'{0}' when opened. The template can carry macros, so the delivered "
                    "file itself contains none.".format(str(target)[:200])))
            elif kind in _ACTIVE_RELS:
                result.add(_ev(
                    "office.external_object", "{0}: {1}".format(kind, str(target)[:200]),
                    "high", 2.0, "T1204.002",
                    "External '{0}' relationship to '{1}': content is pulled from outside "
                    "the document when it opens.".format(kind, str(target)[:200])))

    def _embedded(self, data: bytes, result: StaticToolResult, summary: dict) -> None:
        objects = []
        for blob in _ole_containers(data):
            try:
                with olefile.OleFileIO(io.BytesIO(blob)) as ole:
                    for entry in ole.listdir():
                        if entry and entry[-1] == "\x01Ole10Native":
                            native = oleobj.OleNativeStream(ole.openstream(entry).read())
                            objects.append({
                                "filename": str(native.filename or "")[:200],
                                "src_path": str(native.src_path or "")[:300],
                                "size": int(native.actual_size or 0)})
            except Exception:  # noqa: BLE001 - not every candidate is an OLE file
                continue
        summary["embedded_objects"] = objects[:20]
        risky = [o for o in objects if _RISKY_EMBEDDED.search(o["filename"] or o["src_path"])]
        if risky:
            result.add(_ev(
                "office.embedded_executable", ", ".join(o["filename"] for o in risky[:5]),
                "critical", 3.0, "T1027.009",
                "The document carries {0} embedded package object(s) with executable or "
                "script content ({1}). Double-clicking the icon in the document runs "
                "it.".format(len(risky), ", ".join(o["filename"] for o in risky[:5]))))
        elif objects:
            result.add(_ev(
                "office.embedded_object", len(objects), "low", 0.5, None,
                "{0} embedded package object(s): {1}.".format(
                    len(objects), ", ".join(o["filename"] for o in objects[:5])),
                direction=Direction.NEUTRAL))


# --------------------------------------------------------------------------
def _ev(key: str, value, severity: str, weight: float, technique, description: str,
        direction: str = Direction.SUPPORTING) -> dict:
    return evidence(
        "document", key, value, description=description, confidence=0.85,
        weight=0.0 if direction == Direction.NEUTRAL else weight,
        direction=direction, severity=severity if direction == Direction.SUPPORTING
        else "informational", attack_technique=technique,
        source_tool="oletools", implementation=ToolImplementation.LIBRARY)


def _is_encrypted(data: bytes) -> bool:
    try:
        import msoffcrypto

        return bool(msoffcrypto.OfficeFile(io.BytesIO(data)).is_encrypted())
    except Exception:  # noqa: BLE001 - not an Office container msoffcrypto knows
        return False


def _ole_containers(data: bytes) -> list:
    """The document itself if it is OLE2, plus OLE parts inside an OOXML zip."""
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return [data]
    blobs = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist()[:500]:
                if info.file_size > 64 * 1024 * 1024:
                    continue
                if "/embeddings/" in info.filename or info.filename.endswith(".bin"):
                    blob = zf.read(info)
                    if blob[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                        blobs.append(blob)
    except Exception:  # noqa: BLE001
        pass
    return blobs


def _suffix(ctx: ToolContext) -> str:
    """A temp-file suffix oletools recognises (it reads the extension for RTF/CSV)."""
    fmt = getattr(ctx.identification, "file_format", "")
    return {"rtf": ".rtf", "ooxml": ".docx", "ole2": ".doc"}.get(fmt, ".bin")


register(OfficeTool())
