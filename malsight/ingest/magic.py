"""
MalSight :: Component 2 - file type identification from magic bytes.

The uploaded filename is attacker-controlled and is never trusted to decide
what a file *is*.  Identification works purely on content: the DOS/PE header
chain for Windows binaries, leading signatures for everything else.

A deliberate design choice: this module parses the PE header itself rather
than delegating to LIEF or pefile.  Identification has to work on samples that
are deliberately malformed to break parsers - truncated optional headers,
bogus section counts, overlapping directories.  A hand-rolled bounds-checked
read of the five fields we actually need never raises on garbage, so routing
decisions stay reliable even when the full parsers later give up.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from malsight.core.logging_conf import get_logger

log = get_logger("malsight.ingest.magic")

# --------------------------------------------------------------------------
# PE constants
# --------------------------------------------------------------------------
IMAGE_DOS_SIGNATURE = 0x5A4D          # "MZ"
IMAGE_NT_SIGNATURE = 0x00004550       # "PE\0\0"
IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_SYSTEM = 0x1000
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DEBUG_STRIPPED = 0x0200

MACHINE_TYPES = {
    0x014C: ("x86", 32),
    0x0162: ("mips-r3000", 32),
    0x0166: ("mips-r4000", 32),
    0x01A2: ("sh3", 32),
    0x01C0: ("arm", 32),
    0x01C2: ("thumb", 32),
    0x01C4: ("armnt", 32),
    0x0200: ("ia64", 64),
    0x0266: ("mips16", 32),
    0x0EBC: ("efi-byte-code", 32),
    0x8664: ("x86-64", 64),
    0xAA64: ("arm64", 64),
    0x5032: ("riscv32", 32),
    0x5064: ("riscv64", 64),
}

SUBSYSTEMS = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    8: "NATIVE_WINDOWS",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

OPTIONAL_MAGIC = {0x010B: ("PE32", 32), 0x020B: ("PE32+", 64), 0x0107: ("ROM", 32)}

# Offsets inside the optional header (identical in PE32 and PE32+).
_OPT_SUBSYSTEM_OFFSET = 68


# --------------------------------------------------------------------------
# Non-PE signatures, longest first so a prefix never shadows a longer match.
# --------------------------------------------------------------------------
_SIGNATURES: tuple[tuple[bytes, str, str, str], ...] = (
    (b"\x7fELF", "elf", "ELF executable", "application/x-executable"),
    (b"\xca\xfe\xba\xbe", "macho-fat", "Mach-O universal binary", "application/x-mach-binary"),
    (b"\xcf\xfa\xed\xfe", "macho", "Mach-O 64-bit", "application/x-mach-binary"),
    (b"\xce\xfa\xed\xfe", "macho", "Mach-O 32-bit", "application/x-mach-binary"),
    (b"%PDF-", "pdf", "PDF document", "application/pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2", "OLE2 compound document", "application/x-ole-storage"),
    (b"PK\x03\x04", "zip", "ZIP / OOXML container", "application/zip"),
    (b"Rar!\x1a\x07", "rar", "RAR archive", "application/x-rar-compressed"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", "application/x-7z-compressed"),
    (b"\x1f\x8b", "gzip", "GZIP stream", "application/gzip"),
    (b"\xfd7zXZ\x00", "xz", "XZ stream", "application/x-xz"),
    (b"MSCF", "cab", "Microsoft Cabinet", "application/vnd.ms-cab-compressed"),
    (b"\x4a\x6f\x79\x21", "preference", "Mac preference file", "application/octet-stream"),
    (b"\xed\xab\xee\xdb", "rpm", "RPM package", "application/x-rpm"),
    (b"!<arch>", "ar", "ar archive / .lib", "application/x-archive"),
    (b"\xde\xc0\x17\x0b", "llvm-bc", "LLVM bitcode", "application/octet-stream"),
    (b"\xfe\xed\xfa\xce", "macho", "Mach-O big-endian", "application/x-mach-binary"),
    (b"<?xml", "xml", "XML document", "text/xml"),
    (b"#!", "script", "Shebang script", "text/x-script"),
)

# Extensions MalSight routes today, mapped to the PE shape we expect.
_EXPECTED_SHAPE = {
    ".exe": "executable",
    ".scr": "executable",   # screensaver - a plain PE EXE with a different ext
    ".cpl": "library",      # control panel applet - a DLL
    ".dll": "library",
    ".ocx": "library",      # ActiveX control
    ".pyd": "library",      # Python extension module
    ".sys": "driver",
}


@dataclass
class FileIdentification:
    """What Component 2 concluded about an uploaded file, content-only."""

    file_format: str = "unknown"         # pe | elf | pdf | ole2 | zip | ...
    label: str = "Unknown binary data"
    mime_type: str = "application/octet-stream"
    magic_signature: str = ""

    is_pe: bool = False
    pe_type: str | None = None           # PE32 | PE32+
    architecture: str | None = None
    bitness: int | None = None
    subsystem: str | None = None
    is_dll: bool = False
    is_driver: bool = False
    is_executable: bool = False
    shape: str = "unknown"               # executable | library | driver
    section_count: int = 0
    timestamp: int = 0
    nt_header_offset: int = 0

    confidence: float = 0.0
    warnings: list = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "file_format": self.file_format,
            "label": self.label,
            "mime_type": self.mime_type,
            "magic_signature": self.magic_signature,
            "is_pe": self.is_pe,
            "pe_type": self.pe_type,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "subsystem": self.subsystem,
            "is_dll": self.is_dll,
            "is_driver": self.is_driver,
            "shape": self.shape,
            "section_count": self.section_count,
            "timestamp": self.timestamp,
            "confidence": round(self.confidence, 3),
            "warnings": self.warnings,
            "details": self.details,
        }


def _u16(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _hex_prefix(data: bytes, length: int = 8) -> str:
    return " ".join("{0:02X}".format(b) for b in data[:length])


def identify(data: bytes, declared_extension: str = "") -> FileIdentification:
    """Identify ``data`` from its bytes alone.

    ``declared_extension`` is used only to cross-check the conclusion and
    raise a mismatch warning - never to drive the decision.
    """
    ident = FileIdentification(magic_signature=_hex_prefix(data))

    if len(data) < 4:
        ident.warnings.append("File is too short to carry any recognisable signature")
        return ident

    # ---- PE / MZ chain -------------------------------------------------
    if _u16(data, 0) == IMAGE_DOS_SIGNATURE:
        _parse_pe(data, ident)
    else:
        _match_signature(data, ident)

    # ---- extension cross-check ----------------------------------------
    ext = (declared_extension or "").lower()
    if ext in _EXPECTED_SHAPE and ident.is_pe:
        expected = _EXPECTED_SHAPE[ext]
        if expected != ident.shape:
            ident.warnings.append(
                "Extension {0} implies a {1} but the PE header describes a {2}".format(
                    ext, expected, ident.shape
                )
            )
    elif ext in SCRIPT_LANGUAGES and ident.file_format in ("text", "script", "xml", "unknown"):
        # A script has no magic bytes: the extension names the interpreter
        # Windows will use, and the bytes only have to be readable text.
        if _is_script_text(data):
            language = SCRIPT_LANGUAGES[ext]
            ident.file_format, ident.label = "script", SCRIPT_LABELS[language]
            ident.mime_type, ident.confidence = "text/plain", 0.8
            ident.warnings.clear()
    elif ext in _EXPECTED_SHAPE and not ident.is_pe:
        ident.warnings.append(
            "Extension {0} implies a Windows PE but the content is {1}".format(
                ext, ident.file_format
            )
        )

    return ident


def _match_signature(data: bytes, ident: FileIdentification) -> None:
    if data.startswith(b"{\\rt"):
        ident.file_format, ident.label = "rtf", "Rich Text Format document"
        ident.mime_type, ident.confidence = "application/rtf", 0.9
        return
    for signature, fmt, label, mime in _SIGNATURES:
        if data.startswith(signature):
            ident.file_format = fmt
            ident.label = label
            ident.mime_type = mime
            ident.confidence = 0.9
            if fmt == "zip":
                _refine_zip(data, ident)
            return

    # Acrobat accepts a PDF header anywhere in the first 1,024 bytes, and
    # malicious PDFs use junk before it to slip past offset-0 magic checks.
    offset = data.find(b"%PDF-", 0, 1024)
    if offset > 0:
        ident.file_format, ident.label = "pdf", "PDF document"
        ident.mime_type, ident.confidence = "application/pdf", 0.8
        ident.warnings.append("PDF header at offset {0}, not 0 - junk precedes it, a known "
                              "evasion of magic-byte checks".format(offset))
        return

    if _looks_like_text(data):
        ident.file_format = "text"
        ident.label = "Plain text / script"
        ident.mime_type = "text/plain"
        ident.confidence = 0.6
        return

    ident.file_format = "unknown"
    ident.label = "Unrecognised binary data"
    ident.confidence = 0.1
    ident.warnings.append("No known file signature matched the first bytes")


_OOXML_KINDS = (("word/", "Word document (OOXML)"),
                ("xl/", "Excel workbook (OOXML)"),
                ("ppt/", "PowerPoint presentation (OOXML)"))


def _refine_zip(data: bytes, ident: FileIdentification) -> None:
    """Tell an Office Open XML document from an ordinary zip, by its parts.

    Only the central directory is read (no member is decompressed), and at
    most 2,000 entries, so a hostile archive cannot make this expensive.
    """
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = [info.filename for info in zf.infolist()[:2000]]
    except Exception:  # noqa: BLE001 - damaged central directory: stays "zip"
        return
    if "[Content_Types].xml" not in names:
        return
    ident.file_format = "ooxml"
    ident.mime_type = "application/vnd.openxmlformats-officedocument"
    ident.label = "Office Open XML document"
    for prefix, label in _OOXML_KINDS:
        if any(name.startswith(prefix) for name in names):
            ident.label = label
            break
    ident.details["ooxml_macros"] = any(name.lower().endswith("vbaproject.bin") for name in names)


SCRIPT_LANGUAGES = {
    ".ps1": "powershell", ".psm1": "powershell", ".js": "javascript", ".jse": "javascript",
    ".vbs": "vbscript", ".vbe": "vbscript", ".bat": "batch", ".cmd": "batch",
    ".hta": "hta", ".wsf": "wsf", ".html": "html", ".htm": "html",
    ".py": "python", ".pyw": "python",
}
SCRIPT_LABELS = {
    "powershell": "PowerShell script", "javascript": "JScript / JavaScript file",
    "vbscript": "VBScript file", "batch": "Windows batch file",
    "hta": "HTML application (HTA)", "wsf": "Windows Script File",
    "html": "HTML page (scripts and lures read, nothing rendered)",
    "python": "Python script",
}


def _is_script_text(data: bytes) -> bool:
    """Readable text in UTF-8, UTF-16 or a single-byte code page."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True
    if len(data) >= 8 and data[1:200:2].count(0) >= len(data[1:200:2]) * 0.8:
        return True
    window = data[:65536]
    control = sum(1 for b in window if b < 0x20 and b not in (0x09, 0x0A, 0x0C, 0x0D, 0x1A))
    return bool(window) and control / len(window) < 0.02


def _looks_like_text(data: bytes, sample_size: int = 4096) -> bool:
    window = data[:sample_size]
    if not window or b"\x00" in window[:512]:
        return False
    printable = sum(1 for b in window if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D))
    return printable / len(window) > 0.92


def _parse_pe(data: bytes, ident: FileIdentification) -> None:
    """Bounds-checked walk of DOS header -> NT headers -> COFF -> optional."""
    ident.file_format = "pe"
    ident.label = "Windows PE (DOS stub only)"
    ident.mime_type = "application/vnd.microsoft.portable-executable"
    ident.confidence = 0.35

    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None:
        ident.warnings.append("DOS header truncated before e_lfanew")
        return
    ident.nt_header_offset = e_lfanew

    # A wildly out-of-range e_lfanew is a classic parser-evasion trick; treat
    # it as a finding rather than as a reason to stop.
    if e_lfanew <= 0 or e_lfanew > len(data) - 24:
        ident.warnings.append(
            "e_lfanew ({0}) points outside the file - PE headers are unreachable".format(e_lfanew)
        )
        ident.is_pe = True
        ident.shape = "executable"
        return

    if _u32(data, e_lfanew) != IMAGE_NT_SIGNATURE:
        ident.warnings.append("MZ header present but the PE signature is missing or corrupt")
        ident.is_pe = True
        ident.shape = "executable"
        return

    ident.is_pe = True
    ident.confidence = 0.98
    coff = e_lfanew + 4

    machine = _u16(data, coff)
    if machine is not None:
        arch, bits = MACHINE_TYPES.get(machine, ("unknown-0x{0:04X}".format(machine), None))
        ident.architecture = arch
        ident.bitness = bits
        ident.details["machine"] = "0x{0:04X}".format(machine)

    section_count = _u16(data, coff + 2)
    if section_count is not None:
        ident.section_count = section_count
        if section_count == 0:
            ident.warnings.append("PE declares zero sections")
        elif section_count > 96:
            ident.warnings.append(
                "PE declares {0} sections - above the loader limit, likely crafted".format(section_count)
            )

    timestamp = _u32(data, coff + 4)
    if timestamp is not None:
        ident.timestamp = timestamp

    opt_header_size = _u16(data, coff + 16) or 0
    ident.details["optional_header_size"] = opt_header_size

    characteristics = _u16(data, coff + 18)
    if characteristics is not None:
        ident.details["characteristics"] = "0x{0:04X}".format(characteristics)
        ident.is_dll = bool(characteristics & IMAGE_FILE_DLL)
        ident.is_executable = bool(characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)
        if characteristics & IMAGE_FILE_SYSTEM:
            ident.is_driver = True

    optional = coff + 20
    opt_magic = _u16(data, optional)
    if opt_magic is not None and opt_magic in OPTIONAL_MAGIC:
        pe_type, bits = OPTIONAL_MAGIC[opt_magic]
        ident.pe_type = pe_type
        if ident.bitness is None:
            ident.bitness = bits
        elif bits != ident.bitness:
            ident.warnings.append(
                "COFF machine says {0}-bit but the optional header says {1}".format(
                    ident.bitness, pe_type
                )
            )
    elif opt_header_size == 0:
        ident.warnings.append("PE has no optional header - object file or deliberately stripped")
    else:
        ident.warnings.append("Optional header magic is unrecognised")

    subsystem_value = _u16(data, optional + _OPT_SUBSYSTEM_OFFSET)
    if subsystem_value is not None:
        ident.subsystem = SUBSYSTEMS.get(subsystem_value, "UNKNOWN_{0}".format(subsystem_value))
        # NATIVE subsystem is the reliable driver tell; the SYSTEM
        # characteristic bit alone is set by plenty of non-drivers.
        if subsystem_value in (1, 11, 12):
            ident.is_driver = True

    if ident.is_driver:
        ident.shape = "driver"
    elif ident.is_dll:
        ident.shape = "library"
    else:
        ident.shape = "executable"

    ident.label = "Windows PE {0} {1} ({2})".format(
        ident.pe_type or "image",
        ident.architecture or "unknown arch",
        ident.shape,
    )


def describe_timestamp(timestamp: int) -> str:
    """Render a PE compile timestamp, flagging the implausible ones."""
    import datetime as _dt

    if timestamp <= 0:
        return "not set"
    try:
        moment = _dt.datetime.fromtimestamp(timestamp, _dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "invalid (0x{0:08X})".format(timestamp)

    now = _dt.datetime.now(_dt.timezone.utc)
    rendered = moment.strftime("%Y-%m-%d %H:%M:%S UTC")
    if moment > now:
        return rendered + " (future-dated - timestamp forged)"
    if moment.year < 1995:
        return rendered + " (implausibly old - timestamp likely zeroed or forged)"
    return rendered
