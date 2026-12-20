"""
MalSight :: bounds-checked pure-Python PE parser.

This is the structural backbone of Component 5.  LIEF and pefile are used when
installed, but this parser always runs, because:

* it is what makes the platform work out of the box with zero native tooling;
* it never raises on malformed input, so the capa/Ghidra/FLOSS fallbacks still
  have structure to reason about when the real parsers bail out;
* it records *why* a field could not be read, which is itself evidence - a
  truncated import directory or a section whose raw data lies outside the file
  is a finding, not an error.

Every read goes through :func:`_safe_unpack`, which returns ``None`` rather
than raising on a short or out-of-range buffer.  There is no code path here
that can throw on attacker-controlled bytes.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from malsight.core.hashing import shannon_entropy
from malsight.ingest.magic import MACHINE_TYPES, SUBSYSTEMS

# --------------------------------------------------------------------------
# Flags
# --------------------------------------------------------------------------
DLL_CHARACTERISTICS = {
    0x0020: ("HIGH_ENTROPY_VA", "64-bit ASLR entropy"),
    0x0040: ("DYNAMIC_BASE", "ASLR enabled"),
    0x0080: ("FORCE_INTEGRITY", "Code integrity checks enforced"),
    0x0100: ("NX_COMPAT", "DEP enabled"),
    0x0200: ("NO_ISOLATION", "Isolation disabled"),
    0x0400: ("NO_SEH", "Structured exception handling disabled"),
    0x0800: ("NO_BIND", "Do not bind the image"),
    0x1000: ("APPCONTAINER", "AppContainer execution"),
    0x2000: ("WDM_DRIVER", "WDM driver"),
    0x4000: ("GUARD_CF", "Control Flow Guard"),
    0x8000: ("TERMINAL_SERVER_AWARE", "Terminal Server aware"),
}

SECTION_FLAGS = {
    0x00000020: "CNT_CODE",
    0x00000040: "CNT_INITIALIZED_DATA",
    0x00000080: "CNT_UNINITIALIZED_DATA",
    0x02000000: "MEM_DISCARDABLE",
    0x04000000: "MEM_NOT_CACHED",
    0x08000000: "MEM_NOT_PAGED",
    0x10000000: "MEM_SHARED",
    0x20000000: "MEM_EXECUTE",
    0x40000000: "MEM_READ",
    0x80000000: "MEM_WRITE",
}

DIRECTORY_NAMES = (
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
    "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
)

RESOURCE_TYPES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
    7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE",
    12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE",
    19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR", 22: "ANIICON", 23: "HTML",
    24: "MANIFEST",
}

# Section names that are strong packer tells. Mapping name -> packer family.
PACKER_SECTION_NAMES = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", "UPX!": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".ASPack": "ASPack",
    "ASPack": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    "nsp0": "NsPack", "nsp1": "NsPack",
    ".petite": "Petite",
    ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS",
    "PEC2": "PECompact", "PEC2TO": "PECompact", "PEC2MO": "PECompact",
    "pec1": "PECompact", "pec2": "PECompact",
    ".Upack": "Upack", ".ByDwing": "Upack",
    "Themida": "Themida", ".themida": "Themida", ".winlice": "Themida/WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".enigma1": "Enigma", ".enigma2": "Enigma",
    "kkrunchy": "kkrunchy",
    ".boom": "BoomProtect",
    ".ccg": "CCG Packer",
    ".charmve": "PIN Tool",
    ".mackt": "ImpRec",
    ".perplex": "Perplex",
    ".rmnet": "Ramnit (infector)",
    ".shrink1": "Shrinker", ".shrink2": "Shrinker",
    ".svkp": "SVKP",
    ".taz": "PESpin",
    ".tsuarch": "TSULoader", ".tsustub": "TSULoader",
    ".packed": "Generic packer",
    ".crypt": "Generic crypter", ".crypted": "Generic crypter",
}

STANDARD_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".pdata", ".rsrc",
    ".reloc", ".tls", ".debug", ".didat", ".didata", "CODE", "DATA", "BSS",
    ".sdata", ".srdata", ".xdata", "INIT", "PAGE", ".gfids", ".00cfg",
    ".textbss", ".detourc", ".detourd", ".sxdata", ".rodata",
}


# --------------------------------------------------------------------------
# Containers
# --------------------------------------------------------------------------
@dataclass
class Section:
    index: int
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    entropy: float = 0.0
    md5: str = ""
    flags: list = field(default_factory=list)
    anomalies: list = field(default_factory=list)

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)

    @property
    def is_readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & 0x00000020)

    @property
    def write_execute(self) -> bool:
        """W+X is abnormal in a benign compiler output and is a packer tell."""
        return self.is_executable and self.is_writable

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "virtual_size": self.virtual_size,
            "virtual_address": self.virtual_address,
            "raw_size": self.raw_size,
            "raw_pointer": self.raw_pointer,
            "characteristics": "0x{0:08X}".format(self.characteristics),
            "flags": self.flags,
            "entropy": round(self.entropy, 4),
            "md5": self.md5,
            "executable": self.is_executable,
            "writable": self.is_writable,
            "write_execute": self.write_execute,
            "anomalies": self.anomalies,
        }


@dataclass
class ImportedFunction:
    name: str
    ordinal: int | None = None
    hint: int = 0
    by_ordinal: bool = False


@dataclass
class ImportedLibrary:
    dll: str
    functions: list = field(default_factory=list)
    is_delayed: bool = False

    def to_dict(self) -> dict:
        return {
            "dll": self.dll,
            "delayed": self.is_delayed,
            "count": len(self.functions),
            "functions": [
                f.name if not f.by_ordinal else "#{0}".format(f.ordinal)
                for f in self.functions
            ],
        }


@dataclass
class PEStructure:
    """Everything the fallback pipeline extracts from a PE image."""

    parsed: bool = False
    parse_errors: list = field(default_factory=list)
    anomalies: list = field(default_factory=list)

    # headers
    machine: int = 0
    architecture: str = "unknown"
    bitness: int | None = None
    pe_type: str | None = None
    timestamp: int = 0
    characteristics: int = 0
    dll_characteristics: int = 0
    dll_characteristic_flags: list = field(default_factory=list)
    subsystem: str | None = None
    subsystem_value: int = 0

    entry_point: int = 0
    entry_point_offset: int | None = None
    entry_point_section: str | None = None
    image_base: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    size_of_code: int = 0
    checksum: int = 0
    computed_checksum_ok: bool | None = None
    linker_version: str = ""
    section_alignment: int = 0
    file_alignment: int = 0
    number_of_sections: int = 0

    sections: list = field(default_factory=list)
    directories: dict = field(default_factory=dict)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    export_dll_name: str | None = None
    tls_callbacks: list = field(default_factory=list)
    has_tls: bool = False
    resources: list = field(default_factory=list)
    resource_count: int = 0
    debug_entries: list = field(default_factory=list)
    pdb_path: str | None = None
    rich_header: dict = field(default_factory=dict)

    imphash: str | None = None
    overlay_offset: int = 0
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    certificate_size: int = 0
    has_signature: bool = False
    is_dotnet: bool = False

    # derived
    packer_indicators: list = field(default_factory=list)
    suspicious_sections: list = field(default_factory=list)

    @property
    def import_count(self) -> int:
        return sum(len(lib.functions) for lib in self.imports)

    @property
    def imported_api_names(self) -> list:
        names = []
        for lib in self.imports:
            for fn in lib.functions:
                if not fn.by_ordinal and fn.name:
                    names.append(fn.name)
        return names

    @property
    def imported_dlls(self) -> list:
        return [lib.dll for lib in self.imports]

    def section_for_rva(self, rva: int) -> Section | None:
        for section in self.sections:
            start = section.virtual_address
            end = start + max(section.virtual_size, section.raw_size)
            if start <= rva < end:
                return section
        return None

    def to_dict(self) -> dict:
        return {
            "parsed": self.parsed,
            "parse_errors": self.parse_errors,
            "anomalies": self.anomalies,
            "machine": "0x{0:04X}".format(self.machine),
            "architecture": self.architecture,
            "bitness": self.bitness,
            "pe_type": self.pe_type,
            "timestamp": self.timestamp,
            "subsystem": self.subsystem,
            "characteristics": "0x{0:04X}".format(self.characteristics),
            "dll_characteristics": self.dll_characteristic_flags,
            "entry_point": "0x{0:08X}".format(self.entry_point),
            "entry_point_section": self.entry_point_section,
            "image_base": "0x{0:X}".format(self.image_base),
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "linker_version": self.linker_version,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "number_of_sections": self.number_of_sections,
            "sections": [s.to_dict() for s in self.sections],
            "directories": self.directories,
            "imports": [lib.to_dict() for lib in self.imports],
            "import_count": self.import_count,
            "imported_dlls": self.imported_dlls,
            "exports": self.exports[:200],
            "export_count": len(self.exports),
            "export_dll_name": self.export_dll_name,
            "tls_callbacks": ["0x{0:X}".format(cb) for cb in self.tls_callbacks],
            "has_tls": self.has_tls,
            "resources": self.resources,
            "resource_count": self.resource_count,
            "pdb_path": self.pdb_path,
            "debug_entries": self.debug_entries,
            "rich_header": self.rich_header,
            "imphash": self.imphash,
            "overlay_offset": self.overlay_offset,
            "overlay_size": self.overlay_size,
            "overlay_entropy": round(self.overlay_entropy, 4),
            "certificate_size": self.certificate_size,
            "has_signature": self.has_signature,
            "is_dotnet": self.is_dotnet,
            "packer_indicators": self.packer_indicators,
            "suspicious_sections": self.suspicious_sections,
        }


# --------------------------------------------------------------------------
# Safe primitives
# --------------------------------------------------------------------------
def _safe_unpack(fmt: str, data: bytes, offset: int):
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        return None
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error:
        return None


def _u8(data: bytes, offset: int) -> int | None:
    result = _safe_unpack("<B", data, offset)
    return result[0] if result else None


def _u16(data: bytes, offset: int) -> int | None:
    result = _safe_unpack("<H", data, offset)
    return result[0] if result else None


def _u32(data: bytes, offset: int) -> int | None:
    result = _safe_unpack("<I", data, offset)
    return result[0] if result else None


def _u64(data: bytes, offset: int) -> int | None:
    result = _safe_unpack("<Q", data, offset)
    return result[0] if result else None


def _cstring(data: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(offset + limit, len(data)))
    if end == -1:
        end = min(offset + limit, len(data))
    return data[offset:end].decode("ascii", errors="replace")


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------
def parse_pe(data: bytes) -> PEStructure:
    """Parse ``data`` as a PE image. Never raises."""
    pe = PEStructure()

    if len(data) < 64 or _u16(data, 0) != 0x5A4D:
        pe.parse_errors.append("No MZ signature")
        return pe

    e_lfanew = _u32(data, 0x3C) or 0
    if e_lfanew <= 0 or e_lfanew + 24 > len(data):
        pe.parse_errors.append("e_lfanew ({0}) is outside the file".format(e_lfanew))
        return pe
    if _u32(data, e_lfanew) != 0x00004550:
        pe.parse_errors.append("PE signature missing at e_lfanew")
        return pe

    coff = e_lfanew + 4
    _parse_coff(data, coff, pe)
    optional = coff + 20
    opt_size = _u16(data, coff + 16) or 0
    _parse_optional(data, optional, opt_size, pe)

    section_table = optional + opt_size
    _parse_sections(data, section_table, pe)

    _parse_imports(data, pe)
    _parse_exports(data, pe)
    _parse_tls(data, pe)
    _parse_resources(data, pe)
    _parse_debug(data, pe)
    _parse_rich_header(data, e_lfanew, pe)
    _compute_overlay(data, pe)
    _derive_indicators(data, pe)

    pe.parsed = True
    return pe


def _parse_coff(data: bytes, coff: int, pe: PEStructure) -> None:
    pe.machine = _u16(data, coff) or 0
    arch, bits = MACHINE_TYPES.get(pe.machine, ("unknown-0x{0:04X}".format(pe.machine), None))
    pe.architecture = arch
    pe.bitness = bits
    pe.number_of_sections = _u16(data, coff + 2) or 0
    pe.timestamp = _u32(data, coff + 4) or 0
    pe.characteristics = _u16(data, coff + 18) or 0


def _parse_optional(data: bytes, optional: int, opt_size: int, pe: PEStructure) -> None:
    magic = _u16(data, optional)
    if magic is None:
        pe.parse_errors.append("Optional header is truncated")
        return

    if magic == 0x20B:
        pe.pe_type, plus = "PE32+", True
    elif magic == 0x10B:
        pe.pe_type, plus = "PE32", False
    elif magic == 0x107:
        pe.pe_type, plus = "ROM", False
    else:
        pe.parse_errors.append("Unknown optional header magic 0x{0:04X}".format(magic))
        return

    major = _u8(data, optional + 2) or 0
    minor = _u8(data, optional + 3) or 0
    pe.linker_version = "{0}.{1}".format(major, minor)
    pe.size_of_code = _u32(data, optional + 4) or 0
    pe.entry_point = _u32(data, optional + 16) or 0

    if plus:
        pe.image_base = _u64(data, optional + 24) or 0
        base = optional + 32
    else:
        pe.image_base = _u32(data, optional + 28) or 0
        base = optional + 32

    pe.section_alignment = _u32(data, base) or 0
    pe.file_alignment = _u32(data, base + 4) or 0
    pe.size_of_image = _u32(data, base + 24) or 0
    pe.size_of_headers = _u32(data, base + 28) or 0
    pe.checksum = _u32(data, base + 32) or 0
    pe.subsystem_value = _u16(data, base + 36) or 0
    pe.subsystem = SUBSYSTEMS.get(pe.subsystem_value, "UNKNOWN_{0}".format(pe.subsystem_value))
    pe.dll_characteristics = _u16(data, base + 38) or 0
    pe.dll_characteristic_flags = [
        name for bit, (name, _desc) in DLL_CHARACTERISTICS.items()
        if pe.dll_characteristics & bit
    ]

    # NumberOfRvaAndSizes then the directory array.
    dir_count_offset = base + 40 + (32 if plus else 16) + 4
    rva_count = _u32(data, dir_count_offset) or 0
    if rva_count > 16:
        pe.anomalies.append(
            "NumberOfRvaAndSizes is {0} (the loader caps it at 16)".format(rva_count)
        )
    rva_count = min(rva_count, 16)

    table = dir_count_offset + 4
    for index in range(rva_count):
        entry = _safe_unpack("<II", data, table + index * 8)
        if entry is None:
            pe.parse_errors.append("Data directory {0} is truncated".format(index))
            break
        rva, size = entry
        if rva or size:
            pe.directories[DIRECTORY_NAMES[index]] = {"rva": rva, "size": size}

    pe.has_signature = "SECURITY" in pe.directories
    pe.is_dotnet = "COM_DESCRIPTOR" in pe.directories


def _parse_sections(data: bytes, table: int, pe: PEStructure) -> None:
    declared = pe.number_of_sections
    if declared > 96:
        pe.anomalies.append(
            "Section count {0} exceeds the loader maximum of 96".format(declared)
        )
        declared = 96

    for index in range(declared):
        offset = table + index * 40
        entry = _safe_unpack("<8sIIIIIIHHI", data, offset)
        if entry is None:
            pe.parse_errors.append(
                "Section table truncated at entry {0} of {1}".format(index, pe.number_of_sections)
            )
            break

        raw_name, vsize, vaddr, rsize, rptr, _reloc, _lines, _nreloc, _nline, chars = entry
        name = raw_name.rstrip(b"\x00").decode("ascii", errors="replace") or "<unnamed>"

        section = Section(
            index=index,
            name=name,
            virtual_size=vsize,
            virtual_address=vaddr,
            raw_size=rsize,
            raw_pointer=rptr,
            characteristics=chars,
            flags=[label for bit, label in SECTION_FLAGS.items() if chars & bit],
        )

        if rsize and rptr < len(data):
            body = data[rptr:rptr + rsize]
            section.entropy = shannon_entropy(body)
            section.md5 = hashlib.md5(body).hexdigest()  # noqa: S324 - identification
            if rptr + rsize > len(data):
                section.anomalies.append(
                    "Raw data runs {0} bytes past the end of the file".format(
                        rptr + rsize - len(data)
                    )
                )
        elif rsize:
            section.anomalies.append("Raw pointer 0x{0:X} lies outside the file".format(rptr))
        else:
            section.anomalies.append("Section has no raw data (virtual-only)")

        if vsize > rsize * 8 and rsize > 0:
            section.anomalies.append(
                "Virtual size ({0}) dwarfs raw size ({1}) - classic unpacking stub".format(
                    vsize, rsize
                )
            )
        if section.write_execute:
            section.anomalies.append("Section is both writable and executable (W+X)")
        if name not in STANDARD_SECTIONS and not name.startswith("/"):
            section.anomalies.append("Non-standard section name")

        pe.sections.append(section)

    entry_section = pe.section_for_rva(pe.entry_point)
    if entry_section is not None:
        pe.entry_point_section = entry_section.name
        delta = pe.entry_point - entry_section.virtual_address
        pe.entry_point_offset = entry_section.raw_pointer + delta
    elif pe.entry_point:
        pe.anomalies.append(
            "Entry point RVA 0x{0:08X} does not fall inside any section".format(pe.entry_point)
        )


def _rva_to_offset(pe: PEStructure, rva: int) -> int | None:
    section = pe.section_for_rva(rva)
    if section is None:
        return None
    delta = rva - section.virtual_address
    if delta > section.raw_size:
        return None
    return section.raw_pointer + delta


def _parse_imports(data: bytes, pe: PEStructure) -> None:
    for directory, delayed in (("IMPORT", False), ("DELAY_IMPORT", True)):
        entry = pe.directories.get(directory)
        if not entry or not entry["rva"]:
            continue
        offset = _rva_to_offset(pe, entry["rva"])
        if offset is None:
            pe.parse_errors.append("{0} directory RVA is unmapped".format(directory))
            continue
        _walk_import_descriptors(data, pe, offset, delayed)


def _walk_import_descriptors(data: bytes, pe: PEStructure, offset: int, delayed: bool) -> None:
    plus = pe.pe_type == "PE32+"
    thunk_size = 8 if plus else 4
    ordinal_flag = 0x8000000000000000 if plus else 0x80000000
    descriptor_size = 32 if delayed else 20

    for index in range(512):  # hard cap: a crafted PE can loop forever
        base = offset + index * descriptor_size
        if delayed:
            fields = _safe_unpack("<IIIIIIII", data, base)
            if fields is None or not any(fields):
                break
            name_rva, int_rva = fields[2], fields[4]
        else:
            fields = _safe_unpack("<IIIII", data, base)
            if fields is None or not any(fields):
                break
            original_thunk, _ts, _fwd, name_rva, first_thunk = fields
            int_rva = original_thunk or first_thunk

        name_offset = _rva_to_offset(pe, name_rva)
        dll_name = _cstring(data, name_offset) if name_offset is not None else ""
        if not dll_name:
            dll_name = "<unresolved:0x{0:08X}>".format(name_rva)

        library = ImportedLibrary(dll=dll_name, is_delayed=delayed)
        thunk_offset = _rva_to_offset(pe, int_rva)
        if thunk_offset is not None:
            for slot in range(4096):
                position = thunk_offset + slot * thunk_size
                value = _u64(data, position) if plus else _u32(data, position)
                if value is None or value == 0:
                    break
                if value & ordinal_flag:
                    ordinal = value & 0xFFFF
                    library.functions.append(
                        ImportedFunction(name="", ordinal=ordinal, by_ordinal=True)
                    )
                else:
                    hint_offset = _rva_to_offset(pe, value & 0x7FFFFFFF)
                    if hint_offset is None:
                        continue
                    hint = _u16(data, hint_offset) or 0
                    func_name = _cstring(data, hint_offset + 2)
                    if func_name:
                        library.functions.append(ImportedFunction(name=func_name, hint=hint))
        elif int_rva:
            pe.parse_errors.append(
                "Import thunk array for {0} is unmapped".format(dll_name)
            )

        pe.imports.append(library)

    pe.imphash = compute_imphash(pe)


def compute_imphash(pe: PEStructure) -> str | None:
    """pefile-compatible import hash.

    Lowercased ``dll.function`` pairs joined by commas, MD5'd.  The DLL
    extension is stripped only for the extensions pefile strips, and
    ordinal-only imports are rendered as ``dll.ord<N>`` - matching the
    reference implementation matters, because imphash is a pivot value shared
    with threat-intelligence platforms.
    """
    parts: list[str] = []
    for library in pe.imports:
        if library.is_delayed:
            continue
        name = library.dll.lower()
        for extension in (".dll", ".ocx", ".sys", ".drv"):
            if name.endswith(extension):
                name = name[: -len(extension)]
                break
        for function in library.functions:
            if function.by_ordinal:
                parts.append("{0}.ord{1}".format(name, function.ordinal))
            elif function.name:
                parts.append("{0}.{1}".format(name, function.name.lower()))
    if not parts:
        return None
    return hashlib.md5(",".join(parts).encode()).hexdigest()  # noqa: S324


def _parse_exports(data: bytes, pe: PEStructure) -> None:
    entry = pe.directories.get("EXPORT")
    if not entry or not entry["rva"]:
        return
    offset = _rva_to_offset(pe, entry["rva"])
    if offset is None:
        pe.parse_errors.append("Export directory RVA is unmapped")
        return

    header = _safe_unpack("<IIHHIIIIIII", data, offset)
    if header is None:
        pe.parse_errors.append("Export directory is truncated")
        return

    (_flags, _ts, _maj, _min, name_rva, _base, _n_funcs,
     n_names, _funcs_rva, names_rva, _ords_rva) = header

    name_offset = _rva_to_offset(pe, name_rva)
    if name_offset is not None:
        pe.export_dll_name = _cstring(data, name_offset)

    names_offset = _rva_to_offset(pe, names_rva)
    if names_offset is None:
        return
    for index in range(min(n_names, 8192)):
        pointer = _u32(data, names_offset + index * 4)
        if pointer is None:
            break
        string_offset = _rva_to_offset(pe, pointer)
        if string_offset is None:
            continue
        export_name = _cstring(data, string_offset)
        if export_name:
            pe.exports.append(export_name)


def _parse_tls(data: bytes, pe: PEStructure) -> None:
    entry = pe.directories.get("TLS")
    if not entry or not entry["rva"]:
        return
    pe.has_tls = True
    offset = _rva_to_offset(pe, entry["rva"])
    if offset is None:
        pe.parse_errors.append("TLS directory RVA is unmapped")
        return

    plus = pe.pe_type == "PE32+"
    # AddressOfCallBacks is the 4th pointer-sized field in the TLS directory.
    callbacks_va = _u64(data, offset + 24) if plus else _u32(data, offset + 12)
    if not callbacks_va:
        return

    callbacks_rva = callbacks_va - pe.image_base
    callbacks_offset = _rva_to_offset(pe, callbacks_rva)
    if callbacks_offset is None:
        return

    pointer_size = 8 if plus else 4
    for slot in range(64):
        position = callbacks_offset + slot * pointer_size
        value = _u64(data, position) if plus else _u32(data, position)
        if not value:
            break
        pe.tls_callbacks.append(value)


def _parse_resources(data: bytes, pe: PEStructure) -> None:
    """Walk only the top level of the resource tree.

    Resource type counts are what the heuristics need (an RCDATA-heavy or
    oversized-resource binary is a dropper tell); walking the full three-level
    tree on hostile input buys little and costs robustness.
    """
    entry = pe.directories.get("RESOURCE")
    if not entry or not entry["rva"]:
        return
    root = _rva_to_offset(pe, entry["rva"])
    if root is None:
        pe.parse_errors.append("Resource directory RVA is unmapped")
        return

    header = _safe_unpack("<IIHHHH", data, root)
    if header is None:
        return
    _chars, _ts, _maj, _min, named_count, id_count = header
    total = min(named_count + id_count, 64)

    for index in range(total):
        record = _safe_unpack("<II", data, root + 16 + index * 8)
        if record is None:
            break
        name_id, _child = record
        if name_id & 0x80000000:
            label = "NAMED"
        else:
            label = RESOURCE_TYPES.get(name_id, "TYPE_{0}".format(name_id))
        pe.resources.append(label)

    pe.resource_count = total
    size = entry.get("size", 0)
    if size and pe.size_of_image and size > pe.size_of_image * 0.45:
        pe.anomalies.append(
            "Resource directory is {0:.0f}% of the image - typical of a dropper "
            "carrying an embedded payload".format(100.0 * size / pe.size_of_image)
        )


def _parse_debug(data: bytes, pe: PEStructure) -> None:
    entry = pe.directories.get("DEBUG")
    if not entry or not entry["rva"]:
        return
    offset = _rva_to_offset(pe, entry["rva"])
    if offset is None:
        return

    count = min(entry.get("size", 0) // 28, 16)
    for index in range(count):
        record = _safe_unpack("<IIHHIIII", data, offset + index * 28)
        if record is None:
            break
        _chars, _ts, _maj, _min, dtype, _size, _addr, pointer = record
        pe.debug_entries.append({"type": dtype, "pointer": pointer})
        # CodeView (type 2) carries the PDB path, which often leaks the
        # author's build directory and project name.
        if dtype == 2 and pointer < len(data):
            signature = data[pointer:pointer + 4]
            if signature == b"RSDS":
                pe.pdb_path = _cstring(data, pointer + 24, limit=512)
            elif signature == b"NB10":
                pe.pdb_path = _cstring(data, pointer + 16, limit=512)


def _parse_rich_header(data: bytes, e_lfanew: int, pe: PEStructure) -> None:
    """Decode the undocumented Rich header.

    It records which Microsoft toolchain components built the image and in what
    quantity - an excellent clustering signal, and its absence on a binary that
    claims an MSVC linker version is itself suspicious.
    """
    window = data[:e_lfanew]
    rich_index = window.rfind(b"Rich")
    if rich_index == -1 or rich_index + 8 > len(window):
        return

    key = _u32(window, rich_index + 4)
    if key is None:
        return

    # Walk backwards to the XOR-masked "DanS" marker.
    start = None
    for position in range(rich_index - 4, 0, -4):
        value = _u32(window, position)
        if value is None:
            break
        if value ^ key == 0x536E6144:  # "DanS"
            start = position
            break
    if start is None:
        return

    entries = []
    for position in range(start + 16, rich_index, 8):
        raw_id = _u32(window, position)
        raw_count = _u32(window, position + 4)
        if raw_id is None or raw_count is None:
            break
        decoded = raw_id ^ key
        entries.append({
            "product_id": (decoded >> 16) & 0xFFFF,
            "build_id": decoded & 0xFFFF,
            "count": raw_count ^ key,
        })

    pe.rich_header = {
        "key": "0x{0:08X}".format(key),
        "entry_count": len(entries),
        "entries": entries[:32],
        "checksum_hash": hashlib.md5(  # noqa: S324 - clustering key, not security
            window[start:rich_index + 8]
        ).hexdigest(),
    }


def _compute_overlay(data: bytes, pe: PEStructure) -> None:
    """Data appended past the last section: installers, configs, second stages."""
    end_of_image = 0
    for section in pe.sections:
        if section.raw_size:
            end_of_image = max(end_of_image, section.raw_pointer + section.raw_size)
    if not end_of_image or end_of_image >= len(data):
        return

    # An Authenticode signature lives past the last section by design: the
    # SECURITY directory's "RVA" is a file offset into exactly that region.
    # Counting it as appended data flagged every signed binary (~10 KB each)
    # as carrying an overlay. Only bytes outside the certificate are overlay.
    cert = pe.directories.get("SECURITY") or {}
    cert_start, cert_size = int(cert.get("rva") or 0), int(cert.get("size") or 0)
    pieces = []
    if cert_size and end_of_image <= cert_start and cert_start + cert_size <= len(data):
        pe.certificate_size = cert_size
        pieces = [(end_of_image, cert_start), (cert_start + cert_size, len(data))]
    else:
        pieces = [(end_of_image, len(data))]
    # The loader 8-byte aligns the certificate; a few zero bytes of alignment
    # padding are not appended data either.
    pieces = [(a, b) for a, b in pieces
              if b - a > 16 or any(data[a:b])]
    if not pieces:
        return
    overlay = b"".join(data[a:b] for a, b in pieces)
    pe.overlay_offset = pieces[0][0]
    pe.overlay_size = len(overlay)
    pe.overlay_entropy = shannon_entropy(overlay[:1024 * 1024])


def _derive_indicators(data: bytes, pe: PEStructure) -> None:
    """Turn raw structure into the packer/anomaly signals downstream tools use."""
    for section in pe.sections:
        family = PACKER_SECTION_NAMES.get(section.name)
        if family:
            pe.packer_indicators.append(
                {
                    "signal": "section_name",
                    "detail": section.name,
                    "family": family,
                    "confidence": 0.9,
                }
            )
        if section.entropy >= 7.4 and section.raw_size >= 4096:
            pe.packer_indicators.append(
                {
                    "signal": "high_entropy_section",
                    "detail": "{0} entropy {1:.2f}".format(section.name, section.entropy),
                    "family": "unknown",
                    "confidence": 0.6,
                }
            )
        if section.anomalies:
            pe.suspicious_sections.append(
                {"name": section.name, "anomalies": section.anomalies}
            )

    # .NET assemblies import only the CLR loader (mscoree.dll!_CorExeMain).
    if pe.import_count and pe.import_count <= 10 and not pe.is_dotnet:
        pe.packer_indicators.append(
            {
                "signal": "minimal_imports",
                "detail": "{0} imported functions across {1} DLL(s)".format(
                    pe.import_count, len(pe.imports)
                ),
                "family": "unknown",
                "confidence": 0.65,
            }
        )
    elif pe.import_count == 0 and not pe.is_dotnet:
        pe.packer_indicators.append(
            {
                "signal": "no_imports",
                "detail": "Import table is empty - APIs are resolved at runtime",
                "family": "unknown",
                "confidence": 0.8,
            }
        )

    entry_section = pe.entry_point_section
    if entry_section and pe.sections:
        first = pe.sections[0].name
        if entry_section != first and entry_section not in (".text", "CODE", "INIT"):
            pe.anomalies.append(
                "Entry point is in '{0}', not the first/code section - "
                "typical of an unpacking stub".format(entry_section)
            )
        section = pe.section_for_rva(pe.entry_point)
        if section is not None and not section.is_executable:
            pe.anomalies.append(
                "Entry point lies in a non-executable section ('{0}')".format(section.name)
            )

    if pe.overlay_size > 0:
        proportion = pe.overlay_size / max(len(data), 1)
        if proportion > 0.25:
            pe.anomalies.append(
                "Overlay is {0:.0f}% of the file ({1} bytes, entropy {2:.2f})".format(
                    proportion * 100, pe.overlay_size, pe.overlay_entropy
                )
            )

    if pe.checksum == 0 and pe.subsystem_value == 1:
        pe.anomalies.append("Kernel driver with a zeroed checksum - the loader rejects this")

    if not pe.dll_characteristics & 0x0040:
        pe.anomalies.append("ASLR (DYNAMIC_BASE) is disabled")
    if not pe.dll_characteristics & 0x0100:
        pe.anomalies.append("DEP (NX_COMPAT) is disabled")
