"""
MalSight :: string extraction and lightweight de-obfuscation.

Backs the FLOSS wrapper and feeds capa, IOC extraction and feature
engineering.  Three recovery techniques, in increasing order of effort:

1. **Static strings** - printable ASCII and UTF-16LE runs, attributed to the
   section they fall in so an analyst knows whether a URL came from ``.rdata``
   (a compiled-in constant) or from the overlay (appended configuration).

2. **Stack strings** - x86/x64 compilers building a string one byte at a time
   with immediate ``mov`` instructions leave no string in the binary at all.
   Malware does this deliberately. We recover them by decoding the immediate
   operands of consecutive byte-move instructions.

3. **Single-byte XOR** - rather than decoding the whole file 255 times, we
   invert the problem: for each candidate key and each high-value marker, we
   search for ``marker XOR key``. That is 255 x N calls to ``bytes.find``,
   which runs in C and finishes in milliseconds even on a 100 MB sample.

None of this executes the sample. It is pattern recovery over bytes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t"
_PRINTABLE_SET = frozenset(_PRINTABLE)

# Markers worth hunting for under a XOR mask. Each is something that would
# never be encoded by accident and that changes an analyst's next step.
_XOR_MARKERS: tuple[bytes, ...] = (
    b"http://", b"https://", b"kernel32", b"KERNEL32", b"advapi32",
    b"cmd.exe", b"powershell", b"\\Software\\", b"SOFTWARE\\Microsoft",
    b"CurrentVersion\\Run", b"GetProcAddress", b"LoadLibrary",
    b"VirtualAlloc", b"WriteProcessMemory", b"CreateProcess",
    b"user32.dll", b"ws2_32", b"wininet", b"urlmon", b".onion",
    b"rundll32", b"schtasks", b"vssadmin", b"bcdedit", b"regsvr32",
    b"MZ\x90\x00", b"This program cannot",
)


@dataclass
class ExtractedString:
    value: str
    offset: int
    encoding: str                 # ascii | utf-16le | stack | xor
    section: str | None = None
    note: str = ""
    key: int | None = None        # XOR key, when applicable

    def to_dict(self) -> dict:
        payload = {
            "value": self.value,
            "offset": self.offset,
            "encoding": self.encoding,
            "section": self.section,
        }
        if self.note:
            payload["note"] = self.note
        if self.key is not None:
            payload["key"] = "0x{0:02X}".format(self.key)
        return payload


@dataclass
class StringHarvest:
    static: list = field(default_factory=list)
    stack: list = field(default_factory=list)
    decoded: list = field(default_factory=list)

    @property
    def all(self) -> list:
        return self.static + self.stack + self.decoded

    @property
    def values(self) -> list:
        return [s.value for s in self.all]

    def to_dict(self, limit: int = 400) -> dict:
        return {
            "static_count": len(self.static),
            "stack_count": len(self.stack),
            "decoded_count": len(self.decoded),
            "static": [s.to_dict() for s in self.static[:limit]],
            "stack": [s.to_dict() for s in self.stack[:limit]],
            "decoded": [s.to_dict() for s in self.decoded[:limit]],
        }


# --------------------------------------------------------------------------
# 1. Static strings
# --------------------------------------------------------------------------
def extract_ascii(data: bytes, min_length: int = 5, limit: int = 20000) -> list:
    """Printable ASCII runs of at least ``min_length`` characters."""
    results: list[ExtractedString] = []
    start = -1
    for index, byte in enumerate(data):
        if byte in _PRINTABLE_SET:
            if start < 0:
                start = index
        else:
            if start >= 0 and index - start >= min_length:
                results.append(ExtractedString(
                    value=data[start:index].decode("ascii", "replace"),
                    offset=start, encoding="ascii",
                ))
                if len(results) >= limit:
                    return results
            start = -1
    if start >= 0 and len(data) - start >= min_length:
        results.append(ExtractedString(
            value=data[start:].decode("ascii", "replace"), offset=start, encoding="ascii",
        ))
    return results


def extract_utf16(data: bytes, min_length: int = 5, limit: int = 20000) -> list:
    """UTF-16LE runs: printable ASCII bytes interleaved with NUL.

    Windows API strings are overwhelmingly wide, so skipping this would miss
    most registry paths, file paths and URLs in a modern sample.
    """
    results: list[ExtractedString] = []
    start = -1
    index = 0
    length = len(data)
    while index + 1 < length:
        if data[index] in _PRINTABLE_SET and data[index + 1] == 0:
            if start < 0:
                start = index
            index += 2
            continue
        if start >= 0:
            run = (index - start) // 2
            if run >= min_length:
                results.append(ExtractedString(
                    value=data[start:index:2].decode("ascii", "replace"),
                    offset=start, encoding="utf-16le",
                ))
                if len(results) >= limit:
                    return results
        start = -1
        index += 1
    if start >= 0 and (length - start) // 2 >= min_length:
        results.append(ExtractedString(
            value=data[start:length:2].decode("ascii", "replace"),
            offset=start, encoding="utf-16le",
        ))
    return results


# --------------------------------------------------------------------------
# 2. Stack strings
# --------------------------------------------------------------------------
# mov byte ptr [ebp+disp8], imm8   ->  C6 45 disp8 imm8
# mov byte ptr [esp+disp8], imm8   ->  C6 44 24 disp8 imm8
_STACK_EBP = re.compile(rb"(?:\xC6\x45(.)(.))", re.DOTALL)
_STACK_ESP = re.compile(rb"(?:\xC6\x44\x24(.)(.))", re.DOTALL)


def extract_stack_strings(data: bytes, min_length: int = 6, limit: int = 2000,
                          regions: list | None = None) -> list:
    """Recover strings assembled byte-by-byte on the stack.

    We collect ``mov [reg+disp], imm8`` instructions in file order, then split
    the immediate stream wherever the instructions stop being contiguous. A
    compiler emitting a stack string produces a dense, uninterrupted run; a
    coincidental match does not.

    ``regions`` restricts the scan to ``(start, end)`` byte ranges - in
    practice the executable sections. This is not an optimisation but a
    correctness fix: stack strings are built by *code*, and scanning ``.rdata``
    makes the ``push imm32`` opcode (0x68) match the letter 'h' inside ordinary
    string literals, which produced a flood of four-character fragments on
    every normal binary.
    """
    results: list[ExtractedString] = []
    if regions:
        for start, end in regions:
            window = data[start:end]
            for item in _scan_stack_window(window, min_length, limit):
                item.offset += start
                results.append(item)
            if len(results) >= limit:
                break
        return results[:limit]
    return _scan_stack_window(data, min_length, limit)


def _scan_stack_window(data: bytes, min_length: int, limit: int) -> list:
    results: list[ExtractedString] = []

    for pattern, instruction_size, label in (
        (_STACK_EBP, 4, "mov [ebp+disp8], imm8"),
        (_STACK_ESP, 5, "mov [esp+disp8], imm8"),
    ):
        current: list[int] = []
        current_start = 0
        previous_end = -1

        for match in pattern.finditer(data):
            immediate = match.group(2)[0]
            start = match.start()
            contiguous = start == previous_end

            if not contiguous and current:
                _flush_stack_run(current, current_start, results, min_length, label)
                current = []

            if not current:
                current_start = start
            current.append(immediate)
            previous_end = start + instruction_size

            if len(results) >= limit:
                return results

        if current:
            _flush_stack_run(current, current_start, results, min_length, label)

    # Also catch the push-immediate idiom: four printable bytes pushed at once.
    results.extend(_extract_push_strings(data, min_length))
    return results[:limit]


def _flush_stack_run(bytes_run: list, offset: int, results: list,
                     min_length: int, label: str) -> None:
    raw = bytes(b for b in bytes_run if b != 0)
    if len(raw) < min_length:
        return
    if not all(b in _PRINTABLE_SET for b in raw):
        return
    if not _looks_like_language(raw):
        return
    results.append(ExtractedString(
        value=raw.decode("ascii", "replace"),
        offset=offset, encoding="stack",
        note="Assembled on the stack via {0}; never appears as a literal in the file.".format(label),
    ))


_PUSH_IMM32 = re.compile(rb"\x68(....)", re.DOTALL)


def _extract_push_strings(data: bytes, min_length: int) -> list:
    """``push imm32`` chains where each immediate is four printable bytes."""
    results: list[ExtractedString] = []
    current: list[bytes] = []
    current_start = 0
    previous_end = -1

    for match in _PUSH_IMM32.finditer(data):
        chunk = match.group(1)
        if not all(b in _PRINTABLE_SET or b == 0 for b in chunk):
            if current:
                _flush_push_run(current, current_start, results, min_length)
                current = []
            previous_end = -1
            continue

        if match.start() != previous_end and current:
            _flush_push_run(current, current_start, results, min_length)
            current = []
        if not current:
            current_start = match.start()
        current.append(chunk)
        previous_end = match.start() + 5

    if current:
        _flush_push_run(current, current_start, results, min_length)
    return results


def _flush_push_run(chunks: list, offset: int, results: list, min_length: int) -> None:
    # A single push is one 0x68 byte followed by four printable characters -
    # which is exactly what the letter 'h' inside any ASCII string looks like.
    # Only a *chain* of pushes is evidence of anything.
    if len(chunks) < 2:
        return
    # x86 pushes build the string backwards in memory, so later pushes land at
    # lower addresses: reverse the chunk order to read it as written.
    raw = b"".join(reversed(chunks)).rstrip(b"\x00")
    if len(raw) < min_length or not all(b in _PRINTABLE_SET for b in raw):
        return
    if not _looks_like_language(raw):
        return
    results.append(ExtractedString(
        value=raw.decode("ascii", "replace"), offset=offset, encoding="stack",
        note="Built from a push-immediate chain.",
    ))


def _looks_like_language(raw: bytes) -> bool:
    """Reject byte runs that are printable but are not words.

    Opcode bytes are frequently printable ASCII, so "all characters printable"
    is a weak test. Requiring a vowel or digit and some character variety
    removes the bulk of coincidental matches without discarding real strings
    (paths, API names and URLs all pass comfortably).
    """
    text = raw.decode("ascii", "replace").lower()
    if len(set(text)) < 3:
        return False
    return any(c in "aeiou0123456789" for c in text)


# --------------------------------------------------------------------------
# 3. Single-byte XOR
# --------------------------------------------------------------------------
def extract_xor_strings(data: bytes, context: int = 64, limit: int = 300) -> list:
    """Find high-value markers hidden behind a single-byte XOR mask.

    Inverted search: instead of decoding the file 255 times, we XOR each
    *marker* with each candidate key and look for that byte pattern. Equivalent
    result, a few orders of magnitude cheaper.
    """
    results: list[ExtractedString] = []
    seen: set[tuple[int, int]] = set()

    for key in range(1, 256):
        table = bytes(b ^ key for b in range(256))
        for marker in _XOR_MARKERS:
            needle = marker.translate(table)
            position = data.find(needle)
            while position != -1 and len(results) < limit:
                if (key, position) not in seen:
                    seen.add((key, position))
                    window = data[max(0, position - 8):position + context]
                    decoded = window.translate(table)
                    printable = bytes(b for b in decoded if b in _PRINTABLE_SET)
                    if len(printable) >= len(marker):
                        results.append(ExtractedString(
                            value=printable.decode("ascii", "replace"),
                            offset=position, encoding="xor", key=key,
                            note="Recovered by XOR-0x{0:02X}; marker '{1}' matched.".format(
                                key, marker.decode("ascii", "replace")),
                        ))
                position = data.find(needle, position + 1)
                if len(results) >= limit:
                    return results
    return results


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
def harvest(data: bytes, pe=None, *, min_length: int = 5,
            deobfuscate: bool = True) -> StringHarvest:
    """Run every recovery technique and attribute results to PE sections."""
    result = StringHarvest()
    result.static = extract_ascii(data, min_length) + extract_utf16(data, min_length)

    if deobfuscate:
        code_regions = _executable_regions(pe, len(data))
        result.stack = extract_stack_strings(data, regions=code_regions)
        result.decoded = extract_xor_strings(data)

        # The decisive filter. The entire point of a stack string is that the
        # text does NOT exist as a literal in the binary. If a "recovered"
        # string is already sitting in .rdata, it was never hidden and the
        # match was a coincidence. Same reasoning for XOR-decoded candidates.
        literals = b"\n".join(
            s.value.encode("ascii", "replace") for s in result.static
        )
        result.stack = [s for s in result.stack if not _already_literal(s, literals)]
        result.decoded = [s for s in result.decoded if not _already_literal(s, literals)]

    if pe is not None and getattr(pe, "sections", None):
        _attribute_sections(result.all, pe)

    # Stable ordering makes report diffs between runs meaningful.
    result.static.sort(key=lambda s: s.offset)
    result.stack.sort(key=lambda s: s.offset)
    result.decoded.sort(key=lambda s: s.offset)
    return result


def _already_literal(item: ExtractedString, literals: bytes) -> bool:
    """Is this "recovered" text already present as a plain string in the file?"""
    needle = item.value.encode("ascii", "replace")
    return len(needle) >= 3 and needle in literals


def _executable_regions(pe, file_size: int) -> list:
    """``(start, end)`` file ranges of the executable sections.

    Falls back to the whole file when there is no usable section table, so a
    malformed PE still gets scanned rather than silently skipped.
    """
    regions = []
    for section in getattr(pe, "sections", None) or []:
        if section.is_executable and section.raw_size:
            start = section.raw_pointer
            end = min(start + section.raw_size, file_size)
            if 0 <= start < end:
                regions.append((start, end))
    return regions or [(0, file_size)]


def _attribute_sections(strings: list, pe) -> None:
    ranges = [
        (s.raw_pointer, s.raw_pointer + s.raw_size, s.name)
        for s in pe.sections if s.raw_size
    ]
    overlay_start = getattr(pe, "overlay_offset", 0)
    for item in strings:
        if overlay_start and item.offset >= overlay_start:
            item.section = "<overlay>"
            continue
        for start, end, name in ranges:
            if start <= item.offset < end:
                item.section = name
                break
        else:
            item.section = "<headers>" if item.offset < (ranges[0][0] if ranges else 0) else None


def interesting_strings(strings: list, *, limit: int = 120) -> list:
    """Filter a harvest down to what an analyst would actually read.

    Drops compiler boilerplate and keeps anything that looks operational: URLs,
    paths, registry keys, commands, API names and error messages.
    """
    keep: list[ExtractedString] = []
    for item in strings:
        value = item.value.strip()
        if len(value) < 5:
            continue
        lowered = value.lower()
        if any(noise in lowered for noise in _BOILERPLATE):
            continue
        if item.encoding in ("stack", "xor"):
            keep.append(item)       # obfuscated by construction - always interesting
            continue
        if _INTERESTING_RE.search(value):
            keep.append(item)
        if len(keep) >= limit:
            break
    return keep


_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{5,}")


def is_operational(value: str) -> bool:
    """Does this text *do* something - a URL, path, registry key, command,
    credential keyword or a Windows API with known abuse value?

    Used to decide whether a hidden (stack-built or decoded) string is worth
    treating as evidence: hiding "Lucida C" means nothing, hiding
    "VirtualAllocEx" or "cmd.exe /c" does.
    """
    text = (value or "").strip()
    if len(text) < 4:
        return False
    if _INTERESTING_RE.search(text):
        return True
    from malsight.tools.api_intel import lookup   # local: avoids an import cycle

    return any(lookup(token) for token in _IDENTIFIER_RE.findall(text))


_BOILERPLATE = (
    "microsoft visual c++ runtime", "runtime error", "- unable to initialize heap",
    "- crt not initialized", "program cannot be run in dos mode",
    "gnu c library", "mingw runtime", "operator new", "bad_alloc",
    "std::", "_imp__", "api-ms-win-", ".?av", "`anonymous namespace'",
)

_INTERESTING_RE = re.compile(
    r"""(
        https?://                       # URLs
      | \b(?:[a-z0-9-]+\.)+[a-z]{2,10}\b(?=[/:\s"']|$)   # domains
      | \b\d{1,3}(?:\.\d{1,3}){3}\b    # IPv4
      | [A-Za-z]:\\\\?[\w\s.$-]+        # Windows paths
      | \\\\[\w.$-]+\\[\w.$-]+          # UNC paths
      | HKEY_[A-Z_]+ | SOFTWARE\\\\?\w  # registry
      | \.(?:exe|dll|sys|bat|ps1|vbs|js|scr|cmd|tmp|dat|bin|zip)\b
      | (?:cmd|powershell|rundll32|regsvr32|schtasks|wscript|cscript|
           vssadmin|bcdedit|wmic|netsh|certutil|bitsadmin)\b
      | (?:password|passwd|credential|token|api[_-]?key|bearer)
      | (?:User-Agent|Mozilla/|POST\ /|GET\ /|Content-Type)
      | \b(?:Global|Local)\\\\?\w+      # mutex namespaces
    )""",
    re.IGNORECASE | re.VERBOSE,
)
