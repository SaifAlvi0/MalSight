"""
MalSight :: synthetic PE fixture generator.

Builds small, **inert** Windows PE files that exhibit the structural and
string characteristics MalSight's detectors look for.  They exist so the
pipeline can be demonstrated and regression-tested without handling real
malware.

What "inert" means here, precisely
----------------------------------
Each fixture is a structurally valid PE whose entry point is a single ``ret``
instruction (0xC3).  There is no payload, no shellcode and no logic of any
kind - the files contain header structures, an import *table* (names only,
never called), and marker strings in a data section.  Running one returns
immediately and does nothing.  The malicious *appearance* is entirely in the
metadata, which is exactly what a static analyser reads.

Usage::

    python tests/make_fixtures.py            # writes to samples/
    python tests/make_fixtures.py <outdir>
"""
from __future__ import annotations

import random
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
IMAGE_BASE = 0x140000000


@dataclass
class SectionSpec:
    name: str
    characteristics: int
    data: bytes = b""
    # When set, the section is padded with pseudo-random bytes to this size to
    # simulate packed/encrypted content.
    entropy_fill: int = 0


@dataclass
class FixtureSpec:
    filename: str
    description: str
    subsystem: int = 3                       # 3 = console
    dll_characteristics: int = 0x8140        # ASLR | DEP | TS-aware
    characteristics: int = 0x0022            # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    timestamp: int = 0x60000000
    imports: dict = field(default_factory=dict)
    strings: list = field(default_factory=list)
    sections: list = field(default_factory=list)
    overlay: bytes = b""
    tls_callbacks: int = 0


def _align(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def _pseudo_random(size: int, seed: int) -> bytes:
    """Deterministic high-entropy filler. Compressed noise, not real code."""
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


def _low_entropy(size: int, seed: int) -> bytes:
    """Deterministic low-entropy filler resembling ordinary compiled data."""
    rng = random.Random(seed)
    alphabet = b"\x00\x00\x00\x00\x8b\x45\x89\xe5\x55\x5d\xc3\x90\xff\x15\x48\x83"
    return bytes(alphabet[rng.randrange(len(alphabet))] for _ in range(size))


def build_pe(spec: FixtureSpec) -> bytes:
    """Assemble a PE32+ image from the specification."""
    # ---- build section bodies -------------------------------------------
    text = bytearray()
    text += b"\xc3"                                  # entry point: ret
    text += _low_entropy(0x180, seed=1)

    rdata = bytearray()
    for item in spec.strings:
        rdata += item.encode("utf-8") + b"\x00"
    rdata += b"\x00" * 16

    sections: list[SectionSpec] = []
    if spec.sections:
        sections = list(spec.sections)
    else:
        sections = [
            SectionSpec(".text", 0x60000020),        # CODE | EXECUTE | READ
            SectionSpec(".rdata", 0x40000040),       # INITIALIZED_DATA | READ
            SectionSpec(".data", 0xC0000040),        # INITIALIZED_DATA | R | W
        ]

    # The first section always carries the entry-point stub; the second always
    # carries the marker strings, whatever the sections are named.
    sections[0].data = bytes(text) + sections[0].data
    if len(sections) > 1:
        sections[1].data = bytes(rdata) + sections[1].data

    # ---- import directory ------------------------------------------------
    import_blob, import_rva_size = b"", (0, 0)

    # ---- layout ----------------------------------------------------------
    section_count = len(sections)
    headers_size = _align(0x40 + 0xC0 + 4 + 20 + 240 + section_count * 40, FILE_ALIGNMENT)

    # Imports live at the start of the last section, so compute its RVA first.
    rvas = []
    offset = headers_size
    virtual = SECTION_ALIGNMENT
    for section in sections:
        body = section.data
        if section.entropy_fill:
            body = body + _pseudo_random(max(0, section.entropy_fill - len(body)), seed=7)
        raw_size = _align(max(len(body), 1), FILE_ALIGNMENT)
        rvas.append({
            "section": section, "body": body, "raw_size": raw_size,
            "raw_ptr": offset, "rva": virtual,
            "virtual_size": max(len(body), 1),
        })
        offset += raw_size
        virtual = _align(virtual + max(len(body), 1), SECTION_ALIGNMENT)

    if spec.imports:
        import_section = rvas[-1]
        import_blob, import_rva_size = _build_imports(spec.imports, import_section["rva"])
        import_section["body"] = import_blob
        import_section["virtual_size"] = max(len(import_blob), 1)
        import_section["raw_size"] = _align(max(len(import_blob), 1), FILE_ALIGNMENT)
        # Recompute trailing offsets after resizing the import section.
        running = import_section["raw_ptr"] + import_section["raw_size"]
        offset = running

    size_of_image = _align(rvas[-1]["rva"] + rvas[-1]["virtual_size"], SECTION_ALIGNMENT)

    # ---- DOS header + stub ------------------------------------------------
    e_lfanew = 0x100
    dos = bytearray(b"\x00" * e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<H", dos, 0x02, 0x90)
    struct.pack_into("<H", dos, 0x04, 0x03)
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    dos[0x40:0x40 + 44] = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21" \
                          b"This program cannot be run in DOS mode.\r\r\n$"[:44]

    # ---- COFF header ------------------------------------------------------
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,                      # Machine: x86-64
        section_count,
        spec.timestamp,
        0, 0,
        240,                         # SizeOfOptionalHeader (PE32+)
        spec.characteristics,
    )

    # ---- optional header (PE32+) -----------------------------------------
    data_dirs = [(0, 0)] * 16
    if import_rva_size != (0, 0):
        data_dirs[1] = import_rva_size
    if spec.tls_callbacks:
        # Point the TLS directory at the end of .rdata; the callback array is
        # structural only - nothing dereferences it.
        data_dirs[9] = (rvas[1]["rva"] + rvas[1]["virtual_size"] - 64, 40)

    optional = struct.pack(
        "<HBBIIIIII",
        0x20B,                       # PE32+
        14, 30,                      # linker version
        len(text), len(rdata), 0,
        0x1000,                      # AddressOfEntryPoint
        0x1000,                      # BaseOfCode
        0,                           # (padding into ImageBase below)
    )[:24]
    optional += struct.pack("<Q", IMAGE_BASE)
    optional += struct.pack(
        "<IIHHHHHHIIIIHH",
        SECTION_ALIGNMENT, FILE_ALIGNMENT,
        6, 0, 0, 0, 6, 0,            # OS / image / subsystem versions
        0,                           # Win32VersionValue
        size_of_image, headers_size,
        0,                           # CheckSum (left zero deliberately)
        spec.subsystem, spec.dll_characteristics,
    )
    optional += struct.pack("<QQQQ", 0x100000, 0x1000, 0x100000, 0x1000)
    optional += struct.pack("<II", 0, 16)
    for rva, size in data_dirs:
        optional += struct.pack("<II", rva, size)
    optional = optional.ljust(240, b"\x00")[:240]

    # ---- section table -----------------------------------------------------
    table = b""
    for entry in rvas:
        section = entry["section"]
        table += struct.pack(
            "<8sIIIIIIHHI",
            section.name.encode("ascii")[:8].ljust(8, b"\x00"),
            entry["virtual_size"], entry["rva"],
            entry["raw_size"], entry["raw_ptr"],
            0, 0, 0, 0,
            section.characteristics,
        )

    # ---- assemble -----------------------------------------------------------
    image = bytearray()
    image += dos
    image += b"PE\x00\x00" + coff + optional + table
    image = bytearray(bytes(image).ljust(headers_size, b"\x00"))

    for entry in rvas:
        body = entry["body"]
        image += body.ljust(entry["raw_size"], b"\x00")

    if spec.overlay:
        image += spec.overlay

    return bytes(image)


def _build_imports(imports: dict, base_rva: int) -> tuple:
    """Build an import directory. Names only - nothing is ever called."""
    descriptors = b""
    thunks = b""
    names = b""

    descriptor_size = (len(imports) + 1) * 20
    thunk_base = descriptor_size
    thunk_total = sum((len(funcs) + 1) * 8 for funcs in imports.values())
    name_base = thunk_base + thunk_total

    name_blob = bytearray()
    thunk_blob = bytearray()

    for dll, functions in imports.items():
        dll_name_offset = name_base + len(name_blob)
        name_blob += dll.encode("ascii") + b"\x00"
        if len(name_blob) % 2:
            name_blob += b"\x00"

        thunk_offset = thunk_base + len(thunk_blob)
        for function in functions:
            hint_offset = name_base + len(name_blob)
            name_blob += struct.pack("<H", 0) + function.encode("ascii") + b"\x00"
            if len(name_blob) % 2:
                name_blob += b"\x00"
            thunk_blob += struct.pack("<Q", base_rva + hint_offset)
        thunk_blob += struct.pack("<Q", 0)

        descriptors += struct.pack(
            "<IIIII",
            base_rva + thunk_offset,     # OriginalFirstThunk
            0, 0,
            base_rva + dll_name_offset,  # Name
            base_rva + thunk_offset,     # FirstThunk
        )

    descriptors += b"\x00" * 20
    blob = descriptors + bytes(thunk_blob) + bytes(name_blob)
    return blob, (base_rva, len(descriptors))


# ==========================================================================
# Fixture catalogue
# ==========================================================================
def fixtures() -> list:
    return [
        FixtureSpec(
            filename="benign_tool.exe",
            description="Ordinary console utility: standard sections, broad import "
                        "table, low entropy, no suspicious strings.",
            imports={
                "KERNEL32.dll": [
                    "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
                    "GetLastError", "HeapAlloc", "HeapFree", "GetStdHandle",
                    "GetCommandLineW", "ExitProcess", "GetModuleHandleW",
                    "MultiByteToWideChar", "WideCharToMultiByte", "FormatMessageW",
                    "SetFilePointerEx", "GetFileSizeEx", "FlushFileBuffers",
                ],
                "msvcrt.dll": [
                    "printf", "malloc", "free", "memcpy", "strlen", "fopen",
                    "fclose", "fprintf", "exit",
                ],
                "USER32.dll": ["MessageBoxW", "LoadStringW"],
            },
            strings=[
                "usage: benign_tool [options] <file>",
                "Could not open input file: %s",
                "benign_tool version 1.2.0",
                "Copyright (C) 2026 Example Software Ltd",
                "--help    show this message",
            ],
        ),

        FixtureSpec(
            filename="packed_dropper.exe",
            description="UPX-style packed dropper: packer section names, "
                        "high-entropy body, minimal imports, download strings.",
            dll_characteristics=0x0000,          # no ASLR, no DEP
            timestamp=0x7FFFFFF0,                # future-dated
            sections=[
                SectionSpec("UPX0", 0xE0000080, entropy_fill=0x400),    # R|W|X, uninit
                SectionSpec("UPX1", 0xE0000040, entropy_fill=0x3000),   # R|W|X packed body
                SectionSpec(".rsrc", 0xC0000040),
            ],
            imports={
                "KERNEL32.dll": [
                    "LoadLibraryA", "GetProcAddress", "VirtualAlloc",
                    "VirtualProtect", "ExitProcess",
                ],
            },
            strings=[
                "http://185.199.110.153/stage2.bin",
                "hxxp-placeholder-not-a-live-host",
                "UPX!",
                "$Info: This file is packed with the UPX executable packer",
            ],
            overlay=_pseudo_random(0x2000, seed=42),
        ),

        FixtureSpec(
            filename="injector_sim.exe",
            description="Process-injection loader: full VirtualAllocEx / "
                        "WriteProcessMemory / CreateRemoteThread chain, hollowing "
                        "primitives, TLS callbacks.",
            dll_characteristics=0x0100,
            tls_callbacks=2,
            imports={
                "KERNEL32.dll": [
                    "OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                    "CreateRemoteThread", "VirtualProtectEx", "ResumeThread",
                    "SetThreadContext", "GetThreadContext", "CreateProcessA",
                    "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
                    "LoadLibraryA", "GetProcAddress", "VirtualAlloc", "VirtualProtect",
                ],
                "ntdll.dll": [
                    "NtUnmapViewOfSection", "NtQueryInformationProcess",
                    "NtSetInformationThread", "RtlCreateUserThread",
                ],
                "ADVAPI32.dll": [
                    "OpenProcessToken", "LookupPrivilegeValueA", "AdjustTokenPrivileges",
                ],
            },
            strings=[
                "explorer.exe",
                "SeDebugPrivilege",
                "\\\\.\\pipe\\msagent_7f",
                "Global\\MSCTF_7731A2",
                "CheckRemoteDebuggerPresent",
                "NtSetInformationThread",
                "DebugActiveProcess",
                "ProcessDebugPort",
            ],
        ),

        FixtureSpec(
            filename="ransomware_sim.exe",
            description="Ransomware simulant: crypto chain, shadow-copy deletion "
                        "commands, extortion note text, file enumeration.",
            dll_characteristics=0x0000,
            imports={
                "KERNEL32.dll": [
                    "FindFirstFileW", "FindNextFileW", "FindClose", "CreateFileW",
                    "ReadFile", "WriteFile", "MoveFileExW", "DeleteFileW",
                    "CreateProcessW", "GetLogicalDriveStringsW", "SetFileAttributesW",
                ],
                "ADVAPI32.dll": [
                    "CryptAcquireContextW", "CryptGenKey", "CryptEncrypt",
                    "CryptGenRandom", "CryptDestroyKey",
                ],
                "SHELL32.dll": ["ShellExecuteW", "SHGetFolderPathW"],
            },
            strings=[
                "vssadmin.exe delete shadows /all /quiet",
                "wbadmin delete catalog -quiet",
                "bcdedit /set {default} recoveryenabled no",
                "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
                "wmic shadowcopy delete",
                "--- ALL YOUR FILES HAVE BEEN ENCRYPTED ---",
                "Your files have been encrypted with a strong algorithm.",
                "To recover your files you must pay the ransom in bitcoin.",
                "Contact us at: recovery7731@protonmail-example.test",
                "Your personal decryption key ID: %s",
                "http://examplec2decoy7731abcdefghijklmnop.onion/pay",
                ".locked",
                "README_RESTORE_FILES.txt",
            ],
        ),

        FixtureSpec(
            filename="stealer_sim.exe",
            description="Information stealer simulant: browser credential stores, "
                        "DPAPI, clipboard, keylogging, HTTP exfiltration.",
            dll_characteristics=0x0100,
            imports={
                "KERNEL32.dll": [
                    "CreateFileW", "ReadFile", "WriteFile", "GetComputerNameW",
                    "LoadLibraryA", "GetProcAddress",
                ],
                "USER32.dll": [
                    "GetAsyncKeyState", "GetKeyboardState", "GetForegroundWindow",
                    "GetWindowTextW", "OpenClipboard", "GetClipboardData",
                    "SetWindowsHookExW", "GetDC",
                ],
                "CRYPT32.dll": ["CryptUnprotectData"],
                "ADVAPI32.dll": ["CredEnumerateW", "CredReadW", "GetUserNameW"],
                "WININET.dll": [
                    "InternetOpenW", "InternetConnectW", "HttpOpenRequestW",
                    "HttpSendRequestW", "InternetReadFile",
                ],
                "GDI32.dll": ["BitBlt", "CreateCompatibleBitmap", "CreateCompatibleDC"],
            },
            strings=[
                "\\Google\\Chrome\\User Data\\Default\\Login Data",
                "\\Mozilla\\Firefox\\Profiles\\logins.json",
                "\\Microsoft\\Edge\\User Data\\Default\\Web Data",
                "wallet.dat",
                "POST /gate.php HTTP/1.1",
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "Content-Type: application/x-www-form-urlencoded",
                "panel7731-example-decoy.test",
                "Global\\StealerMutex7731",
                "bc1qexampledecoyaddressnotrealxxxxxxxxxxx",
            ],
        ),
    ]


def main(outdir: str = "samples") -> int:
    target = Path(outdir)
    target.mkdir(parents=True, exist_ok=True)

    print("MalSight synthetic PE fixtures")
    print("These are INERT: entry point is a single `ret`. No payload, no logic.")
    print("-" * 72)

    manifest = []
    for spec in fixtures():
        blob = build_pe(spec)
        path = target / spec.filename
        path.write_bytes(blob)
        manifest.append("{0}  {1:>8,} bytes  crc32={2:08x}".format(
            spec.filename.ljust(24), len(blob), zlib.crc32(blob)))
        print("  wrote {0:<24} {1:>8,} bytes   {2}".format(
            spec.filename, len(blob), spec.description[:52]))

    readme = target / "README.md"
    readme.write_text(
        "# MalSight test fixtures\n\n"
        "Synthetic, **inert** PE files generated by `tests/make_fixtures.py`.\n\n"
        "Each file is a structurally valid PE whose entry point is a single `ret`\n"
        "(0xC3). They contain no payload, no shellcode and no executable logic -\n"
        "only header structures, an import table of names that are never called,\n"
        "and marker strings. Their purpose is to exercise MalSight's detectors\n"
        "without handling real malware.\n\n"
        "Network indicators inside them point at reserved/example hosts and are\n"
        "decoys; they are not live infrastructure.\n\n"
        "Regenerate with:\n\n    python tests/make_fixtures.py\n\n"
        "## Files\n\n```\n" + "\n".join(manifest) + "\n```\n",
        encoding="utf-8",
    )
    print("-" * 72)
    print("Wrote {0} fixtures and README.md to {1}/".format(len(manifest), target))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "samples"))
