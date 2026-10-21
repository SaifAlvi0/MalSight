"""
MalSight :: synthetic EMBER-format fixture generator.

The real EMBER corpus is several gigabytes. This produces a small file in the
*exact same* JSON Lines schema so the adapter, the feature mapping and the
training path can be exercised in CI and on a laptop without the download.

It is a **format fixture, not a substitute for the dataset**. A model trained
on it has learned this generator, exactly as the synthetic bootstrap corpus
does. Its only job is to prove the EMBER code path works end to end before
someone spends an hour downloading the real thing.

    python tests/make_ember_fixture.py [outdir] [--count N]
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

BENIGN_DLLS = {
    "KERNEL32.dll": ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
                     "GetLastError", "HeapAlloc", "HeapFree", "GetStdHandle",
                     "MultiByteToWideChar", "GetModuleHandleW", "ExitProcess"],
    "msvcrt.dll": ["printf", "malloc", "free", "memcpy", "strlen", "fopen"],
    "USER32.dll": ["MessageBoxW", "LoadStringW", "GetDC"],
    "GDI32.dll": ["TextOutW", "CreateFontW"],
}
MALICIOUS_DLLS = {
    "KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread", "VirtualProtectEx", "SetThreadContext",
                     "ResumeThread", "CreateToolhelp32Snapshot", "Process32First",
                     "LoadLibraryA", "GetProcAddress", "VirtualAlloc"],
    "ntdll.dll": ["NtUnmapViewOfSection", "NtQueryInformationProcess",
                  "NtSetInformationThread"],
    "ADVAPI32.dll": ["OpenProcessToken", "AdjustTokenPrivileges",
                     "LookupPrivilegeValueA", "CryptEncrypt", "CryptGenKey"],
    "WININET.dll": ["InternetOpenA", "InternetReadFile", "URLDownloadToFileA"],
    "USER32.dll": ["GetAsyncKeyState", "GetForegroundWindow", "SetWindowsHookExW"],
}


def _histogram(rng: random.Random, high_entropy: bool) -> list:
    if high_entropy:
        return [rng.randint(900, 1100) for _ in range(256)]
    base = [rng.randint(0, 40) for _ in range(256)]
    for index in range(0x20, 0x7F):          # ASCII-heavy, lower entropy
        base[index] += rng.randint(300, 900)
    base[0] += rng.randint(8000, 20000)      # padding nulls
    return base


def _sections(rng: random.Random, malicious: bool) -> dict:
    if malicious and rng.random() < 0.55:
        names = ["UPX0", "UPX1", ".rsrc"]
        entropies = [7.0 + rng.random() * 0.9, 7.2 + rng.random() * 0.7, 4.0]
        props = [["CNT_CODE", "MEM_EXECUTE", "MEM_READ", "MEM_WRITE"],
                 ["CNT_INITIALIZED_DATA", "MEM_EXECUTE", "MEM_READ", "MEM_WRITE"],
                 ["CNT_INITIALIZED_DATA", "MEM_READ"]]
    else:
        names = [".text", ".rdata", ".data", ".rsrc"]
        entropies = [6.0 + rng.random() * 0.7, 4.5 + rng.random(),
                     3.0 + rng.random(), 4.0 + rng.random()]
        props = [["CNT_CODE", "MEM_EXECUTE", "MEM_READ"],
                 ["CNT_INITIALIZED_DATA", "MEM_READ"],
                 ["CNT_INITIALIZED_DATA", "MEM_READ", "MEM_WRITE"],
                 ["CNT_INITIALIZED_DATA", "MEM_READ"]]

    sections = []
    for name, entropy, prop in zip(names, entropies, props):
        size = rng.randrange(0x400, 0x40000, 0x200)
        sections.append({
            "name": name,
            "size": size,
            "entropy": round(entropy, 4),
            "vsize": int(size * (rng.uniform(4, 12) if malicious and "UPX" in name
                                 else rng.uniform(1.0, 1.2))),
            "props": prop,
        })
    return {"entry": sections[0]["name"], "sections": sections}


def make_record(index: int, malicious: bool, rng: random.Random) -> dict:
    imports = dict(MALICIOUS_DLLS if malicious else BENIGN_DLLS)
    if malicious:
        # Not every malicious sample carries the full API surface.
        for dll in list(imports):
            if rng.random() < 0.25:
                imports.pop(dll)
        if not imports:
            imports = {"KERNEL32.dll": MALICIOUS_DLLS["KERNEL32.dll"][:4]}

    dll_characteristics = []
    if rng.random() < (0.3 if malicious else 0.93):
        dll_characteristics.append("DYNAMIC_BASE")
    if rng.random() < (0.35 if malicious else 0.95):
        dll_characteristics.append("NX_COMPAT")

    is_dll = rng.random() < 0.2
    characteristics = ["EXECUTABLE_IMAGE"] + (["DLL"] if is_dll else [])

    return {
        "sha256": "{0:064x}".format(rng.getrandbits(256)),
        "md5": "{0:032x}".format(rng.getrandbits(128)),
        "appeared": "2018-{0:02d}".format(rng.randint(1, 12)),
        "label": 1 if malicious else 0,
        "histogram": _histogram(rng, high_entropy=malicious and rng.random() < 0.5),
        "byteentropy": [rng.randint(0, 500) for _ in range(256)],
        "strings": {
            "numstrings": rng.randint(80, 400) if malicious else rng.randint(600, 4000),
            "avlength": round(rng.uniform(5, 12), 3),
            "printabledist": [rng.randint(0, 200) for _ in range(96)],
            "printables": rng.randint(2000, 60000),
            "entropy": round(rng.uniform(4.5, 6.5), 4),
            "paths": rng.randint(0, 8),
            "urls": rng.randint(1, 9) if malicious else rng.randint(0, 2),
            "registry": rng.randint(2, 14) if malicious else rng.randint(0, 3),
            "MZ": rng.randint(0, 4),
        },
        "general": {
            "size": rng.randrange(20_000, 900_000),
            "vsize": rng.randrange(30_000, 1_200_000),
            "has_debug": int(rng.random() < 0.4),
            "exports": 0 if not is_dll else rng.randint(1, 40),
            "imports": sum(len(v) for v in imports.values()),
            "has_relocations": int(rng.random() < 0.7),
            "has_resources": rng.randint(0, 8),
            "has_signature": int(rng.random() < (0.05 if malicious else 0.55)),
            "has_tls": int(rng.random() < (0.3 if malicious else 0.05)),
            "symbols": 0,
        },
        "header": {
            "coff": {
                "timestamp": (rng.randrange(0, 500_000) if malicious and rng.random() < 0.3
                              else rng.randrange(1_400_000_000, 1_600_000_000)),
                "machine": "AMD64",
                "characteristics": characteristics,
            },
            "optional": {
                "subsystem": "WINDOWS_GUI" if rng.random() < 0.5 else "WINDOWS_CUI",
                "dll_characteristics": dll_characteristics,
                "magic": "PE32_PLUS" if rng.random() < 0.6 else "PE32",
                "major_image_version": rng.randint(0, 6),
                "major_linker_version": rng.randint(6, 14),
                "minor_linker_version": rng.randint(0, 30),
                "sizeof_code": rng.randrange(1000, 200_000),
                "sizeof_headers": 1024,
            },
        },
        "section": _sections(rng, malicious),
        "imports": imports,
        "exports": (["DllRegisterServer"] if is_dll and malicious and rng.random() < 0.4
                    else ["Func{0}".format(i) for i in range(rng.randint(0, 12))]
                    if is_dll else []),
        "datadirectories": [
            {"name": "IMPORT_TABLE", "size": 500, "virtual_address": 0x2000},
            {"name": "CLR_RUNTIME_HEADER",
             "size": 72 if rng.random() < 0.1 else 0, "virtual_address": 0x3000},
        ],
    }


def main(outdir: str = "data/ember_fixture", count: int = 2000,
         seed: int = 20260101, label_noise: float = 0.04) -> int:
    rng = random.Random(seed)
    target = Path(outdir)
    target.mkdir(parents=True, exist_ok=True)
    path = target / "train_features_fixture.jsonl"

    malicious_share = 0.5
    with open(path, "w", encoding="utf-8") as handle:
        for index in range(count):
            malicious = rng.random() < malicious_share
            record = make_record(index, malicious, rng)
            # Real corpora are not trivially separable. Without noise the forest
            # reaches accuracy 1.0 and then asserts certainty on inputs it has
            # no basis for - the same trap the synthetic bootstrap corpus had.
            if rng.random() < label_noise:
                record["label"] = 1 - record["label"]
            handle.write(json.dumps(record) + "\n")
        # EMBER's training set contains unlabelled rows (label -1); include a
        # few so the adapter's skip path is genuinely exercised.
        for index in range(max(1, count // 20)):
            record = make_record(count + index, rng.random() < 0.5, rng)
            record["label"] = -1
            handle.write(json.dumps(record) + "\n")

    print("Wrote {0}".format(path))
    print("  {0:,} labelled + {1:,} unlabelled records".format(count, max(1, count // 20)))
    print("\nThis is a FORMAT fixture, not the EMBER dataset. It proves the code")
    print("path works; it teaches the model nothing about real malware.")
    print("\n  python main.py train --dataset ember --data-path {0}".format(target))
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("outdir", nargs="?", default="data/ember_fixture")
    parser.add_argument("--count", type=int, default=2000)
    args = parser.parse_args()
    raise SystemExit(main(args.outdir, args.count))
