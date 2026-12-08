"""
Fetch the pinned native analysis tools into .toolcache/ for the Docker build.

Every file is pinned to an official release URL and a SHA-256 digest; a file
whose digest does not match is deleted, never used. Downloads are split into
parallel byte ranges because GitHub release traffic is often throttled per
connection, and partial pieces resume across runs.

    python3 tools_fetch.py                      # Docker set (+ YARA-Forge rules)
    python3 tools_fetch.py --install-rules      # YARA-Forge rules only
    python3 tools_fetch.py --install-linux      # local run on Linux, outside Docker
    .python312\\python.exe tools_fetch.py --install-windows  # local Windows run
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import sys
import urllib.request
from pathlib import Path

CACHE = Path(__file__).resolve().parent / ".toolcache"
PIECES = 12

# name -> (filename, url, sha256)
TOOLS = {
    "capa": (
        "capa-v9.4.0-linux.zip",
        "https://github.com/mandiant/capa/releases/download/v9.4.0/capa-v9.4.0-linux.zip",
        "07800a1d20a21eb18fc98716e2ae81b668e0c9a04defd588c8aa17ea3d3281e4",
    ),
    "floss": (
        "floss-v3.1.1-linux.zip",
        "https://github.com/mandiant/flare-floss/releases/download/v3.1.1/floss-v3.1.1-linux.zip",
        # GitHub publishes no digest for this release; pinned at first fetch.
        "40c05a869f34f7e2417b17ca290cc54bd3671ee1f0a2d9bd5103284c01a54666",
    ),
    # Community YARA rules: YARA-Forge's "core" package (5,134 curated rules
    # from Malpedia, Signature Base, ESET, Mandiant and others, tuned for few
    # false positives). Installed to rules/yara/ by install_yara_rules().
    # GitHub publishes this digest with the release.
    "yara-forge": (
        "yara-forge-rules-core-20261101.zip",
        "https://github.com/YARAHQ/yara-forge/releases/download/20261101/yara-forge-rules-core.zip",
        "c6d6915f8253bb8e9a8e282e67ae9a45d42587c1349f8bd7f7167bee651c783b",
    ),
    # Static unpacking (`upx -d` decompresses; nothing is executed). GitHub
    # publishes this digest with the release.
    "upx": (
        "upx-5.0.2-amd64_linux.tar.xz",
        "https://github.com/upx/upx/releases/download/v5.0.2/upx-5.0.2-amd64_linux.tar.xz",
        "ddc2654063fe4dc80d95b420788494e4db078ebb01a650692d623b5a9906e61e",
    ),
    "die": (
        "die_3.21_Debian_13_amd64.deb",
        "https://github.com/horsicq/DIE-engine/releases/download/3.21/die_3.21_Debian_13_amd64.deb",
        "47ed1299fe0fcdf3549e4077573db9651c228144b22a372729eb014548332fcd",
    ),
    # Windows builds, for running MalSight locally (outside Docker).
    "capa-win": (
        "capa-v9.4.0-windows.zip",
        "https://github.com/mandiant/capa/releases/download/v9.4.0/capa-v9.4.0-windows.zip",
        "670ab1a58b81f59cb57533bf4021ac1e7033fbe9b5d5cc180f796976081e3bb5",
    ),
    "floss-win": (
        "floss-v3.1.1-windows.zip",
        "https://github.com/mandiant/flare-floss/releases/download/v3.1.1/floss-v3.1.1-windows.zip",
        # no published digest; pinned at first fetch
        "6c71089b8c629c69424b042769f1565f71adc6cd24b2f8d3713c96fa7fdac2fb",
    ),
    "die-win": (
        "die_win64_portable_3.21_x64.zip",
        "https://github.com/horsicq/DIE-engine/releases/download/3.21/die_win64_portable_3.21_x64.zip",
        "078f2934f267392247f9c7b759a1c2457a48bc2000b25b80c2f129955ee4a3b9",
    ),
    "ghidra": (
        "ghidra_12.1.4_PUBLIC_20260921.zip",
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
        "Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip",
        "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
    ),
    # Java for Ghidra on Windows. Microsoft's build is Authenticode-signed, so
    # Smart App Control lets it run; the digest is the one Microsoft publishes
    # next to the file (<url>.sha256sum.txt).
    "jdk-win": (
        "microsoft-jdk-21.0.13.0.2-windows-x64.zip",
        "https://aka.ms/download-jdk/microsoft-jdk-21.0.13.0.2-windows-x64.zip",
        "c5706a9cf482ef1a0622a86eea5b13d557b07f04554572af061e2d02b58c0f99",
    ),
}


def _final_url_and_size(url: str) -> tuple[str, int]:
    request = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "malsight-toolfetch"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.geturl(), int(response.headers["Content-Length"])


def _fetch_piece(url: str, part: Path, start: int, end: int) -> None:
    have = part.stat().st_size if part.exists() else 0
    want = end - start + 1
    if have >= want:
        return
    request = urllib.request.Request(url, headers={
        "Range": "bytes={0}-{1}".format(start + have, end),
        "User-Agent": "malsight-toolfetch",
    })
    with urllib.request.urlopen(request, timeout=120) as response, open(part, "ab") as out:
        while True:
            chunk = response.read(1 << 16)
            if not chunk:
                break
            out.write(chunk)


# Training corpora (features only - no binaries). Kept under data/, which git
# and the Docker build context both ignore.
DATASETS = {
    "ember2018": (
        "ember_dataset_2018_2.tar.bz2",
        "https://ember.elastic.co/ember_dataset_2018_2.tar.bz2",
        None,   # Elastic publishes no digest; integrity is checked by bz2 on extract
    ),
}
DATASET_DIR = Path(__file__).resolve().parent / "data" / "datasets"


def fetch(name: str) -> Path:
    if name in DATASETS:
        filename, url, digest = DATASETS[name]
        # The dataset host stalls when a client opens many connections at once.
        return fetch_url(filename, url, digest, DATASET_DIR, pieces=4)
    filename, url, digest = TOOLS[name]
    return fetch_url(filename, url, digest, CACHE)


def fetch_url(filename: str, url: str, digest, directory: Path,
              pieces: int = PIECES) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename
    if target.exists() and (digest is None or _sha256(target) == digest):
        print("[ok]   {0} already cached".format(filename))
        return target

    final_url, size = _final_url_and_size(url)
    step = -(-size // pieces)
    ranges = [(i, i * step, min(size, (i + 1) * step) - 1) for i in range(pieces)
              if i * step < size]
    parts = [directory / "{0}.part{1:02d}".format(filename, i) for i, _, _ in ranges]
    print("[get]  {0}  {1:.1f} MB in {2} pieces".format(filename, size / 1e6, len(ranges)))

    attempts = 0
    while True:
        attempts += 1
        with cf.ThreadPoolExecutor(max_workers=len(ranges)) as pool:
            futures = [pool.submit(_fetch_piece, final_url, part, start, end)
                       for (_, start, end), part in zip(ranges, parts)]
            errors = [f.exception() for f in futures if f.exception()]
        if not errors:
            break
        if attempts >= 6:
            raise SystemExit("{0}: giving up after {1} attempts: {2}".format(
                filename, attempts, errors[0]))
        print("[retry] {0}: {1}".format(filename, errors[0]))

    with open(target, "wb") as out:
        for part in parts:
            out.write(part.read_bytes())
    actual = _sha256(target)
    if target.stat().st_size != size or (digest and actual != digest):
        target.unlink()
        raise SystemExit("{0}: SHA-256 mismatch (got {1}) - deleted".format(filename, actual))
    for part in parts:
        part.unlink()
    print("[done] {0}  sha256={1}".format(filename, actual))
    return target


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


WIN_DIR = Path(__file__).resolve().parent / ".tools" / "win"
ENV_FILE = Path(__file__).resolve().parent / ".env"


RULES_DIR = Path(__file__).resolve().parent / "rules" / "yara"


def install_yara_rules() -> Path:
    """Unpack the pinned YARA-Forge core rules into rules/yara/.

    MalSight loads every .yar there; files named yara-forge* are treated as
    community rules (weighted by their score, family taken from the rule).
    rules/ is mounted into the container, so Docker sees them without a rebuild.
    """
    import zipfile

    archive = fetch("yara-forge")
    target = RULES_DIR / "yara-forge-core.yar"
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        target.write_bytes(zf.read("packages/core/yara-rules-core.yar"))
    print("[rules] {0} ({1:,} bytes)".format(target, target.stat().st_size))
    return target


CONTAINER_IMAGE = "malsight:1.0"
_ENV_KEYS = ("MALSIGHT_CAPA_PATH", "MALSIGHT_FLOSS_PATH", "MALSIGHT_DIE_PATH",
             "MALSIGHT_GHIDRA_HEADLESS", "MALSIGHT_JAVA_HOME", "MALSIGHT_TOOL_CONTAINER_IMAGE")


def install_windows() -> None:
    """Set up every native tool for running MalSight directly on Windows.

    * DIE: the Windows build, used directly.
    * Ghidra: unpacked, with Microsoft's signed JDK 21 beside it (no system
      Java needed; nothing is installed outside the project).
    * capa and FLOSS: their Windows builds are unsigned PyInstaller bundles
      that Smart App Control blocks, so they run from the MalSight Docker
      image instead (MALSIGHT_TOOL_CONTAINER_IMAGE) - the same pinned Linux
      binaries, in an isolated throwaway container. Build the image first
      (docker compose build); Docker must be running during analyses.
      Do not disable Smart App Control to get around this.

    Only MalSight's tool keys are rewritten in .env; other lines are kept.
    """
    import subprocess
    import zipfile

    WIN_DIR.mkdir(parents=True, exist_ok=True)
    for name, dest_name, marker in (("die-win", "die", "diec.exe"),
                                    ("ghidra", "ghidra", "analyzeHeadless.bat"),
                                    ("jdk-win", "jdk", "java.exe")):
        dest = WIN_DIR / dest_name
        if any(dest.rglob(marker)):
            print("[ok]   {0} already unpacked in {1}".format(dest_name, dest))
            continue
        archive = fetch(name)
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
        print("[unpacked] {0} -> {1}".format(archive.name, dest))

    def first(pattern: str) -> Path:
        hits = sorted(WIN_DIR.rglob(pattern))
        if not hits:
            raise SystemExit("could not find {0} under {1}".format(pattern, WIN_DIR))
        return hits[0]

    diec = first("diec.exe")
    java = first("java.exe")
    settings = {
        "MALSIGHT_DIE_PATH": diec,
        "MALSIGHT_GHIDRA_HEADLESS": first("analyzeHeadless.bat"),
        "MALSIGHT_JAVA_HOME": java.parent.parent,
        "MALSIGHT_TOOL_CONTAINER_IMAGE": CONTAINER_IMAGE,
    }
    for label, argv in (("DIE", [str(diec), "--version"]), ("Java", [str(java), "-version"])):
        try:
            ok = subprocess.run(argv, capture_output=True, timeout=120, shell=False).returncode == 0
        except OSError:
            ok = False
        print("[{0}] {1} {2} on this host".format("ok" if ok else "warn", label,
                                                  "runs" if ok else "does NOT run"))

    try:
        image = subprocess.run(["docker", "image", "inspect", CONTAINER_IMAGE],
                               capture_output=True, timeout=60, shell=False).returncode == 0
    except OSError:
        image = False
    print("[{0}] capa and FLOSS will run from {1}{2}".format(
        "ok" if image else "warn", CONTAINER_IMAGE,
        "" if image else " - start Docker and run `docker compose build` first"))

    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in _ENV_KEYS]
    lines += ["{0}={1}".format(key, value) for key, value in settings.items()]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for key, value in settings.items():
        print("[env] {0}={1}".format(key, value))


LINUX_DIR = Path(__file__).resolve().parent / ".tools" / "linux"
_LINUX_ENV_KEYS = _ENV_KEYS + ("MALSIGHT_UPX_PATH",)


def _unzip_keeping_modes(archive: Path, dest: Path) -> None:
    """Extract a zip and restore the Unix permission bits it records.

    ``zipfile`` drops them, which would leave Ghidra's launch scripts and the
    capa / FLOSS binaries non-executable.
    """
    import zipfile

    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = Path(zf.extract(info, dest))
            mode = (info.external_attr >> 16) & 0o777
            if mode and not info.is_dir():
                target.chmod(mode)


def install_linux() -> None:
    """Set up every native tool for running MalSight directly on Linux.

    * capa, FLOSS and UPX: the pinned Linux release binaries, unpacked into
      .tools/linux/bin and run natively.
    * Ghidra: unpacked into .tools/linux/ghidra; it runs on the host's JDK 21
      (Ubuntu: openjdk-21-jdk-headless - it needs javac, not only java).
    * Detect It Easy: its Linux build needs Qt 5, which Ubuntu 26.04 no longer
      ships, so it runs from the MalSight Docker image instead
      (MALSIGHT_TOOL_CONTAINER_IMAGE) in the same isolated throwaway container
      used for capa and FLOSS on Windows. Build the image first
      (docker compose build). A host that has `diec` on PATH uses that instead.

    Every archive is checked against its pinned SHA-256 before use. Only
    MalSight's tool keys are rewritten in .env; other lines are kept, and
    Windows line endings are normalised.
    """
    import os
    import shutil
    import subprocess
    import tarfile

    bin_dir = LINUX_DIR / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    for name, binary in (("capa", "capa"), ("floss", "floss")):
        target = bin_dir / binary
        archive = fetch(name)
        if not target.is_file():
            _unzip_keeping_modes(archive, bin_dir)
        target.chmod(0o755)
        print("[ok]   {0} -> {1}".format(name, target))

    upx = bin_dir / "upx"
    archive = fetch("upx")
    if not upx.is_file():
        with tarfile.open(archive) as tf:
            member = next(m for m in tf.getmembers() if m.name.endswith("/upx") and m.isfile())
            with tf.extractfile(member) as src, open(upx, "wb") as out:
                shutil.copyfileobj(src, out)
    upx.chmod(0o755)
    print("[ok]   upx -> {0}".format(upx))

    ghidra_dir = LINUX_DIR / "ghidra"
    archive = fetch("ghidra")
    if not any(ghidra_dir.rglob("analyzeHeadless")):
        _unzip_keeping_modes(archive, ghidra_dir)
        print("[unpacked] {0} -> {1}".format(archive.name, ghidra_dir))
    headless = sorted(p for p in ghidra_dir.rglob("analyzeHeadless") if p.parent.name == "support")[0]

    javac = shutil.which("javac")
    java_home = Path(os.path.realpath(javac)).parent.parent if javac else None
    if java_home is None:
        print("[warn] no JDK found (javac). Ghidra needs JDK 21:")
        print("       sudo apt install openjdk-21-jdk-headless   then rerun this command")

    settings = {
        "MALSIGHT_CAPA_PATH": bin_dir / "capa",
        "MALSIGHT_FLOSS_PATH": bin_dir / "floss",
        "MALSIGHT_UPX_PATH": upx,
        "MALSIGHT_GHIDRA_HEADLESS": headless,
    }
    if java_home is not None:
        settings["MALSIGHT_JAVA_HOME"] = java_home
    if not shutil.which("diec"):
        settings["MALSIGHT_TOOL_CONTAINER_IMAGE"] = CONTAINER_IMAGE

    checks = [("capa", [str(bin_dir / "capa"), "--version"]),
              ("FLOSS", [str(bin_dir / "floss"), "--version"]),
              ("UPX", [str(upx), "--version"])]
    if java_home is not None:
        checks.append(("Java", [str(java_home / "bin" / "java"), "-version"]))
    for label, argv in checks:
        try:
            ok = subprocess.run(argv, capture_output=True, timeout=120, shell=False).returncode == 0
        except OSError:
            ok = False
        print("[{0}] {1} {2} on this host".format("ok" if ok else "warn", label,
                                                  "runs" if ok else "does NOT run"))

    if "MALSIGHT_TOOL_CONTAINER_IMAGE" in settings:
        try:
            image = subprocess.run(["docker", "image", "inspect", CONTAINER_IMAGE],
                                   capture_output=True, timeout=60, shell=False).returncode == 0
        except OSError:
            image = False
        print("[{0}] Detect It Easy will run from {1}{2}".format(
            "ok" if image else "warn", CONTAINER_IMAGE,
            "" if image else " - run `docker compose build` first"))

    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    lines = [line.rstrip("\r") for line in lines
             if line.split("=", 1)[0].strip() not in _LINUX_ENV_KEYS]
    lines += ["{0}={1}".format(key, value) for key, value in settings.items()]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ENV_FILE.chmod(0o600)
    for key, value in settings.items():
        print("[env] {0}={1}".format(key, value))


if __name__ == "__main__":
    CACHE.mkdir(exist_ok=True)
    if sys.argv[1:] and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        raise SystemExit(0)
    if sys.argv[1:] == ["--install-windows"]:
        install_windows()
        raise SystemExit(0)
    if sys.argv[1:] == ["--install-linux"]:
        install_linux()
        raise SystemExit(0)
    unknown = [name for name in sys.argv[1:] if name not in TOOLS]
    if unknown:
        raise SystemExit("unknown tool(s): {0}. Known: {1}. See --help.".format(
            ", ".join(unknown), ", ".join(TOOLS)))
    if sys.argv[1:] == ["--install-rules"]:
        install_yara_rules()
        raise SystemExit(0)
    wanted = sys.argv[1:] or [name for name in TOOLS if not name.endswith("-win")]
    with cf.ThreadPoolExecutor(max_workers=len(wanted)) as pool:
        for future in [pool.submit(fetch, name) for name in wanted]:
            future.result()
    if not sys.argv[1:]:
        install_yara_rules()
