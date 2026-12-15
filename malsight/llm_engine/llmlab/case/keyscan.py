"""Key-shape scanner used by the web console and integrity checks (sub-phase 1.6b).

KEY_RES is identical to KEY_RES in llmlab.case.build (a test asserts this).
One exception: exact OpenSSH public-key algorithm names that start with "sk-" are
removed before counting. Captured SSH handshakes contain them in plain text. They
are not API keys. Only the full names with the @openssh.com suffix are removed, so
a real key or a bare "sk-ssh-..." string is still counted.
"""
import re

KEY_RES = [re.compile(p) for p in (
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{10,}", r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}",
    r"(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}", r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}")]

SSH_ALGORITHM_RE = re.compile(
    r"(?<![A-Za-z0-9])sk-(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))"
    r"(?:-cert-v01)?@openssh\.com")


def count_keys(text: str) -> int:
    text = SSH_ALGORITHM_RE.sub(" ", text)
    return sum(len(rx.findall(text)) for rx in KEY_RES)
