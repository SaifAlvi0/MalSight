# YARA rules

## Built-in rules

The built-in rule file is **generated** on every analysis run from
`malsight/tools/yara_rules.py`, and is written to
`data/generated/malsight_builtin.yar` — not here.

This directory is for operator-authored rules only, so it can safely be mounted
read-only in a hardened deployment (the shipped `docker-compose.yml` does
exactly that). If it is not writable and the generated file cannot be produced,
MalSight falls back to evaluating the same rule declarations in-process rather
than losing signature coverage.

The rules are declared once, in Python, because two consumers read them:

* the native path compiles the generated `.yar` with libyara;
* the fallback path evaluates the same declarations directly in Python.

Maintaining a hand-written `.yar` alongside a Python matcher would guarantee
the two drift apart and silently disagree about the same sample. Generating one
from the other makes that impossible.

To add a built-in rule, add a `Rule(...)` entry to `yara_rules.py`.

## Your own rules

Drop any `.yar` file in this directory. It is compiled alongside the built-ins
whenever `yara-python` or the `yara` CLI is available, and matches appear in the
evidence table marked as analyst-authored.

```yara
rule My_Campaign_Tracker : campaign
{
    meta:
        author  = "you"
        description = "Infrastructure from the March incident"
        severity = "high"      // informational | low | medium | high | critical
        weight   = "3.0"       // influence on the evidence assessment
        attack_technique = "T1071.001"
        family = "Acme Stealer"

    strings:
        $a = "panel.example.test" nocase wide ascii
        $b = { 48 8B 05 ?? ?? ?? ?? 48 85 C0 }

    condition:
        any of them
}
```

The `severity`, `weight`, `attack_technique` and `family` meta fields are read
by MalSight. Without them a match defaults to medium severity and weight 1.5.

**One caveat:** the pure-Python fallback matcher understands MalSight's own rule
declarations, not arbitrary YARA syntax. If `yara-python` is not installed, your
rules are *not* evaluated — and the evidence table says so explicitly rather
than skipping them silently. Install it with `pip install yara-python`.
