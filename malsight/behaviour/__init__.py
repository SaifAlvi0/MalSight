"""
MalSight :: behaviour engine - ransomware detection from run-time telemetry.

Raw events -> features -> indicators -> rules -> risk score -> verdict. Each
object carries the ids of the events below it, so a verdict can be traced back
to what the kernel reported:

* :mod:`telemetry` joins the guest collector's ETW events with Sysmon's process
  records and resolves which process did what (process GUID, not bare pid);
* :mod:`features` turns them into facts and sliding-window features (5 s, 30 s,
  120 s) and recognises how files are encrypted (class A, B or C);
* :mod:`rules` evaluates the YAML rules in ``rules/ransomware``;
* :mod:`scoring` computes the 0-100 risk score, its breakdown and confidence;
* :mod:`engine` runs the whole chain over a recorded run. It is deterministic:
  the same recording always gives the same result.
"""
from malsight.behaviour.engine import analyse  # noqa: F401
