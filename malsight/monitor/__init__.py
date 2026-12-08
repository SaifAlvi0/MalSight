"""
MalSight :: behaviour monitoring (Mode B).

MalSight's own detection engines, as opposed to the external analysis tools:

* :mod:`fim`         - file integrity monitoring: a signed baseline of every
                       watched file and the changes against it.
* :mod:`ransomware`  - a weighted behaviour score over the FIM event stream.
* :mod:`sensor`      - the watcher that runs on a monitored machine and streams
                       events to the MalSight server.
* :mod:`service`     - the server side: stores events, runs the detector,
                       raises alerts and hands suspicious files to the agent.
* :mod:`simulator`   - a harmless ransomware simulator and benign workloads
                       for safe demonstration and evaluation.

"The monitor detects, the agent explains."
"""
