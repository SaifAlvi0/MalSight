# Sending MalSight alerts to Wazuh

MalSight detects and explains. Wazuh is a SIEM: it collects alerts from many
products in one dashboard. This connects the two.

```
MalSight  ->  data/logs/wazuh-alerts.json  ->  Wazuh agent  ->  Wazuh manager + rules  ->  dashboard
```

**Status.** The export, the rules and the tests are done. It has **not** been
connected to a running Wazuh server yet, so describe it as "Wazuh-ready", not
"integrated with Wazuh", until step 5 below has worked.

## What is sent

| Event (`malsight.kind`) | When | Main fields |
|---|---|---|
| `verdict` | an analysis finishes | file, SHA-256, verdict, score, family, ATT&CK techniques, run ID |
| `detection` | an engine caught something in the VM | findings, rules (RDX-...), time to detect, files lost |
| `monitor_alert` | a folder sensor raised an alert | host, title, summary, techniques |

Not sent: file contents, and indicators recovered from strings (they need an
analyst's review first). The analysis VM stays without a network; only the
host writes this file.

## Steps

1. In `.env`: `MALSIGHT_WAZUH_EXPORT=1`, then restart MalSight.
2. Optional: export the runs already stored: `python main.py wazuh-export`.
3. On the Wazuh **manager**, copy `integrations/wazuh/malsight_rules.xml` to
   `/var/ossec/etc/rules/` and restart the manager.
4. On the computer with MalSight, install the Wazuh **agent**, add
   `integrations/wazuh/ossec-agent.conf` to its configuration and restart it.
   The agent must be able to read the log file and enter its folders.
5. Check: run `python main.py wazuh-export --test`. In the dashboard, search
   for `rule.groups: malsight`. One "wazuh-connection-test.exe" event should appear.

To check the rules without the dashboard, paste one line of the log file into
`/var/ossec/bin/wazuh-logtest` on the manager.

## Alert levels

| Rule | Level | Meaning |
|---|---|---|
| 100501 | 3 | analysed, nothing serious |
| 100502 | 7 | suspicious file |
| 100503 | 12 | malicious file |
| 100511 / 100512 | 10 / 13 | high / critical detection in the VM |
| 100513 | 14 | ransomware behaviour (T1486) |
| 100514 | 13 | ran commands written by an AI service (T1059) |
| 100521 / 100522 | 11 / 14 | high / critical folder-monitor alert |

The log starts a new file at 20 MB and keeps one old copy (`.json.1`).
