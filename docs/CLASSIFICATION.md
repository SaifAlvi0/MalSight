# Malware classification: category and family

MalSight decides three things about a file, in this order and with separate evidence:

1. **Verdict**: malicious, suspicious, benign or unknown. Decided by the correlation engine (evidence weight, the EMBER2024 model, corroborated behaviour, reputation). **The classification engine does not change it.**
2. **Category**: what kind of malware it is (ransomware, information stealer, RAT, and so on).
3. **Family**: which malware it is (Akira, AsyncRAT, and so on). This step is stricter than the category: only family-specific evidence counts.

Code: `malsight/intel/classifier.py`. Rules: `rules/classification/` (`taxonomy.yaml`, `indicators.yaml`, `categories.yaml`). Tests: `tests/test_classifier.py`. Evaluation: `training/eval_classification.py`.

## 1. Where it runs

The engine runs inside every investigation, not as a separate tool. The orchestrator runs the tools, then the ML model (PE files only), then `correlation.correlate()`. Once the verdict is decided, `correlate()` calls `classifier.classify()`.

The result goes to four places:
- **Database:** `malware_classifications`, one row per run, with the full result in `payload`. `analysis_runs.malware_family` holds the short label, for example "Akira (Ransomware)".
- **Agent trace:** a `classify_malware` step with the reasoning.
- **Reports:** a "Malware classification" section in HTML, PDF and JSON (key `malware_classification`).
- **Investigation page:** a "Malware classification" panel in the Narrative tab.

Runs analysed before the engine existed are classified from their stored evidence with `python main.py reclassify` (it re-runs no tool and opens no sample).

## 2. What each evidence source contributes

| Source | What it sees | How MalSight uses it | Limitation |
|---|---|---|---|
| YARA, community rules from YARA-Forge core | Byte patterns and strings written for one family | The only evidence that names a family. A rule from a second author counts as an independent source | String rules miss repacked or rebuilt variants. Hunting rules (`SUSP`, `HKTL`, `GEN`) describe a technique, not a family, and are ignored for families |
| YARA, MalSight's own rules | Ransom-note text, shadow-copy deletion, keylogger and injection API sets | Indicators for a category | A string in a file is a capability, not an observed action |
| capa (and MalSight's fallback rules) | Capabilities found in code, with ATT&CK and MBC tags | Indicators for a category. capa's namespace says what the code can do | It finds what the code *could* do. Packed code hides capabilities |
| Dynamic analysis (VMware + Sysmon, guest FIM) | What the sample *did* | The most reliable layer (factor 1.0). The ransomware engines' own findings count; a plain process event does not | Many samples exit early or evade the VM. Projected events (the no-execution backend) count 0 |
| Threat intelligence (`intel_hashes.tsv`, optional) | A label for a known hash | Supports a family named by a signature. **A label alone never names a family** | Labels from AV vendors are noisy (see AVClass2) |
| EMBER2024 XGBoost model | 2,568 static PE features | Input to the **verdict** only, shown beside the classification. Not applied to scripts, Office files or PDFs | A binary malicious/benign score: it does not tell categories apart |

Sigma and Suricata answer a different question (log and network detection) and feed Mode B monitoring; they are not inputs to this classifier.

## 3. Taxonomy

21 categories (`taxonomy.yaml`): ransomware, information stealer, RAT, banking trojan, downloader, dropper, loader, backdoor, keylogger, spyware, botnet, cryptominer, worm, rootkit, wiper, credential stealer, file infector, exploit-related, trojan, other and unknown.

The category names follow the class vocabulary that AVClass2 and the EMBER2024 behaviour tags use.

54 families are registered with aliases and their established category. Rule names differ between authors (`SEKOIA_Rat_Win_Asyncrat`, `RUSSIANPANDA_Win_Mal_Xworm`, `ARKBIRD_SOLG_RAN_Medusalocker_Aug_2021_1`), so each family has an explicit alias list rather than a name guess. A family that is not registered can still be named when its rule says "Detects <Name> <class>".

## 4. Category scoring

- **Indicators.** An indicator is one underlying behaviour (`indicators.yaml`, 34 indicators plus 3 contradictions). Several tools can report the same behaviour. For example, capa's "delete volume shadow copies", the YARA rule `MalSight_Ransomware_ShadowDeletion` and a T1490 tag all describe the same strings. Each indicator therefore counts **once**, at the most reliable source that reported it. Each evidence item also backs only one indicator.
- **Source factor.** Observed in the VM 1.0, YARA 0.9, capa 0.8, threat intelligence 0.7, file structure and strings 0.6, projected 0.
- **Rule.** A rule (`categories.yaml`, 20 rules `MS-CLS-*`) fires when each `require` group has at least one indicator.
  - Score = sum of (indicator weight × source factor) over the distinct indicators matched.
  - Then subtract the contradictions: a known-good hash −10, a valid Authenticode signature −1.5, an installer toolchain −1, plus rule-specific ones (a ransom note contradicts "wiper").

**Confidence bands, and why they sit where they do:**

| Band | Condition | What it means in practice |
|---|---|---|
| High | net ≥ 6.0 **and** ≥ 2 evidence layers | At least two independent kinds of evidence, for example a family signature (3.6) plus a capa capability (2.4). One tool can never reach "high" on its own |
| Moderate | net ≥ 3.0 | One strong, specific indicator: a family signature (4 × 0.9 = 3.6), or an observed ransomware behaviour (5.0) |
| Low | require groups met, net > 0 | One generic indicator, for example keylogging seen only in strings (2.5 × 0.6 = 1.5) |
| Insufficient | require groups not met | No category is claimed |

These thresholds are design choices derived from the cases in the table. They were checked on the tests and on the stored runs (section 6). They were **not** fitted to a labelled dataset, because none large enough exists yet.

**Choosing the category.**
- The highest band wins, then the highest net score.
- "Trojan" and "other" are fallbacks, used only when no specific rule fires.
- When a family is attributed, its established category wins over a capability ranking. Example: Umbral's capabilities alone rank "RAT" first, but its own rule says stealer. The other category is still listed as secondary.
- If no rule fires, a **malicious** file is "Unknown malware" and a **suspicious** one stays unclassified. A **benign** file gets no category, whatever APIs it uses.

## 5. Family policy

- **Family-specific rules only.** A community YARA rule whose name or description matches a registered family, or a family rule MalSight wrote. Hunting and generic rules never count.
- **Independent sources = different rule authors.** Two LockBit rules from SIGNATURE_BASE are one source.
- **High:** at least 2 independent sources agree, and no rival family has equal support.
- **Moderate:** one rule for a registered family, or a rule whose description names the family.
- **Low:** the family is *not reported*. This covers a name taken only from a rule name, a threat-intelligence label alone, or two families with equal support (Babuk vs Qilin gives "Unknown", with both listed as candidates).
- A weaker rival family lowers the band by one step.
- **Category check.** A family is reported only when its known category matches the category the evidence supports, and only for malicious or suspicious files.
- Capabilities never name a family.

## 6. Evaluation (20 Dec 2026, `python training/eval_classification.py`)

Read-only, from the stored evidence of the latest run of each sample. Simulators are excluded, so only real malware is evaluated.

- **Samples:** 59 = 55 real malware (53 judged a threat) + 4 benign controls (`url.dll` and the benign lab programs).
- **Specific category for 39 of the 53 threats.** No specific category for 14 (26%): 1 "Unknown malware", 13 suspicious files left unclassified. Distribution: ransomware 22, RAT 7, trojan 4, loader 3, information stealer 2, backdoor 1.
- **Family named for 26 threats:** 5 high, 21 moderate. 27 have none.
- **Benign controls: 0 given a category, 0 given a family.** The two benign lab programs that the EMBER2024 model wrongly rates "suspicious" stay unclassified.
- **Independent ground truth: n = 2** (the ANY.RUN reports for Akira and Umbral). Category 2/2, family 2/2. **Two samples are not a measure of accuracy.** Add MalwareBazaar "signature" labels to `training/classification_labels.tsv` and re-run before quoting precision or recall.
- **Agreement with family signatures:** 26 of 26 samples with a family signature got that family. This is **circular** (the signature is the input), so it shows the policy works as designed. It does not show accuracy.

Before this engine, the same runs were labelled from 8 capability profiles. Akira was "Process injector", Umbral and StormKitty were "Remote access trojan", and there was no confidence, no category/family split and no matched-rule list.

## 7. Limitations

- **Ground truth is thin** (section 6). The confidence thresholds are reasoned and tested, not statistically calibrated.
- **Family attribution depends on community YARA coverage.** A repacked or brand-new family gets a category and "Unknown" family. That is by design, but coverage is limited.
- **Dynamic evidence is often missing:** samples exit early or detect the VM. Then the category rests on static evidence, and confidence says so (fewer layers).
- **Static capabilities are possibilities.** "Can encrypt files" is not "encrypted files". The report labels each indicator's layer.
- **No online threat intelligence:** the MalwareBazaar API needs a key, and the web pages are behind a CAPTCHA. `intel_hashes.tsv` is supported but empty.
- **Network-based categories are only reachable from strings and capabilities.** This covers botnet, worm and banking web-injects. The VM has no network, and there is no Suricata layer.

## 8. Commands

```bash
python -m pytest -q tests/test_classifier.py          # engine tests (27)
python -m pytest -q                                   # full suite
python main.py reclassify --dry-run                   # show label changes for stored runs
python main.py reclassify                             # store them (verdicts unchanged)
python training/eval_classification.py                # evaluation report
```

## 9. References

- YARA documentation: https://yara.readthedocs.io/. YARA-Forge rule packages (core = strictest quality filter): https://yarahq.github.io/ and https://github.com/YARAHQ/yara-forge
- capa and capa-rules (capabilities with ATT&CK and MBC mappings): https://github.com/mandiant/capa and https://github.com/mandiant/capa-rules
- MITRE ATT&CK: https://attack.mitre.org/. MITRE Malware Behavior Catalog (objectives and behaviours for labelling malware): https://github.com/MBCProject/mbc-markdown
- Sigma rules: https://github.com/SigmaHQ/sigma. Suricata: https://docs.suricata.io/
- MalwareBazaar (abuse.ch): https://bazaar.abuse.ch/. Malpedia family inventory: https://malpedia.caad.fkie.fraunhofer.de/
- Sebastián, Rivera and Caballero, "AVClass2: Massive Malware Tag Extraction from AV Labels", ACSAC 2020: https://arxiv.org/abs/2006.10615
- Joyce et al., "EMBER2024: A Benchmark Dataset for Holistic Evaluation of Malware Classifiers", KDD 2025: https://arxiv.org/abs/2506.05074
