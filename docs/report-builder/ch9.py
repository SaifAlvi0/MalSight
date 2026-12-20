"""Chapter 9: Conclusion & Future Enhancements. Only completed work is
claimed; future work is limited to industry-level improvements."""


def ch9_blocks():
    return [
        ("cover", 9, "Conclusion & Future Enhancements"),
        ("h1", "Chapter 9: Conclusion & Future Enhancements"),
        ("p", "This chapter states what the project achieved, reviews its weak points honestly, records the "
              "lessons learnt during the two semesters, and lists the improvements that would bring MalSight "
              "closer to an industry product."),

        ("h2", "9.1 Achievements & Improvements"),
        ("p", "MalSight began in FYP-I as a static analysis and classification framework. After the supervisor's "
              "feedback that the project only integrated tools, FYP-II added detection methods of the project's "
              "own, and every one of them was measured. The main achievements are:"),
        ("bullets", [
            "An orchestrator agent analyses Windows programs, Office documents, PDF files and scripts with 14 "
            "static evidence sources, measures whether the evidence is sufficient, runs further tools only to "
            "close named gaps, and shows every step live with the reason, the command and the result.",
            "A tuned XGBoost model trained on EMBER2024 with a split by time reached a ROC AUC of 0.9970 on "
            "150,356 later test files and caught 94.4% of the malware with 0.84% false alarms. SHAP shows the "
            "five features behind each score.",
            "The file integrity monitoring engine keeps an HMAC-signed baseline, plants decoy files and maps "
            "changes to ATT&CK. A replaced or edited baseline is noticed.",
            "The ransomware engine detected 40 of 40 simulated attacks in monitoring mode with no false alarm "
            "in 40 benign workloads, where an entropy-only detector raised 30. Requiring header loss together "
            "with an entropy rise is what removed the false alarms on archives and Office files.",
            "The behaviour engine, with its own ETW collector in the VM, judged all 16 attack runs as "
            "ransomware and none of 10 benign runs, and recorded 1,788,146 kernel events with none lost.",
            "The AI-malware lab answers AI-enabled samples from a stand-in service inside a VM that has no "
            "network, and links each answer to the commands and files that follow (21 of 21 test runs "
            "correct).",
            "On 55 real malware samples MalSight flagged 53 statically, and 43 were fully detonated in the "
            "isolated VM with no harm to the host.",
            "Every VM run is replayed into the monitoring console as the sensor win10-sandbox. The real "
            "ransomware sample 06f6df0f raised a critical alert there 5.1 s after its first suspicious change, "
            "with 4 files lost and 507 encrypted in total.",
        ]),
        ("p", "The evaluation also improved the system. A real sample that filled the host drive led to the "
              "free-disk guard, a VM left running led to the power-off check, and a rule that fired on "
              "legitimate debuggers led to the requirement for independent confirmation. Each fix has a test."),

        ("h2", "9.2 Critical Review"),
        ("p", "The biggest limit is that the analysis VM has no network. Command-and-control traffic and any "
              "behaviour that needs a real AI service are not observed, and the AI-malware lab was tested only "
              "with the project's own programs, never with real AI-enabled malware. Seven real samples removed "
              "their event log, so their behaviour was lost and their verdict rests on static evidence. Samples "
              "that detect the VM may stay quiet: an Umbral Stealer sample started only one process. Scripts are "
              "analysed statically but not run."),
        ("p", "The detection engines were tested with harmless programs written for this project, and the "
              "thresholds were checked on the same programs. Their results show that the engines work as "
              "designed, not how often they would catch real ransomware in the wild. The one real ransomware "
              "run replayed into the console is a single case, not a rate. In the same way, 55 real "
              "samples are enough to show that the platform works from upload to report, but not to give a "
              "general detection rate."),
        ("p", "Two limits concern the platform itself. The console has no login and relies on listening on "
              "127.0.0.1 and refusing cross-site requests, and all sensors share one token over plain HTTP. The "
              "EMBER2024 model also scores small unsigned benign programs high (t_benign.exe scores 0.96), "
              "probably because the benign files in the dataset are mostly mainstream signed software. This is "
              "reported and the threshold was not moved to hide it."),

        ("h2", "9.3 Lessons Learnt"),
        ("p", "The first lesson was about evaluation. A split by time is stricter than a random split, because "
              "the model has to score malware from weeks it has never seen. With the threshold fixed on "
              "validation data and the test set used only once, it gave numbers we could defend. Measuring false alarms on ordinary work taught us more than "
              "the detection rate did: the entropy-only detector caught every attack too, and only the benign "
              "workloads showed that it was unusable."),
        ("p", "The second lesson was about safety. Live malware does things a test program never does, such as "
              "filling a disk or leaving a VM running, and the controls for those cases only came after the "
              "first real runs. Keeping samples in encrypted archives, opening them only in memory, and asking "
              "for an approval before every detonation meant that these surprises never reached the host."),
        ("p", "The third lesson was about scope. Integrating tools is not enough for a final year project, and "
              "the supervisor's feedback pushed us to design and measure our own engines. Writing the "
              "detection rules as data (YAML and Sigma) and testing each rule with a harmless simulation made "
              "them much easier to change and to explain at the defence."),

        ("h2", "9.4 Future Enhancements/Recommendations"),
        ("p", "The following improvements would turn MalSight into a product that a SOC team could deploy:"),
        ("bullets", [
            "A simulated internet on an isolated network for the analysis VM, so that command-and-control "
            "traffic and requests to AI services can be observed safely.",
            "Treating a destroyed event log as evidence in its own right, and longer, user-like runs against "
            "samples that check for a VM.",
            "User accounts with roles, so that only senior analysts can approve live runs, and an audit of each "
            "user's actions.",
            "A token per sensor and TLS between sensors and the server, so that sensors can run on other "
            "machines across a network.",
            "Forwarding alerts to an enterprise SIEM such as Wazuh, and receiving files from it for "
            "investigation.",
            "A larger and more recent set of real samples, including AI-enabled malware, to measure detection "
            "rates in general.",
            "Regular retraining of the model on newer data, and adding signed but small benign programs to the "
            "training set to reduce the false alarms described in Section 9.2.",
        ]),
        ("p", "MalSight shows that an agent which explains its choices, a trained model and behaviour engines of "
              "the project's own can work together in one platform on a single workstation, and that each part "
              "can be measured openly. The improvements above are the steps from a final year project to a tool "
              "for daily use."),
    ]
