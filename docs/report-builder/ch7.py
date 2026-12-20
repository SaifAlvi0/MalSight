"""Chapter 7: Business Plan. Qualitative only: no market figures are given
that the project has not measured or sourced."""


def ch7_blocks():
    return [
        ("cover", 7, "Business Plan"),
        ("h1", "Chapter 7: Business Plan"),
        ("p", "This chapter outlines how MalSight could be offered as a product after the project. It describes "
              "the market and the strategy for entering it, compares MalSight with the kinds of tools that "
              "security teams already use, describes the products and services that could be offered, and ends "
              "with a SWOT analysis. The plan is an outline for a small start-up or a university spin-off, and "
              "it gives no revenue figures, because none have been tested with customers."),

        ("h2", "7.1 Market Analysis & Strategy"),
        ("p", "Ransomware and other malware remain a daily problem for organisations of every size, and the "
              "number of analysts has not grown at the same pace. Large companies buy endpoint detection and "
              "response (EDR) and SIEM products and employ teams to run them. Small and medium organisations, "
              "universities, hospitals and local service providers often have one or two people responsible for "
              "security, and they need a tool that tells them what a suspicious file does and why it was "
              "flagged, without sending their files to a foreign cloud service."),
        ("bullets", [
            "The target market is small and medium SOC teams, managed security service providers (MSSPs), "
            "university and government computer emergency response teams, and cyber security training labs in "
            "Pakistan and the region.",
            "MalSight offers them one workstation that analyses a file with explained evidence, watches "
            "important folders for ransomware, and keeps every sample and result on the customer's own machine.",
            "The business model is open core. The analysis platform stays free and open, and paid licences add "
            "support, rule and model updates, and features for teams. It would be introduced in two phases:",
            (1, "Phase 1: offer the platform to universities and training labs for teaching malware analysis, "
             "where its live trace and explanations are most useful."),
            (1, "Phase 2: offer a supported edition to MSSPs and SOC teams, with several sensors per server, "
             "user accounts and forwarding of alerts to their SIEM."),
            "It would reach customers through an open-source release with documentation, security conferences "
            "and university networks, and partnerships with local MSSPs.",
        ]),

        ("h2", "7.2 Competitive Analysis"),
        ("p", "MalSight sits between public analysis services, which are easy to use but receive the customer's "
              "files, and enterprise platforms, which are complete but costly and need a team to run them. Table "
              "7.1 compares it with these groups of products in general terms."),
        ("table", "Comparison of MalSight with existing product groups", [
            "Feature", "Online scanners and public sandboxes", "Self-hosted sandbox (CAPEv2)",
            "Enterprise EDR / SIEM", "MalSight"], [
            ["Where samples go", "To the provider's cloud", "Stay on site", "Usually to the vendor's cloud",
             "Stay on the workstation"],
            ["Explanation of the verdict", "Engine names or raw reports", "Raw behaviour logs", "Alert and rule "
             "name", "Evidence, SHAP features and agent trace"],
            ["Ransomware detection", "Per sample only", "Generic signatures", "Yes, vendor-internal",
             "Own engines in both modes"],
            ["File integrity monitoring", "No", "No", "Yes in SIEM products", "Signed baseline and decoys"],
            ["Alert leads to file analysis", "No", "No", "Manual", "Automatic hand-off to the agent"],
            ["Effort to set up", "None", "High", "High", "One Docker command; VM set-up for live runs"],
            ["Cost", "Free tier, paid plans", "Free, open source", "High", "Free core; paid support"],
        ], [1.3, 1.35, 1.25, 1.25, 1.35]),
        ("p", "The comparison shows the gap MalSight aims at: explained results and ransomware detection on the "
              "customer's own machine, with little effort to set up. It does not replace an EDR on every "
              "endpoint or a full SIEM, and it is meant to work beside them."),

        ("h2", "7.3 Products/Services Description"),
        ("p", "MalSight can be offered as three products built on the same code."),
        ("bullets", [
            "MalSight Workstation is the analysis platform as it exists now, delivered as Docker images. It "
            "analyses Windows programs, Office documents, PDF files and scripts, explains each verdict, and runs "
            "approved samples in the customer's own isolated VM.",
            "MalSight Sensor is the monitoring sensor. It watches chosen folders on a machine, "
            "plants decoy files and sends file events and new programs to the workstation.",
            "Paid services would cover installation and VM hardening, training courses on malware analysis built on the live "
            "trace, and regular updates of YARA rules, ransomware rules and the trained model.",
        ]),
        ("p", "A team edition would need the features listed as future work in Chapter 9, such as user accounts "
              "and roles, a token per sensor with TLS, and forwarding of alerts to an enterprise SIEM."),

        ("h2", "7.4 SWOT Analysis"),
        ("table", "SWOT analysis of MalSight", ["Strengths", "Weaknesses"], [
            ["Explains every verdict with traceable evidence; runs offline; own ransomware and FIM engines "
             "measured with low false alarms; open and reproducible build",
             "No login or user roles yet; analysis VM has no network, so command-and-control traffic is not "
             "seen; evaluated on 55 real samples only; small team"],
            ["**Opportunities**", "**Threats**"],
            ["Few small organisations can afford enterprise EDR; demand for security training labs; data "
             "protection rules that discourage sending files abroad; growth of AI-enabled malware",
             "Large vendors adding explanations to their products; malware that detects the VM and stays "
             "quiet; the effort needed to keep rules and models current"],
        ], [3.25, 3.25]),
        ("p", "The strengths that matter most for the first customers are explanation and keeping data on site. "
              "The weaknesses that must be fixed before a paid release are user accounts and a network for the "
              "analysis VM, and both are part of the future work in Chapter 9."),
    ]
