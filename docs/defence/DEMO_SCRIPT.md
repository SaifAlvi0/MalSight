# MalSight live demonstration: script

**Defence, 21 December 2026** · Saif Ur Rehman Alvi (233629) · Usaid Riaz (233662) ·
Supervisor: Mr Abdul Qadeer

**Length:** about 7 minutes, shown after slide 14 ("Live demonstration").
**Who does what:** one person drives the mouse, the other speaks. Swap at step 4 if you like.
**What is live and what is recorded:** the static analysis (step 1) and the Monitor (step 5) run
live. A VM run takes 3 to 4 minutes, so steps 3 and 4 open VM runs that MalSight recorded
earlier. Say so openly: "this run was recorded on 19 December; it takes about three minutes".

---

## A. One hour before (checklist)

1. **Start MalSight** in a terminal (keep this terminal open, do not close it). `systemd-inhibit`
   stops the laptop from sleeping in the middle of an analysis:
   ```bash
   cd ~/MalSight && systemd-inhibit --what=sleep:idle --why="MalSight analysis" env MALSIGHT_DYNAMIC_BACKEND=vmware MALSIGHT_DYNAMIC_TIMEOUT=60 MALSIGHT_CAPA_TIMEOUT=180 .venv/bin/python main.py serve --host 127.0.0.1 --port 8001
   ```
   Also: Settings, Power, turn Automatic Suspend off while plugged in.
2. **Start the Monitor sensor** in a second terminal (keep it open):
   ```bash
   cd ~/MalSight && .venv/bin/python main.py sensor ~/malsight-lab --server http://127.0.0.1:8001
   ```
   It prints `[baseline] verified ... (132 files, 12 decoys)`.
3. Open Firefox at **http://127.0.0.1:8001**, light theme, zoom 125% (Ctrl and +).
4. Open these **tabs** in this order, so you only click between tabs:
   - Tab 1: `http://127.0.0.1:8001/submit` (Static analysis page)
   - Tab 2: `http://127.0.0.1:8001/run/RUN-a117362057fe` (PromptLock, finished static run, the backup for step 1)
   - Tab 3: `http://127.0.0.1:8001/run/RUN-ac493a658f3f` (PromptLock, recorded VM run)
   - Tab 4: `http://127.0.0.1:8001/run/RUN-18ae941f62a7` (real ransomware, recorded VM run)
   - Tab 5: `http://127.0.0.1:8001/monitor`
5. Check the Monitor page says **Sensors online 1 / 1**.
6. Keep the file manager open at `~/Desktop/malware_test/`. The two zips used:
   - PromptLock: `e24fe0dd0bf8d3943d9c4282f172746af6b0787539b371e6626bdb86605ccd70.zip`
   - Ransomware for step 4 (not uploaded live): `06f6df0f5e37620beb9e3e24a8d0f7742e7d5db7d0f8c1bd4fc10a869443e4e4.zip`
7. Turn off notifications (Do Not Disturb). Close the VMware window: the demo does not detonate
   anything live.
8. Do one **dry run** of steps 1 to 6.

**Safety (say it if asked):** the zips stay encrypted (password `infected`). MalSight opens them
in memory, seals the sample in its AES-256-GCM vault, and never runs it on this laptop. Running
happens only inside the isolated Windows VM, with no network, after an analyst approves it.

---

## B. The demonstration

### Step 1. Live static analysis of PromptLock (about 1.5 min) · Tab 1

**Do:** On the "Static analysis" page, choose the PromptLock zip, leave the archive password as
`infected`, click **Analyse**. The investigation page opens with **"Analysing the sample"**.

**Say:**
> "This is PromptLock, the first ransomware that asks an AI model to write its attack code. We
> upload it exactly as researchers share it: an encrypted zip. MalSight opens it in memory and
> never runs it here.
>
> What you see now is our agent at work. It does not run every tool. Each step says what it is
> checking and why. After each round it scores whether the evidence is enough to decide: 0.45
> for how clearly the evidence separates malicious from benign, 0.30 for coverage, 0.25 for
> volume. When the score passes 0.72 it stops."

**Point at:** a step line such as "Looking for AI services and code-writing prompts" with its
small "source" label, and the "Technical details" fold under it.

**Expected:** finishes in about 20 to 50 seconds; the page reloads with the verdict.
**If it takes longer than one minute:** say "while it finishes, here is the same sample's
completed run", and switch to **Tab 2**.

### Step 2. The verdict and why (about 1.5 min) · same page (or Tab 2)

**Point at, in this order:**
1. **Verdict: malicious, 83 / 100**, and the decisive finding at the top.
2. **Narrative** tab: only the executive summary is open. Click **"What the evidence shows"**,
   then click one finding (for example the AI-prompt or ransom-note finding) to open its source.
3. **ATT&CK** tab: the techniques it mapped.
4. **Classification** tab: our own EMBER2024 model and the SHAP explanation.
5. **Agent trace** tab: the sufficiency bar of the last round.

**Say:**
> "The verdict comes from our correlation engine, not from one tool. Every finding has its
> source and weight. The ML model is ours, trained on 352,464 Windows programs, and SHAP shows
> which features moved the score. When the model and the evidence disagree, the evidence wins
> and the page says so."

### Step 3. PromptLock in the VM: the stand-in AI service (about 1 min) · Tab 3

**Do:** open the **Behaviour (observed)** tab, scroll to the AI-service section.

**Say:**
> "This run was recorded on 19 December. MalSight ran PromptLock in our isolated Windows VM,
> which has no network at all. PromptLock tries to reach an AI model at a fixed address. Inside
> the VM we answer as that AI service, with harmless replies, and record every request.
> PromptLock sent **50 prompts** to the model `gpt-oss:20b`, asking for Lua scripts. Nothing it
> received was harmful, so it encrypted nothing. We ran it twice, on 17 and 19 December, and
> got the same 50 prompts both times."

### Step 4. Real ransomware caught by our behaviour engine (about 1.5 min) · Tab 4

**Do:** open the **Behaviour (observed)** tab. Show the risk score card, then the
"Where the score comes from" table, then the files-per-second chart and the rules list.

**Say:**
> "This is a real ransomware sample from our test set, recorded in the VM on 19 December. Our
> own behaviour engine reads the events from our collector inside the VM. Its verdict:
> **Ransomware, 92 out of 100**. The sample encrypted **494 files** by writing encrypted copies
> and deleting the originals, touched **24 of our decoy files** and dropped **124 ransom
> notes**. MalSight reached its verdict **6.8 seconds** after the encryption started, when
> **14 files** had been hit. After the run the VM was restored to its clean snapshot.
>
> No single signal decides. The table shows the points: file impact, encryption, decoys, notes,
> and how many categories agree. Entropy alone would raise false alarms on zip files and
> Office saves; we also require the file header to be destroyed."

### Step 5. Monitor mode, live (about 45 s) · Tab 5

**Do:** show **Sensors online 1 / 1** and the baseline (132 files, 12 decoys). Then in a
terminal run:
```bash
echo "defence demo" > ~/malsight-lab/defence_demo.txt
```
Wait a few seconds: the event appears in the **Event timeline** (the page refreshes itself).
Afterwards you may delete the file: `rm ~/malsight-lab/defence_demo.txt` (also shows up).

**Say:**
> "Mode B watches a real machine instead of a sample. The sensor keeps a signed fingerprint of
> every file and plants decoys. Every change reaches the server within seconds, and our
> ransomware engine scores it. In our tests it caught 40 of 40 attacks by our test programs
> with no false alarms in 40 benign runs. The monitor detects; the agent explains."

**Then show the analysis VM as a sensor:** in the Alerts table, open the critical alert
**"Ransomware behaviour on analysis VM (MS-2026-BGCS0)"**.

> "The analysis VM is monitored too. It has no network, so its sensor reports after each run.
> This is the real ransomware from step 4: the Monitor detected it 5.1 seconds after the first
> suspicious change, with 4 files lost, and it also caught the files it dropped in the Startup
> folder for persistence."

**Do not** run ransomware or the simulator on the laptop.

### Step 6. Report (about 30 s) · Tab 2 or Tab 3

**Do:** choose **PDF**, click **Export report**, open the downloaded PDF and scroll once.

**Say:**
> "Everything ends in a report an analyst can hand over: verdict, evidence, ATT&CK techniques,
> indicators and recommended actions."

Then return to the slides (slide 15, limitations).

---

## C. If something goes wrong

| Problem | What to do |
|---|---|
| Page does not load | Check terminal 1 is still running; if not, run the start command again (A.1), wait 10 s, reload |
| Static analysis slow | Switch to Tab 2 (finished run) and continue; say it is the same sample |
| Monitor shows offline | Check terminal 2; restart the sensor (A.2); it reconnects within 30 s |
| Upload refused | Check the password is `infected`; use Tab 2 instead |
| Anything else | Use the screenshots in `docs/defence/shots/` or the backup video, and keep talking |

---

## D. Likely questions, short honest answers

**"Isn't this just integrating tools?"**
"The tools are evidence sources. What we built: the agent that chooses tools and decides when
the evidence is enough; the correlation engine that decides the verdict; our own trained models;
the ransomware behaviour engine with 15 rules; file integrity monitoring with signed baselines
and decoys; and the AI-malware lab. That is 36,099 lines of our own Python and 8,114 lines of
tests. Every tool also has an internal fallback parser."

**"Where is the AI?"**
"In the agent's decisions and in our trained ML models. The narrative is written by our own
local engine from stored evidence; we do not send samples to an AI service."

**"Why not run the sample live?"**
"A VM run takes three to four minutes, so we show runs MalSight recorded. We can start one now
if you want; it is approved per sample and the VM is restored afterwards."

**"How many real samples did you test?"**
"64 received, 55 in scope. Static analysis flagged 53 of 55. 43 ran fully in the VM. All 21
ransomware and all 12 remote-access trojans were flagged. We missed two: a 69 MB signed program
and a 274-byte script."

**"What did not work?"**
"Seven samples deleted their own event log in the VM, so their verdict rests on static
evidence. Some samples detect the VM or need the internet, which our VM does not have. The
fileless-malware engine is future work."

**"Why did you remove VirusTotal?"**
"MalSight's verdict never depended on it, and the free API needs an outside account. We kept the
analysis fully local."
