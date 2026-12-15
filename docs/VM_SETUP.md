# Setting up the VMware detonation VM

MalSight's `vmware` backend runs a sample inside an isolated Windows VM and
records what it actually does with Sysmon. This guide prepares the
**Windows 10 x64** VM for that. It takes about an hour, once.

> **Before any live malware:** get written approval from your supervisor or
> institution. Everything below can be set up and tested with harmless files
> (notepad.exe). The first real sample is a separate, deliberate decision.

MalSight refuses to detonate unless the VM passes an isolation check on every
run. Check the VM at any time with:

```bash
.\.python312\python.exe main.py vm-check --vmx "E:\Virtual machines\windows\Windows 10 x64.vmx"
```

---

## Part 1 - prepare the guest (network still on)

Do this **first**, while the VM can still download things. Power the VM on and
log in.

1. **VMware Tools** - VM menu → *Install VMware Tools*, run the installer,
   reboot. MalSight cannot drive the guest without it.
2. **Analysis account** - a local account, e.g. `analyst`, with a password.
   Use a throw-away password that you use nowhere else.
3. **Automatic logon** for that account (Sysinternals *Autologon*, or
   `netplwiz` → untick *Users must enter a user name and password*). Samples
   run in the logged-in desktop session.
4. **Sysmon** - download *Sysmon* from Microsoft Sysinternals and a community
   configuration (SwiftOnSecurity's `sysmonconfig-export.xml` or Olaf
   Hartong's `sysmon-modular`). In an administrator prompt:

   ```
   sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```

   Check that *Event Viewer → Applications and Services → Microsoft → Windows
   → Sysmon → Operational* is filling up.
5. **Microsoft Defender, inside the guest only** - in *Windows Security*,
   turn off Tamper Protection, then Real-time protection (or disable it via
   Group Policy). Otherwise Defender deletes the sample before it runs. Never
   do this on your own computer.
6. **Windows Update** - pause updates for the longest period offered, so the
   snapshot does not start patching mid-analysis.
7. Create the folder `C:\malsight`.

## Part 2 - isolate the VM (VM powered off)

8. **Shut the VM down.**
9. Let MalSight make the `.vmx` changes (a backup is written first):

   ```bash
   .\.python312\python.exe main.py vm-harden --vmx "E:\Virtual machines\windows\Windows 10 x64.vmx"
   .\.python312\python.exe main.py vm-harden --vmx "E:\Virtual machines\windows\Windows 10 x64.vmx" --apply
   ```

   The first command only shows the plan. It disconnects the **NAT** adapter
   and disables shared folders, copy, paste and drag-and-drop.
10. **VMware → Edit → Virtual Network Editor** (administrator):
    select **VMnet3**, make it **Host-only**, and **untick "Connect a host
    virtual adapter to this network"**. Without a host adapter, the guest
    cannot reach your computer at all.
11. In the VM's settings, make sure the remaining network adapter is on
    **VMnet3** and that no USB devices are connected.
12. Run `vm-check` again. It must say **SAFE TO DETONATE IN**.

Optional, recommended: put the **Kali** VM on VMnet3 as well and run
INetSim on it, with the Windows guest's DNS and gateway pointed at it. Malware
that finds no network often does nothing; INetSim answers its DNS and HTTP
requests so the behaviour shows up in Sysmon. Install INetSim on Kali
*before* moving it to VMnet3.

## Part 3 - snapshot

13. Power the VM on, let it log in automatically, wait a minute.
14. **VM → Snapshot → Take Snapshot**, name it exactly **`clean-baseline`**.
    Every detonation starts from, and returns to, this snapshot.

## Part 4 - connect MalSight

The VMware backend needs MalSight running **on Windows** (the local / VS Code
run on port 8001), not in Docker: Docker cannot reach VMware Workstation.

Add to `E:\Malsight\.env` yourself - do not paste the password into a chat:

```
MALSIGHT_DYNAMIC_BACKEND=vmware
MALSIGHT_VMX_PATH=E:\Virtual machines\windows\Windows 10 x64.vmx
MALSIGHT_VMRUN_PATH=C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe
MALSIGHT_VM_SNAPSHOT=clean-baseline
MALSIGHT_VM_USER=analyst
MALSIGHT_VM_PASSWORD=<the guest account's password>
MALSIGHT_DYNAMIC_TIMEOUT=120
```

`python main.py status` should now list `vmware   ready`.

## Part 5 - test with a harmless file first

Analyse `C:\Windows\System32\notepad.exe`. On its investigation page choose
**Dynamic analysis…**, type an approval note, and submit. Expect a couple of
minutes: revert, boot, copy, run, wait, collect, revert. The **Behaviour** tab
should show Sysmon events for `notepad.exe` marked *observed*, and the VM
should be back at `clean-baseline` afterwards.

Only after that works, and with approval, use a real sample (uploaded as its
encrypted `.zip`).

## What MalSight does on every detonation

1. Re-checks isolation from the `.vmx`; refuses if anything changed.
2. Checks the `clean-baseline` snapshot exists.
3. Requires the approval note recorded with the request.
4. Reverts, starts, waits for VMware Tools, clears the Sysmon log.
5. Copies the sample in, runs it, waits `MALSIGHT_DYNAMIC_TIMEOUT` seconds.
6. Exports the Sysmon log, copies it out, keeps only the sample's process tree.
7. **Always** powers off and reverts - also when any step fails.

If a revert ever fails, MalSight logs `FAILED TO REVERT THE ANALYSIS VM` and
the investigation shows `reverted: false`. Revert it by hand immediately.

---

## Ubuntu host (VMware Workstation 17.6.4 for Linux) - set up 13 Dec 2026

The guide above was written on Windows. On the Ubuntu laptop (kernel 7.0) the same VM runs
under VMware Workstation for Linux. What was different, in order:

1. **Install** (your step, needs sudo): `chmod +x VMware-Workstation-Full-17.6.4-*.bundle`, then
   `sudo ./VMware-Workstation-Full-17.6.4-*.bundle`. Licence: *Personal Use*.
2. **Kernel drivers.** `vmnet` builds; `vmmon` 17.6.4 does not build on kernel 7.0 (the kernel no
   longer reads `EXTRA_CFLAGS`; `del_timer_sync` became `timer_delete_sync` and `rdmsrl_safe`
   became `rdmsrq_safe`). `sh training/lab/vmware_linux/patch_vmmon.sh` patches a copy of VMware's own vmmon source into `~/vmware-fix/` (and writes the vmrun wrapper of step 3); then
   `sudo ~/vmware-fix/install-vmmon-fix.sh` (keeps the original as `vmmon.tar.orig`). Run it again
   after every kernel update.
3. **vmrun needs `libxml2.so.2`**; Ubuntu 26.04 only has `libxml2.so.16`. VMware ships its own
   copy, so `~/vmware-fix/vmrun` is a two-line wrapper that points vmrun at it. In `.env`:
   `MALSIGHT_VMRUN_PATH=/home/deadsec/vmware-fix/vmrun`.
4. **The VM** was copied (not moved) from `D:\Virtual machines\windows` to
   `/mnt/e/VMs/win10-sandbox/` (D: stays untouched as the backup). `vm-harden --apply` was run on
   the copy; the second adapter (VMnet3, which does not exist on Ubuntu) was **removed**, so the
   guest has no network at all. `vm-check`: **SAFE TO DETONATE IN**.
5. **Guest preparation** (Sysmon 15.3 with SwiftOnSecurity's config, PowerShell script-block
   logging on, Windows Firewall off, Defender real-time / tamper / cloud / sample submission off)
   was done inside the guest; then the snapshot **`clean-baseline`** was taken with Windows running
   (a revert resumes a running desktop in about 5 s).
6. **`.env`** (you fill in the login): `MALSIGHT_VMX_PATH=/mnt/e/VMs/win10-sandbox/Windows 10 x64.vmx`,
   `MALSIGHT_VM_SNAPSHOT=clean-baseline`, `MALSIGHT_VM_USER`, `MALSIGHT_VM_PASSWORD`.
   `python main.py status` must show `vmware   ready`.
7. **Run MalSight locally, not in Docker,** for live detonations:
   `MALSIGHT_DYNAMIC_BACKEND=vmware .venv/bin/python main.py serve --host 127.0.0.1 --port 8001`.
   The trained models must be in the local `data/models/` too (copied 13 Dec: `ember2024/` from
   `~/runs/pe_tuned`, the EMBER 2018 model from `/mnt/e/Malsight/data/models`).

Fixes made in MalSight while doing this (all in git): `vmrun` is exempt from the 6 GB per-tool
memory ceiling (the VM process maps the guest's RAM); `vmrun start` no longer waits on the output
pipe the VM process keeps open (it hung for the full 10-minute timeout); revert retries for a few
seconds after a hard stop; a guest that does not come up is reverted and booted once more; a failed
detonation is not retried every round.

**Before every demo** (learned 15 Dec 2026): charger plugged in; E: mounted (`ls /mnt/e/VMs`); VMware
Workstation **window open but the VM's tab closed** (without the window the VM freezes, with the tab
open the revert is refused); MalSight on port 8001. MalSight opens the window itself if needed and
restarts a frozen VM.

**Ransomware and FIM inside the VM:** see [DYNAMIC_RANSOMWARE.md](DYNAMIC_RANSOMWARE.md).
Test programs: `.venv/bin/python training/lab/build_dynamic_lab.py` (compiles them inside the VM),
then `.venv/bin/python training/lab/eval_dynamic_lab.py` (detonates each one live).
