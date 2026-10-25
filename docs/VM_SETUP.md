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

Optional, recommended: put the **Ubuntu** VM on VMnet3 as well and run
INetSim on it, with the Windows guest's DNS and gateway pointed at it. Malware
that finds no network often does nothing; INetSim answers its DNS and HTTP
requests so the behaviour shows up in Sysmon. Install INetSim on Ubuntu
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
