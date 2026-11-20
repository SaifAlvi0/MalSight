/* MalSight static test corpus - anti-analysis capability.
 *
 * INERT. `armed` is volatile and always 0. Expected findings: debugger
 * checks via API and via the PEB/NtQueryInformationProcess (T1622),
 * timing checks, the CPUID hypervisor bit, and references to virtual
 * machine and sandbox artefacts (T1497).
 */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>

static volatile int armed = 0;

typedef LONG (WINAPI *query_process_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static const char *VM_ARTEFACTS[] = {
    "VBoxService.exe", "VBoxTray.exe", "vmtoolsd.exe", "vmwaretray.exe",
    "SbieDll.dll", "HARDWARE\\ACPI\\DSDT\\VBOX__",
    "SOFTWARE\\VMware, Inc.\\VMware Tools",
};

static int debugger_present(void)
{
    BOOL remote = FALSE;
    ULONG_PTR port = 0;
    query_process_t query = (query_process_t)GetProcAddress(
        GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (query)
        query(GetCurrentProcess(), 7 /* ProcessDebugPort */, &port, sizeof port, NULL);
    return IsDebuggerPresent() || remote || port != 0;
}

static int timing_anomaly(void)
{
    unsigned long long start = __rdtsc();
    DWORD ticks = GetTickCount();
    Sleep(500);
    return (__rdtsc() - start) < 1000000ULL || (GetTickCount() - ticks) < 450;
}

static int hypervisor_present(void)
{
    int regs[4];
    __cpuid(regs, 1);
    return (regs[2] >> 31) & 1;
}

static int vm_artefacts_present(void)
{
    HKEY key;
    for (size_t i = 0; i < sizeof VM_ARTEFACTS / sizeof *VM_ARTEFACTS; i++) {
        if (GetModuleHandleA(VM_ARTEFACTS[i]))
            return 1;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, VM_ARTEFACTS[i], 0, KEY_READ, &key) == ERROR_SUCCESS) {
            RegCloseKey(key);
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    if (armed == 0x4D53) {
        if (debugger_present() || timing_anomaly() || hypervisor_present()
                || vm_artefacts_present())
            ExitProcess(0);
    }
    puts("MalSight static test file (anti-analysis capability). Inert.");
    return 0;
}
