/* MalSight static test corpus - process injection capability.
 *
 * INERT. `armed` is volatile and always 0. Even if it were set, the only
 * target is this process itself and the "payload" is nop; nop; ret.
 * Expected findings: process enumeration, remote memory allocation and
 * write, remote thread creation (T1055).
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

static volatile int armed = 0;

static DWORD find_process(const char *name)
{
    PROCESSENTRY32 entry = { sizeof entry };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    DWORD pid = 0;
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;
    if (Process32First(snapshot, &entry)) {
        do {
            if (_stricmp(entry.szExeFile, name) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return pid;
}

static void inject(DWORD pid)
{
    static const unsigned char payload[] = { 0x90, 0x90, 0xC3 };
    HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!process)
        return;
    LPVOID remote = VirtualAllocEx(process, NULL, sizeof payload,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (remote && WriteProcessMemory(process, remote, payload, sizeof payload, NULL)) {
        HANDLE thread = CreateRemoteThread(process, NULL, 0,
                                           (LPTHREAD_START_ROUTINE)remote, NULL, 0, NULL);
        if (thread)
            CloseHandle(thread);
    }
    CloseHandle(process);
}

int main(void)
{
    if (armed == 0x4D53) {
        printf("explorer pid %lu\n", find_process("explorer.exe"));
        inject(GetCurrentProcessId());
    }
    puts("MalSight static test file (process injection capability). Inert.");
    return 0;
}
