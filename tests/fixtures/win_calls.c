/* Harmless analysis target, never run: the API habits smelly_vx describes in LLM-written Windows programs.
 * Text converted back and forth, some functions looked up by name and some imported, system-call stubs for
 * ntdll.dll and win32u.dll, and the PEB read for something other than a debugger. No Windows headers needed. */
typedef unsigned short W;
typedef void *H;
#define IMP __declspec(dllimport)
#define FN __declspec(noinline)
IMP H CreateFileA(const char *, unsigned, unsigned, H, unsigned, unsigned, H);
IMP H CreateFileW(const W *, unsigned, unsigned, H, unsigned, unsigned, H);
IMP int CloseHandle(H);
IMP int MultiByteToWideChar(unsigned, unsigned, const char *, int, W *, int);
IMP int WideCharToMultiByte(unsigned, unsigned, const W *, int, char *, int, const char *, int *);
IMP void OutputDebugStringA(const char *);
IMP H LoadLibraryA(const char *);
IMP H GetModuleHandleA(const char *);
IMP H GetProcAddress(H, const char *);
IMP H CreateMutexA(H, int, const char *);
IMP unsigned GetLastError(void);
IMP __declspec(noreturn) void ExitProcess(unsigned);
typedef int (*Enum)(const W *, unsigned, void *);
typedef int (*Delay)(int, long long *);
static Delay g_delay;
char mode[220];

FN H open_twice(const char *path) {
    W w[64];
    char back[64];
    H a = CreateFileA(path, 0x80000000, 1, 0, 3, 0, 0);
    if (a != (H)-1) CloseHandle(a);
    MultiByteToWideChar(65001, 0, path, -1, w, 64);
    H h = CreateFileW(w, 0x80000000, 1, 0, 3, 0, 0);
    WideCharToMultiByte(65001, 0, w, -1, back, 64, 0, 0);
    OutputDebugStringA(back);
    return h;
}
FN int screen(void) {
    Enum f = (Enum)GetProcAddress(LoadLibraryA("user32.dll"), "EnumDisplaySettingsW");
    return f ? f(0, 0xffffffff, mode) : 0;
}
FN void setup(void) { g_delay = (Delay)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDelayExecution"); }
FN void nap(void) { long long t = -10000; if (g_delay) g_delay(0, &t); }
FN int once(void) { CreateMutexA(0, 1, "Global\\one"); return GetLastError() == 183; }
FN void note(void) { OutputDebugStringA("[*] WriteProcessMemory into the other process worked"); }
FN int pick(int k, int (*g)(int)) { return g(k) + 1; }
__attribute__((naked)) void stub_nt(void) { __asm__("mov %rcx,%r10; mov $0x18,%eax; syscall; ret"); }
__attribute__((naked)) void stub_gui(void) { __asm__("mov %rcx,%r10; mov $0x1008,%eax; syscall; ret"); }
FN void *params(void) { char *p; __asm__("movq %%gs:0x60, %0" : "=r"(p)); return *(void **)(p + 0x20); }
void start(void) {
    if (once()) ExitProcess(1);
    setup();
    nap();
    stub_nt();
    stub_gui();
    note();
    ExitProcess(open_twice("a.txt") != params() ? screen() : pick(2, (int (*)(int))g_delay));
}
