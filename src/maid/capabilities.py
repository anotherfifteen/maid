"""Import names that suggest a capability (for triage: what could this program do?).

Rule-based so the result is the same every run; claims built from it are hypotheses, because
importing a function is not the same as calling it on a live path.
"""

from __future__ import annotations

import re

from .names import lookup

CAPABILITIES: dict[str, tuple[str, ...]] = {
    "network communication": (
        "socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom", "getaddrinfo",
        "gethostbyname", "WSAStartup", "WSASocket", "InternetOpen", "InternetOpenUrl", "InternetConnect",
        "HttpOpenRequest", "HttpSendRequest", "URLDownloadToFile", "WinHttpOpen", "WinHttpConnect",
        "curl_easy_init", "curl_easy_perform"),
    "running other programs": (
        "system", "popen", "execve", "execv", "execvp", "execl", "execlp", "posix_spawn", "fork", "vfork",
        "CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec"),
    "writing into other processes": (
        "OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx",
        "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "process_vm_writev"),
    # ptrace alone is mostly ptrace(PTRACE_TRACEME): a debugger check. "Writing into other processes" for it
    # was graded false in 3 of 3 kept whole-program claims on the combo banks
    "process tracing (a debugger check, or reading and writing another process)": ("ptrace",),
    "debugger detection": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"),
    "registry access": (
        "RegOpenKey", "RegOpenKeyEx", "RegSetValue", "RegSetValueEx", "RegCreateKey", "RegCreateKeyEx",
        "RegQueryValueEx", "RegDeleteKey"),
    "cryptography via a library": (
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptGenRandom", "BCryptEncrypt",
        "BCryptDecrypt", "BCryptGenRandom", "EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_CipherInit_ex",
        "AES_set_encrypt_key", "RAND_bytes", "SHA256_Init", "MD5_Init", "getrandom"),
    "loading code at run time": (
        "dlopen", "dlsym", "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll"),
    "changing memory protection": ("mprotect", "VirtualProtect", "VirtualProtectEx", "VirtualAlloc"),
    "keyboard or screen capture": (
        "GetAsyncKeyState", "GetKeyState", "SetWindowsHookEx", "GetForegroundWindow", "BitBlt",
        "GetDC", "XQueryKeymap"),
    "services and persistence": (
        "CreateService", "OpenSCManager", "StartService", "ChangeServiceConfig", "crontab"),
    "deleting files": ("unlink", "unlinkat", "remove", "rmdir", "DeleteFile", "SHFileOperation"),
    "walking directories": ("FindFirstFile", "FindNextFile", "opendir", "readdir", "nftw", "fts_open"),
}

_INDEX = {name.lower(): cap for cap, names in CAPABILITIES.items() for name in names}

# Exports of Windows' own DLLs that start a program or touch files on a caller's behalf, so a program can
# act through rundll32 or a resolved pointer with no CreateProcess or CopyFile import (VX-API "Process
# Creation" and "Proxied Functions", smelly_vx; LOLBAS). Matched in strings, as a whole word.
PROXY_EXPORTS: dict[str, tuple[str, str]] = {
    "FileProtocolHandler": ("url.dll", "hands a path or URL to its registered handler, which can start a program"),
    "OpenURL": ("url.dll, ieframe.dll or shdocvw.dll", "hands a URL or path to its handler, which can start a program"),
    "RouteTheCall": ("zipfldr.dll", "starts the program it is given"),
    "ShellExec_RunDLL": ("shell32.dll", "starts the program it is given, as the shell would"),
    "ShellExec_RunDLLA": ("shell32.dll", "starts the program it is given, as the shell would"),
    "ShellExec_RunDLLW": ("shell32.dll", "starts the program it is given, as the shell would"),
    "LaunchApplication": ("pcwutl.dll", "starts the program it is given"),
    "LaunchINFSection": ("advpack.dll", "carries out the commands in an INF file's section"),
    "LaunchINFSectionEx": ("advpack.dll", "carries out the commands in an INF file's section"),
    "RegisterOCX": ("advpack.dll", "loads and registers a DLL, or starts a program"),
    "InstallHinfSection": ("setupapi.dll", "carries out the commands in an INF file's section"),
    "SetupCopyFile": ("setupapi.dll", "duplicates a file at a new path"),
    "DelNodeRunDLL32": ("advpack.dll", "deletes a directory and everything in it"),
    "OpenURLA": ("url.dll", "hands a URL or path to its handler, which can start a program"),
    "MiniDump": ("comsvcs.dll", "saves a memory image of another process (LOLBAS lists it for dumping lsass)"),
}
_PROXY_RE = re.compile(r"(?<![\w])(" + "|".join(sorted(map(re.escape, PROXY_EXPORTS), key=len, reverse=True))
                       + r")(?![\w])")


def proxy_export(text: str) -> str | None:
    """The proxy-execution export a string names as a whole word (case as Windows exports spell it)."""
    m = _PROXY_RE.search(text)
    return m[1] if m else None


def normalize(name: str) -> str:
    """socket@GLIBC_2.2.5 -> socket, _CreateProcessW@40 -> CreateProcess, __imp_X -> X."""
    n = name.split("@")[0]
    n = re.sub(r"^(__imp_|_imp__)", "", n).lstrip("_")
    if n not in _INDEX and n.lower() not in _INDEX and n[-1:] in ("A", "W") and n[:-1].lower() in _INDEX:
        n = n[:-1]
    return n


def capability_of(name: str) -> str | None:
    k = lookup(name, _INDEX, fold=True)
    return _INDEX[k] if k else None
