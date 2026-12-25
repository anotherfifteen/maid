# Confinement of the analysis

maid parses hostile files. It is written in memory-safe Python, but CPython's own C code (zlib, `re`,
`hashlib`, SQLite) and the pinned dependencies still run on sample bytes, and a bug in any of them
could give a crafted sample code execution inside maid. Confinement limits what that code could
then do. It is **on by default** for every command that reads a sample or a run's database.

This is not the detonation sandbox ([SANDBOX.md](SANDBOX.md)): maid still never executes the sample
here. Confinement fences in maid itself while it reads the sample.

## How it works

`maid run FILE` (and `eval`, `bench`, `diff`, `worker`, `kb`, `report`, `mcp`, ...) starts as a
small **supervisor** that never parses the sample. It starts a second maid process, confined, that
does the whole analysis, and waits for it. Exit codes pass through; 4 means confinement could not
be set up and nothing ran.

| | Confined analysis | Supervisor (outside) |
|---|---|---|
| Files | system and Python folders (read-only), the input files named on the command line (read-only), the output folder (read-write), the knowledge base file (read-only; `maid kb` and `maid feedback` may write its folder); an empty HOME and /tmp | everything you can reach |
| Network | none: its own loopback only | the model server and hosted APIs |
| Model server | a relay on the endpoint's own port, carried over a Unix socket to the supervisor | checks each request, sends its own copy of it to the real endpoint with `MAID_API_KEY` / the hosted API key ([below](#what-the-relay-lets-through)) |
| Keys | none (`*KEY*`/`*TOKEN*` variables dropped, `~/.config/maid` not visible) | saved keys, ChatGPT sign-in |
| Terminal | none (new session: no TIOCSTI, no `/dev/tty`) | asks your confirmation for user-only actions |
| Grants, audit log | asks the supervisor over a socket, from a fixed list (`emulate-code`, `big-model-pass`, already-approved endpoints); details shown are cleaned and marked "asked by the confined analysis" | the grant key, `grants.json`, the audit chain |

Linux layers (bubblewrap): user, PID, IPC, UTS, cgroup and network namespaces; all capabilities
dropped; `--die-with-parent`; no new user namespaces (`--disable-userns` and seccomp); a seccomp
filter (x86-64) that returns EPERM for ptrace, process_vm_*, mount and the new mount API, bpf,
io_uring, userfaultfd, keyctl/add_key, perf_event_open, kexec, module loading, unshare/setns,
namespace flags on clone (clone3 gets ENOSYS so libc falls back to clone), personality, and other
calls an analysis never makes, and kills any other syscall ABI (x32, i386). The filter lets a process
open Unix, TCP and UDP sockets and the netlink socket that lists interfaces; every other family (vsock,
packet, raw, AF_ALG, Bluetooth and the rest) is refused, since each is kernel code of its own. No core dumps; at most
4,096 open files; maid's own `--max-memory` data limit in each process; and where `systemd-run
--user` works, a cgroup scope with a hard memory cap (`(procs+1) x --max-memory + 1 GiB`), no swap
and at most 512 tasks, so a memory bomb cannot freeze the desktop. systemd-run gets the session bus
variables it needs (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`); bubblewrap removes them before
the confined process starts. If the scope fails, maid says systemd-run failed and runs nothing;
`MAID_CONFINE_CGROUP=0` skips the scope. Where there is no scope, maid says so: `--max-memory` then holds
for each process and not for all of them together.

Folders in memory have a size, since what is written there is not counted by a process's own limit:
1 GiB for `/tmp`, 64 MiB each for the empty HOME and `/dev/shm`; `/`, `/dev` and `/run` are read-only.
(`--no-risky` runs of a trusted program keep `/` and `/dev` writable, because the program's own namespaces
are built there; an older bubblewrap without `--size` sets no sizes.)

What an analysis may write to its output folder has no limit, and neither has its time unless you
give `--timeout`: a large program can take days and gigabytes, and a run cut short is worth less than a full
one. If you analyse something hostile, give `--timeout` and an output folder on a disk that may fill up.

macOS layers (sandbox-exec), **untested**: the profile has not run on a Mac yet (CI and the
escape tests are Linux only). If it is wrong, analyses on macOS fail to start (sandbox-exec
reports the error); `--no-confine` runs them unconfined. The profile is deny-by-default: reads only from system, Python and the
named folders; writes only to the output folders; no network but the supervisor's relay ports on
localhost; no exec but Python itself. macOS has no namespaces: the supervisor's relay ports are TCP
on localhost. They answer only requests that carry a token made for this run, so another local user or a
web page cannot spend your key through them.

`maid trace --no-risky` and `--no-risky` runs keep ptrace and nested namespaces allowed inside the fence,
because gdb and `unshare` need them to run the trusted program ([TRACE.md](TRACE.md)). That holds only
for a file on your trusted list (`maid trust add`) that is on no malware list: the supervisor hashes the
file and looks, before the fence is built. With any other file the full filter stays on.

`--memory-safe off` and confinement work together: the supervisor asks for your code (or spends
the `memory-safe-off` grant) before the fence is built, without parsing the sample, and passes the
answer in the settings it gives the confined process; a `MAID_MEMORY_SAFE_STATE` in the
environment is never forwarded. Outside confinement (`--no-confine`) that variable counts only with a signed
record that this process, or the one that started it, made when you confirmed. The flagged-sample rule (`risk.deny_reasons`), which does parse the
sample, runs inside the fence, with the malware hash lists and pool folders visible read-only. The
C/C++ backends then run inside the fence too, and any helper program they start (the `rizin`
program behind rzpipe) starts there as well: it must live under `/usr` or a Python folder to be
visible, and it inherits the same file view, seccomp filter and limits.

`maid mcp` runs confined too. Binaries are readable only under the folders in `$MAID_MCP_ROOTS`
(`:`-separated; `$MAID_ROOTS` is its older name; default the folder the server starts in). A folder that
holds your home folder (`/`, `~`) is refused, so a client that starts servers there needs the variable
set. Outputs go to `$MAID_HOME`
(`~/.cache/maid`). It relays `$MAID_ENDPOINT` and the local servers in `$MAID_MCP_ENDPOINTS`
(comma-separated); remote endpoints and hosted providers are refused while confined. A confined
MCP server never prompts on the terminal: user-only actions need a grant.

Not confined: `serve` (it never reads a sample; it has its own memory cap), `trust add`, `list` and
`remove` (they hash the file only; the look for signs of malware that `add` starts with, and `trust
check`, run confined), `grant`, `audit`, `doctor`, `login`, `logout`, `sandbox` (its results parser has its
own confinement) and `frontier` (an orchestrator: its runs are confined).

## What the relay lets through

The relay (`relay.py`) puts your key on requests from a process the sample may control, so it forwards
only what maid itself asks and answers 403 to the rest:

- the one inference call of each kind of server (`/chat/completions`, Anthropic's `/v1/messages`,
  OpenAI's `/responses`), and the lookups maid makes before a run (`/props`, `/models`, one model's
  entry). No other path of a provider's API is reachable: not files, batches, admin or stored responses;
- fields maid sends, with plain text messages. Tools, MCP servers, containers, file and image references
  and stored responses are refused: each could reach another host or your account's data;
- its own encoding of the checked body and its own headers (no beta feature of the sample's choosing);
- on a server elsewhere, only the models this run was started with;
- for a hosted API key, at most `--max-usd` for the run (default $25, `$MAID_MAX_USD`), counted from the
  provider's usage figures at list prices. A call starts only if the most it could cost still fits.
  Until the answer says what it did cost, a call counts as a token for each byte sent, all the output it
  may write, and the dearest Claude model's price, since the provider may answer with another model when one
  declines (near the limit maid asks without that). So up to about a dollar of the limit can stay unspent.
  At the limit the rest of the run is done by the rules alone, and maid says so. A ChatGPT plan has its
  own limits and is not counted. A server you name with `--endpoint` has no price maid knows.

## Folders an analysis may write

The output folder is writable, so what an analysis leaves there is not trusted by the next run:

- maid does not follow a symbolic link that sits where an analysis could have made it and points out of
  its own folder (`out/maid.db -> ~/.config/...`). It names the link and its target and runs nothing; if
  the link is yours, name the target itself. Links directly in `~`, in system folders, or made by root
  are followed.
- An output folder is refused if it holds your home folder, is a system folder, `~/bin`, `~/Library` or
  a hidden folder in `~` (settings, keys, start-up files; a folder inside `~/.cache`,
  `~/.local/share/maid` and `~/.maid*` are fine), or holds maid's own keys and records.
- Python's and maid's own code, and `.git`, stay read-only when they lie directly in the output folder.
  Code further down is refused, because its parent could be renamed.

Give runs a folder of their own (`--out runs/x`). Anything else you keep in a writable folder (a
Makefile, a script you run) could be changed by a compromised analysis.

## Fail closed, and the opt-out

If bubblewrap is missing, the kernel or AppArmor refuses unprivileged user namespaces, or the
output folder is one no analysis may write, maid prints why and runs nothing. `maid doctor` runs a
probe and shows the result. To install bubblewrap: Arch `pacman -S bubblewrap`, Debian/Ubuntu
`apt install bubblewrap`, Fedora `dnf install bubblewrap`. Ubuntu 24.04+ restricts user namespaces
through AppArmor and needs a profile that allows `bwrap`.

`maid --no-confine COMMAND` or `MAID_NO_CONFINE=1` runs unconfined, with a warning. Use it only
for files you trust, or inside a disposable VM.

## What it does not stop

- A kernel bug reachable from the allowed syscalls. Seccomp shrinks that surface, it does not
  remove it. For real malware, add the VM below.
- Lying output. The confined process writes the database and reports; a compromised one can write
  anything there. Commands that read a run's database (`report`, `story`, `board`, ...) are confined
  for that reason.
- Knowledge-base poisoning through `maid kb` and `maid feedback accept`. A run only reads the knowledge base,
  but these two write it, and what they learn comes from a run's database, which a compromised run could have
  filled with wrong names. `maid kb learn` checks each finding again on the file and stores it as an earlier
  finding, which never names a function by itself; `maid kb log` shows what came from where, and `maid kb forget` and
  `undo` take it back.
- Exfiltration through the model. A compromised analysis can send what it can read (the sample, the
  output folder) to the model server as prompt text, and with a hosted provider that leaves the machine,
  and it can spend up to the run's limit. It cannot read your other files.
- A race between two runs. maid checks an output path and bubblewrap mounts it a moment later; a
  compromised run that is still writing the folder above it could swap it in between. Do not give one
  run an output folder inside another running one's.
- Resource use on macOS beyond maid's own memory limit (no cgroups).
- Landlock is not used (it needs ctypes, which the memory-safety rule forbids); the mount
  namespace is the file fence.

## Real malware: use a disposable VM as well

Confinement is one layer. For samples you believe are malicious:

1. Analyse in a throwaway VM with no shared folders, no clipboard sharing and no access to your
   network (host-only, or none). On Linux: a QEMU/KVM or virt-manager guest; on macOS: UTM. Keep
   a clean snapshot and revert to it after each batch.
2. Run the model server on the host (`maid serve`), and point the guest at it over a host-only
   network (`--endpoint http://HOST:8080/v1`; maid asks for the `remote-endpoint` grant once). Or
   run the model inside the VM if it has the memory.
3. Copy samples in as password-protected ZIPs (maid reads them directly) and bring out only the
   report files (`report.md`, `report.json`, `story.md`); do not open the run's `maid.db` on the
   host outside maid.
4. Keep confinement on inside the VM too.
5. Never run samples on a machine holding valuable data, whatever maid does.

Executing samples is a separate design with stronger isolation: [SANDBOX.md](SANDBOX.md).
