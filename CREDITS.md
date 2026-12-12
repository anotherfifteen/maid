# Credits and third-party notices

maid is built on other people's work. This file names every outside program, library, model,
dataset and specification that maid uses or builds on, which part of maid depends on it, where to
get it, and its license.

maid's own code is Apache-2.0 ([LICENSE](LICENSE)). The repository vendors no third-party code:
everything below is installed or downloaded separately by the user, and keeps its own license.
The hand-written files in `bench/rebuild/real/` (two cmark headers, a pugixml XPath driver) and
the drivers in `bench/stem/` are maid's own code written against those projects' public APIs.

Licenses were read from each project's repository or its PyPI metadata in December 2026. If a
project has since changed its license, its own notice wins over this file.

**Kinds of dependency:** *core* is needed by every `maid` install; *optional* is needed only for
the feature named; *bench* and *training* are needed only to reproduce our measurements or to
train a model; *test* is needed only to run the test suite.

## Python packages maid installs

| Package | Kind | Used by maid for | License | Link |
|---|---|---|---|---|
| iced-x86 (icedland) | core | the x86/x86-64 decoder behind every disassembly, CFG, emulator and symbolic-check step (`binary.py`, `emulate.py`, `emufast.py`, `jumptables.py`, `symex.py`); Rust, chosen for memory safety | MIT | https://github.com/icedland/iced |
| pyelftools (Eli Bendersky) | core | ELF parsing: sections, segments, symbols, DWARF call-frame data (`binary.py`) | Public domain (Unlicense) | https://github.com/eliben/pyelftools |
| pefile (Ero Carrera) | core | PE parsing: headers, imports, exports, resources (`binary.py`) | MIT | https://github.com/erocarrera/pefile |
| requests (and certifi, charset-normalizer, idna, urllib3) | core | talking to the local OpenAI-compatible model server (`llm.py`) | Apache-2.0 (certifi MPL-2.0; charset-normalizer MIT; idna BSD-3-Clause; urllib3 MIT) | https://github.com/psf/requests |
| anthropic SDK | optional, `maid[claude]` | `--provider anthropic` / `--judge-provider anthropic` (`hosted.py`) | Apache-2.0 | https://github.com/anthropics/anthropic-sdk-python |
| openai SDK, PyJWT | optional, `maid[openai]` | `--provider openai` (`hosted.py`) | Apache-2.0; MIT | https://github.com/openai/openai-python, https://github.com/jpadilla/pyjwt |
| MLX, mlx-lm (Apple) | optional, `maid[mlx]` | `maid serve --engine mlx` on Apple Silicon (`src/maidmlx/`) | MIT | https://github.com/ml-explore/mlx, https://github.com/ml-explore/mlx-lm |
| llguidance (guidance-ai) | optional, `maid[mlx]` | JSON-schema-constrained decoding in the MLX server (`maidmlx/server.py`) | MIT | https://github.com/guidance-ai/llguidance |
| Capstone (Nguyen Anh Quynh and contributors) | optional, unsafe, `maid[capstone]` | second disassembly of every function, compared with iced-x86 (`maid xcheck`, `unsafe/xcheck.py`); C, used only with `--memory-safe off` | BSD-3-Clause | https://github.com/capstone-engine/capstone |
| LIEF (Quarkslab) | optional, unsafe, `maid[lief]` | second parse of sections, imports and entry point (`maid xcheck`); C++, only with `--memory-safe off` | Apache-2.0 | https://github.com/lief-project/LIEF |
| rzpipe (rizin) | optional, unsafe, `maid[rizin]` | talks to the rizin program for a second function list (`maid xcheck`); only with `--memory-safe off` | MIT | https://github.com/rizinorg/rz-pipe |
| angr (UC Santa Barbara SecLab, Arizona State SEFCOM) | optional, unsafe, `maid[angr]` | second function list from CFGFast (`maid xcheck`); its loader, VEX lifter and solver are C/C++; only with `--memory-safe off` | BSD-2-Clause | https://github.com/angr/angr |
| Unicorn (Nguyen Anh Quynh, Dang Hoang Vu and contributors; based on QEMU) | optional, unsafe, `maid[unicorn]` | `--emulate`: runs a span again where maid's interpreter stopped on an instruction it does not model (`unsafe/unicornx.py`); only with `--memory-safe off` | GPL-2.0 (the Python binding is under the same terms) | https://github.com/unicorn-engine/unicorn |
| z3 (Microsoft Research) | optional, unsafe, `maid[z3]` | proofs and counterexamples for the symbolic claim checks (`symex.same`/`always`, `unsafe/z3x.py`); C++, only with `--memory-safe off` | MIT | https://github.com/Z3Prover/z3 |
| pytest | test | the test suite | MIT | https://github.com/pytest-dev/pytest |

By default maid does **not** use Capstone, LIEF, rizin, angr, z3 or Unicorn: they are C or C++
code that would parse the untrusted sample's bytes (docs/DECISIONS.md). maid's emulator and
symbolic checker are its own pure-Python code on top of iced-x86. Since 2026-12-12 all six are
optional backends, listed above, used only when the user turns memory safety off for a run
(`--memory-safe off`, `src/maid/unsafe/`).

## External programs maid runs

| Program | Kind | Used by maid for | License | Link |
|---|---|---|---|---|
| llama.cpp `llama-server` (ggml-org) | core in practice (any OpenAI-compatible server works) | serving the local author and judge models; `maid serve` starts and sizes it (`serve.py`, `llm.py`); GGUF header reading follows its format (`gguf.py`) | MIT | https://github.com/ggml-org/llama.cpp |
| Ghidra (U.S. National Security Agency) | optional | the integration scripts in `integrations/ghidra/` import maid's report into Ghidra, mark claims right or wrong (`maid feedback import`), and export Ghidra's decompiled C, which maid can cite as evidence (`decompiled.py`) and which is the plain baseline of the rebuild bench. Tested with Ghidra 11.0.3 on JDK 17 | Apache-2.0 | https://github.com/NationalSecurityAgency/ghidra |
| GDB (GNU Project) | optional | run-and-trace checks of trusted programs: `trace.py` runs the program under gdb with `data/gdbtrace.py` | GPL-3.0-or-later | https://www.sourceware.org/gdb/ |
| `unshare` (util-linux) | optional | confinement of traced runs: new user, network, PID and mount namespaces (`procs.py`) | GPL-2.0-or-later | https://github.com/util-linux/util-linux |
| `systemd-run` (systemd) | optional | hard memory caps on model servers (`serve.py`) | LGPL-2.1-or-later | https://github.com/systemd/systemd |
| GCC, Clang/LLVM | test, bench | compiling test fixtures, `maid eval` keys and bench programs; the obfuscation bench builds an LLVM pass plugin (`bench/obfuscated/Obf.cpp`) | GPL-3.0-or-later (GCC); Apache-2.0 WITH LLVM-exception (LLVM) | https://gcc.gnu.org/, https://llvm.org/ |
| rustc, Go, Zig (`pip install ziglang`, for MinGW-style PE builds) | bench | building the diverse, rebuild and corpus programs in Rust, Go and as PE files | MIT/Apache-2.0 (Rust); BSD-3-Clause (Go); MIT (Zig) | https://www.rust-lang.org/, https://go.dev/, https://ziglang.org/ |
| UPX | test | packed-sample tests (`tests/test_coverage_gaps.py`) | GPL-2.0-or-later with UPX exception | https://github.com/upx/upx |
| Firecracker and its jailer (AWS) | design only | the future sandbox's microVM layer; `src/maidhost/` only writes its config (docs/SANDBOX.md) | Apache-2.0 | https://github.com/firecracker-microvm/firecracker |
| nftables | design only | per-run network rules for the future sandbox (`maidhost/netrules.py`) | GPL-2.0 | https://netfilter.org/projects/nftables/ |
| `ant` CLI (Anthropic) | optional | only checked for, to tell the user how to sign in for `--provider anthropic` | see project | https://docs.anthropic.com/ |

## Desktop app (`desktop/`, only if you build it)

| Component | Used by maid for | License | Link |
|---|---|---|---|
| Tauri 2 (and its crates wry, tao, muda), tauri-plugin-dialog (with rfd) | the desktop window around `maid gui`, its menu and native open dialogs (`desktop/src/main.rs`); Rust | MIT or Apache-2.0 | https://github.com/tauri-apps/tauri |
| url (Servo project) | checking the server address and keeping the window on it | MIT or Apache-2.0 | https://github.com/servo/rust-url |
| The system web view: WebKitGTK on Linux, WKWebView on macOS | drawing the page. It is the operating system's C++ browser engine, not shipped by maid; it shows the same page a browser would | LGPL-2.1-or-later and BSD-2-Clause (WebKitGTK); part of macOS (WKWebView) | https://webkitgtk.org/ |
| python-build-standalone (Astral; started by Gregory Szorc) | the Python packed into the `.dmg` and the AppImage, chosen and checksummed by whoever builds the package (`desktop/packaging/build.sh`) | MPL-2.0 for the build project; CPython itself is under the PSF license | https://github.com/astral-sh/python-build-standalone |
| Recorded Future Triage (tria.ge) | visual inspiration for the interface's layout and colours. No code, logo, text or asset of theirs is used | n/a | https://tria.ge/ |

## Models

| Model | Kind | Used by maid for | License | Link |
|---|---|---|---|---|
| Qwen3.5-9B and Qwen3.5-4B (Qwen team, Alibaba Cloud) | default | the local author (claim writer) and judge; the 9B is the default, the 4B an option. Q4_K_M GGUF. Our fine-tunes start from these weights | Apache-2.0 | https://huggingface.co/Qwen/Qwen3.5-9B, https://huggingface.co/Qwen/Qwen3.5-4B |
| Qwen3.5-397B-A17B (via OpenRouter) | training, optional | teacher for distillation data (`bench/finetune/teacher.py`); parked, not used in reported results | Apache-2.0 | https://huggingface.co/Qwen |
| Gemma 4 E4B instruct (Google), GGUF by ggml-org | bench | cross-family judge test (`bench/judgefamily/`) | Apache-2.0 | https://huggingface.co/ggml-org/gemma-4-E4B-it-GGUF |
| Granite 4.0 H-Tiny (IBM) | bench | cross-family judge test (`bench/judgefamily/`) | Apache-2.0 | https://huggingface.co/ibm-granite/granite-4.0-h-tiny-GGUF |
| Claude models (Anthropic) | optional, bench | `--provider anthropic`; the frontier comparison run; grading of our claim banks; and, as a coding assistant, writing most of maid (see the paper's AI-assistance note) | commercial API | https://www.anthropic.com/ |
| OpenAI models | optional | `--provider openai` only | commercial API | https://platform.openai.com/ |

maid never ships model weights. Our own fine-tuned adapters, weights and training data stay on our
machines and are not in this repository.

## Training stack (only for `bench/finetune/` and `train-own.sh`)

| Package | Used for | License | Link |
|---|---|---|---|
| PyTorch | training (QLoRA on one 8 GB GPU) | BSD-3-Clause style (see project) | https://github.com/pytorch/pytorch |
| Hugging Face Transformers, PEFT, Accelerate, safetensors, tokenizers, huggingface_hub | loading Qwen3.5, LoRA adapters, saving and downloading weights | Apache-2.0 | https://github.com/huggingface |
| bitsandbytes | 4-bit quantized base weights (QLoRA) | MIT | https://github.com/bitsandbytes-foundation/bitsandbytes |
| flash-linear-attention (`fla`), Triton | optional fast kernels for Qwen3.5's linear-attention layers (`fla_check.py`) | MIT | https://github.com/fla-org/flash-linear-attention, https://github.com/triton-lang/triton |
| ROCm and AOTriton (AMD) | running PyTorch on the Radeon RX 7600 | MIT (AOTriton); ROCm components vary | https://github.com/ROCm/aotriton |
| llama.cpp `convert_hf_to_gguf.py`, `llama-quantize`, `gguf` package | exporting tuned models to GGUF (`export.py`) | MIT | https://github.com/ggml-org/llama.cpp |
| NumPy, Jinja2 | tensors in export; Qwen's chat template | BSD-3-Clause | https://numpy.org/, https://github.com/pallets/jinja |
| matplotlib | the paper's figures (`docs/paper/figures.py`) | Matplotlib license (PSF-based) | https://matplotlib.org/ |

The method is QLoRA (Dettmers et al., 2023) on LoRA (Hu et al., 2021); both are cited in the paper.

## Programs we measure maid on

None of these is in the repository. Build scripts fetch them at a pinned commit.

| Program | Where maid uses it | License | Link |
|---|---|---|---|
| cmark (CommonMark reference) | rebuild bench, real tools (`bench/rebuild/`) | BSD-2-Clause | https://github.com/commonmark/cmark |
| xxHash / `xxhsum` (Yann Collet) | rebuild bench | BSD-2-Clause (library), GPL-2.0-or-later (CLI) | https://github.com/Cyan4973/xxHash |
| jo (Jan-Piet Mens) | rebuild bench | GPL-2.0-or-later | https://github.com/jpmens/jo |
| Artistic Style (astyle) | rebuild bench | MIT | https://gitlab.com/saalen/astyle |
| pugixml (Arseny Kapoulkine) | rebuild bench (`xq` driver) | MIT | https://github.com/zeux/pugixml |
| KiCad `libs/kimath` | STEM bench (`bench/stem/kigeom.cpp`) | GPL-3.0-or-later | https://gitlab.com/kicad/code/kicad |
| Eigen | STEM bench (`eigsolve.cpp`) | MPL-2.0 | https://gitlab.com/libeigen/eigen |
| ERFA (from pyerfa), IAU SOFA algorithms | STEM bench (`skycalc.c`) | BSD-3-Clause | https://github.com/liberfa/pyerfa |
| sbase, Lua, zlib, lz4, libdeflate, chibicc, kilo, picol, tinyxml2, tiny-AES-c, cJSON, Monocypher, Mbed TLS, microsocks, inih, jsmn, golang/example, hexyl | fine-tune corpus (`bench/corpus/sources.json`, which pins each commit and records each license) | MIT, Zlib, BSD-2/3-Clause, Apache-2.0, Unlicense, CC0 (per project, in sources.json) | links in `bench/corpus/sources.json` |

### Malware test material

- **MalwareBazaar** (abuse.ch): real samples used only as a held-out test set, never as training
  data, fetched with `bench/corpus/bazaar.py` and kept in their password-protected ZIPs.
  https://bazaar.abuse.ch/
- Publicly leaked source code of some malware families (for example Mirai and Gafgyt) is built on
  the analysis machine only for the fine-tune corpus. It is never run, never committed, and its
  recipes live only in a git-ignored local file (docs/CORPUS.md).

## Data maid ships

| Data | Used by maid for | License | Link |
|---|---|---|---|
| Windows DLL export names from the **Wine** project's `.spec` files (`dlls/<dll>/<dll>.spec`), about 12,700 names, names only | `src/maid/data/winapi.json`: the extended table that API-hash identification (`apihash.py`) hashes to recognise which Windows function a malware sample resolves by hash | Wine is LGPL-2.1-or-later; only the function names are taken | https://gitlab.winehq.org/wine/wine |

## Specifications and ideas

- **VX-API** (vx-underground / smelly_vx, MIT): its catalogue of Windows malware techniques
  suggested the PEB-by-field reads, extra API-hash algorithms, computed-hash check and
  proxy-export strings in maid's rule layer (`anti.py`, `apihash.py`), and the `bench/vxapi` rule
  bench compiles its functions (not vendored) as a labeled test set.
  https://github.com/vxunderground/VX-API
- **[MS-XCA] Xpress Compression Algorithm** (Microsoft Open Specifications): the LZNT1 and plain
  LZ77 Xpress decompressors (`winlz.py`) follow sections 2.3 to 2.5.
  https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/
- **PyInstaller** archive format and **Node.js single executable applications**: `stagers.py`
  reads their published layouts to find bundled scripts; no code from either is used.
  https://pyinstaller.org/, https://nodejs.org/api/single-executable-applications.html
- **Model Context Protocol** (originally by Anthropic): `maid mcp` implements the protocol
  directly on the standard library (`mcp_server.py`). https://modelcontextprotocol.io/
- **OpenAI-compatible chat completions API**: the wire format maid uses to reach any local server.
- **Itanium C++ ABI** name mangling: maid's demangler (`demangle.py`) follows it.
  https://itanium-cxx-abi.github.io/cxx-abi/
- **PE/COFF** (Microsoft), **ELF** (System V ABI) and **Mach-O** (Apple) file formats.
- **OLLVM** (Junod et al.): the control-flow-flattening style our obfuscation bench reproduces.
- Research maid builds on (FActScore, Chain-of-Verification, conformal factuality, BinRex,
  Veritas and others) is cited in the technical report, [docs/paper/](docs/paper/).
