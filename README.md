# VMPunpacker

x64 unpacker and IAT rebuilder for VMProtect PE32+ executables. Supports both pure-packed builds and packed + virtualized/mutated builds (preserving App VM sections and heap context so the unpacked binary is ready for analysis and devirtualization in IDA).

## Tested Versions & Protection Profiles

Verified on 64-bit Windows across multiple VMP 3.x generations and feature combinations:

| VMP Version / Generation | Protection Features Tested | Unpack Mode | Typical Time |
|---|---|---|---|
| **VMProtect 3.10.4 Lite** | Packing + memory protection + import protection | `pure` | ~2–4 s |
| **VMProtect 3.12** | Dual-VM packer + virtualization + import protection + salted CRC32 + `VMP_CORE` self-XOR heap context | `virtualized` | ~4.2 s |
| **VMProtect 3.5 – 3.9.x** | Packing + virtualization/mutation + ASLR (`DYNAMIC_BASE`) + multi-DLL (`api-ms-win-*`, `combase`, `ucrtbase`, `.drv`) + `requireAdministrator` manifest + duplicate custom section names (up to 9,285 IAT sites / 607 APIs) | `virtualized` | ~7–13 s |

## How It Works

1. **Dual-Engine OEP Unpacking (`--engine auto|native|emu`):**
   - **`native` (default under `auto`):** Launches the target `CREATE_SUSPENDED` without attaching a Windows debugger (`BeingDebugged = 0`, `ProcessDebugPort = 0`, `ThreadHideFromDebugger` harmless) and without hooking `ntdll.dll` (immune to direct syscalls and `\KnownDlls\ntdll.dll` remapping). Installs an 87-byte x64 VEH DEP/NX trap, watches `.text` transition `PAGE_EXECUTE_READWRITE (0x40) -> PAGE_EXECUTE_READ (0x20)`, strips exec perms to `PAGE_READONLY`, and freezes the process on the first instruction of OEP. Automatically handles ASLR (`PEB + 0x10`), `requireAdministrator` manifests (`RunAsInvoker`), loaded module enumeration (`EnumProcessModulesEx`), and live heap context extraction.
   - **`emu` (sandboxed Unicorn fallback):** Emulates the packer in Unicorn using cached host `System32` exports, live `KUSER_SHARED_DATA` (`0x7FFE0000`), host `apisetschema.dll` mapped at `PEB + 0x68` (`ApiSetMap`), multi-hop forwarder resolution, dynamic `PEB->Ldr`, dynamic heap expansion, x64 SEH/VEH unwinding, and NT/Win32 stubs (`HeapAlloc`, `LocalAlloc`, `GlobalAlloc`, `NtOpenSection`, `NtProtectVirtualMemory`, etc.).
2. **IAT Resolution & VM Classification:**
   - Walks `.text` CFG from OEP and `.pdata` seeds, fast-skips obvious `VM_ENTER` stubs (`push imm32; call`), and micro-emulates external branches to recover the target export, stack delta, and prefix length (`call`, `jmp`, `mov reg, [iat]`).
   - Separates real virtualized/mutated entries (`vm_entries`) and wiped-gap noise from genuine IAT trampolines.
3. **PE64 Reconstruction:**
   - **Pure-packed builds:** Rebuilds `.idata`, patches callsites back to `FF 15` / `FF 25` (or 5-byte trampolines), strips packer sections, and fixes `.pdata` and PE checksum.
   - **Virtualized / mutated builds:** Keeps all original sections plus the unpacked App VM section (matched by section VA so duplicate custom names like multiple `.boot` sections are handled accurately), strips only the packer EP section, relocates `.rsrc` contiguously (zero VA gaps), embeds live heap context into `.vmpctx` with automatic self-XOR pair re-encoding (`q0 ^ q1 == 0x10`), updates `ImageBase` for ASLR targets, and rebuilds `.idata`.

## Requirements

64-bit Windows and Python 3.10+:

```powershell
pip install -r requirements.txt
```

## Usage

Interactive mode:

```powershell
python run.py
```

CLI mode:

```powershell
python run.py target.vmp.exe -o target_unpacked.exe
```

Sample output (packed + virtualized target):

```text
[+] target  base=0x140000000 ep=0x224219a(.p>$) size=21089280 .text@0x1000(H=0.00) ...
[+] unpack  [native] base=0x140000000 oep=0x14006a8ec rsp=0x15ff58 dlls=26
[+] iat     code=0x1000..0x78aff sites=1178 vm_entries=24 vm_secs=['.lQC'] unresolved=191 mode=virtualized
[+] rebuild mode=virtualized size=15514624 oep=0x6a8ec iat=1178(208 apis/16 dlls) vmpctx=0xeb9000(11 refs) csum=0xedaa52 valid=True -> target_unpacked.exe
```

Options:

- `-o, --output <path>`: output executable path (defaults to `<stem>_unpacked.exe`)
- `--engine <auto|native|emu>`: unpack engine (`auto` tries `native` first and falls back to sandboxed `emu`; default: `auto`)
- `--timeout <sec>`: native OEP trap timeout in seconds (default: `12.0`)
- `--no-iat-patch`: keep original VMP import stubs in `.text` (useful when running CRC-protected virtualized binaries natively before devirt)
- `--keep-packer`: retain the packer entrypoint section in the rebuilt PE
- `--workdir <dir>` / `--keep-workdir`: keep raw OEP memory dump and trace JSON
- `--max-chunks <n>`: max 15M-instruction Unicorn emulation slices (default: `1000`)
- `--force`: force PE rebuild even on partial unpack
- `--quiet`: output minimal JSON status

## Layout

```text
VMPeel/
├── run.py
├── requirements.txt
└── core/
    ├── pe_utils.py
    ├── native_unpacker.py
    ├── win64_env.py
    ├── win32_stubs.py
    ├── emulator.py
    ├── iat_resolver.py
    └── rebuilder.py
```

## Limitations

- Targets 64-bit PE32+ executables only (32-bit PE32 is not supported).
- Virtualized and mutated functions are preserved intact in the App VM section for static analysis / devirtualization; VMPeel does not devirtualize VM bytecode itself.
- Requires a 64-bit Windows host.
