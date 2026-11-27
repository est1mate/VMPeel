# VMPeel

Headless x64 unpacker and IAT rebuilder for VMProtect PE32+ executables built with packing, memory protection, and import protection (virtualization disabled). Tested against **VMProtect 3.10.4 Lite**.

## How VMProtect's Packer Works

When packing and import protection are enabled without code virtualization, VMProtect transforms the PE32+ image as follows:

- **Section layout:** Original sections (`.text`, `.rdata`, `.pdata`, `.idata`) are stripped from disk (`SizeOfRawData = 0`) alongside an empty runtime stub section, while compressed/encrypted payloads and the loader VM sit in a high-entropy executable section (`H ~ 7.86`).
- **Loader & anti-analysis:** Before decrypting sections, the stub maps a clean `\KnownDlls\ntdll.dll` view, probes `\??\TitanHide`, queries `ProcessDebugPort` / `ProcessDebugObjectHandle` (using invalid `ReturnLength` pointers to catch naive hooks), inspects `DebugObject` via `NtQueryObject`, checks `NtClose(0xdeadc0de)`, and walks 3 single-step (`TF=1` `#DB`) SEH traps through its own `.pdata` unwind handler.
- **Memory protection hooks:** After unpacking sections into memory, the runtime allocates relay pages near `ntdll.dll` and patches 5-byte `E9` inline detours onto `NtProtectVirtualMemory` and `DbgUiRemoteBreakin` before restoring final section permissions (`R-X` / `R--`) and jumping to OEP.
- **IAT wrapping:** Direct 6-byte `FF 15` (`call [iat]`) and `FF 25` (`jmp [iat]`) instructions in `.text` are rewritten in-place into 6-byte sequences (`push reg; call stub` or `call/jmp stub; <1B junk>`) targeting obfuscated resolution routines in the unpacked runtime section, while the original `.idata` directory is destroyed.

VMPeel emulates the loader in Unicorn using host `System32` DLLs and live `KUSER_SHARED_DATA` (`0x7FFE0000`), stops at OEP, emulates each external wrapper stub to recover the target export and stack delta, rebuilds `.idata`, patches all callsites back to `FF 15` / `FF 25`, strips the packer sections, and fixes the PE header checksum.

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

Sample output:

```text
[+] target  base=0x140000000 ep=0x100128f(.z#\) size=11957248 .text@0x1000(H=0.00) ...
[+] unpack  oep=0x14000100a rsp=0x2f0000 apis=2522
[+] iat     code=0x1000..0x2c37 sites=47 unresolved=0
[+] rebuild size=12288 oep=0x100a csum=0x4cb3 valid=True -> target_unpacked.exe
```

Options:

- `-o, --output <path>`: output executable path (defaults to `<stem>_unpacked.exe`)
- `--workdir <dir>` / `--keep-workdir`: keep raw OEP memory dump and trace JSON
- `--max-chunks <n>`: max 15M-instruction emulation slices (default: `1000`)
- `--force`: force PE rebuild even if unresolved external branches remain
- `--quiet`: output minimal JSON status

## Layout

```text
VMPeel/
├── run.py
├── requirements.txt
└── core/
    ├── pe_utils.py      # PE64 inspection, entropy, System32 DLL mapper
    ├── win64_env.py     # TEB/PEB/LDR, KUSER_SHARED_DATA, x64 SEH/VEH unwinding
    ├── win32_stubs.py   # NT syscall and Win32 API handlers
    ├── emulator.py      # Unicorn unpack loop and OEP guard
    ├── iat_resolver.py  # CFG walk and Unicorn IAT wrapper resolution
    └── rebuilder.py     # .idata builder, callsite patching, PE reconstruction
```

## Limitations

- Targets packer + memory protection + IAT protection builds without code virtualization. When `.text` contains virtualized or mutated branches into `.vmp*` sections, VMPeel skips section stripping and writes the unpacked memory dump and diagnostic report instead.
- When VMProtect overwrites the original `.pdata` section and registers dynamic unwind tables via `RtlAddFunctionTable`, `IMAGE_DIRECTORY_ENTRY_EXCEPTION` is zeroed in the reconstructed header.
- Requires a 64-bit Windows host.
