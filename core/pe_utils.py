import hashlib
import math
import struct
from collections import Counter
from pathlib import Path

import pefile
import unicorn
from unicorn import x86_const as uc_x86

PAGE = 0x1000
WIN32_SYSTEM_DIR = Path(r"C:\Windows\System32")

GPR_LIST = [
    ("rax", uc_x86.UC_X86_REG_RAX), ("rcx", uc_x86.UC_X86_REG_RCX),
    ("rdx", uc_x86.UC_X86_REG_RDX), ("rbx", uc_x86.UC_X86_REG_RBX),
    ("rsp", uc_x86.UC_X86_REG_RSP), ("rbp", uc_x86.UC_X86_REG_RBP),
    ("rsi", uc_x86.UC_X86_REG_RSI), ("rdi", uc_x86.UC_X86_REG_RDI),
    ("r8",  uc_x86.UC_X86_REG_R8),  ("r9",  uc_x86.UC_X86_REG_R9),
    ("r10", uc_x86.UC_X86_REG_R10), ("r11", uc_x86.UC_X86_REG_R11),
    ("r12", uc_x86.UC_X86_REG_R12), ("r13", uc_x86.UC_X86_REG_R13),
    ("r14", uc_x86.UC_X86_REG_R14), ("r15", uc_x86.UC_X86_REG_R15),
]
GPR_ORDER = tuple(rc for _, rc in GPR_LIST)

_DLL_CANON = {
    "kernel32.dll": "KERNEL32.dll",
    "kernelbase.dll": "KERNELBASE.dll",
    "ntdll.dll": "ntdll.dll",
    "bcrypt.dll": "bcrypt.dll",
    "advapi32.dll": "ADVAPI32.dll",
    "user32.dll": "USER32.dll",
    "ucrtbase.dll": "ucrtbase.dll",
    "msvcrt.dll": "msvcrt.dll",
    "ws2_32.dll": "WS2_32.dll",
}


def align_up(v: int, a: int = PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def normalize_dll_name(raw_name: str) -> str:
    return _DLL_CANON.get(raw_name.lower(), raw_name)


def write_unicode_string(uc: unicorn.Uc, us_addr: int, buf_addr: int, text: str):
    enc = text.encode("utf-16le") + b"\x00\x00"
    uc.mem_write(buf_addr, enc)
    uc.mem_write(us_addr, struct.pack("<HHIQ", len(enc) - 2, len(enc), 0, buf_addr))


def load_system_dll(name: str, base_addr: int, uc: unicorn.Uc):
    dll_path = WIN32_SYSTEM_DIR / name
    pe = pefile.PE(data=dll_path.read_bytes(), fast_load=False)
    img = bytearray(pe.get_memory_mapped_image(ImageBase=base_addr))
    sz = align_up(len(img))
    if len(img) < sz:
        img.extend(b"\x00" * (sz - len(img)))
    uc.mem_map(base_addr, sz, unicorn.UC_PROT_ALL)
    uc.mem_write(base_addr, bytes(img))

    exports = {}
    ssn_map = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            va = base_addr + exp.address
            if exp.forwarder:
                exports[va] = f"{name}!FWD->{exp.forwarder.decode('latin-1', errors='replace')}"
            elif exp.name:
                nm = exp.name.decode("latin-1", errors="replace")
                if va not in exports or nm in ("ExitProcess", "RtlUnwind", "RtlUnwindEx"):
                    exports[va] = f"{name}!{nm}"
                if name.lower() == "ntdll.dll" and (nm.startswith("Nt") or nm.startswith("Zw")):
                    stub = img[exp.address:exp.address + 16]
                    if len(stub) >= 8 and stub[:4] == b"\x4c\x8b\xd1\xb8":
                        ssn = struct.unpack("<I", stub[4:8])[0]
                        if ssn not in ssn_map or nm.startswith("Nt"):
                            ssn_map[ssn] = f"ntdll.dll!{nm}"
            elif exp.ordinal:
                exports[va] = f"{name}!ord_{exp.ordinal}"
    pe.close()
    return base_addr, sz, exports, ssn_map


def inspect_pe64(target_path: Path) -> dict:
    raw = target_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    mach = pe.FILE_HEADER.Machine
    magic = pe.OPTIONAL_HEADER.Magic
    if mach != 0x8664 or magic != 0x20B:
        pe.close()
        raise ValueError(f"unsupported PE format (machine=0x{mach:x}, magic=0x{magic:x})")

    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    img_base = pe.OPTIONAL_HEADER.ImageBase
    sec_align = pe.OPTIONAL_HEADER.SectionAlignment
    secs_info = []
    ep_sec_name = None

    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        s0 = s.VirtualAddress
        s1 = s0 + align_up(s.Misc_VirtualSize, sec_align)
        raw_slice = s.get_data() if s.SizeOfRawData else b""
        is_exec = bool(s.Characteristics & 0x20000000)
        is_write = bool(s.Characteristics & 0x80000000)
        is_ep = (s0 <= ep_rva < s1)
        if is_ep:
            ep_sec_name = nm
        secs_info.append({
            "name": nm,
            "va": s0,
            "vsize": s.Misc_VirtualSize,
            "raw_ptr": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "chars": s.Characteristics,
            "entropy": round(shannon_entropy(raw_slice), 3),
            "rwx": f"{'R' if s.Characteristics & 0x40000000 else '-'}{'W' if is_write else '-'}{'X' if is_exec else '-'}",
            "is_ep": is_ep,
        })

    info = {
        "path": str(target_path),
        "size": len(raw),
        "sha256": sha256_bytes(raw),
        "image_base": img_base,
        "ep_rva": ep_rva,
        "ep_sec": ep_sec_name,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "sections": secs_info,
    }
    pe.close()
    return info
