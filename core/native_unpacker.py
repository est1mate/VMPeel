import array
import ctypes
import json
import os
import struct
import time
from ctypes import wintypes
from pathlib import Path

import pefile

from .pe_utils import PAGE, align_up

CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
ERROR_ELEVATION_REQUIRED = 740
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_PRIVATE = 0x20000
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
STILL_ACTIVE = 259
LIST_MODULES_ALL = 0x03

_VEH_TEMPLATE = bytes.fromhex(
    "488b018138050000c0754948837820087542488b51084c8b82f800000049b9"
    "8877665544332211"
    "498379280074264d3b0172214d3b4108731b4d8941184c8b92980000004d895120"
    "49c7411001000000f390ebfc31c0c3"
)
_VEH_MB_OFF = 31

_INIT_TEMPLATE = bytes.fromhex(
    "4883ec28b90100000048ba"
    "9988776655443322"
    "48b8"
    "aa99887766554433"
    "ffd04883c42831c0c3"
)
_INIT_VEH_OFF = 11
_INIT_ADDV_OFF = 21


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD), ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
    ]


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64), ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wintypes.DWORD), ("__align1", wintypes.DWORD),
        ("RegionSize", ctypes.c_uint64), ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD), ("Type", wintypes.DWORD), ("__align2", wintypes.DWORD),
    ]


class _PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_void_p), ("PebBaseAddress", ctypes.c_uint64),
        ("Reserved2", ctypes.c_void_p * 2), ("UniqueProcessId", ctypes.c_uint64),
        ("Reserved3", ctypes.c_void_p),
    ]


class _MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_uint64),
        ("SizeOfImage", wintypes.DWORD),
        ("__pad", wintypes.DWORD),
        ("EntryPoint", ctypes.c_uint64),
    ]


_WIN_API = None


def _get_win_api():
    global _WIN_API
    if _WIN_API is not None:
        return _WIN_API
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW), ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    k32.CreateProcessW.restype = wintypes.BOOL
    k32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    k32.VirtualAllocEx.restype = ctypes.c_uint64
    k32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.WriteProcessMemory.restype = wintypes.BOOL
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    k32.VirtualProtectEx.argtypes = [wintypes.HANDLE, ctypes.c_uint64, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k32.VirtualProtectEx.restype = wintypes.BOOL
    k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_uint64, ctypes.POINTER(_MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.CreateRemoteThread.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint64, wintypes.DWORD, ctypes.c_void_p]
    k32.CreateRemoteThread.restype = wintypes.HANDLE
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.ResumeThread.argtypes = [wintypes.HANDLE]
    k32.ResumeThread.restype = wintypes.DWORD
    k32.SuspendThread.argtypes = [wintypes.HANDLE]
    k32.SuspendThread.restype = wintypes.DWORD
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.TerminateProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k32.GetModuleHandleW.restype = ctypes.c_uint64
    k32.GetProcAddress.argtypes = [ctypes.c_uint64, ctypes.c_char_p]
    k32.GetProcAddress.restype = ctypes.c_uint64

    ntdll.NtQueryInformationProcess.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    psapi.EnumProcessModulesEx.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(ctypes.c_uint64), wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
    ]
    psapi.EnumProcessModulesEx.restype = wintypes.BOOL
    psapi.GetModuleInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_uint64, ctypes.POINTER(_MODULEINFO), wintypes.DWORD,
    ]
    psapi.GetModuleInformation.restype = wintypes.BOOL
    psapi.GetModuleFileNameExW.argtypes = [
        wintypes.HANDLE, ctypes.c_uint64, wintypes.LPWSTR, wintypes.DWORD,
    ]
    psapi.GetModuleFileNameExW.restype = wintypes.DWORD

    _WIN_API = (k32, ntdll, psapi)
    return _WIN_API


def _read_remote(k32, hproc, va: int, size: int) -> bytes:
    buf = (ctypes.c_ubyte * size)()
    nread = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(hproc, va, buf, size, ctypes.byref(nread)) and nread.value > 0:
        return bytes(buf[:nread.value])
    return b""


def _dump_remote_image(k32, hproc, img_base: int, img_size: int) -> bytes:
    out = bytearray(img_size)
    buf = (ctypes.c_ubyte * img_size)()
    nread = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(hproc, img_base, buf, img_size, ctypes.byref(nread)) and nread.value == img_size:
        return bytes(buf)
    pg_buf = (ctypes.c_ubyte * PAGE)()
    for off in range(0, img_size, PAGE):
        nr = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(hproc, img_base + off, pg_buf, PAGE, ctypes.byref(nr)) and nr.value:
            out[off:off + nr.value] = bytes(pg_buf[:nr.value])
    return bytes(out)


def _enum_remote_modules(psapi, hproc, target_base: int):
    arr = (ctypes.c_uint64 * 1024)()
    needed = wintypes.DWORD(0)
    dll_bases = {}
    dll_paths = {}
    if not psapi.EnumProcessModulesEx(hproc, arr, ctypes.sizeof(arr), ctypes.byref(needed), LIST_MODULES_ALL):
        return dll_bases, dll_paths
    cnt = min(needed.value // 8, 1024)
    name_buf = ctypes.create_unicode_buffer(1024)
    mi = _MODULEINFO()
    for i in range(cnt):
        hmod = arr[i]
        if hmod == target_base:
            continue
        if psapi.GetModuleFileNameExW(hproc, hmod, name_buf, 1024) > 0:
            full_p = name_buf.value
            bn = Path(full_p).name.lower()
            base_va = hmod
            if psapi.GetModuleInformation(hproc, hmod, ctypes.byref(mi), ctypes.sizeof(mi)):
                base_va = mi.lpBaseOfDll
            dll_bases[bn] = hex(base_va)
            dll_paths[bn] = full_p
    return dll_bases, dll_paths


def _extract_remote_heap_ctx(k32, hproc, dump_bytes: bytes, img_base: int, img_size: int, mb_va: int, oep_rsp: int) -> dict:
    mbi = _MEMORY_BASIC_INFORMATION()
    heap_regions = []
    addr = 0x10000
    max_user = 0x00007FFFFFFE0000
    stack_lo = (oep_rsp - 0x200000) if oep_rsp > 0x200000 else 0
    stack_hi = oep_rsp + 0x40000

    while addr < max_user:
        if not k32.VirtualQueryEx(hproc, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        rbase, rsz = mbi.BaseAddress, mbi.RegionSize
        if rsz == 0:
            break
        if (
            mbi.State == MEM_COMMIT
            and mbi.Type == MEM_PRIVATE
            and (mbi.Protect & 0xFF) == PAGE_READWRITE
            and rsz <= 0x00800000
            and not (rbase <= mb_va < rbase + rsz)
            and not (rbase <= img_base < rbase + rsz)
            and not (stack_lo <= rbase <= stack_hi)
            and rbase >= 0x100000
        ):
            heap_regions.append((rbase, rbase + rsz))
        addr = rbase + rsz

    if not heap_regions:
        return {}

    lo_all = heap_regions[0][0]
    hi_all = heap_regions[-1][1]

    def find_region(ptr: int):
        lo, hi = 0, len(heap_regions) - 1
        while lo <= hi:
            mid = (lo + hi) >> 1
            a, b = heap_regions[mid]
            if ptr < a:
                hi = mid - 1
            elif ptr >= b:
                lo = mid + 1
            else:
                return a, b
        return None

    n_qwords = (len(dump_bytes) - 0x1000) // 8
    qarr = array.array("Q")
    qarr.frombytes(dump_bytes[0x1000:0x1000 + n_qwords * 8])

    refs = []
    block_ptrs = {}
    for idx, val in enumerate(qarr):
        if lo_all <= val < hi_all and (val & 7) == 0:
            reg = find_region(val)
            if reg is not None:
                cap_sz = min(0x1000, reg[1] - val)
                if cap_sz >= 16:
                    refs.append({
                        "image_rva": 0x1000 + idx * 8,
                        "target_va": val,
                        "block_va": val,
                        "offset_in_block": 0,
                    })
                    block_ptrs[val] = max(block_ptrs.get(val, 0), cap_sz)
                    if len(block_ptrs) >= 32:
                        break

    if not block_ptrs:
        return {}

    captured = {}
    child_refs = []
    queue = list(block_ptrs.items())
    while queue and len(captured) < 48:
        bva, bsz = queue.pop(0)
        if bva in captured:
            continue
        raw = _read_remote(k32, hproc, bva, bsz)
        if not raw:
            continue
        captured[bva] = raw
        scan_lim = min(len(raw) - 7, 0x200)
        for qoff in range(0, scan_lim, 8):
            qval = struct.unpack_from("<Q", raw, qoff)[0]
            if lo_all <= qval < hi_all and (qval & 7) == 0 and qval != bva:
                reg = find_region(qval)
                if reg is not None:
                    csz = min(0x400, reg[1] - qval)
                    if csz >= 16:
                        child_refs.append({
                            "parent_va": bva,
                            "offset_in_parent": qoff,
                            "child_va": qval,
                            "offset_in_child": 0,
                        })
                        if qval not in captured:
                            queue.append((qval, csz))

    return {
        "blocks": {hex(b): raw.hex() for b, raw in captured.items()},
        "image_refs": refs,
        "child_refs": child_refs,
    }


def trace_unpack_native(
    target_path: Path,
    recon: dict,
    out_dir: Path | None = None,
    timeout_s: float = 12.0,
) -> tuple[bytes, dict]:
    k32, ntdll, psapi = _get_win_api()

    cand_secs = [s for s in recon["sections"] if not s["is_ep"] and "X" in s["rwx"]]
    zero_cand = [s for s in cand_secs if s["raw_size"] == 0]
    pool = zero_cand if zero_cand else cand_secs
    if not pool:
        raise RuntimeError("no non-entrypoint executable section found")
    code_sec_rec = min(pool, key=lambda s: s["va"])
    code_rva = code_sec_rec["va"]
    code_sz = align_up(code_sec_rec["vsize"])
    img_size = align_up(recon["size_of_image"])

    si = _STARTUPINFOW()
    si.cb = ctypes.sizeof(_STARTUPINFOW)
    pi = _PROCESS_INFORMATION()

    ok = k32.CreateProcessW(
        str(target_path), None, None, None, False,
        CREATE_SUSPENDED | CREATE_NO_WINDOW,
        None, str(target_path.parent),
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok and ctypes.get_last_error() == ERROR_ELEVATION_REQUIRED:
        env_map = dict(os.environ)
        env_map["__COMPAT_LAYER"] = "RunAsInvoker"
        env_block = "\0".join(f"{k}={v}" for k, v in env_map.items()) + "\0\0"
        env_buf = ctypes.create_unicode_buffer(env_block)
        ok = k32.CreateProcessW(
            str(target_path), None, None, None, False,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            ctypes.byref(env_buf), str(target_path.parent),
            ctypes.byref(si), ctypes.byref(pi),
        )
    if not ok:
        raise RuntimeError(f"CreateProcessW failed (err={ctypes.get_last_error()})")

    try:
        pbi = _PROCESS_BASIC_INFORMATION()
        retl = wintypes.DWORD(0)
        ntdll.NtQueryInformationProcess(pi.hProcess, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(retl))
        ib_raw = _read_remote(k32, pi.hProcess, pbi.PebBaseAddress + 0x10, 8)
        img_base = struct.unpack("<Q", ib_raw)[0] if len(ib_raw) == 8 else recon["image_base"]
        code_va0 = img_base + code_rva
        code_va1 = code_va0 + code_sz

        mb_va = k32.VirtualAllocEx(pi.hProcess, 0, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if not mb_va:
            raise RuntimeError(f"VirtualAllocEx failed (err={ctypes.get_last_error()})")
        veh_va = mb_va + 0x1000
        init_va = mb_va + 0x1200

        h_nt = k32.GetModuleHandleW("ntdll.dll")
        add_veh = k32.GetProcAddress(h_nt, b"RtlAddVectoredExceptionHandler")

        veh_code = bytearray(_VEH_TEMPLATE)
        struct.pack_into("<Q", veh_code, _VEH_MB_OFF, mb_va)

        init_code = bytearray(_INIT_TEMPLATE)
        struct.pack_into("<Q", init_code, _INIT_VEH_OFF, veh_va)
        struct.pack_into("<Q", init_code, _INIT_ADDV_OFF, add_veh)

        mb_init = struct.pack("<6Q", code_va0, code_va1, 0, 0, 0, 0)
        k32.WriteProcessMemory(pi.hProcess, mb_va, mb_init, len(mb_init), None)
        k32.WriteProcessMemory(pi.hProcess, veh_va, bytes(veh_code), len(veh_code), None)
        k32.WriteProcessMemory(pi.hProcess, init_va, bytes(init_code), len(init_code), None)

        ht = k32.CreateRemoteThread(pi.hProcess, None, 0, init_va, 0, 0, None)
        if not ht:
            raise RuntimeError(f"CreateRemoteThread failed (err={ctypes.get_last_error()})")
        k32.WaitForSingleObject(ht, 5000)
        k32.CloseHandle(ht)

        mbi = _MEMORY_BASIC_INFORMATION()
        k32.VirtualQueryEx(pi.hProcess, code_va0, ctypes.byref(mbi), ctypes.sizeof(mbi))
        init_prot = mbi.Protect & 0xFF
        starts_rwx = (init_prot == PAGE_EXECUTE_READWRITE)

        k32.ResumeThread(pi.hThread)

        saw_rwx = starts_rwx
        armed = False
        oep_hit = None
        emu_err = None
        deadline = time.time() + timeout_s
        poll_i = 0

        while time.time() < deadline:
            poll_i += 1
            if not armed:
                if k32.VirtualQueryEx(pi.hProcess, code_va0, ctypes.byref(mbi), ctypes.sizeof(mbi)):
                    prot = mbi.Protect & 0xFF
                    if prot == PAGE_EXECUTE_READWRITE:
                        saw_rwx = True
                    elif saw_rwx and prot in (PAGE_EXECUTE_READ, PAGE_EXECUTE):
                        arm_val = struct.pack("<Q", 1)
                        k32.WriteProcessMemory(pi.hProcess, mb_va + 0x28, arm_val, 8, None)
                        old_p = wintypes.DWORD(0)
                        k32.VirtualProtectEx(pi.hProcess, code_va0, code_sz, PAGE_READONLY, ctypes.byref(old_p))
                        armed = True
                if (poll_i & 0x3FF) == 0:
                    ec = wintypes.DWORD(0)
                    if k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec)) and ec.value != STILL_ACTIVE:
                        emu_err = f"native target exited early (code=0x{ec.value:x}, saw_rwx={saw_rwx})"
                        break
            else:
                mb_raw = _read_remote(k32, pi.hProcess, mb_va, 48)
                if len(mb_raw) == 48:
                    _, _, hit, oep_rip, oep_rsp, _ = struct.unpack("<6Q", mb_raw)
                    if hit:
                        oep_hit = {
                            "oep_va": hex(oep_rip),
                            "oep_rva": hex(oep_rip - img_base),
                            "rsp": hex(oep_rsp),
                            "code_sec": code_sec_rec["name"],
                            "code_reprotected": True,
                        }
                        break
                ec = wintypes.DWORD(0)
                if k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec)) and ec.value != STILL_ACTIVE:
                    emu_err = f"native target exited after arming guard (code=0x{ec.value:x})"
                    break
                time.sleep(0.0005)
        else:
            emu_err = f"native OEP trap timed out after {timeout_s:.1f}s (saw_rwx={saw_rwx}, armed={armed})"

        k32.SuspendThread(pi.hThread)
        if armed:
            old_p = wintypes.DWORD(0)
            k32.VirtualProtectEx(pi.hProcess, code_va0, code_sz, PAGE_EXECUTE_READ, ctypes.byref(old_p))

        full_dump = _dump_remote_image(k32, pi.hProcess, img_base, img_size)
        dll_bases, dll_paths = _enum_remote_modules(psapi, pi.hProcess, img_base)
        oep_rsp_val = int(oep_hit["rsp"], 16) if oep_hit else 0
        heap_ctx = _extract_remote_heap_ctx(k32, pi.hProcess, full_dump, img_base, img_size, mb_va, oep_rsp_val)

        write_hits = {}
        for s in recon["sections"]:
            if s["raw_size"] == 0:
                r0 = s["va"]
                r1 = min(r0 + align_up(s["vsize"]), len(full_dump))
                chunk = full_dump[r0:r1]
                nz = len(chunk) - chunk.count(0)
                if nz > 0:
                    write_hits[s["name"]] = {"nonzero_bytes": nz, "min": hex(img_base + r0), "max": hex(img_base + r1)}

        summary = {
            "engine": "native",
            "runtime_image_base": hex(img_base),
            "oep": oep_hit,
            "code_sec": code_sec_rec["name"],
            "code_range": [hex(code_sec_rec["va"]), hex(code_sec_rec["va"] + code_sec_rec["vsize"])],
            "bounced_pre_oep": [],
            "emu_err": emu_err,
            "write_hits": write_hits,
            "heap_ctx": heap_ctx,
            "dll_bases": dll_bases,
            "dll_paths": dll_paths,
            "api_count": 0,
            "apis": [],
        }
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "memory_dump_at_oep.bin").write_bytes(full_dump)
            (out_dir / "emu_trace_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return full_dump, summary
    finally:
        k32.TerminateProcess(pi.hProcess, 0)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
