import json
import struct
from pathlib import Path

import pefile
import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import align_up
from .win32_stubs import handle_nt_or_win32
from .win64_env import Win64Env


def trace_unpack(target_path: Path, recon: dict, out_dir: Path | None = None, max_chunks: int = 1000) -> tuple[bytes, dict]:
    pe = pefile.PE(data=target_path.read_bytes(), fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
    ])
    opt = pe.OPTIONAL_HEADER
    img_base = opt.ImageBase
    img_size = align_up(opt.SizeOfImage)
    mapped = bytearray(pe.get_memory_mapped_image(ImageBase=img_base))
    if len(mapped) < img_size:
        mapped.extend(b"\x00" * (img_size - len(mapped)))

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(img_base, img_size, unicorn.UC_PROT_ALL)
    uc.mem_write(img_base, bytes(mapped))

    cand_secs = [s for s in recon["sections"] if not s["is_ep"] and "X" in s["rwx"]]
    zero_cand = [s for s in cand_secs if s["raw_size"] == 0]
    pool = zero_cand if zero_cand else cand_secs
    if not pool:
        pe.close()
        raise RuntimeError("no non-entrypoint executable section found")
    code_sec_rec = min(pool, key=lambda s: s["va"])
    code_va0 = img_base + code_sec_rec["va"]
    code_va1 = code_va0 + align_up(code_sec_rec["vsize"])

    env = Win64Env(uc, pe, target_path, img_base, img_size, code_va0, code_va1)
    oep_hit = [None]
    bounced_pre_oep = []

    def on_dll_code(uc_obj, address, size, user_data):
        sym = env.export_map.get(address)
        if sym is None:
            return
        if "!FWD->" in sym:
            tgt = sym.split("!FWD->", 1)[1]
            if "." in tgt:
                tdll, tfn = tgt.split(".", 1)
                tva = env.resolve_export(tdll + ".dll", tfn)
                if tva:
                    uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, tva)
                    return
        rsp = uc_obj.reg_read(uc_x86.UC_X86_REG_RSP)
        ret_va = struct.unpack("<Q", uc_obj.mem_read(rsp, 8))[0]
        rv = handle_nt_or_win32(
            env, sym,
            uc_obj.reg_read(uc_x86.UC_X86_REG_RCX),
            uc_obj.reg_read(uc_x86.UC_X86_REG_RDX),
            uc_obj.reg_read(uc_x86.UC_X86_REG_R8),
            uc_obj.reg_read(uc_x86.UC_X86_REG_R9),
            0x28, rsp, ret_va, is_syscall=False,
        )
        if rv is None:
            return
        uc_obj.reg_write(uc_x86.UC_X86_REG_RAX, rv)
        uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, rsp + 8)
        uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, ret_va)

    def on_syscall(uc_obj, user_data):
        rax = uc_obj.reg_read(uc_x86.UC_X86_REG_RAX)
        rip = uc_obj.reg_read(uc_x86.UC_X86_REG_RIP)
        rsp = uc_obj.reg_read(uc_x86.UC_X86_REG_RSP)
        r10 = uc_obj.reg_read(uc_x86.UC_X86_REG_R10)
        rcx = uc_obj.reg_read(uc_x86.UC_X86_REG_RCX)
        sym = env.ssn_map.get(rax, f"ntdll.dll!SSN_0x{rax:x}")
        rv = handle_nt_or_win32(
            env, sym, r10 if r10 != 0 else rcx,
            uc_obj.reg_read(uc_x86.UC_X86_REG_RDX),
            uc_obj.reg_read(uc_x86.UC_X86_REG_R8),
            uc_obj.reg_read(uc_x86.UC_X86_REG_R9),
            0x28, rsp, rip, is_syscall=True,
        )
        if rv is not None:
            uc_obj.reg_write(uc_x86.UC_X86_REG_RAX, rv)

    def on_text_code(uc_obj, address, size, user_data):
        if oep_hit[0] is not None:
            return
        rsp = uc_obj.reg_read(uc_x86.UC_X86_REG_RSP)
        if env.code_reprotected or rsp >= env.RSP_INIT - 0x40:
            oep_hit[0] = {
                "oep_va": hex(address),
                "oep_rva": hex(address - img_base),
                "rsp": hex(rsp),
                "code_sec": code_sec_rec["name"],
                "code_reprotected": env.code_reprotected,
            }
            uc_obj.emu_stop()
        elif len(bounced_pre_oep) < 8:
            bounced_pre_oep.append((hex(address - img_base), hex(rsp)))

    def on_cpuid(uc_obj, user_data):
        eax = uc_obj.reg_read(uc_x86.UC_X86_REG_RAX)
        if eax == 1:
            uc_obj.reg_write(uc_x86.UC_X86_REG_RAX, 0x000906EA)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RBX, 0x00100800)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, 0x7FFAFBBF & ~(1 << 31))
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, 0xBFEBFBFF)
        elif eax == 0:
            uc_obj.reg_write(uc_x86.UC_X86_REG_RAX, 0x16)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RBX, 0x756e6547)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, 0x49656e69)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, 0x6c65746e)
        else:
            for reg in (uc_x86.UC_X86_REG_RAX, uc_x86.UC_X86_REG_RBX, uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX):
                uc_obj.reg_write(reg, 0)
        return True

    last_fault = [None]

    def on_mem_unmapped(uc_obj, access, address, size, value, user_data):
        amap = {
            unicorn.UC_MEM_READ_UNMAPPED: "READ",
            unicorn.UC_MEM_WRITE_UNMAPPED: "WRITE",
            unicorn.UC_MEM_FETCH_UNMAPPED: "FETCH",
        }
        last_fault[0] = f"{amap.get(access, str(access))}@0x{address:x}(sz={size})"
        return False

    uc.hook_add(unicorn.UC_HOOK_CODE, on_dll_code, begin=env.DLL_HOOK_BEGIN, end=env.DLL_HOOK_END)
    uc.hook_add(unicorn.UC_HOOK_CODE, on_text_code, begin=code_va0, end=code_va1)
    uc.hook_add(unicorn.UC_HOOK_INSN, on_syscall, None, 1, 0, uc_x86.UC_X86_INS_SYSCALL)
    uc.hook_add(unicorn.UC_HOOK_INSN, on_cpuid, None, 1, 0, uc_x86.UC_X86_INS_CPUID)
    uc.hook_add(unicorn.UC_HOOK_CODE, env.on_exc_ret, begin=env.EXC_RET_SENTINEL, end=env.EXC_RET_SENTINEL)
    uc.hook_add(unicorn.UC_HOOK_INTR, env.on_intr)
    uc.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, on_mem_unmapped)

    start_rip = img_base + opt.AddressOfEntryPoint
    emu_err = None
    for chunk in range(max_chunks):
        if oep_hit[0] is not None:
            break
        cur_rip = uc.reg_read(uc_x86.UC_X86_REG_RIP) if chunk > 0 else start_rip
        try:
            uc.emu_start(cur_rip, env.RET_SENTINEL, count=15_000_000)
        except unicorn.UcError as exc:
            flt = f" fault={last_fault[0]}" if last_fault[0] else ""
            emu_err = f"{exc}{flt} rip=0x{uc.reg_read(uc_x86.UC_X86_REG_RIP):x} rsp=0x{uc.reg_read(uc_x86.UC_X86_REG_RSP):x}"
            break
        rip_now = uc.reg_read(uc_x86.UC_X86_REG_RIP)
        if rip_now == env.RET_SENTINEL or any(e["api"].endswith(("HardError", "ExitProcess", "FatalExit", "RtlExitUserProcess")) for e in env.api_events[-2:]):
            break

    full_dump = bytes(uc.mem_read(img_base, img_size))
    heap_ctx = env.extract_heap_context(full_dump)
    zero_secs = [
        (s["name"], img_base + s["va"], img_base + s["va"] + align_up(s["vsize"]))
        for s in recon["sections"] if s["raw_size"] == 0
    ]
    write_hits = {}
    for sname, sv, se in zero_secs:
        r0, r1 = sv - img_base, se - img_base
        chunk = full_dump[r0:r1]
        nz_cnt = len(chunk) - chunk.count(0)
        if nz_cnt:
            write_hits[sname] = {"nonzero_bytes": nz_cnt, "min": hex(sv), "max": hex(se)}

    pe.close()
    summary = {
        "engine": "emu",
        "runtime_image_base": hex(img_base),
        "oep": oep_hit[0],
        "code_sec": code_sec_rec["name"],
        "code_range": [hex(code_sec_rec["va"]), hex(code_sec_rec["va"] + code_sec_rec["vsize"])],
        "bounced_pre_oep": bounced_pre_oep,
        "emu_err": emu_err,
        "write_hits": write_hits,
        "heap_ctx": heap_ctx,
        "dll_bases": {dn: hex(db) for dn, (db, _) in env.dll_meta.items()},
        "api_count": len(env.api_events),
        "apis": env.api_events,
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "memory_dump_at_oep.bin").write_bytes(full_dump)
        (out_dir / "emu_trace_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return full_dump, summary
