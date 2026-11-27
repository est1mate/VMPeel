import struct
from collections import deque
from pathlib import Path

import capstone
import pefile
import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import GPR_LIST, WIN32_SYSTEM_DIR, align_up, load_system_dll


def parse_rel32_branch(ins_bytes: bytes, ins_addr: int):
    if len(ins_bytes) == 5 and ins_bytes[0] in (0xE8, 0xE9):
        disp = struct.unpack_from("<i", ins_bytes, 1)[0]
        return ("call" if ins_bytes[0] == 0xE8 else "jmp", ins_addr + 5 + disp, 5)
    if len(ins_bytes) == 2 and ins_bytes[0] == 0xEB:
        disp = struct.unpack_from("<b", ins_bytes, 1)[0]
        return ("jmp", ins_addr + 2 + disp, 2)
    return None


def analyze_iat(pe_path: Path, dump_bytes: bytes, summary: dict) -> dict:
    pe = pefile.PE(data=pe_path.read_bytes(), fast_load=False)
    img_base = pe.OPTIONAL_HEADER.ImageBase
    img_size = align_up(pe.OPTIONAL_HEADER.SizeOfImage)
    dump = bytearray(dump_bytes)
    if len(dump) < img_size:
        dump.extend(b"\x00" * (img_size - len(dump)))

    code_rva0, code_rva1 = [int(x, 16) for x in summary["code_range"]]
    code_va0, code_va1 = img_base + code_rva0, img_base + code_rva1
    if summary.get("oep"):
        oep_rva = int(summary["oep"]["oep_rva"], 16)
    else:
        nz = [i for i in range(code_rva0, code_rva1) if dump[i] not in (0xCC, 0x00, 0x90)]
        oep_rva = nz[0] if nz else code_rva0

    pdata_rfs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        if nm == ".pdata" and s.Misc_VirtualSize >= 12:
            for off in range(0, s.Misc_VirtualSize - 11, 12):
                b, e, u = struct.unpack_from("<III", dump, s.VirtualAddress + off)
                if code_rva0 <= b < e <= code_rva1 and u < img_size:
                    pdata_rfs.append((b, e, u))

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(img_base, img_size, unicorn.UC_PROT_ALL)
    uc.mem_write(img_base, bytes(dump[:img_size]))

    sys_bases = {
        "ntdll.dll": 0x7FF800000000, "kernel32.dll": 0x7FF810000000,
        "KERNELBASE.dll": 0x7FF820000000, "bcrypt.dll": 0x7FF830000000,
    }
    for dn, db_hex in summary.get("dll_bases", {}).items():
        if dn.lower() not in {k.lower() for k in sys_bases}:
            sys_bases[dn] = int(db_hex, 16)

    export_map, dll_meta, rev_export = {}, {}, {}
    for dn, db in sys_bases.items():
        if not (WIN32_SYSTEM_DIR / dn).exists():
            continue
        b, sz, exps, _ = load_system_dll(dn, db, uc)
        export_map.update(exps)
        dll_meta[dn.lower()] = (b, sz)
        for va, sym in exps.items():
            if "!FWD->" not in sym:
                rev_export[sym.lower()] = va

    for ev in summary.get("apis", []):
        dn = (ev.get("dll") or "").strip().lower()
        if dn and dn != "<main>":
            bn = Path(dn.replace("\\", "/")).name
            if not bn.endswith(".dll"):
                bn += ".dll"
            if bn not in dll_meta and (WIN32_SYSTEM_DIR / bn).exists():
                nb = 0x7FF840000000 + len(dll_meta) * 0x10000000
                _, nsz, nex, _ = load_system_dll(bn, nb, uc)
                export_map.update(nex)
                for va, sym in nex.items():
                    if "!FWD->" not in sym:
                        rev_export[sym.lower()] = va
                dll_meta[bn] = (nb, nsz)

    STACK_BASE, STACK_SIZE, RSP_TEST = 0x200000, 0x100000, 0x280000
    uc.mem_map(STACK_BASE, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    TEB_ADDR, PEB_ADDR, LDR_ADDR = 0x7FF700000000, 0x7FF700010000, 0x7FF700020000
    uc.mem_map(TEB_ADDR, 0x40000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    uc.mem_write(TEB_ADDR + 0x30, struct.pack("<Q", TEB_ADDR))
    uc.mem_write(TEB_ADDR + 0x60, struct.pack("<Q", PEB_ADDR))
    uc.mem_write(PEB_ADDR + 0x10, struct.pack("<Q", img_base))
    uc.mem_write(PEB_ADDR + 0x18, struct.pack("<Q", LDR_ADDR))
    uc.reg_write(uc_x86.UC_X86_REG_GS_BASE, TEB_ADDR)

    dirty_pages = set()
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, lambda u, a, addr, sz, v, ud: dirty_pages.add(addr & ~0xFFF), begin=img_base, end=img_base + img_size)

    probe_res = {}

    def on_dll_hit(u, addr, sz, ud):
        sym = export_map.get(addr)
        if not sym:
            return
        if "!FWD->" in sym:
            tgt = sym.split("!FWD->", 1)[1]
            if "." in tgt:
                td, tf = tgt.split(".", 1)
                tva = rev_export.get(f"{td.lower()}.dll!{tf.lower()}") or rev_export.get(f"kernelbase.dll!{tf.lower()}")
                if tva:
                    u.reg_write(uc_x86.UC_X86_REG_RIP, tva)
                    return
        probe_res["type"] = "dll"
        probe_res["api"] = sym
        probe_res["va"] = addr
        probe_res["rsp"] = u.reg_read(uc_x86.UC_X86_REG_RSP)
        probe_res["top_ret"] = struct.unpack("<Q", u.mem_read(probe_res["rsp"], 8))[0]
        probe_res["gprs"] = {n: u.reg_read(rc) for n, rc in GPR_LIST}
        u.emu_stop()

    def on_code_ret(u, addr, sz, ud):
        if not probe_res.get("left_code"):
            return
        rsp_now = u.reg_read(uc_x86.UC_X86_REG_RSP)
        st_va = probe_res.get("start_va", 0)
        # Skip mid-stub ret gadgets borrowed inside code section; only capture real mov-reg [iat] return
        if rsp_now != RSP_TEST or not (st_va + 5 <= addr <= st_va + 12):
            return
        if not any(u.reg_read(rc) in export_map for nm, rc in GPR_LIST if nm != "rsp"):
            return
        probe_res["type"] = "ret_to_code"
        probe_res["ret_ip"] = addr
        probe_res["rsp"] = rsp_now
        probe_res["gprs"] = {n: u.reg_read(rc) for n, rc in GPR_LIST}
        u.emu_stop()

    uc.hook_add(unicorn.UC_HOOK_CODE, on_dll_hit, begin=0x7FF800000000, end=0x7FFA00000000)
    uc.hook_add(unicorn.UC_HOOK_CODE, on_code_ret, begin=code_va0, end=code_va1)

    CANARY_BASE = 0xCAFE00001000

    def run_probe(start_va: int):
        for pg in list(dirty_pages):
            off = pg - img_base
            if 0 <= off < img_size:
                uc.mem_write(pg, bytes(dump[off:off + 0x1000]))
        dirty_pages.clear()
        probe_res.clear()
        probe_res["left_code"] = False
        probe_res["start_va"] = start_va
        uc.mem_write(STACK_BASE + 0x7E000, b"\x00" * 0x4000)
        for i in range(16):
            uc.mem_write(RSP_TEST + i * 8, struct.pack("<Q", CANARY_BASE + i))
        for idx, (nm, rc) in enumerate(GPR_LIST):
            uc.reg_write(rc, RSP_TEST if nm == "rsp" else (0x111100000000 + idx))
        uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, 0x246)
        try:
            cur = start_va
            for _ in range(3):
                if not (code_va0 <= cur < code_va1):
                    break
                uc.emu_start(cur, 0, count=1)
                cur = uc.reg_read(uc_x86.UC_X86_REG_RIP)
            probe_res["left_code"] = True
            if "type" not in probe_res:
                uc.emu_start(cur, 0, count=250_000)
        except Exception as exc:
            probe_res["error"] = repr(exc)
        canaries = list(struct.unpack("<4Q", uc.mem_read(RSP_TEST, 32)))
        probe_res["canary0_intact"] = (canaries[0] == CANARY_BASE)
        return dict(probe_res)

    def probe_callsite(branch_va: int, ins_len: int, mnemonic: str, site_bytes: set[int]):
        def valid_next(slot_start: int, ret_ip: int) -> bool:
            return code_va0 <= ret_ip <= code_va1 and 5 <= (ret_ip - slot_start) <= 12

        def j_slot_len(prefix_len: int) -> int:
            if prefix_len > 0:
                return prefix_len + ins_len
            return 6 if (branch_va + 6 <= code_va1 and branch_va + 5 not in site_bytes) else ins_len

        r0 = run_probe(branch_va)
        if r0.get("type") == "dll":
            rsp0 = r0["rsp"]
            if mnemonic == "call" and rsp0 == RSP_TEST - 8 and r0["canary0_intact"] and valid_next(branch_va, r0["top_ret"]):
                ret_ip = r0["top_ret"]
                return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                        "slot_len": ret_ip - branch_va, "prefix_len": 0, "kind": "call", "api": r0["api"], "next_ip": ret_ip}
            if rsp0 == RSP_TEST and r0["canary0_intact"] and r0["top_ret"] == CANARY_BASE:
                return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                        "slot_len": j_slot_len(0), "prefix_len": 0, "kind": "jmp", "api": r0["api"], "next_ip": None}
            if rsp0 in (RSP_TEST, RSP_TEST + 8):
                off = branch_va - img_base
                cands = []
                if off >= 1 and (branch_va - 1) >= code_va0 and (branch_va - 1) not in site_bytes and (0x50 <= dump[off - 1] <= 0x57):
                    cands.append(1)
                if off >= 2 and (branch_va - 2) >= code_va0 and (branch_va - 2) not in site_bytes and (branch_va - 1) not in site_bytes and dump[off - 2] in (0x41,) and (0x50 <= dump[off - 1] <= 0x57):
                    cands.append(2)
                for plen in cands:
                    rp = run_probe(branch_va - plen)
                    if rp.get("type") == "dll" and rp["canary0_intact"]:
                        slot_start = branch_va - plen
                        if rp["rsp"] == RSP_TEST - 8 and valid_next(slot_start, rp["top_ret"]):
                            ret_ip = rp["top_ret"]
                            return {"slot_rva": hex(slot_start - img_base), "branch_rva": hex(branch_va - img_base),
                                    "slot_len": ret_ip - slot_start, "prefix_len": plen, "kind": "call", "api": rp["api"], "next_ip": ret_ip}
                        if rp["rsp"] == RSP_TEST and rp["top_ret"] == CANARY_BASE:
                            return {"slot_rva": hex(slot_start - img_base), "branch_rva": hex(branch_va - img_base),
                                    "slot_len": plen + ins_len, "prefix_len": plen, "kind": "jmp", "api": rp["api"], "next_ip": None}
        elif r0.get("type") == "ret_to_code" and valid_next(branch_va, r0["ret_ip"]):
            for nm, _ in GPR_LIST:
                if nm == "rsp":
                    continue
                val = r0["gprs"].get(nm, 0)
                if val in export_map:
                    return {"slot_rva": hex(branch_va - img_base), "branch_rva": hex(branch_va - img_base),
                            "slot_len": r0["ret_ip"] - branch_va, "prefix_len": 0, "kind": f"mov_{nm}", "api": export_map[val], "next_ip": r0["ret_ip"]}
        return {"error": r0, "branch_rva": hex(branch_va - img_base), "next_ip": branch_va + ins_len}

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    work = deque([img_base + oep_rva] + [img_base + b for b, _, _ in pdata_rfs])
    visited, covered, site_bytes = set(), set(), set()
    sites, unresolved = {}, {}

    def walk_cfg(q):
        while q:
            ip = q.popleft()
            if ip in visited or not (code_va0 <= ip < code_va1):
                continue
            cur = ip
            while code_va0 <= cur < code_va1 and cur not in visited:
                off = cur - img_base
                ins_list = list(cs.disasm(bytes(dump[off:min(off + 16, code_rva1)]), cur, count=1))
                if not ins_list:
                    break
                ins = ins_list[0]
                if ins.mnemonic in ("int3", "hlt", "ud2"):
                    visited.add(cur); covered.add(cur)
                    break
                br = parse_rel32_branch(bytes(ins.bytes), cur)
                if br and (img_base <= br[1] < img_base + img_size) and not (code_va0 <= br[1] < code_va1):
                    res = probe_callsite(cur, ins.size, br[0], site_bytes)
                    if "error" not in res:
                        sites[cur] = res
                        slot_start = img_base + int(res["slot_rva"], 16)
                        slot_end = slot_start + res["slot_len"]
                        visited.add(cur); visited.add(slot_start)
                        for addr_b in range(slot_start, min(slot_end, code_va1)):
                            covered.add(addr_b); site_bytes.add(addr_b)
                        nxt = res.get("next_ip")
                        if nxt and code_va0 <= nxt < code_va1:
                            cur = nxt
                            continue
                        break
                    unresolved[cur] = {**res, "target_va": hex(br[1])}

                visited.add(cur)
                for b_off in range(ins.size):
                    covered.add(cur + b_off)
                if ins.mnemonic == "jmp":
                    if br and code_va0 <= br[1] < code_va1:
                        q.append(br[1])
                    break
                if ins.mnemonic in ("ret", "retf", "iret", "iretq"):
                    break
                if ins.mnemonic == "call":
                    if br and code_va0 <= br[1] < code_va1:
                        q.append(br[1])
                    cur += ins.size
                    continue
                if ins.mnemonic.startswith("j"):
                    op = ins.op_str.strip()
                    if op.startswith("0x"):
                        try:
                            tgt = int(op, 16)
                            if code_va0 <= tgt < code_va1:
                                q.append(tgt)
                        except ValueError:
                            pass
                    cur += ins.size
                    continue
                cur += ins.size

    walk_cfg(work)
    pos = code_rva0
    while pos < code_rva1:
        va = img_base + pos
        if va not in covered and dump[pos] not in (0xCC, 0x00, 0x90):
            walk_cfg(deque([va]))
        pos += 1

    pe.close()
    return {
        "oep_rva": hex(oep_rva),
        "oep_reached_directly": bool(summary.get("oep")),
        "code_sec": summary["code_sec"],
        "code_range": [hex(code_rva0), hex(code_rva1)],
        "pdata_seeds": len(pdata_rfs),
        "iat_sites_count": len(sites),
        "unresolved_count": len(unresolved),
        "iat_sites": [sites[k] for k in sorted(sites)],
        "unresolved_sites": [unresolved[k] for k in sorted(unresolved)],
    }
