import ctypes
import struct
from pathlib import Path

import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import (
    GPR_ORDER,
    PAGE,
    WIN32_SYSTEM_DIR,
    align_up,
    load_system_dll,
    write_unicode_string,
)


class Win64Env:
    STACK_BASE = 0x00100000
    STACK_SIZE = 0x00200000
    RSP_INIT = 0x002F0000
    RET_SENTINEL = 0x55550000
    EXC_RET_SENTINEL = 0x55560000
    TEB_ADDR = 0x00007FF700000000
    PEB_ADDR = 0x00007FF700010000
    LDR_ADDR = 0x00007FF700020000
    PP_ADDR = 0x00007FF700030000
    HEAP_BASE = 0x0000010000000000
    KUSD = 0x7FFE0000

    def __init__(self, uc: unicorn.Uc, pe, target_path: Path, img_base: int, img_size: int, code_va0: int, code_va1: int):
        self.uc = uc
        self.pe = pe
        self.target_path = target_path
        self.img_base = img_base
        self.img_size = img_size
        self.code_va0 = code_va0
        self.code_va1 = code_va1

        self.export_map = {}
        self.dll_meta = {}
        self.rev_export = {}
        self.ssn_map = {}

        self.alloc_blocks = {}
        self.heap_cursor = [self.HEAP_BASE + 0x10000]
        self.section_handles = {}
        self.file_handles = {}
        self.debug_handles = set()
        self.valid_handles = {0x10, 0x14, 0x18}
        self.snap_iter = {}
        self.thread_hidden = False
        self.next_handle = 0x9000
        self.view_cursor = 0x7FF900000000

        self.veh_handlers = []
        self.pending_exc = []
        self.exc_cursor = 0x140000
        self.runtime_pdata_tables = []

        self.api_events = []
        self.code_reprotected = False

        self._setup_dlls()
        self._setup_teb_peb_stack()

    def ensure_dll_mapped(self, name_raw: str):
        nm = name_raw.strip().lower()
        if not nm:
            return 0, ""
        base_nm = Path(nm.replace("\\", "/")).name
        if not base_nm.endswith(".dll"):
            base_nm += ".dll"
        if base_nm in self.dll_meta:
            return self.dll_meta[base_nm][0], base_nm
        sys_p = WIN32_SYSTEM_DIR / base_nm
        if sys_p.exists():
            nb = 0x7FF840000000 + len(self.dll_meta) * 0x10000000
            _, nsz, nex, _ = load_system_dll(sys_p.name, nb, self.uc)
            self.export_map.update(nex)
            for va, sym in nex.items():
                if "!FWD->" not in sym:
                    self.rev_export[sym.lower()] = va
            self.dll_meta[base_nm] = (nb, nsz)
            return nb, base_nm
        return 0, base_nm

    def resolve_export(self, dll_name: str, proc_name: str) -> int:
        if not dll_name or not proc_name:
            return 0
        dn = dll_name.lower()
        va = self.rev_export.get(f"{dn}!{proc_name.lower()}")
        if va is None and dn == "kernel32.dll":
            va = self.rev_export.get(f"kernelbase.dll!{proc_name.lower()}")
        return va or 0

    def find_dll_by_base(self, base: int):
        for dn, (db, dsz) in self.dll_meta.items():
            if db <= base < db + dsz:
                return dn
        return None

    def _setup_dlls(self):
        sys_bases = {
            "ntdll.dll":      0x7FF800000000,
            "kernel32.dll":   0x7FF810000000,
            "KERNELBASE.dll": 0x7FF820000000,
            "bcrypt.dll":     0x7FF830000000,
        }
        for dname, dbase in sys_bases.items():
            if not (WIN32_SYSTEM_DIR / dname).exists():
                continue
            b, sz, exps, smap = load_system_dll(dname, dbase, self.uc)
            self.export_map.update(exps)
            self.ssn_map.update(smap)
            self.dll_meta[dname.lower()] = (b, sz)
            for va, sym in exps.items():
                if "!FWD->" not in sym:
                    self.rev_export[sym.lower()] = va

        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_raw = entry.dll.decode("latin-1")
            self.ensure_dll_mapped(dll_raw)
            dll = dll_raw.lower()
            for imp in entry.imports:
                if imp.name:
                    va = self.resolve_export(dll, imp.name.decode("latin-1"))
                    if va:
                        self.uc.mem_write(imp.address, struct.pack("<Q", va))

    def _setup_teb_peb_stack(self):
        uc = self.uc
        uc.mem_map(self.STACK_BASE, self.STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.reg_write(uc_x86.UC_X86_REG_RSP, self.RSP_INIT)

        uc.mem_map(self.RET_SENTINEL, PAGE, unicorn.UC_PROT_ALL)
        uc.mem_write(self.RET_SENTINEL, b"\xc3")
        uc.mem_map(self.EXC_RET_SENTINEL, PAGE, unicorn.UC_PROT_ALL)
        uc.mem_write(self.EXC_RET_SENTINEL, b"\xc3")
        uc.mem_write(self.RSP_INIT, struct.pack("<Q", self.RET_SENTINEL))

        uc.mem_map(self.TEB_ADDR, 0x50000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(self.HEAP_BASE, 0x08000000, unicorn.UC_PROT_ALL)
        uc.mem_write(self.HEAP_BASE + 0x70, struct.pack("<II", 2, 0))

        uc.mem_write(self.TEB_ADDR + 0x08, struct.pack("<Q", self.STACK_BASE + self.STACK_SIZE))
        uc.mem_write(self.TEB_ADDR + 0x10, struct.pack("<Q", self.STACK_BASE))
        uc.mem_write(self.TEB_ADDR + 0x30, struct.pack("<Q", self.TEB_ADDR))
        uc.mem_write(self.TEB_ADDR + 0x40, struct.pack("<Q", 0x1234))
        uc.mem_write(self.TEB_ADDR + 0x48, struct.pack("<Q", 0x5678))
        uc.mem_write(self.TEB_ADDR + 0x60, struct.pack("<Q", self.PEB_ADDR))

        uc.mem_write(self.PEB_ADDR + 0x02, struct.pack("<B", 0))
        uc.mem_write(self.PEB_ADDR + 0x10, struct.pack("<Q", self.img_base))
        uc.mem_write(self.PEB_ADDR + 0x18, struct.pack("<Q", self.LDR_ADDR))
        uc.mem_write(self.PEB_ADDR + 0x20, struct.pack("<Q", self.PP_ADDR))
        uc.mem_write(self.PEB_ADDR + 0x30, struct.pack("<Q", self.HEAP_BASE))
        uc.mem_write(self.PEB_ADDR + 0x68, struct.pack("<I", 0))
        uc.mem_write(self.PEB_ADDR + 0xBC, struct.pack("<I", 0))

        # Mirror live host KUSER_SHARED_DATA (KdDebuggerEnabled cleared) and PEB OS build fields
        real_kusd = bytearray((ctypes.c_uint8 * PAGE).from_address(0x7FFE0000))
        real_kusd[0x2d4] = 0
        nt_major, nt_minor = struct.unpack_from("<II", real_kusd, 0x26C)
        nt_build = struct.unpack_from("<I", real_kusd, 0x260)[0]
        uc.mem_write(self.PEB_ADDR + 0x118, struct.pack("<IIHI", nt_major, nt_minor, nt_build, 2))

        uc.mem_write(self.PP_ADDR + 0x00, struct.pack("<II", 0x400, 0x400))
        uc.mem_write(self.PP_ADDR + 0x20, struct.pack("<QQQ", 0x10, 0x14, 0x18))
        write_unicode_string(uc, self.PP_ADDR + 0x60, self.PP_ADDR + 0x1000, str(self.target_path))
        write_unicode_string(uc, self.PP_ADDR + 0x70, self.PP_ADDR + 0x1800, f'"{self.target_path}"')

        mods = [(self.target_path.name, str(self.target_path), self.img_base, self.img_size, self.img_base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)]
        for dname, (dbase, dsz) in self.dll_meta.items():
            mods.append((dname, str(WIN32_SYSTEM_DIR / dname), dbase, dsz, dbase + 0x1000))

        load_head, mem_head, init_head = self.LDR_ADDR + 0x10, self.LDR_ADDR + 0x20, self.LDR_ADDR + 0x30
        uc.mem_write(self.LDR_ADDR + 0x00, struct.pack("<I", 0x58))
        uc.mem_write(self.LDR_ADDR + 0x04, struct.pack("<I", 1))
        entry_addrs = []
        str_cursor = self.LDR_ADDR + 0x2000
        for idx, (bn, fn, mb, msz, ep) in enumerate(mods):
            ea = self.LDR_ADDR + 0x200 + idx * 0x140
            entry_addrs.append(ea)
            uc.mem_write(ea + 0x30, struct.pack("<Q", mb))
            uc.mem_write(ea + 0x38, struct.pack("<Q", ep))
            uc.mem_write(ea + 0x40, struct.pack("<I", msz))
            write_unicode_string(uc, ea + 0x48, str_cursor, fn)
            str_cursor += 0x200
            write_unicode_string(uc, ea + 0x58, str_cursor, bn)
            str_cursor += 0x100
            uc.mem_write(ea + 0x68, struct.pack("<I", 0x00004004))

        for head, offset in ((load_head, 0x00), (mem_head, 0x10), (init_head, 0x20)):
            n = len(entry_addrs)
            for i, ea in enumerate(entry_addrs):
                nxt = entry_addrs[i + 1] + offset if i + 1 < n else head
                prv = entry_addrs[i - 1] + offset if i > 0 else head
                uc.mem_write(ea + offset, struct.pack("<QQ", nxt, prv))
            uc.mem_write(head, struct.pack("<QQ", entry_addrs[0] + offset, entry_addrs[-1] + offset))

        uc.reg_write(uc_x86.UC_X86_REG_GS_BASE, self.TEB_ADDR)
        uc.mem_map(self.KUSD, PAGE, unicorn.UC_PROT_READ)
        uc.mem_write(self.KUSD, bytes(real_kusd))

    def alloc_handle(self) -> int:
        h = self.next_handle
        self.next_handle += 4
        self.valid_handles.add(h)
        return h

    def alloc_mem(self, size_req: int) -> int:
        sz = align_up(max(size_req, 16))
        addr = self.heap_cursor[0]
        self.heap_cursor[0] += sz + PAGE
        self.alloc_blocks[addr] = size_req
        return addr

    def is_region_free(self, base: int, sz: int) -> bool:
        if base < 0x10000 or sz <= 0 or base + sz > 0x7FFFFFFEFFFF:
            return False
        end = base + sz - 1
        for rb, re, _ in self.uc.mem_regions():
            if not (end < rb or base > re):
                return False
        return True

    def is_writable(self, addr: int, sz: int) -> bool:
        if not addr or sz <= 0:
            return False
        for rb, re, perms in self.uc.mem_regions():
            if rb <= addr and addr + sz - 1 <= re:
                return (perms & unicorn.UC_PROT_WRITE) != 0
        return False

    def safe_write(self, addr: int, data: bytes) -> bool:
        if not addr:
            return False
        try:
            self.uc.mem_write(addr, data)
            return True
        except Exception:
            return False

    def query_memory_basic_info(self, addr: int) -> bytes:
        base_p = addr & ~0xFFF
        regs = sorted((rb, re, perms) for rb, re, perms in self.uc.mem_regions())
        for rb, re, perms in regs:
            if rb <= base_p <= re:
                reg_sz = (re + 1) - base_p
                if (perms & unicorn.UC_PROT_ALL) == unicorn.UC_PROT_ALL:
                    prot = 0x40
                elif (perms & (unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)) == (unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC):
                    prot = 0x20
                elif perms & unicorn.UC_PROT_WRITE:
                    prot = 0x04
                elif perms & unicorn.UC_PROT_READ:
                    prot = 0x02
                else:
                    prot = 0x01
                is_img = (self.img_base <= base_p < self.img_base + self.img_size) or any(
                    db <= base_p < db + dsz for db, dsz in self.dll_meta.values()
                )
                return struct.pack("<QQIIQIIII", base_p, rb, 0x40 if is_img else 0x04, 0, reg_sz, 0x1000, prot, 0x1000000 if is_img else 0x20000, 0)
        next_rb = min((rb for rb, _, _ in regs if rb > base_p), default=0x7FFFFFFF0000)
        return struct.pack("<QQIIQIIII", base_p, 0, 0, 0, max(next_rb - base_p, PAGE), 0x10000, 0x01, 0, 0)

    def read_cstr(self, addr: int, maxlen: int = 256) -> str:
        if not addr:
            return ""
        out = bytearray()
        for i in range(maxlen):
            try:
                b = bytes(self.uc.mem_read(addr + i, 1))[0]
            except Exception:
                break
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1", errors="replace")

    def read_wstr(self, addr: int, maxlen: int = 256) -> str:
        if not addr:
            return ""
        out = bytearray()
        for i in range(0, maxlen * 2, 2):
            try:
                b = bytes(self.uc.mem_read(addr + i, 2))
            except Exception:
                break
            if b == b"\x00\x00":
                break
            out.extend(b)
        return out.decode("utf-16le", errors="replace")

    def read_unicode_str(self, us_addr: int) -> str:
        if not us_addr:
            return ""
        try:
            length, _, _, buf = struct.unpack("<HHIQ", self.uc.mem_read(us_addr, 16))
            if buf and length:
                return bytes(self.uc.mem_read(buf, min(length, 512))).decode("utf-16le", errors="replace")
        except Exception:
            pass
        return ""

    def read_ansi_str(self, as_addr: int) -> str:
        if not as_addr:
            return ""
        try:
            length, _, _, buf = struct.unpack("<HHIQ", self.uc.mem_read(as_addr, 16))
            if buf and length:
                return bytes(self.uc.mem_read(buf, min(length, 512))).decode("latin-1", errors="replace")
        except Exception:
            pass
        return ""

    def save_ctx_to(self, ctx_ptr: int, rip_val: int, rsp_val: int, eflags_val: int):
        buf = bytearray(0x4D0)
        struct.pack_into("<II6HI", buf, 0x30, 0x0010001F, 0x1F80, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B, eflags_val & ~0x100)
        vals = [self.uc.reg_read(r) for r in GPR_ORDER]
        vals[4] = rsp_val
        struct.pack_into("<16QQ", buf, 0x78, *vals, rip_val)
        self.uc.mem_write(ctx_ptr, bytes(buf))

    def restore_ctx_from(self, ctx_ptr: int, override_rip=None, override_rsp=None, override_rax=None):
        raw_c = bytes(self.uc.mem_read(ctx_ptr, 0x100))
        ef = struct.unpack_from("<I", raw_c, 0x44)[0]
        vals = list(struct.unpack_from("<16QQ", raw_c, 0x78))
        rip_v = vals[16]
        if override_rax is not None:
            vals[0] = override_rax
        if override_rsp is not None:
            vals[4] = override_rsp
        if override_rip is not None:
            rip_v = override_rip
            ef &= ~0x100
        for rc, v in zip(GPR_ORDER, vals[:16]):
            self.uc.reg_write(rc, v)
        self.uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, ef)
        self.uc.reg_write(uc_x86.UC_X86_REG_RIP, rip_v)

    def _find_rf_entry(self, rva: int):
        ex_dir = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if not ex_dir.VirtualAddress or ex_dir.Size < 12:
            return None
        tbl = bytes(self.uc.mem_read(self.img_base + ex_dir.VirtualAddress, ex_dir.Size))
        for off in range(0, len(tbl) - 11, 12):
            b_r, e_r, u_r = struct.unpack_from("<III", tbl, off)
            if b_r <= rva < e_r:
                return self.img_base + ex_dir.VirtualAddress + off, b_r, e_r, u_r
        return None

    def _compute_establisher_and_handler(self, u_rva: int, gpr_vals: list[int]):
        cur_u = u_rva
        est_frame = None
        for _ in range(16):
            hdr = bytes(self.uc.mem_read(self.img_base + cur_u, 4))
            vf, _, cnt, fr_byte = hdr[0], hdr[1], hdr[2], hdr[3]
            flags = (vf >> 3) & 0x1F
            if est_frame is None:
                freg, foff = fr_byte & 0xF, (fr_byte >> 4) & 0xF
                est_frame = (gpr_vals[freg] - 16 * foff) if freg != 0 else gpr_vals[4]
            extra_rva = cur_u + 4 + ((cnt + 1) & ~1) * 2
            if flags & 1:
                eh_rva = struct.unpack_from("<I", self.uc.mem_read(self.img_base + extra_rva, 4))[0]
                return est_frame, self.img_base + eh_rva, self.img_base + extra_rva + 4
            if flags & 4:
                _, _, cur_u = struct.unpack_from("<III", self.uc.mem_read(self.img_base + extra_rva, 12))
                continue
            break
        return est_frame, 0, 0

    def on_intr(self, uc_obj, intno, user_data):
        rip = uc_obj.reg_read(uc_x86.UC_X86_REG_RIP)
        rsp = uc_obj.reg_read(uc_x86.UC_X86_REG_RSP)
        ef = uc_obj.reg_read(uc_x86.UC_X86_REG_EFLAGS)
        uc_obj.reg_write(uc_x86.UC_X86_REG_EFLAGS, ef & ~0x100)
        ex_map = {0: 0xC0000094, 1: 0x80000004, 3: 0x80000003, 6: 0xC000001D, 13: 0xC0000096, 14: 0xC0000005}
        ex_code = ex_map.get(intno, 0xC0000005)

        rva = rip - self.img_base if self.img_base <= rip < self.img_base + self.img_size else -1
        rf = self._find_rf_entry(rva) if rva >= 0 else None
        gpr_vals = [uc_obj.reg_read(r) for r in GPR_ORDER]
        est_frame, lang_h, h_data, rf_va = (gpr_vals[4], 0, 0, 0)
        if rf:
            rf_va, _, _, u_rva = rf
            est_frame, lang_h, h_data = self._compute_establisher_and_handler(u_rva, gpr_vals)

        blk = self.exc_cursor
        self.exc_cursor += 0x1000
        if self.exc_cursor >= 0x1E0000:
            self.exc_cursor = 0x140000
        er_ptr, ctx_ptr, dc_ptr, ep_ptr, exc_rsp = blk, blk + 0x100, blk + 0x600, blk + 0x680, blk + 0xE00
        er_buf = bytearray(0x98)
        struct.pack_into("<IIQQI", er_buf, 0x00, ex_code, 0, 0, rip, 0)
        uc_obj.mem_write(er_ptr, bytes(er_buf))
        self.save_ctx_to(ctx_ptr, rip, rsp, ef)
        uc_obj.mem_write(dc_ptr, struct.pack("<9QI", rip, self.img_base, rf_va, est_frame, 0, ctx_ptr, lang_h, h_data, 0, 0))
        uc_obj.mem_write(ep_ptr, struct.pack("<QQ", er_ptr, ctx_ptr))

        if self.veh_handlers:
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({"mode": "veh", "ctx_ptr": ctx_ptr, "lang_h": lang_h, "er_ptr": er_ptr, "est_frame": est_frame, "dc_ptr": dc_ptr})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, ep_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, self.veh_handlers[0])
            return
        if lang_h:
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({"mode": "seh", "ctx_ptr": ctx_ptr, "lang_h": lang_h, "er_ptr": er_ptr, "est_frame": est_frame, "dc_ptr": dc_ptr})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, er_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, est_frame)
            uc_obj.reg_write(uc_x86.UC_X86_REG_R8, ctx_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_R9, dc_ptr)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, lang_h)
            return
        uc_obj.emu_stop()

    def on_exc_ret(self, uc_obj, address, size, user_data):
        disp = uc_obj.reg_read(uc_x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        rec = self.pending_exc.pop() if self.pending_exc else None
        if not rec:
            uc_obj.emu_stop()
            return
        if rec["mode"] == "veh" and disp != 0xFFFFFFFF and rec["lang_h"]:
            exc_rsp = rec["dc_ptr"] + 0x800
            uc_obj.mem_write(exc_rsp, struct.pack("<Q", self.EXC_RET_SENTINEL))
            self.pending_exc.append({**rec, "mode": "seh"})
            uc_obj.reg_write(uc_x86.UC_X86_REG_RCX, rec["er_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_RDX, rec["est_frame"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_R8, rec["ctx_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_R9, rec["dc_ptr"])
            uc_obj.reg_write(uc_x86.UC_X86_REG_RSP, exc_rsp)
            uc_obj.reg_write(uc_x86.UC_X86_REG_RIP, rec["lang_h"])
            return
        if disp == 0 or (rec["mode"] == "veh" and disp == 0xFFFFFFFF):
            self.restore_ctx_from(rec["ctx_ptr"])
            return
        uc_obj.emu_stop()
