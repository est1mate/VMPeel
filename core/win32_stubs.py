import struct
from pathlib import Path

import unicorn
from unicorn import x86_const as uc_x86

from .pe_utils import PAGE, WIN32_SYSTEM_DIR, align_up, load_system_dll


def handle_nt_or_win32(env, sym: str, arg1: int, arg2: int, arg3: int, arg4: int, stack_base_off: int, rsp: int, caller_va: int, is_syscall: bool):
    uc = env.uc
    low = sym.lower()
    rcx, rdx, r8, r9 = arg1, arg2, arg3, arg4

    def stack_qword(slot_idx: int) -> int:
        try:
            return struct.unpack("<Q", uc.mem_read(rsp + stack_base_off + slot_idx * 8, 8))[0]
        except Exception:
            return 0

    info = {
        "idx": len(env.api_events) + 1,
        "api": sym,
        "via": "syscall" if is_syscall else "call",
        "caller_rva": hex(caller_va - env.img_base) if env.img_base <= caller_va < env.img_base + env.img_size else hex(caller_va),
    }
    ret_val = 0

    if low.endswith("!rtlallocateheap") or low.endswith("!heapalloc"):
        addr = env.alloc_mem(r8)
        zlen = min(r8, 0x1000000) if (rdx & 8) else min(r8, 0x1000)
        if zlen > 0:
            env.safe_write(addr, b"\x00" * zlen)
        info["size"] = hex(r8); info["ptr"] = hex(addr)
        ret_val = addr
    elif low.endswith("!rtlreallocateheap") or low.endswith("!heaprealloc"):
        new_ptr = env.alloc_mem(r9)
        old_sz = env.alloc_blocks.get(r8, 0)
        if r8 and old_sz:
            env.safe_write(new_ptr, bytes(uc.mem_read(r8, min(old_sz, r9))))
        info["size"] = hex(r9); info["ptr"] = hex(new_ptr)
        ret_val = new_ptr
    elif low.endswith("!rtlsizeheap") or low.endswith("!heapsize"):
        ret_val = env.alloc_blocks.get(r8, 0)
    elif low.endswith("!rtlfreeheap") or low.endswith("!heapfree") or low.endswith("!virtualfree"):
        ret_val = 1
    elif low.endswith("!getprocessheap"):
        ret_val = env.HEAP_BASE
    elif low.endswith("!localalloc") or low.endswith("!globalalloc"):
        addr = env.alloc_mem(rdx)
        zlen = min(rdx, 0x1000000) if (rcx & 0x40) else min(rdx, 0x1000)
        if zlen > 0:
            env.safe_write(addr, b"\x00" * zlen)
        info["size"] = hex(rdx); info["ptr"] = hex(addr)
        ret_val = addr
    elif low.endswith("!localrealloc") or low.endswith("!globalrealloc"):
        new_ptr = env.alloc_mem(rdx)
        old_sz = env.alloc_blocks.get(rcx, 0)
        if rcx and old_sz:
            env.safe_write(new_ptr, bytes(uc.mem_read(rcx, min(old_sz, rdx))))
        info["size"] = hex(rdx); info["ptr"] = hex(new_ptr)
        ret_val = new_ptr
    elif low.endswith("!localsize") or low.endswith("!globalsize"):
        ret_val = env.alloc_blocks.get(rcx, 0)
    elif low.endswith("!localfree") or low.endswith("!globalfree"):
        ret_val = 0
    elif low.endswith("!locallock") or low.endswith("!globallock"):
        ret_val = rcx
    elif low.endswith("!localunlock") or low.endswith("!globalunlock"):
        ret_val = 0
    elif low.endswith("!virtualalloc"):
        sz = align_up(max(rdx, PAGE), PAGE)
        if rcx != 0:
            if (r8 & 0x2000) == 0 and not env.is_region_free(rcx & ~0xFFF, sz):
                addr = rcx & ~0xFFF
            else:
                cand = rcx & ~0xFFFF
                if env.is_region_free(cand, sz):
                    uc.mem_map(cand, sz, unicorn.UC_PROT_ALL)
                    env.alloc_blocks[cand] = rdx
                    addr = cand
                else:
                    addr = 0
        else:
            addr = env.alloc_mem(rdx)
        info["req"] = hex(rcx); info["size"] = hex(rdx); info["prot"] = hex(r9); info["ptr"] = hex(addr)
        ret_val = addr
    elif low.endswith("!ntallocatevirtualmemory") or low.endswith("!zwallocatevirtualmemory"):
        base_req = struct.unpack("<Q", uc.mem_read(rdx, 8))[0] if rdx else 0
        sz = struct.unpack("<Q", uc.mem_read(r9, 8))[0] if r9 else 0
        alloc_type = stack_qword(0) & 0xFFFFFFFF
        asz = align_up(max(sz, PAGE), PAGE)
        if base_req != 0:
            if (alloc_type & 0x2000) == 0 and not env.is_region_free(base_req & ~0xFFF, asz):
                cand = base_req & ~0xFFF
                env.safe_write(rdx, struct.pack("<Q", cand))
                env.safe_write(r9, struct.pack("<Q", asz))
                info["req"] = hex(base_req); info["size"] = hex(sz); info["ptr"] = hex(cand)
                ret_val = 0
            else:
                cand = base_req & ~0xFFFF
                if env.is_region_free(cand, asz):
                    uc.mem_map(cand, asz, unicorn.UC_PROT_ALL)
                    env.alloc_blocks[cand] = sz
                    env.safe_write(rdx, struct.pack("<Q", cand))
                    env.safe_write(r9, struct.pack("<Q", asz))
                    info["req"] = hex(base_req); info["size"] = hex(sz); info["ptr"] = hex(cand)
                    ret_val = 0
                else:
                    ret_val = 0xC0000018
        else:
            addr = env.alloc_mem(sz)
            env.safe_write(rdx, struct.pack("<Q", addr))
            env.safe_write(r9, struct.pack("<Q", asz))
            info["size"] = hex(sz); info["ptr"] = hex(addr)
            ret_val = 0
    elif low.endswith("!virtualprotect"):
        if r9 and env.is_writable(r9, 4):
            uc.mem_write(r9, struct.pack("<I", 0x20))
        if rcx < env.code_va1 and (rcx + max(rdx, 1)) > env.code_va0 and (r8 & 0xFF) in (0x10, 0x20):
            env.code_reprotected = True
        info["target_rva"] = hex(rcx - env.img_base) if env.img_base <= rcx < env.img_base + env.img_size else hex(rcx)
        info["size"] = hex(rdx); info["prot"] = hex(r8)
        ret_val = 1
    elif low.endswith("!ntprotectvirtualmemory") or low.endswith("!zwprotectvirtualmemory"):
        bptr = struct.unpack("<Q", uc.mem_read(rdx, 8))[0] if rdx else 0
        sptr = struct.unpack("<Q", uc.mem_read(r8, 8))[0] if r8 else 0
        oldp_ptr = stack_qword(0)
        if oldp_ptr and env.is_writable(oldp_ptr, 4):
            uc.mem_write(oldp_ptr, struct.pack("<I", 0x20))
        if bptr < env.code_va1 and (bptr + max(sptr, 1)) > env.code_va0 and (r9 & 0xFF) in (0x10, 0x20):
            env.code_reprotected = True
        info["target_rva"] = hex(bptr - env.img_base) if env.img_base <= bptr < env.img_base + env.img_size else hex(bptr)
        info["size"] = hex(sptr); info["prot"] = hex(r9)
        ret_val = 0
    elif low.endswith("!flushinstructioncache"):
        ret_val = 1
    elif low.endswith("!rtlsetthreaderrormode"):
        if rdx and env.is_writable(rdx, 4):
            env.safe_write(rdx, struct.pack("<I", 0))
        ret_val = 0
    elif low.endswith("!createtoolhelp32snapshot"):
        h = env.alloc_handle()
        env.snap_iter[h] = 0
        info["handle"] = hex(h)
        ret_val = h
    elif low.endswith("!thread32first"):
        if rcx in env.snap_iter and env.snap_iter[rcx] == 0 and rdx:
            env.snap_iter[rcx] = 1
            env.safe_write(rdx, struct.pack("<7I", 28, 0, 0x5678, 0x1234, 8, 0, 0))
            ret_val = 1
        else:
            ret_val = 0
    elif low.endswith("!thread32next") or low.endswith("!openthread") or low.endswith("!suspendthread") or low.endswith("!resumethread"):
        ret_val = 0
    elif low.endswith("!writeprocessmemory"):
        written_p = stack_qword(0)
        try:
            data = bytes(uc.mem_read(r8, r9)) if r9 else b""
            if rdx and data:
                uc.mem_write(rdx, data)
            if written_p and env.is_writable(written_p, 8):
                env.safe_write(written_p, struct.pack("<Q", len(data)))
            info["target"] = hex(rdx); info["size"] = hex(r9); info["bytes"] = data[:16].hex()
            ret_val = 1
        except Exception as exc:
            info["target"] = hex(rdx); info["err"] = str(exc)
            ret_val = 0
    elif low.endswith("!readprocessmemory"):
        read_p = stack_qword(0)
        try:
            data = bytes(uc.mem_read(rdx, r9)) if r9 else b""
            if r8 and data:
                uc.mem_write(r8, data)
            if read_p and env.is_writable(read_p, 8):
                env.safe_write(read_p, struct.pack("<Q", len(data)))
            info["src"] = hex(rdx); info["size"] = hex(r9)
            ret_val = 1
        except Exception:
            ret_val = 0
    elif low.endswith("!ntwritevirtualmemory") or low.endswith("!zwwritevirtualmemory"):
        written_p = stack_qword(0)
        try:
            data = bytes(uc.mem_read(r8, r9)) if r9 else b""
            if rdx and data:
                uc.mem_write(rdx, data)
            if written_p and env.is_writable(written_p, 8):
                env.safe_write(written_p, struct.pack("<Q", len(data)))
            info["target"] = hex(rdx); info["size"] = hex(r9); info["bytes"] = data[:16].hex()
            ret_val = 0
        except Exception:
            ret_val = 0xC0000005
    elif low.endswith("!ntreadvirtualmemory") or low.endswith("!zwreadvirtualmemory"):
        read_p = stack_qword(0)
        try:
            data = bytes(uc.mem_read(rdx, r9)) if r9 else b""
            if r8 and data:
                uc.mem_write(r8, data)
            if read_p and env.is_writable(read_p, 8):
                env.safe_write(read_p, struct.pack("<Q", len(data)))
            ret_val = 0
        except Exception:
            ret_val = 0xC0000005
    elif low.endswith("!ntopenfile") or low.endswith("!zwopenfile"):
        obj_name = ""
        if r8:
            try:
                us_ptr = struct.unpack("<Q", uc.mem_read(r8 + 0x10, 8))[0]
                obj_name = env.read_unicode_str(us_ptr)
            except Exception:
                pass
        info["obj"] = obj_name
        cleaned = obj_name.strip()
        if cleaned.lower().startswith("\\??\\"):
            cleaned = cleaned[4:]
        elif cleaned.lower().startswith("\\systemroot\\"):
            cleaned = "C:\\Windows\\" + cleaned[12:]
        lp = None
        if cleaned and not cleaned.startswith("\\"):
            try:
                cand_p = Path(cleaned)
                if cand_p.is_file():
                    lp = cand_p
                elif cand_p.name:
                    sys_cand = WIN32_SYSTEM_DIR / cand_p.name
                    if sys_cand.is_file():
                        lp = sys_cand
            except OSError:
                lp = None
        if lp is not None and rcx:
            try:
                file_bytes = lp.read_bytes()
                h = env.alloc_handle()
                env.file_handles[h] = [file_bytes, 0, str(lp)]
                uc.mem_write(rcx, struct.pack("<Q", h))
                info["handle"] = hex(h)
                ret_val = 0
            except OSError:
                ret_val = 0xC0000034
        else:
            ret_val = 0xC0000034
    elif low.endswith("!ntreadfile") or low.endswith("!zwreadfile"):
        buf, length = stack_qword(1), stack_qword(2)
        fh = env.file_handles.get(rcx)
        if fh and buf:
            data, pos, _ = fh
            chunk = data[pos:pos + length]
            uc.mem_write(buf, chunk)
            fh[1] += len(chunk)
            iosb = stack_qword(0)
            if iosb:
                uc.mem_write(iosb, struct.pack("<QQ", 0, len(chunk)))
            ret_val = 0
        else:
            ret_val = 0xC0000008
    elif low.endswith("!ntwritefile") or low.endswith("!zwwritefile"):
        iosb = stack_qword(0)
        if iosb:
            env.safe_write(iosb, struct.pack("<QQ", 0, stack_qword(2)))
        ret_val = 0
    elif low.endswith("!ntqueryinformationfile") or low.endswith("!zwqueryinformationfile"):
        fh = env.file_handles.get(rcx)
        if fh and r8 and stack_qword(0) == 5:
            uc.mem_write(r8, struct.pack("<QQI?", len(fh[0]), len(fh[0]), 1, False))
        ret_val = 0
    elif low.endswith("!ntopensection") or low.endswith("!zwopensection"):
        obj_name = ""
        if r8:
            try:
                us_ptr = struct.unpack("<Q", uc.mem_read(r8 + 0x10, 8))[0]
                obj_name = env.read_unicode_str(us_ptr)
            except Exception:
                pass
        info["obj"] = obj_name
        sec_leaf = Path(obj_name.replace("\\", "/")).name if obj_name else ""
        sys_p = (WIN32_SYSTEM_DIR / sec_leaf) if sec_leaf else None
        if sys_p is not None and sys_p.is_file() and rcx:
            need_sz = env._pe_image_size(sys_p)
            vbase = env.alloc_view_va(need_sz)
            _, vsz, _, _, _, _ = load_system_dll(sys_p.name, vbase, uc)
            h = env.alloc_handle()
            env.section_handles[h] = (vbase, vsz, sys_p.name)
            uc.mem_write(rcx, struct.pack("<Q", h))
            info["handle"] = hex(h); info["view_base"] = hex(vbase)
            ret_val = 0
        else:
            ret_val = 0xC0000034
    elif low.endswith("!ntcreatesection") or low.endswith("!zwcreatesection"):
        file_h = stack_qword(2)
        fh = env.file_handles.get(file_h)
        if fh and rcx:
            data, _, fp = fh
            sz = align_up(max(len(data), PAGE))
            vbase = env.alloc_view_va(sz)
            buf = bytearray(data) + b"\x00" * (sz - len(data))
            uc.mem_map(vbase, sz, unicorn.UC_PROT_ALL)
            uc.mem_write(vbase, bytes(buf))
            h = env.alloc_handle()
            env.section_handles[h] = (vbase, len(data), Path(fp).name)
            uc.mem_write(rcx, struct.pack("<Q", h))
            info["handle"] = hex(h); info["view_base"] = hex(vbase)
            ret_val = 0
        elif file_h == 0 and rcx:
            req_sz = PAGE
            if r9:
                try:
                    req_sz = struct.unpack("<Q", uc.mem_read(r9, 8))[0] or PAGE
                except Exception:
                    req_sz = PAGE
            sz = align_up(min(max(req_sz, PAGE), 0x04000000))
            vbase = env.alloc_view_va(sz)
            uc.mem_map(vbase, sz, unicorn.UC_PROT_ALL)
            h = env.alloc_handle()
            env.section_handles[h] = (vbase, sz, "<anon>")
            uc.mem_write(rcx, struct.pack("<Q", h))
            info["handle"] = hex(h); info["view_base"] = hex(vbase)
            ret_val = 0
        else:
            ret_val = 0xC0000008
    elif low.endswith("!ntmapviewofsection") or low.endswith("!zwmapviewofsection"):
        sec = env.section_handles.get(rcx)
        if sec and r8:
            vbase, vsz, _ = sec
            uc.mem_write(r8, struct.pack("<Q", vbase))
            vsz_p = stack_qword(2)
            if vsz_p:
                uc.mem_write(vsz_p, struct.pack("<Q", align_up(vsz)))
            ret_val = 0
        else:
            ret_val = 0xC0000008
    elif low.endswith("!ntunmapviewofsection") or low.endswith("!zwunmapviewofsection"):
        ret_val = 0
    elif low.endswith("!ntclose") or low.endswith("!zwclose") or low.endswith("!closehandle"):
        is_valid = rcx in env.valid_handles
        env.valid_handles.discard(rcx)
        env.file_handles.pop(rcx, None)
        env.section_handles.pop(rcx, None)
        env.snap_iter.pop(rcx, None)
        info["handle"] = hex(rcx)
        ret_val = (1 if is_valid else 0) if low.endswith("!closehandle") else (0 if is_valid else 0xC0000008)
    elif low.endswith("!ntcreatedebugobject") or low.endswith("!zwcreatedebugobject"):
        h = env.alloc_handle()
        env.debug_handles.add(h)
        env.safe_write(rcx, struct.pack("<Q", h))
        info["handle"] = hex(h)
        ret_val = 0
    elif low.endswith("!ntqueryobject") or low.endswith("!zwqueryobject"):
        retlen_p = stack_qword(0)
        if rdx in (2, 3):
            needed = 0x80 if rdx == 2 else 0x88
            if retlen_p and not env.is_writable(retlen_p, 4):
                ret_val = 0xC0000005
            elif not r8 or r9 < needed:
                if retlen_p:
                    env.safe_write(retlen_p, struct.pack("<I", needed))
                ret_val = 0xC0000004
            elif not env.is_writable(r8, needed):
                ret_val = 0xC0000005
            else:
                cnt = max(1, len(env.debug_handles))
                env.safe_write(r8, b"\x00" * needed)
                if rdx == 3:
                    env.safe_write(r8, struct.pack("<Q", 1))
                entry_p = r8 if rdx == 2 else (r8 + 8)
                str_buf = entry_p + 0x64
                env.safe_write(str_buf, "DebugObject".encode("utf-16le") + b"\x00\x00")
                env.safe_write(entry_p, struct.pack("<HHIQII", 22, 24, 0, str_buf, cnt, cnt))
                env.safe_write(entry_p + 0x28, struct.pack("<II", cnt, cnt))
                env.safe_write(entry_p + 0x40, struct.pack("<IIIIIIIII", 0x20001, 0x20002, 0x120000, 0x1f000f, 0x1f000f, 0xf0001, 0x200, 0, 0x58))
                if retlen_p:
                    env.safe_write(retlen_p, struct.pack("<I", needed))
                ret_val = 0
        else:
            ret_val = 0
    elif low.endswith("!ntqueryinformationprocess") or low.endswith("!zwqueryinformationprocess"):
        retlen_p = stack_qword(0)
        info["proc_info_class"] = rdx
        if r8 and (r8 & 3) != 0:
            ret_val = 0x80000002
        elif rdx in (7, 30):
            if retlen_p and not env.is_writable(retlen_p, 4):
                ret_val = 0xC0000005
            elif r9 < 8:
                ret_val = 0xC0000004
            elif not r8 or not env.is_writable(r8, 8):
                ret_val = 0xC0000005
            else:
                env.safe_write(r8, struct.pack("<Q", 0))
                if retlen_p:
                    env.safe_write(retlen_p, struct.pack("<I", 8))
                ret_val = 0 if rdx == 7 else 0xC0000353
        elif rdx == 31:
            if retlen_p and not env.is_writable(retlen_p, 4):
                ret_val = 0xC0000005
            elif r9 < 4:
                ret_val = 0xC0000004
            elif not r8 or not env.is_writable(r8, 4):
                ret_val = 0xC0000005
            else:
                env.safe_write(r8, struct.pack("<I", 1))
                if retlen_p:
                    env.safe_write(retlen_p, struct.pack("<I", 4))
                ret_val = 0
        elif rdx == 0 and r8:
            env.safe_write(r8, struct.pack("<QQQQQQ", 0, env.PEB_ADDR, 0, 0, 0x1234, 0x1000))
            if retlen_p:
                env.safe_write(retlen_p, struct.pack("<I", 48))
            ret_val = 0
        elif rdx in (12, 29, 36) and r8 and r9 >= 4:
            val_out = 0x1337BEEF if rdx == 36 else 0
            env.safe_write(r8, struct.pack("<I", val_out))
            if retlen_p:
                env.safe_write(retlen_p, struct.pack("<I", 4))
            ret_val = 0
        else:
            ret_val = 0
    elif low.endswith("!virtualquery"):
        if rdx and r8 >= 48:
            env.safe_write(rdx, env.query_memory_basic_info(rcx))
            ret_val = 48
        else:
            ret_val = 0
    elif low.endswith("!virtualqueryex"):
        if r8 and r9 >= 48:
            env.safe_write(r8, env.query_memory_basic_info(rdx))
            ret_val = 48
        else:
            ret_val = 0
    elif low.endswith("!ntqueryvirtualmemory") or low.endswith("!zwqueryvirtualmemory"):
        mbi_len, retlen_p = stack_qword(0), stack_qword(1)
        if r8 == 0 and r9:
            if mbi_len and mbi_len < 48:
                ret_val = 0xC0000004
            else:
                env.safe_write(r9, env.query_memory_basic_info(rdx))
                if retlen_p and env.is_writable(retlen_p, 8):
                    env.safe_write(retlen_p, struct.pack("<Q", 48))
                ret_val = 0
        else:
            ret_val = 0
    elif low.endswith("!ntsetinformationthread") or low.endswith("!zwsetinformationthread"):
        if rdx == 0x11:
            env.thread_hidden = True
        ret_val = 0
    elif low.endswith("!ntqueryinformationthread") or low.endswith("!zwqueryinformationthread"):
        retlen_p = stack_qword(0)
        if rdx == 0 and r8 and r9 >= 48:
            env.safe_write(r8, struct.pack("<Q4QII", 0, env.TEB_ADDR, 0x1234, 0x5678, 0, 0, 0))
            if retlen_p:
                env.safe_write(retlen_p, struct.pack("<I", 48))
        elif rdx == 0x11:
            env.safe_write(r8, struct.pack("<B", 1 if env.thread_hidden else 0))
            if retlen_p:
                env.safe_write(retlen_p, struct.pack("<I", 1))
        ret_val = 0
    elif low.endswith("!ntquerysysteminformation") or low.endswith("!zwquerysysteminformation"):
        if rcx == 0 and rdx and r8 >= 64:
            sbi = bytearray(64)
            struct.pack_into("<III", sbi, 4, 156250, 0x1000, 0x10000)
            struct.pack_into("<QQQ", sbi, 0x18, 0x10000, 0x7FFFFFFEFFFF, 0xF)
            sbi[0x30] = 4
            env.safe_write(rdx, bytes(sbi))
            if r9:
                env.safe_write(r9, struct.pack("<I", 64))
            ret_val = 0
        elif rcx == 0x23:
            env.safe_write(rdx, struct.pack("<BB", 0, 1))
            if r9:
                env.safe_write(r9, struct.pack("<I", 2))
            ret_val = 0
        else:
            ret_val = 0
    elif low.endswith("!rtladdfunctiontable"):
        if rcx and rdx:
            env.runtime_pdata_tables.append((rcx, rdx, r8))
        ret_val = 1
    elif low.endswith("!addvectoredexceptionhandler") or low.endswith("!rtladdvectoredexceptionhandler"):
        if rdx:
            env.veh_handlers.insert(0, rdx) if rcx else env.veh_handlers.append(rdx)
        ret_val = rdx or 1
    elif low.endswith("!removevectoredexceptionhandler") or low.endswith("!rtlremovevectoredexceptionhandler"):
        if rcx in env.veh_handlers:
            env.veh_handlers.remove(rcx)
        ret_val = 1
    elif low.endswith("!rtlcapturecontext"):
        if rcx:
            env.save_ctx_to(rcx, uc.reg_read(uc_x86.UC_X86_REG_RIP), uc.reg_read(uc_x86.UC_X86_REG_RSP) + 8, uc.reg_read(uc_x86.UC_X86_REG_EFLAGS))
        ret_val = 0
    elif low.endswith("!rtllookupfunctionentry"):
        rva_q = rcx - env.img_base
        entry_va = 0
        ex_dir = env.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if 0 <= rva_q < env.img_size and ex_dir.VirtualAddress and ex_dir.Size:
            tbl = bytes(uc.mem_read(env.img_base + ex_dir.VirtualAddress, ex_dir.Size))
            for off in range(0, len(tbl) - 11, 12):
                b_r, e_r, _ = struct.unpack_from("<III", tbl, off)
                if b_r <= rva_q < e_r:
                    entry_va = env.img_base + ex_dir.VirtualAddress + off
                    break
        if r8:
            env.safe_write(r8, struct.pack("<Q", env.img_base if entry_va else 0))
        ret_val = entry_va
    elif low.endswith("!rtlunwindex") or low.endswith("!rtlunwind"):
        target_frame, target_ip, ret_val_arg, orig_ctx = rcx, rdx, r9, stack_qword(0)
        rec = env.pending_exc.pop() if env.pending_exc else None
        use_ctx = orig_ctx if (orig_ctx and struct.unpack_from("<I", uc.mem_read(orig_ctx + 0x30, 4))[0] != 0) else (rec["ctx_ptr"] if rec else 0)
        if use_ctx:
            env.restore_ctx_from(use_ctx, override_rip=target_ip, override_rsp=target_frame, override_rax=ret_val_arg)
        else:
            uc.reg_write(uc_x86.UC_X86_REG_RAX, ret_val_arg)
            uc.reg_write(uc_x86.UC_X86_REG_RSP, target_frame)
            uc.reg_write(uc_x86.UC_X86_REG_RIP, target_ip)
        env.api_events.append({**info, "target_ip": hex(target_ip), "target_frame": hex(target_frame)})
        return None
    elif low.endswith("!ntcontinue") or low.endswith("!zwcontinue") or low.endswith("!rtlrestorecontext"):
        if rcx:
            env.restore_ctx_from(rcx)
            return None
        ret_val = 0
    elif low.endswith("!loadlibrarya") or low.endswith("!getmodulehandlea") or low.endswith("!loadlibraryexa"):
        if low.endswith("!getmodulehandlea") and rcx == 0:
            info["dll"] = "<main>"; ret_val = env.img_base
        else:
            nm = env.read_cstr(rcx)
            b, _ = env.ensure_dll_mapped(nm)
            info["dll"] = nm; ret_val = b
    elif low.endswith("!loadlibraryw") or low.endswith("!getmodulehandlew") or low.endswith("!loadlibraryexw"):
        if low.endswith("!getmodulehandlew") and rcx == 0:
            info["dll"] = "<main>"; ret_val = env.img_base
        else:
            nm = env.read_wstr(rcx)
            b, _ = env.ensure_dll_mapped(nm)
            info["dll"] = nm; ret_val = b
    elif low.endswith("!ldrloaddll") or low.endswith("!ldrgetdllhandle"):
        nm = env.read_unicode_str(r8)
        b, _ = env.ensure_dll_mapped(nm)
        if r9:
            uc.mem_write(r9, struct.pack("<Q", b))
        info["dll"] = nm
        ret_val = 0 if b else 0xC0000135
    elif low.endswith("!getprocaddress"):
        dn = env.find_dll_by_base(rcx) or "unknown"
        fn = env.read_cstr(rdx) if rdx > 0xFFFF else f"ord_{rdx}"
        va = env.resolve_export(dn, fn)
        info["dll"] = dn; info["proc"] = fn; info["resolved"] = hex(va)
        ret_val = va
    elif low.endswith("!ldrgetprocedureaddress") or low.endswith("!ldrgetprocedureaddressex") or low.endswith("!ldrgetprocedureaddressforcaller"):
        dn = env.find_dll_by_base(rcx) or "unknown"
        fn = env.read_ansi_str(rdx) if rdx else (f"ord_{r8}" if r8 else "")
        va = env.resolve_export(dn, fn)
        if r9:
            uc.mem_write(r9, struct.pack("<Q", va))
        info["dll"] = dn; info["proc"] = fn; info["resolved"] = hex(va)
        ret_val = 0 if va else 0xC0000139
    elif low.endswith("!zwraiseharderror") or low.endswith("!ntraiseharderror"):
        info["error_status"] = hex(rcx)
        if r9:
            try:
                p0 = struct.unpack("<Q", uc.mem_read(r9, 8))[0]
                info["param0_us"] = env.read_unicode_str(p0)
            except Exception:
                pass
        env.api_events.append(info)
        uc.emu_stop()
        return None
    elif low.endswith("!exitprocess") or low.endswith("!fatalexit") or low.endswith("!rtlexituserprocess"):
        info["exit_code"] = hex(rcx)
        env.api_events.append(info)
        uc.emu_stop()
        return None
    elif low.endswith("!heapcreate"):
        h = env.alloc_mem(max(rdx, 0x10000))
        env.safe_write(h + 0x70, struct.pack("<II", 2, 0))
        ret_val = h
    elif low.endswith("!heapdestroy") or low.endswith("!heapsetinformation"):
        ret_val = 1
    elif low.endswith("!getcurrentprocess"):
        ret_val = 0xFFFFFFFFFFFFFFFF
    elif low.endswith("!getcurrentthread"):
        ret_val = 0xFFFFFFFFFFFFFFFE
    elif low.endswith("!getcurrentprocessid"):
        ret_val = 0x1234
    elif low.endswith("!getcurrentthreadid"):
        ret_val = 0x5678
    elif low.endswith("!gettickcount") or low.endswith("!gettickcount64"):
        ret_val = 0x100000 + len(env.api_events) * 10
    elif low.endswith("!getsystemtimeasfiletime"):
        if rcx:
            uc.mem_write(rcx, struct.pack("<Q", 133500000000000000))
    elif low.endswith("!queryperformancecounter"):
        if rcx:
            uc.mem_write(rcx, struct.pack("<Q", 0x1000000 + len(env.api_events) * 100))
        ret_val = 1
    elif low.endswith("!queryperformancefrequency"):
        if rcx:
            uc.mem_write(rcx, struct.pack("<Q", 10_000_000))
        ret_val = 1
    elif low.endswith("!flsalloc") or low.endswith("!tlsalloc"):
        ret_val = 1 + sum(1 for e in env.api_events if "alloc" in e["api"].lower())
    elif low.endswith("!flsgetvalue") or low.endswith("!tlsgetvalue"):
        ret_val = 0
    elif low.endswith("!flssetvalue") or low.endswith("!tlssetvalue") or low.endswith("!flsfree") or low.endswith("!tlsfree"):
        ret_val = 1
    elif low.endswith("!initializecriticalsection") or low.endswith("!initializecriticalsectionandspincount") or low.endswith("!initializecriticalsectionex") or low.endswith("!rtlinitializecriticalsection") or low.endswith("!rtlinitializecriticalsectionandspincount"):
        if rcx:
            env.safe_write(rcx, b"\x00" * 40)
        ret_val = 1
    elif low.endswith("!entercriticalsection") or low.endswith("!leavecriticalsection") or low.endswith("!deletecriticalsection") or low.endswith("!rtlentercriticalsection") or low.endswith("!rtlleavecriticalsection") or low.endswith("!rtldeletecriticalsection"):
        ret_val = 0
    elif low.endswith("!initializeslisthead") or low.endswith("!rtlinitializeslisthead"):
        if rcx:
            env.safe_write(rcx, b"\x00" * 16)
    elif low.endswith("!isprocessorfeaturepresent"):
        ret_val = 1 if rcx in (10, 17, 23, 28, 38, 40) else 0
    elif low.endswith("!getstdhandle"):
        ret_val = {0xFFFFFFF6: 0x10, 0xFFFFFFF5: 0x14, 0xFFFFFFF4: 0x18}.get(rcx & 0xFFFFFFFF, 0x14)
    elif low.endswith("!getfiletype"):
        ret_val = 2 if rcx in (0x10, 0x14, 0x18) else 0
    elif low.endswith("!sethandlecount"):
        ret_val = rcx
    elif low.endswith("!getacp") or low.endswith("!getoemcp"):
        ret_val = 65001
    elif low.endswith("!getcpinfo"):
        if rdx:
            env.safe_write(rdx, struct.pack("<I2s12s", 2, b"\x3f\x00", b"\x00" * 12))
        ret_val = 1
    elif low.endswith("!getenvironmentstringsw"):
        p = env.alloc_mem(256)
        env.safe_write(p, "PATH=C:\\Windows\\System32\x00SYSTEMROOT=C:\\Windows\x00\x00".encode("utf-16le"))
        ret_val = p
    elif low.endswith("!getenvironmentstrings") or low.endswith("!getenvironmentstringsa"):
        p = env.alloc_mem(256)
        env.safe_write(p, b"PATH=C:\\Windows\\System32\x00SYSTEMROOT=C:\\Windows\x00\x00")
        ret_val = p
    elif low.endswith("!freeenvironmentstringsw") or low.endswith("!freeenvironmentstringsa"):
        ret_val = 1
    elif low.endswith("!widechartomultibyte"):
        cch = r9 & 0xFFFFFFFF
        s = (env.read_wstr(r8) + "\x00") if cch == 0xFFFFFFFF else (bytes(uc.mem_read(r8, cch * 2)).decode("utf-16le", errors="replace") if r8 and cch else "")
        mb = s.encode("utf-8", errors="replace")
        out_buf, out_sz = stack_qword(0), stack_qword(1) & 0xFFFFFFFF
        if out_sz == 0 or not out_buf:
            ret_val = len(mb)
        elif out_sz < len(mb):
            ret_val = 0
        else:
            env.safe_write(out_buf, mb)
            ret_val = len(mb)
    elif low.endswith("!multibytetowidechar"):
        cch = r9 & 0xFFFFFFFF
        mb = (env.read_cstr(r8).encode("latin-1") + b"\x00") if cch == 0xFFFFFFFF else (bytes(uc.mem_read(r8, cch)) if r8 and cch else b"")
        ws = mb.decode("utf-8", errors="replace").encode("utf-16le")
        nchars = len(ws) // 2
        out_buf, out_sz = stack_qword(0), stack_qword(1) & 0xFFFFFFFF
        if out_sz == 0 or not out_buf:
            ret_val = nchars
        elif out_sz < nchars:
            ret_val = 0
        else:
            env.safe_write(out_buf, ws)
            ret_val = nchars
    elif low.endswith("!getmodulefilenamea"):
        path_b = str(env.target_path).encode("latin-1", errors="replace") + b"\x00"
        n = min(len(path_b) - 1, max(0, (r8 & 0xFFFFFFFF) - 1)) if r8 else 0
        if rdx and n:
            env.safe_write(rdx, path_b[:n] + b"\x00")
        ret_val = n
    elif low.endswith("!getmodulefilenamew"):
        path_w = (str(env.target_path) + "\x00").encode("utf-16le")
        n_chars = min(len(str(env.target_path)), max(0, (r8 & 0xFFFFFFFF) - 1)) if r8 else 0
        if rdx and n_chars:
            env.safe_write(rdx, path_w[:n_chars * 2] + b"\x00\x00")
        ret_val = n_chars
    elif low.endswith("!getstartupinfow") or low.endswith("!getstartupinfoa"):
        if rcx:
            env.safe_write(rcx, b"\x00" * 0x68)
            env.safe_write(rcx, struct.pack("<I", 0x68))
    elif low.endswith("!getcommandlinea"):
        p = env.alloc_mem(256)
        env.safe_write(p, f'"{env.target_path}"\x00'.encode("latin-1"))
        ret_val = p
    elif low.endswith("!getcommandlinew"):
        p = env.alloc_mem(512)
        env.safe_write(p, f'"{env.target_path}"\x00'.encode("utf-16le"))
        ret_val = p
    elif low.endswith("!getlasterror"):
        ret_val = struct.unpack_from("<I", uc.mem_read(env.TEB_ADDR + 0x68, 4))[0]
    elif low.endswith("!setlasterror"):
        env.safe_write(env.TEB_ADDR + 0x68, struct.pack("<I", rcx & 0xFFFFFFFF))
    elif low.endswith("!ntsetinformationprocess") or low.endswith("!zwsetinformationprocess") or low.endswith("!ntdelayexecution") or low.endswith("!zwdelayexecution"):
        ret_val = 0
    elif low.endswith("!getsysteminfo") or low.endswith("!getnativesysteminfo"):
        if rcx:
            uc.mem_write(rcx, struct.pack("<HHIQQQIIIHH", 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xF, 4, 8664, 0x10000, 6, 0))
    elif low.endswith("!isdebuggerpresent"):
        ret_val = 0
    elif low.endswith("!checkremotedebuggerpresent"):
        if rdx:
            uc.mem_write(rdx, struct.pack("<I", 0))
        ret_val = 1
    elif low.endswith("!encodepointer") or low.endswith("!decodepointer") or low.endswith("!rtlencodepointer") or low.endswith("!rtldecodepointer"):
        ret_val = rcx ^ 0x5A5A5A5A5A5A5A5A
    elif low.endswith("!setunhandledexceptionfilter") or low.endswith("!unhandledexceptionfilter"):
        ret_val = 0
    elif low.endswith("!ntopenkey") or low.endswith("!ntopenkeyex") or low.endswith("!zwopenkey") or low.endswith("!zwopenkeyex"):
        ret_val = 0xC0000034
    elif low.endswith("!ntqueryvaluekey") or low.endswith("!zwqueryvaluekey"):
        ret_val = 0xC0000034
    elif low.endswith("!regopenkeyexa") or low.endswith("!regopenkeyexw") or low.endswith("!regqueryvalueexa") or low.endswith("!regqueryvalueexw"):
        ret_val = 2
    elif low.endswith("!regclosekey"):
        ret_val = 0
    elif low.endswith("!rtlgetversion"):
        if rcx:
            nt_major, nt_minor = struct.unpack_from("<II", uc.mem_read(env.KUSD + 0x26C, 8))
            nt_build = struct.unpack_from("<I", uc.mem_read(env.KUSD + 0x260, 4))[0]
            env.safe_write(rcx + 4, struct.pack("<IIII", nt_major, nt_minor, nt_build, 2))
        ret_val = 0
    elif low.endswith("!getsystemdirectorya"):
        s = b"C:\\Windows\\System32\x00"
        if rcx and rdx >= len(s):
            env.safe_write(rcx, s)
        ret_val = len(s) - 1
    elif low.endswith("!getsystemdirectoryw"):
        s = "C:\\Windows\\System32"
        if rcx and rdx > len(s):
            env.safe_write(rcx, (s + "\x00").encode("utf-16le"))
        ret_val = len(s)
    elif low.endswith("!getwindowsdirectorya"):
        s = b"C:\\Windows\x00"
        if rcx and rdx >= len(s):
            env.safe_write(rcx, s)
        ret_val = len(s) - 1
    elif low.endswith("!getwindowsdirectoryw"):
        s = "C:\\Windows"
        if rcx and rdx > len(s):
            env.safe_write(rcx, (s + "\x00").encode("utf-16le"))
        ret_val = len(s)
    elif low.endswith("!getprocessaffinitymask"):
        if rdx:
            env.safe_write(rdx, struct.pack("<Q", 0xF))
        if r8:
            env.safe_write(r8, struct.pack("<Q", 0xF))
        ret_val = 1
    elif low.endswith("!setthreadaffinitymask"):
        ret_val = 1
    else:
        info["UNHANDLED_STUB"] = True

    env.api_events.append(info)
    return ret_val
