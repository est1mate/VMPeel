import array
import json
import sys
import struct
import tempfile
from pathlib import Path

import pefile

from .emulator import trace_unpack
from .iat_resolver import analyze_iat
from .native_unpacker import trace_unpack_native
from .pe_utils import GPR_LIST, align_up, inspect_pe64, normalize_dll_name, sha256_bytes


def build_idata_blob(idata_rva: int, apis_sorted: list[str]):
    by_dll: dict[str, list[str]] = {}
    for sym in apis_sorted:
        dll, fn = sym.split("!", 1)
        by_dll.setdefault(normalize_dll_name(dll), []).append(fn)

    dlls = list(by_dll.keys())
    total_slots = sum(len(by_dll[d]) + 1 for d in dlls)
    iat_size = total_slots * 8
    desc_size = (len(dlls) + 1) * 20
    ilt_size = iat_size

    iat_off = 0
    desc_off = align_up(iat_off + iat_size, 16)
    ilt_off = align_up(desc_off + desc_size, 16)
    str_off = align_up(ilt_off + ilt_size, 16)

    str_buf = bytearray()
    dll_name_rvas, hint_rvas = {}, {}
    for d in dlls:
        dll_name_rvas[d] = idata_rva + str_off + len(str_buf)
        str_buf.extend(d.encode("latin-1") + b"\x00")
        if len(str_buf) & 1:
            str_buf.append(0)
        for fn in by_dll[d]:
            key = f"{d}!{fn}"
            if fn.startswith("ord_"):
                hint_rvas[key] = 0x8000000000000000 | int(fn.split("_", 1)[1])
            else:
                hint_rvas[key] = idata_rva + str_off + len(str_buf)
                str_buf.extend(struct.pack("<H", 0))
                str_buf.extend(fn.encode("latin-1") + b"\x00")
                if len(str_buf) & 1:
                    str_buf.append(0)

    total_len = str_off + len(str_buf)
    blob = bytearray(total_len)
    blob[str_off:total_len] = str_buf

    api_to_iat_rva = {}
    cur_slot = 0
    for idx, d in enumerate(dlls):
        d_iat_off = iat_off + cur_slot * 8
        d_ilt_off = ilt_off + cur_slot * 8
        struct.pack_into("<IIIII", blob, desc_off + idx * 20, idata_rva + d_ilt_off, 0, 0, dll_name_rvas[d], idata_rva + d_iat_off)
        for k, fn in enumerate(by_dll[d]):
            norm_sym = f"{d}!{fn}"
            thunk_val = hint_rvas[norm_sym]
            struct.pack_into("<Q", blob, d_iat_off + k * 8, thunk_val)
            struct.pack_into("<Q", blob, d_ilt_off + k * 8, thunk_val)
            slot_rva = idata_rva + d_iat_off + k * 8
            api_to_iat_rva[norm_sym] = slot_rva
            api_to_iat_rva[norm_sym.lower()] = slot_rva
        cur_slot += len(by_dll[d]) + 1

    return bytes(blob), api_to_iat_rva, idata_rva + desc_off, desc_size, idata_rva + iat_off, iat_size


def _relocate_rsrc_data(rsrc_bytes: bytearray, old_rva: int, new_rva: int) -> None:
    delta = new_rva - old_rva
    if delta == 0 or len(rsrc_bytes) < 16:
        return
    visited = set()

    def walk_dir(off: int):
        if off in visited or off + 16 > len(rsrc_bytes):
            return
        visited.add(off)
        _, _, _, _, n_named, n_id = struct.unpack_from("<IIHHHH", rsrc_bytes, off)
        total = n_named + n_id
        for i in range(total):
            eoff = off + 16 + i * 8
            if eoff + 8 > len(rsrc_bytes):
                break
            _, data_or_dir = struct.unpack_from("<II", rsrc_bytes, eoff)
            if data_or_dir & 0x80000000:
                walk_dir(data_or_dir & 0x7FFFFFFF)
            else:
                if data_or_dir + 16 <= len(rsrc_bytes):
                    rva_old = struct.unpack_from("<I", rsrc_bytes, data_or_dir)[0]
                    if old_rva <= rva_old < old_rva + len(rsrc_bytes):
                        struct.pack_into("<I", rsrc_bytes, data_or_dir, (rva_old + delta) & 0xFFFFFFFF)

    walk_dir(0)


def _build_vmpctx_section(heap_ctx: dict, vmpctx_va: int, img_base: int, dump: bytearray, kept_va_ranges: list[tuple[int, int]]) -> tuple[bytes, int]:
    blocks_hex = heap_ctx.get("blocks") or {}
    if not blocks_hex:
        return b"", 0

    def in_kept(rva: int) -> bool:
        return any(a <= rva < b for a, b in kept_va_ranges)

    live_refs = [r for r in heap_ctx.get("image_refs", []) if in_kept(r["image_rva"])]
    if not live_refs:
        return b"", 0

    blob = bytearray()
    old_to_new: dict[int, int] = {}
    old_to_off: dict[int, int] = {}
    for b_hex in sorted(blocks_hex, key=lambda h: int(h, 16)):
        old_va = int(b_hex, 16)
        raw = bytearray.fromhex(blocks_hex[b_hex])
        off = align_up(len(blob), 16)
        if off > len(blob):
            blob.extend(b"\x00" * (off - len(blob)))
        old_to_off[old_va] = off
        old_to_new[old_va] = vmpctx_va + off
        blob.extend(raw)

    for cref in heap_ctx.get("child_refs", []):
        pva, cva = cref["parent_va"], cref["child_va"]
        if pva in old_to_off and cva in old_to_new:
            pos = old_to_off[pva] + cref["offset_in_parent"]
            if pos + 8 <= len(blob):
                struct.pack_into("<Q", blob, pos, old_to_new[cva] + cref["offset_in_child"])

    reencoded_pairs = 0
    for b_hex, raw_hex in blocks_hex.items():
        old_va = int(b_hex, 16)
        new_va = old_to_new[old_va]
        base_off = old_to_off[old_va]
        blen = len(raw_hex) // 2
        delta_xor = old_va ^ new_va
        for qoff in range(0, blen - 15, 8):
            q0, q1 = struct.unpack_from("<QQ", blob, base_off + qoff)
            if (q0 ^ q1) == 0x10 and (q0 >> 32) != 0:
                struct.pack_into("<QQ", blob, base_off + qoff, q0 ^ delta_xor, q1 ^ delta_xor)
                reencoded_pairs += 1

    for ref in live_refs:
        bva = ref["block_va"]
        if bva in old_to_new:
            new_target = old_to_new[bva] + ref["offset_in_block"]
            struct.pack_into("<Q", dump, ref["image_rva"], new_target)

    return bytes(blob), len(live_refs)


def rebuild_unpacked_pe(
    pe_path: Path,
    dump_bytes: bytes,
    iat_res: dict,
    out_exe: Path,
    summary: dict | None = None,
    patch_iat: bool = True,
    keep_packer: bool = False,
) -> dict:
    raw_orig = pe_path.read_bytes()
    pe = pefile.PE(data=raw_orig, fast_load=True)
    opt = pe.OPTIONAL_HEADER
    sec_align, file_align = opt.SectionAlignment, opt.FileAlignment
    img_base = int(iat_res["runtime_image_base"], 16) if iat_res.get("runtime_image_base") else opt.ImageBase
    oep_rva = int(iat_res["oep_rva"], 16)

    dump = bytearray(dump_bytes)
    img_size_orig = align_up(opt.SizeOfImage, sec_align)
    if len(dump) < img_size_orig:
        dump.extend(b"\x00" * (img_size_orig - len(dump)))

    code_rva0, _ = [int(x, 16) for x in iat_res["code_range"]]
    iat_sites = [s for s in iat_res["iat_sites"] if "api" in s and s["api"]]
    has_vm = bool(iat_res.get("has_virtualized_code")) or iat_res.get("unresolved_count", 0) > 0
    vm_sec_vas = {int(v, 16) for v in (iat_res.get("vm_section_vas") or [])}
    write_hits = (summary or {}).get("write_hits") or {}

    stub_targets = set()
    for st in iat_sites:
        brva = int(st["branch_rva"], 16)
        if dump[brva] in (0xE8, 0xE9):
            disp = struct.unpack_from("<i", dump, brva + 1)[0]
            stub_targets.add(brva + 5 + disp)

    ep_sec_va = opt.AddressOfEntryPoint
    for s in pe.sections:
        s0, s1 = s.VirtualAddress, s.VirtualAddress + align_up(s.Misc_VirtualSize, sec_align)
        if s0 <= opt.AddressOfEntryPoint < s1:
            ep_sec_va = s0
            break

    rsrc_dir = opt.DATA_DIRECTORY[2]
    rsrc_sec_orig = None
    for s in pe.sections:
        if rsrc_dir.VirtualAddress and s.VirtualAddress == rsrc_dir.VirtualAddress:
            rsrc_sec_orig = s
            break

    kept_secs = []
    if has_vm:
        for s in pe.sections:
            nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
            s0 = s.VirtualAddress
            is_ep_sec = (s0 == ep_sec_va)
            if rsrc_sec_orig is not None and s0 == rsrc_sec_orig.VirtualAddress and not is_ep_sec:
                if s0 < ep_sec_va or keep_packer:
                    pass
                else:
                    continue
            if keep_packer or s0 < ep_sec_va or (s0 in vm_sec_vas):
                kept_secs.append({
                    "name_raw": s.Name,
                    "name": nm,
                    "va": s0,
                    "vsize": s.Misc_VirtualSize,
                    "chars": s.Characteristics,
                    "is_idata": (nm.lower() == ".idata"),
                    "is_pdata": (nm.lower() == ".pdata"),
                    "is_code": (s0 <= code_rva0 < s0 + align_up(s.Misc_VirtualSize, sec_align)),
                })
    else:
        packer_vas = set()
        for s in pe.sections:
            s0, s1 = s.VirtualAddress, s.VirtualAddress + align_up(s.Misc_VirtualSize, sec_align)
            if s0 <= opt.AddressOfEntryPoint < s1 or any(s0 <= t < s1 for t in stub_targets):
                packer_vas.add(s0)
        min_packer_va = min(packer_vas) if packer_vas else opt.AddressOfEntryPoint
        for s in pe.sections:
            nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
            s0 = s.VirtualAddress
            if s0 < min_packer_va:
                kept_secs.append({
                    "name_raw": s.Name,
                    "name": nm,
                    "va": s0,
                    "vsize": s.Misc_VirtualSize,
                    "chars": s.Characteristics,
                    "is_idata": (nm.lower() == ".idata"),
                    "is_pdata": (nm.lower() == ".pdata"),
                    "is_code": (s0 <= code_rva0 < s0 + align_up(s.Misc_VirtualSize, sec_align)),
                })

    rsrc_out_dir = (0, 0)
    if rsrc_sec_orig is not None:
        already_kept = any(s["va"] == rsrc_sec_orig.VirtualAddress for s in kept_secs)
        if already_kept:
            rsrc_out_dir = (rsrc_dir.VirtualAddress, rsrc_dir.Size)
        elif rsrc_sec_orig.VirtualAddress != ep_sec_va:
            rsrc_new_va = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
            rsrc_raw = bytearray(dump[rsrc_sec_orig.VirtualAddress:rsrc_sec_orig.VirtualAddress + rsrc_sec_orig.Misc_VirtualSize])
            _relocate_rsrc_data(rsrc_raw, rsrc_sec_orig.VirtualAddress, rsrc_new_va)
            kept_secs.append({
                "name_raw": rsrc_sec_orig.Name,
                "name": ".rsrc",
                "va": rsrc_new_va,
                "vsize": len(rsrc_raw),
                "chars": rsrc_sec_orig.Characteristics,
                "is_idata": False,
                "is_pdata": False,
                "is_code": False,
                "custom_data": bytes(rsrc_raw),
            })
            rsrc_out_dir = (rsrc_new_va, rsrc_dir.Size)

    vmpctx_rva = 0
    vmpctx_refs = 0
    heap_ctx = (summary or {}).get("heap_ctx") or {}
    if has_vm and heap_ctx:
        kept_va_ranges = [(s["va"], s["va"] + align_up(s["vsize"], sec_align)) for s in kept_secs]
        cand_ctx_rva = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
        ctx_blob, ctx_refs = _build_vmpctx_section(heap_ctx, img_base + cand_ctx_rva, img_base, dump, kept_va_ranges)
        if ctx_blob:
            vmpctx_rva = cand_ctx_rva
            vmpctx_refs = ctx_refs
            kept_secs.append({
                "name_raw": b".vmpctx\x00",
                "name": ".vmpctx",
                "va": cand_ctx_rva,
                "vsize": len(ctx_blob),
                "chars": 0xC0000040,
                "is_idata": False,
                "is_pdata": False,
                "is_code": False,
                "custom_data": ctx_blob,
            })

    unique_apis, seen_api = [], set()
    if patch_iat:
        for st in iat_sites:
            dll, fn = st["api"].split("!", 1)
            norm = f"{normalize_dll_name(dll)}!{fn}"
            if norm not in seen_api:
                seen_api.add(norm)
                unique_apis.append(norm)

    imp_rva, imp_sz, iat_rva, iat_sz = 0, 0, 0, 0
    api_to_iat = {}
    if unique_apis:
        max_kept_end = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
        last_sec = kept_secs[-1]
        if last_sec["is_idata"] and last_sec["va"] + align_up(last_sec["vsize"], sec_align) == max_kept_end:
            idata_rva = last_sec["va"]
            idata_blob, api_to_iat, imp_rva, imp_sz, iat_rva, iat_sz = build_idata_blob(idata_rva, unique_apis)
            last_sec["vsize"] = len(idata_blob)
            last_sec["chars"] = 0xC0000040
            last_sec["custom_data"] = idata_blob
        else:
            idata_rva = max_kept_end
            idata_blob, api_to_iat, imp_rva, imp_sz, iat_rva, iat_sz = build_idata_blob(idata_rva, unique_apis)
            kept_secs.append({
                "name_raw": b".idata\x00\x00", "name": ".idata", "va": idata_rva,
                "vsize": len(idata_blob), "chars": 0xC0000040,
                "is_idata": True, "is_pdata": False, "is_code": False, "custom_data": idata_blob,
            })
    else:
        orig_imp = opt.DATA_DIRECTORY[1]
        orig_iat = opt.DATA_DIRECTORY[12]
        max_k = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
        if orig_imp.VirtualAddress and orig_imp.VirtualAddress < max_k:
            imp_rva, imp_sz = orig_imp.VirtualAddress, orig_imp.Size
        if orig_iat.VirtualAddress and orig_iat.VirtualAddress < max_k:
            iat_rva, iat_sz = orig_iat.VirtualAddress, orig_iat.Size

    code_sec_rec = next(s for s in kept_secs if s["is_code"])
    code_aligned_end = align_up(code_sec_rec["va"] + code_sec_rec["vsize"], sec_align)
    cave_cursor = (code_sec_rec["va"] + code_sec_rec["vsize"] + 15) & ~15
    reg_idx_map = {n: i for i, (n, _) in enumerate(GPR_LIST)}

    extra_tramp_sec = None
    extra_tramp_blob = bytearray()
    patched_count, trampolines_used, skipped_iat = 0, 0, 0
    patched_bytes: set[int] = set()

    if patch_iat and unique_apis:
        for st in iat_sites:
            slot_rva, slot_len, kind = int(st["slot_rva"], 16), int(st["slot_len"]), st["kind"]
            if any(b in patched_bytes for b in range(slot_rva, slot_rva + slot_len)):
                skipped_iat += 1
                continue
            dll, fn = st["api"].split("!", 1)
            target_iat_rva = api_to_iat[f"{normalize_dll_name(dll)}!{fn}"]

            if kind in ("call", "jmp") and slot_len >= 6:
                op = b"\xff\x15" if kind == "call" else b"\xff\x25"
                disp = target_iat_rva - (slot_rva + 6)
                dump[slot_rva:slot_rva + slot_len] = op + struct.pack("<i", disp) + (b"\x90" * (slot_len - 6))
                patched_bytes.update(range(slot_rva, slot_rva + slot_len))
                patched_count += 1
            elif kind in ("call", "jmp") and slot_len == 5:
                if cave_cursor + 6 <= code_aligned_end:
                    tr_rva = cave_cursor
                    cave_cursor += 6
                    dump[tr_rva:tr_rva + 6] = b"\xff\x25" + struct.pack("<i", target_iat_rva - (tr_rva + 6))
                    code_sec_rec["vsize"] = max(code_sec_rec["vsize"], cave_cursor - code_sec_rec["va"])
                else:
                    if extra_tramp_sec is None:
                        tr_base = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
                        extra_tramp_sec = {
                            "name_raw": b".tramp\x00\x00", "name": ".tramp", "va": tr_base,
                            "vsize": 0, "chars": 0x60000020,
                            "is_idata": False, "is_pdata": False, "is_code": False,
                        }
                        kept_secs.append(extra_tramp_sec)
                    tr_rva = extra_tramp_sec["va"] + len(extra_tramp_blob)
                    extra_tramp_blob.extend(b"\xff\x25" + struct.pack("<i", target_iat_rva - (tr_rva + 6)))
                    extra_tramp_sec["vsize"] = len(extra_tramp_blob)
                dump[slot_rva:slot_rva + 5] = (b"\xe8" if kind == "call" else b"\xe9") + struct.pack("<i", tr_rva - (slot_rva + 5))
                patched_bytes.update(range(slot_rva, slot_rva + 5))
                patched_count += 1
                trampolines_used += 1
            elif kind.startswith("mov_") and slot_len >= 7:
                ridx = reg_idx_map[kind.split("_", 1)[1]]
                rex, modrm = (0x4C if ridx >= 8 else 0x48), ((ridx & 7) << 3) | 5
                dump[slot_rva:slot_rva + slot_len] = struct.pack("<BBBi", rex, 0x8B, modrm, target_iat_rva - (slot_rva + 7)) + (b"\x90" * (slot_len - 7))
                patched_bytes.update(range(slot_rva, slot_rva + slot_len))
                patched_count += 1
            else:
                skipped_iat += 1

    if extra_tramp_sec is not None:
        extra_tramp_sec["custom_data"] = bytes(extra_tramp_blob)

    max_kept_rva = max(s["va"] + align_up(s["vsize"], sec_align) for s in kept_secs)
    pdata_dir = (0, 0)
    pdata_rec = next((s for s in kept_secs if s["is_pdata"]), None)
    if pdata_rec:
        pd_va = pdata_rec["va"]
        valid_rf = 0
        prev_b = 0
        for off in range(0, pdata_rec["vsize"] - 11, 12):
            b_r, e_r, u_r = struct.unpack_from("<III", dump, pd_va + off)
            if b_r == 0 and e_r == 0 and u_r == 0:
                break
            if prev_b <= b_r < e_r < max_kept_rva and u_r < max_kept_rva:
                valid_rf += 1
                prev_b = b_r
            else:
                break
        if valid_rf > 0:
            pdata_dir = (pd_va, valid_rf * 12)

    abs_ptrs = []
    img_lo, img_hi = img_base + 0x1000, img_base + max_kept_rva
    for s in kept_secs:
        if not (s["chars"] & 0x20000000) and not s["is_idata"] and not s["is_pdata"] and "custom_data" not in s:
            s_data = dump[s["va"]:s["va"] + s["vsize"]]
            nq = len(s_data) // 8
            if nq > 0:
                qa = array.array("Q")
                qa.frombytes(s_data[:nq * 8])
                for qi, qval in enumerate(qa):
                    if img_lo <= qval < img_hi:
                        abs_ptrs.append(s["va"] + qi * 8)
                        break
        if abs_ptrs:
            break

    e_lfanew = struct.unpack_from("<I", raw_orig, 0x3C)[0]
    size_of_opt = struct.unpack_from("<H", raw_orig, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    sec_tbl_off = opt_off + size_of_opt
    size_of_headers = align_up(sec_tbl_off + len(kept_secs) * 40, file_align)

    hdr = bytearray(raw_orig[:min(len(raw_orig), size_of_headers)])
    if len(hdr) < size_of_headers:
        hdr.extend(b"\x00" * (size_of_headers - len(hdr)))
    hdr[sec_tbl_off:size_of_headers] = b"\x00" * (size_of_headers - sec_tbl_off)

    struct.pack_into("<H", hdr, e_lfanew + 6, len(kept_secs))
    if abs_ptrs or has_vm or img_base != opt.ImageBase:
        struct.pack_into("<Q", hdr, opt_off + 24, img_base)
        dll_chars = struct.unpack_from("<H", hdr, opt_off + 70)[0] & ~0x0040
        struct.pack_into("<H", hdr, opt_off + 70, dll_chars)

    struct.pack_into("<I", hdr, opt_off + 16, oep_rva)
    struct.pack_into("<I", hdr, opt_off + 20, code_sec_rec["va"])
    struct.pack_into("<I", hdr, opt_off + 56, align_up(max_kept_rva, sec_align))
    struct.pack_into("<I", hdr, opt_off + 60, size_of_headers)

    raw_cursor = size_of_headers
    sec_blobs = bytearray()
    size_of_code, size_of_init_data = 0, 0
    for idx, s in enumerate(kept_secs):
        sec_payload = bytearray(s["custom_data"]) if "custom_data" in s else bytearray(dump[s["va"]:s["va"] + s["vsize"]])
        raw_sz = align_up(max(len(sec_payload), 1), file_align)
        if len(sec_payload) < raw_sz:
            sec_payload.extend(b"\x00" * (raw_sz - len(sec_payload)))
        sec_blobs.extend(sec_payload)
        if s["chars"] & 0x20:
            size_of_code += raw_sz
        elif s["chars"] & 0x40:
            size_of_init_data += raw_sz
        struct.pack_into("<8sIIIIIIHHI", hdr, sec_tbl_off + idx * 40,
                         s["name_raw"][:8].ljust(8, b"\x00"), s["vsize"], s["va"], raw_sz, raw_cursor, 0, 0, 0, 0, s["chars"])
        raw_cursor += raw_sz

    struct.pack_into("<II", hdr, opt_off + 4, size_of_code, size_of_init_data)
    dd_off = opt_off + 112
    for d_i in range(16):
        struct.pack_into("<II", hdr, dd_off + d_i * 8, 0, 0)
    if imp_rva:
        struct.pack_into("<II", hdr, dd_off + 1 * 8, imp_rva, imp_sz)
    if rsrc_out_dir[0]:
        struct.pack_into("<II", hdr, dd_off + 2 * 8, *rsrc_out_dir)
    if pdata_dir[0]:
        struct.pack_into("<II", hdr, dd_off + 3 * 8, *pdata_dir)
    if iat_rva:
        struct.pack_into("<II", hdr, dd_off + 12 * 8, iat_rva, iat_sz)

    struct.pack_into("<I", hdr, opt_off + 64, 0)
    full_out = bytearray(hdr) + sec_blobs
    chk_pe = pefile.PE(data=bytes(full_out), fast_load=True)
    csum = chk_pe.generate_checksum()
    chk_pe.close()
    struct.pack_into("<I", full_out, opt_off + 64, csum)

    out_exe.parent.mkdir(parents=True, exist_ok=True)
    out_exe.write_bytes(bytes(full_out))
    pe.close()

    ver_pe = pefile.PE(data=bytes(full_out), fast_load=True)
    ver_pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    ver_csum_ok = (ver_pe.OPTIONAL_HEADER.CheckSum == ver_pe.generate_checksum())
    ver_imps = len(getattr(ver_pe, "DIRECTORY_ENTRY_IMPORT", []))
    ver_pe.close()

    return {
        "out_exe": str(out_exe),
        "out_sha256": sha256_bytes(bytes(full_out)),
        "out_size": len(full_out),
        "mode": "virtualized" if has_vm else "pure",
        "oep_rva": hex(oep_rva),
        "kept_sections": [(s["name"], hex(s["va"]), hex(s["vsize"])) for s in kept_secs],
        "vmpctx_rva": hex(vmpctx_rva) if vmpctx_rva else None,
        "vmpctx_refs": vmpctx_refs,
        "patched_iat_sites": patched_count,
        "skipped_iat_sites": skipped_iat,
        "trampolines_used": trampolines_used,
        "unique_imports": len(unique_apis),
        "dll_count": ver_imps,
        "checksum": hex(csum),
        "checksum_valid": ver_csum_ok,
    }


def run_unpack(
    in_pe: Path,
    out_exe: Path,
    workdir: Path | None = None,
    keep_workdir: bool = False,
    max_chunks: int = 1000,
    force: bool = False,
    patch_iat: bool = True,
    keep_packer: bool = False,
    engine: str = "auto",
    native_timeout: float = 12.0,
    quiet: bool = False,
) -> dict:
    in_pe = in_pe.resolve()
    out_exe = out_exe.resolve()
    if in_pe == out_exe:
        raise RuntimeError("output path must differ from input path")

    recon = inspect_pe64(in_pe)
    if not quiet:
        secs = " ".join(f"{s['name']}@0x{s['va']:x}(H={s['entropy']:.2f})" for s in recon["sections"])
        print(f"[+] target  base=0x{recon['image_base']:x} ep=0x{recon['ep_rva']:x}({recon['ep_sec']}) size={recon['size']} {secs}")

    tmp_ctx = tempfile.TemporaryDirectory(prefix="vmp_") if workdir is None and not keep_workdir else None
    wd = Path(tmp_ctx.name) if tmp_ctx else (workdir or out_exe.parent / f"{out_exe.stem}_work")
    wd.mkdir(parents=True, exist_ok=True)

    try:
        dump_bytes, summary = None, None
        use_native = (engine in ("auto", "native")) and (sys.platform == "win32")
        if use_native:
            try:
                dump_bytes, summary = trace_unpack_native(in_pe, recon, out_dir=wd if keep_workdir else None, timeout_s=native_timeout)
                if summary.get("oep") is None and engine == "auto":
                    if not quiet:
                        print(f"[!] native  {summary['emu_err']}; falling back to unicorn emu...")
                    dump_bytes, summary = None, None
            except Exception as exc:
                if engine == "native":
                    raise
                if not quiet:
                    print(f"[!] native  failed ({exc}); falling back to unicorn emu...")
                dump_bytes, summary = None, None

        if summary is None:
            dump_bytes, summary = trace_unpack(in_pe, recon, out_dir=wd if keep_workdir else None, max_chunks=max_chunks)

        if not quiet:
            eng = summary.get("engine", "emu")
            oep = summary["oep"]
            oep_s = f"{oep['oep_va']} rsp={oep['rsp']}" if oep else f"none err={summary['emu_err']}"
            extra_s = f"dlls={len(summary.get('dll_bases', {}))}" if eng == "native" else f"apis={summary['api_count']}"
            print(f"[+] unpack  [{eng}] base={summary.get('runtime_image_base', hex(recon['image_base']))} oep={oep_s} {extra_s}")

        iat_res = analyze_iat(in_pe, dump_bytes, summary)
        if keep_workdir:
            (wd / "iat_analysis.json").write_text(json.dumps(iat_res, indent=2), encoding="utf-8")

        code_unpacked = summary.get("write_hits", {}).get(summary["code_sec"], {}).get("nonzero_bytes", 0)
        mode_s = "virtualized" if iat_res.get("has_virtualized_code") else "pure"
        if not quiet:
            vm_s = f" vm_entries={iat_res['vm_entries_count']} vm_secs={iat_res['vm_sections']}" if iat_res.get("has_virtualized_code") else ""
            print(f"[+] iat     code={iat_res['code_range'][0]}..{iat_res['code_range'][1]} sites={iat_res['iat_sites_count']}{vm_s} unresolved={iat_res['unresolved_count']} mode={mode_s}")

        if not iat_res["oep_reached_directly"] and code_unpacked < 256 and not force:
            dump_out = out_exe.with_name(f"{out_exe.stem}_dump.bin")
            diag_out = out_exe.with_name(f"{out_exe.stem}_diag.json")
            out_exe.parent.mkdir(parents=True, exist_ok=True)
            dump_out.write_bytes(dump_bytes)
            diag_out.write_text(json.dumps({"recon": recon, "summary": summary, "iat": iat_res}, indent=2), encoding="utf-8")
            if not quiet:
                print(f"[!] unpack did not reach OEP or unpack {summary['code_sec']}; skipped rebuild -> {diag_out}")
            return {"status": "failed_unpack", "dump_out": str(dump_out), "diag_out": str(diag_out), "iat": iat_res}

        if not iat_res["oep_reached_directly"] and not quiet:
            print(f"[!] warning: OEP not hit directly ({summary['emu_err'] or 'early stop'}), rebuilding with unpacked {summary['code_sec']} ({code_unpacked} B) and inferred OEP={iat_res['oep_rva']}")

        rb = rebuild_unpacked_pe(
            in_pe, dump_bytes, iat_res, out_exe,
            summary=summary,
            patch_iat=patch_iat,
            keep_packer=keep_packer,
        )
        if not quiet:
            ctx_s = f" vmpctx={rb['vmpctx_rva']}({rb['vmpctx_refs']} refs)" if rb.get("vmpctx_rva") else ""
            print(f"[+] rebuild mode={rb['mode']} size={rb['out_size']} oep={rb['oep_rva']} iat={rb['patched_iat_sites']}({rb['unique_imports']} apis/{rb['dll_count']} dlls){ctx_s} csum={rb['checksum']} valid={rb['checksum_valid']} -> {out_exe}")
        return {"status": "unpacked", "recon": recon, "trace": summary["oep"], "iat": iat_res, "rebuild": rb}
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
