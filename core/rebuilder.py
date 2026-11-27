import json
import struct
import tempfile
from pathlib import Path

import pefile

from .emulator import trace_unpack
from .iat_resolver import analyze_iat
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


def rebuild_unpacked_pe(pe_path: Path, dump_bytes: bytes, iat_res: dict, out_exe: Path) -> dict:
    raw_orig = pe_path.read_bytes()
    pe = pefile.PE(data=raw_orig, fast_load=False)
    opt = pe.OPTIONAL_HEADER
    sec_align, file_align, img_base = opt.SectionAlignment, opt.FileAlignment, opt.ImageBase
    oep_rva = int(iat_res["oep_rva"], 16)

    dump = bytearray(dump_bytes)
    img_size_orig = align_up(opt.SizeOfImage, sec_align)
    if len(dump) < img_size_orig:
        dump.extend(b"\x00" * (img_size_orig - len(dump)))

    code_rva0, _ = [int(x, 16) for x in iat_res["code_range"]]
    iat_sites = [s for s in iat_res["iat_sites"] if "api" in s and s["api"]]

    stub_targets = set()
    for st in iat_sites:
        brva = int(st["branch_rva"], 16)
        if dump[brva] in (0xE8, 0xE9):
            disp = struct.unpack_from("<i", dump, brva + 1)[0]
            stub_targets.add(brva + 5 + disp)

    packer_vas = set()
    for s in pe.sections:
        s0, s1 = s.VirtualAddress, s.VirtualAddress + align_up(s.Misc_VirtualSize, sec_align)
        if s0 <= opt.AddressOfEntryPoint < s1 or any(s0 <= t < s1 for t in stub_targets):
            packer_vas.add(s0)

    min_packer_va = min(packer_vas) if packer_vas else opt.AddressOfEntryPoint
    rsrc_dir = opt.DATA_DIRECTORY[2]

    kept_secs = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        s0 = s.VirtualAddress
        if s0 < min_packer_va or (rsrc_dir.VirtualAddress and s0 == rsrc_dir.VirtualAddress and s0 not in packer_vas):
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

    unique_apis, seen_api = [], set()
    for st in iat_sites:
        dll, fn = st["api"].split("!", 1)
        norm = f"{normalize_dll_name(dll)}!{fn}"
        if norm not in seen_api:
            seen_api.add(norm)
            unique_apis.append(norm)

    max_kept_end = max(align_up(s["va"] + s["vsize"], sec_align) for s in kept_secs)
    last_sec = kept_secs[-1]
    if last_sec["is_idata"] and last_sec["va"] + align_up(last_sec["vsize"], sec_align) == max_kept_end:
        idata_rva = last_sec["va"]
        idata_blob, api_to_iat, imp_rva, imp_sz, iat_rva, iat_sz = build_idata_blob(idata_rva, unique_apis)
        last_sec["vsize"] = len(idata_blob)
        last_sec["chars"] = 0x40000040
        last_sec["custom_data"] = idata_blob
    else:
        idata_rva = max_kept_end
        idata_blob, api_to_iat, imp_rva, imp_sz, iat_rva, iat_sz = build_idata_blob(idata_rva, unique_apis)
        kept_secs.append({
            "name_raw": b".idata\x00\x00", "name": ".idata", "va": idata_rva,
            "vsize": len(idata_blob), "chars": 0x40000040,
            "is_idata": True, "is_pdata": False, "is_code": False, "custom_data": idata_blob,
        })

    code_sec_rec = next(s for s in kept_secs if s["is_code"])
    code_aligned_end = align_up(code_sec_rec["va"] + code_sec_rec["vsize"], sec_align)
    cave_cursor = (code_sec_rec["va"] + code_sec_rec["vsize"] + 15) & ~15
    reg_idx_map = {n: i for i, (n, _) in enumerate(GPR_LIST)}

    patched_count, trampolines_used = 0, 0
    for st in iat_sites:
        slot_rva, slot_len, kind = int(st["slot_rva"], 16), int(st["slot_len"]), st["kind"]
        dll, fn = st["api"].split("!", 1)
        target_iat_rva = api_to_iat[f"{normalize_dll_name(dll)}!{fn}"]

        if kind in ("call", "jmp") and slot_len >= 6:
            op = b"\xff\x15" if kind == "call" else b"\xff\x25"
            disp = target_iat_rva - (slot_rva + 6)
            dump[slot_rva:slot_rva + slot_len] = op + struct.pack("<i", disp) + (b"\x90" * (slot_len - 6))
            patched_count += 1
        elif kind in ("call", "jmp") and slot_len == 5:
            if cave_cursor + 6 > code_aligned_end:
                raise RuntimeError("insufficient code slack for 5-byte trampoline")
            tr_rva = cave_cursor
            cave_cursor += 6
            dump[tr_rva:tr_rva + 6] = b"\xff\x25" + struct.pack("<i", target_iat_rva - (tr_rva + 6))
            dump[slot_rva:slot_rva + 5] = (b"\xe8" if kind == "call" else b"\xe9") + struct.pack("<i", tr_rva - (slot_rva + 5))
            code_sec_rec["vsize"] = max(code_sec_rec["vsize"], cave_cursor - code_sec_rec["va"])
            patched_count += 1; trampolines_used += 1
        elif kind.startswith("mov_") and slot_len >= 7:
            ridx = reg_idx_map[kind.split("_", 1)[1]]
            rex, modrm = (0x4C if ridx >= 8 else 0x48), ((ridx & 7) << 3) | 5
            dump[slot_rva:slot_rva + slot_len] = struct.pack("<BBBi", rex, 0x8B, modrm, target_iat_rva - (slot_rva + 7)) + (b"\x90" * (slot_len - 7))
            patched_count += 1
        else:
            raise RuntimeError(f"unsupported IAT site: {st}")

    max_kept_rva = max(s["va"] + align_up(s["vsize"], sec_align) for s in kept_secs)
    pdata_dir = (0, 0)
    pdata_rec = next((s for s in kept_secs if s["is_pdata"]), None)
    if pdata_rec:
        pd_va = pdata_rec["va"]
        valid_rf = 0
        for off in range(0, pdata_rec["vsize"] - 11, 12):
            b_r, e_r, u_r = struct.unpack_from("<III", dump, pd_va + off)
            if b_r == 0 and e_r == 0 and u_r == 0:
                break
            if 0 < b_r < e_r < max_kept_rva and u_r < max_kept_rva:
                valid_rf += 1
            else:
                break
        if valid_rf > 0:
            pdata_dir = (pd_va, valid_rf * 12)

    abs_ptrs = []
    for s in kept_secs:
        if not (s["chars"] & 0x20000000) and not s["is_idata"] and not s["is_pdata"]:
            s_data = dump[s["va"]:s["va"] + s["vsize"]]
            for qoff in range(0, len(s_data) - 7, 8):
                qval = struct.unpack_from("<Q", s_data, qoff)[0]
                if img_base + 0x1000 <= qval < img_base + max_kept_rva:
                    abs_ptrs.append(s["va"] + qoff)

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
    if abs_ptrs:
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
    struct.pack_into("<II", hdr, dd_off + 1 * 8, imp_rva, imp_sz)
    struct.pack_into("<II", hdr, dd_off + 3 * 8, *pdata_dir)
    struct.pack_into("<II", hdr, dd_off + 12 * 8, iat_rva, iat_sz)
    if rsrc_dir.VirtualAddress and any(s["va"] == rsrc_dir.VirtualAddress for s in kept_secs):
        struct.pack_into("<II", hdr, dd_off + 2 * 8, rsrc_dir.VirtualAddress, rsrc_dir.Size)

    struct.pack_into("<I", hdr, opt_off + 64, 0)
    full_out = bytearray(hdr) + sec_blobs
    chk_pe = pefile.PE(data=bytes(full_out), fast_load=True)
    csum = chk_pe.generate_checksum()
    chk_pe.close()
    struct.pack_into("<I", full_out, opt_off + 64, csum)

    out_exe.parent.mkdir(parents=True, exist_ok=True)
    out_exe.write_bytes(bytes(full_out))
    pe.close()

    ver_pe = pefile.PE(data=bytes(full_out), fast_load=False)
    ver_csum_ok = (ver_pe.OPTIONAL_HEADER.CheckSum == ver_pe.generate_checksum())
    ver_imps = len(getattr(ver_pe, "DIRECTORY_ENTRY_IMPORT", []))
    ver_pe.close()

    return {
        "out_exe": str(out_exe),
        "out_sha256": sha256_bytes(bytes(full_out)),
        "out_size": len(full_out),
        "oep_rva": hex(oep_rva),
        "kept_sections": [(s["name"], hex(s["va"]), hex(s["vsize"])) for s in kept_secs],
        "patched_iat_sites": patched_count,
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
        dump_bytes, summary = trace_unpack(in_pe, recon, out_dir=wd if keep_workdir else None, max_chunks=max_chunks)
        if not quiet:
            oep = summary["oep"]
            oep_s = f"{oep['oep_va']} rsp={oep['rsp']}" if oep else f"none err={summary['emu_err']}"
            print(f"[+] unpack  oep={oep_s} apis={summary['api_count']}")

        iat_res = analyze_iat(in_pe, dump_bytes, summary)
        if keep_workdir:
            (wd / "iat_analysis.json").write_text(json.dumps(iat_res, indent=2), encoding="utf-8")

        if not quiet:
            print(f"[+] iat     code={iat_res['code_range'][0]}..{iat_res['code_range'][1]} sites={iat_res['iat_sites_count']} unresolved={iat_res['unresolved_count']}")

        if (not iat_res["oep_reached_directly"] or iat_res["unresolved_count"] > 0) and not force:
            dump_out = out_exe.with_name(f"{out_exe.stem}_dump.bin")
            diag_out = out_exe.with_name(f"{out_exe.stem}_diag.json")
            out_exe.parent.mkdir(parents=True, exist_ok=True)
            dump_out.write_bytes(dump_bytes)
            diag_out.write_text(json.dumps({"recon": recon, "summary": summary, "iat": iat_res}, indent=2), encoding="utf-8")
            if not quiet:
                print(f"[!] virtualized/mutated or incomplete unpack; skipped rebuild -> {diag_out}")
            return {"status": "skipped_virtualized", "dump_out": str(dump_out), "diag_out": str(diag_out), "iat": iat_res}

        rb = rebuild_unpacked_pe(in_pe, dump_bytes, iat_res, out_exe)
        if not quiet:
            print(f"[+] rebuild size={rb['out_size']} oep={rb['oep_rva']} csum={rb['checksum']} valid={rb['checksum_valid']} -> {out_exe}")
        return {"status": "unpacked", "recon": recon, "trace": summary["oep"], "iat": iat_res, "rebuild": rb}
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
