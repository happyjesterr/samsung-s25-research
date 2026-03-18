#!/usr/bin/env python3
"""
graft_sig.py

Usage:
    python3 graft_sig.py source.apk target.apk

What it does:
 - extracts the APK Signing Block from the source APK
 - finds the APK Signature Scheme v2 entry (id 0x7109871a)
 - inserts that v2 entry into the target APK signing block immediately after the v3 entry (id 0xf05368c0)
 - updates EOCD central-directory offset accordingly and writes a new target file.
"""

import sys
import struct

EOCD_SIG = b'\x50\x4b\x05\x06'   # End of central dir signature
APK_SIG_MAGIC = b'APK Sig Block 42'  # 16 bytes ASCII
V2_BLOCK_ID = 0x7109871a
V3_BLOCK_ID = 0xf05368c0

MAX_EOCD_SEARCH = 0x10000 + 22  # per ZIP spec (max comment 65535) + EOCD min size

def find_eocd(buf: bytes):
    """Find EOCD by scanning backwards. Return (eocd_offset). Raise if not found."""
    max_scan = min(len(buf), MAX_EOCD_SEARCH)
    start = len(buf) - max_scan
    idx = buf.rfind(EOCD_SIG, start)
    if idx == -1:
        raise ValueError("EOCD not found")
    return idx

def read_u32_le(buf, off):
    return struct.unpack_from('<I', buf, off)[0]

def read_u64_le(buf, off):
    return struct.unpack_from('<Q', buf, off)[0]

def write_u32_le(buf, off, val):
    struct.pack_into('<I', buf, off, val)

def write_u64_le(buf, off, val):
    struct.pack_into('<Q', buf, off, val)

def extract_apk_signing_block(buf):
    """
    Locate APK signing block and return (sig_block_bytes, apk_sig_block_offset, central_dir_offset, eocd_offset)
    """
    eocd_off = find_eocd(buf)
    # central directory offset is at EOCD + 16 (little-endian uint32)
    central_dir_offset = read_u32_le(buf, eocd_off + 16)
    if central_dir_offset > len(buf):
        raise ValueError("central_dir_offset outside file")
    # footer is 24 bytes immediately before central_dir_offset
    if central_dir_offset < 24:
        raise ValueError("too small to contain signing block footer")
    footer_off = central_dir_offset - 24
    footer = buf[footer_off:footer_off+24]
    magic = footer[8:24]
    if magic != APK_SIG_MAGIC:
        raise ValueError("APK signing block magic not found before central directory")
    size_in_footer = read_u64_le(footer, 0)
    if size_in_footer < 24:
        raise ValueError("invalid signing block size")
    total_size = size_in_footer + 8  # per AOSP logic
    apk_sig_block_offset = central_dir_offset - total_size
    if apk_sig_block_offset < 0:
        raise ValueError("apk signing block offset negative")
    sig_block = buf[apk_sig_block_offset: central_dir_offset]
    # Sanity: header size must match footer size
    size_in_header = read_u64_le(sig_block, 0)
    if size_in_header != size_in_footer:
        raise ValueError("signing block size mismatch header/footer")
    return sig_block, apk_sig_block_offset, central_dir_offset, eocd_off

def parse_pairs_from_signing_block(sig_block: bytes):
    """
    Given full signing block bytes, return list of entries.
    Each entry returned as (entry_start_in_sigblock, entry_total_bytes, id, value_bytes)
    where entry_total_bytes == 8 + pair_len (because pairs are stored as [uint64 len][len bytes]).
    """
    # layout: [uint64 size][pairs...][uint64 size][16 magic]
    if len(sig_block) < 32:
        raise ValueError("signing block too small")
    size_field = read_u64_le(sig_block, 0)
    pairs_start = 8
    pairs_end = len(sig_block) - 24
    pos = pairs_start
    entries = []
    idx = 0
    while pos < pairs_end:
        idx += 1
        if pos + 8 > pairs_end:
            raise ValueError("truncated entry size")
        pair_len = read_u64_le(sig_block, pos)
        if pair_len < 4:
            raise ValueError("invalid pair_len")
        pair_len_int = int(pair_len)
        full_entry_len = 8 + pair_len_int  # 8 bytes for length field plus pair_len bytes
        if pos + full_entry_len > pairs_end:
            raise ValueError("entry exceeds pairs region")
        # id is first 4 bytes of the pair value
        id_off = pos + 8
        entry_id = struct.unpack_from('<I', sig_block, id_off)[0]
        value_bytes = sig_block[id_off+4: id_off + pair_len_int]
        entries.append((pos, full_entry_len, entry_id, value_bytes))
        pos += full_entry_len
    return entries

def build_signing_block_from_entries(entries_bytes: bytes):
    """
    Given the concatenated pairs bytes (i.e., the blob between the two size fields),
    build the full signing block: [size_field][pairs][size_field][magic]
    where size_field = len(pairs) + 24 (per AOSP)
    """
    pairs = entries_bytes
    size_field = len(pairs) + 24
    total_size = size_field + 8
    bb = bytearray()
    bb += struct.pack('<Q', size_field)
    bb += pairs
    bb += struct.pack('<Q', size_field)
    bb += APK_SIG_MAGIC
    # sanity length
    if len(bb) != total_size:
        # allow, but warn
        pass
    return bytes(bb)

def main(argv):
    if len(argv) != 3:
        print("Usage: python3 graft_sig.py source.apk target.apk")
        return 2
    src_path = argv[1]
    tgt_path = argv[2]

    with open(src_path, 'rb') as f:
        src = f.read()
    with open(tgt_path, 'rb') as f:
        tgt = f.read()

    # Extract signing block from source
    try:
        src_sig_block, src_sig_off, src_central_dir_off, src_eocd_off = extract_apk_signing_block(src)
    except Exception as e:
        print("ERROR: cannot find signing block in source:", e)
        return 1

    # parse entries and find v2 entry
    src_entries = parse_pairs_from_signing_block(src_sig_block)
    v2_entry_bytes = None
    for pos, full_len, entry_id, value in src_entries:
        # copy raw entry bytes: 8 bytes len + pair_len bytes (i.e., full_len)
        raw_entry = src_sig_block[pos: pos + full_len]
        if entry_id == V2_BLOCK_ID:
            v2_entry_bytes = raw_entry
            break
    if v2_entry_bytes is None:
        print("ERROR: no v2 entry found in source signing block (id 0x7109871a)")
        return 1
    print("Found v2 entry in source: {} bytes".format(len(v2_entry_bytes)))

    # Extract signing block from target
    try:
        tgt_sig_block, tgt_sig_off, tgt_central_dir_off, tgt_eocd_off = extract_apk_signing_block(tgt)
    except Exception as e:
        print("ERROR: cannot find signing block in target:", e)
        return 1

    tgt_entries = parse_pairs_from_signing_block(tgt_sig_block)

    # Build new pairs: iterate entries, find v3, insert v2 after it
    pairs_blob = bytearray()
    inserted = False
    for pos, full_len, entry_id, value in tgt_entries:
        pairs_blob += tgt_sig_block[pos: pos + full_len]
        if (not inserted) and entry_id == V3_BLOCK_ID:
            pairs_blob += v2_entry_bytes
            inserted = True

    if not inserted:
        print("ERROR: target signing block did not contain v3 entry (id 0xf05368c0); aborting")
        return 1

    # Build new signing block
    new_signing_block = build_signing_block_from_entries(bytes(pairs_blob))
    print("New signing block size:", len(new_signing_block))

    # Reassemble target apk: everything before old signing block offset, then new signing block, then central dir + eocd + whatever was after
    before = tgt[:tgt_sig_off]
    rest = tgt[tgt_central_dir_off:]  # central dir..end
    new_tgt = bytearray()
    new_tgt += before
    new_tgt += new_signing_block
    new_tgt += rest

    # Now update EOCD inside new_tgt: find EOCD (scan backwards)
    try:
        new_eocd_off = find_eocd(new_tgt)
    except Exception as e:
        print("ERROR: eoCD not found after rebuild:", e)
        return 1

    # new central dir offset should be len(before) + len(new_signing_block)
    new_central_dir_offset = len(before) + len(new_signing_block)
    # Write it into EOCD at offset +16 (uint32 little-endian)
    write_u32_le(new_tgt, new_eocd_off + 16, new_central_dir_offset)

    out_path = tgt_path + '.with_v2.apk'
    with open(out_path, 'wb') as f:
        f.write(new_tgt)
    print("Wrote modified target to", out_path)
    print("Done. Note: this script does NOT re-sign or verify cryptographic correctness.")

if __name__ == '__main__':
    sys.exit(main(sys.argv))

