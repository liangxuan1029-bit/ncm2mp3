#!/usr/bin/env python3
"""Convert NetEase Cloud Music .ncm files to .mp3/.flac.

Written from the public NCM container format description:
  magic "CTENFDAM" | key section (XOR 0x64, AES-128-ECB, core key)
  | metadata section (XOR 0x63, AES-128-ECB, meta key, base64 JSON)
  | crc + gap | cover image | audio (key-box stream XOR)

Usage: ncm2mp3.py <file.ncm> [more.ncm ...] [--out DIR]
Output keeps the original file stem with the format extension from metadata.
"""

import base64
import json
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES

CORE_KEY = b"hzHRAmso5kInbaxW"
META_KEY = b"#14ljk_!\\]&0U<'("


def _unpad(data: bytes) -> bytes:
    pad = data[-1]
    if 0 < pad <= 16:
        return data[:-pad]
    return data


def _aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def _build_key_box(key: bytes) -> list[int]:
    box = list(range(256))
    last = 0
    offset = 0
    for i in range(256):
        swap = box[i]
        c = (swap + last + key[offset]) & 0xFF
        offset += 1
        if offset >= len(key):
            offset = 0
        box[i] = box[c]
        box[c] = swap
        last = c
    return box


def convert(src: Path, out_dir: Path) -> Path:
    raw = src.read_bytes()
    if raw[:8] != b"CTENFDAM":
        raise ValueError(f"{src.name}: not an NCM file (bad magic)")
    pos = 10  # magic (8) + gap (2)

    # --- key section ---
    key_len = struct.unpack("<I", raw[pos : pos + 4])[0]
    pos += 4
    key_data = bytes(b ^ 0x64 for b in raw[pos : pos + key_len])
    pos += key_len
    key_plain = _unpad(_aes_ecb_decrypt(CORE_KEY, key_data))
    if not key_plain.startswith(b"neteasecloudmusic"):
        raise ValueError(f"{src.name}: key section decrypt failed")
    rc4_key = key_plain[len(b"neteasecloudmusic") :]

    # --- metadata section ---
    meta_len = struct.unpack("<I", raw[pos : pos + 4])[0]
    pos += 4
    meta_x = bytes(b ^ 0x63 for b in raw[pos : pos + meta_len])
    pos += meta_len
    prefix = b"163 key(Don't modify):"
    if not meta_x.startswith(prefix):
        raise ValueError(f"{src.name}: metadata decrypt failed")
    meta_enc = base64.b64decode(meta_x[len(prefix) :])
    meta_plain = _unpad(_aes_ecb_decrypt(META_KEY, meta_enc))
    if meta_plain.startswith(b"music:"):
        meta_plain = meta_plain[len(b"music:") :]
    meta = json.loads(meta_plain)
    fmt = str(meta.get("format", "mp3")).lower()

    # --- crc (4) + gap (5) + cover image ---
    pos += 4 + 5
    img_len = struct.unpack("<I", raw[pos : pos + 4])[0]
    pos += 4 + img_len

    # --- audio stream ---
    audio = raw[pos:]
    box = _build_key_box(rc4_key)
    out = bytearray(len(audio))
    for n, byte in enumerate(audio):
        j = (n + 1) & 0xFF
        out[n] = byte ^ box[(box[j] + box[(box[j] + j) & 0xFF]) & 0xFF]

    dst = out_dir / f"{src.stem}.{fmt}"
    dst.write_bytes(bytes(out))
    return dst


def main(argv: list[str]) -> int:
    out_dir = Path.cwd()
    files: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == "--out" and i + 1 < len(argv):
            out_dir = Path(argv[i + 1])
            i += 2
        else:
            files.append(argv[i])
            i += 1
    if not files:
        print(__doc__)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    for f in files:
        src = Path(f)
        try:
            dst = convert(src, out_dir)
            print(f"OK {src.name} -> {dst}")
            ok += 1
        except Exception as exc:  # noqa: BLE001 - report per-file and continue
            print(f"FAIL {src.name}: {exc}")
    print(f"converted {ok}/{len(files)}")
    return 0 if ok == len(files) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
