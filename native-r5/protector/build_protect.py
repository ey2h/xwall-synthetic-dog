"""Build-time sealed envelope generator for XWALL native guardian (local release build).
Generates a per-build random AES-256-GCM key and nonce. Writes only masked key shares
into the private build directory; the plaintext inner engine is never shipped in release.
"""
from pathlib import Path
import hashlib, os, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[2]
# Optional second argument names the private build directory containing inner-upx.exe.
BUILD = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else ROOT / "build" / "packed"
INNER = BUILD / "inner-upx.exe"
AAD = bytes.fromhex("584e41544956452d454e56454c4f50452d4d53333139303033")  # XNATIVE-ENVELOPE-MS319003
MAGIC = b"XGP2"

def carr(name, data):
    lines = [f"static const unsigned char {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 16):
        lines.append("    " + ",".join(f"0x{x:02x}" for x in data[i:i+16]) + ",")
    lines.append("};")
    return "\n".join(lines)

def main():
    if len(sys.argv) not in (2, 3) or sys.argv[1] != "seal":
        raise SystemExit("usage: build_protect.py seal [private-build-directory]")
    plain = INNER.read_bytes()
    if plain[:2] != b"MZ":
        raise SystemExit("inner engine is not PE")
    key = os.urandom(32)
    share_a = os.urandom(32)
    share_b = bytes(a ^ b for a, b in zip(share_a, key))
    nonce = os.urandom(12)
    ct_and_tag = AESGCM(key).encrypt(nonce, plain, AAD)
    cipher, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    header = struct.pack("<4sIII12s16s", MAGIC, 1, len(plain), 0, nonce, tag)
    envelope = header + cipher
    (BUILD / "payload.bin").write_bytes(envelope)
    (BUILD / "key_material.inc").write_text(carr("kEnvelopeShareA", share_a) + "\n" + carr("kEnvelopeShareB", share_b) + "\n", encoding="ascii")
    print("ENVELOPE_OK bytes=%d sha256=%s nonce=%s" % (len(envelope), hashlib.sha256(envelope).hexdigest(), nonce.hex()))
    print("PLAINTEXT_UPX bytes=%d sha256=%s" % (len(plain), hashlib.sha256(plain).hexdigest()))
    print("KEY_MATERIAL_GENERATED_WITHOUT_LOGGING_SECRET")

if __name__ == "__main__":
    main()
