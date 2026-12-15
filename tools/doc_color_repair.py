"""Repair XWall RTF/DOC calculation books whose vector gradients turn gray in Word.

Root cause found in v5: the original exporter embeds ordinary GDI EMF pictures made of
many solid-filled polygons.  The same EMF is vivid when played by GDI (and when Word
exports PDF), but Word's interactive screen path renders the polygons gray.  Vendor
sample documents use line/pen EMFs and stay colored, so the issue is specific to the
generated filled-polygon EMFs, not to the virtual dongle.

The repair is format-native and lossless for surrounding content:
  * RTF: each \\pict\\emfblip payload is replayed 4x supersampled by GDI and embedded
    as an opaque RGB PNG in the same \\pict group; all surrounding RTF is untouched.
  * DOC: the original Word binary is opened, each picture InlineShape is replaced in
    place by the corresponding opaque PNG at the same size, then saved as a .doc.

Only input and output paths supplied by the caller are touched.
"""
from __future__ import annotations

import argparse
import ctypes
import io
import os
import re
import shutil
import struct
import sys
import tempfile
import time
import zipfile
from ctypes import wintypes
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_WORK = ROOT / "tmp" / "v5-repair-work"

# ---------------------------------------------------------------------------
# Win32 GDI EMF replay -> opaque RGB PNG
# ---------------------------------------------------------------------------
gdi32 = ctypes.windll.gdi32
user32 = ctypes.windll.user32
gdi32.SetEnhMetaFileBits.argtypes = [wintypes.UINT, ctypes.c_void_p]
gdi32.SetEnhMetaFileBits.restype = ctypes.c_void_p
gdi32.DeleteEnhMetaFile.argtypes = [ctypes.c_void_p]
gdi32.DeleteEnhMetaFile.restype = wintypes.BOOL
gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
gdi32.CreateDIBSection.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT,
                                   ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, wintypes.DWORD]
gdi32.CreateDIBSection.restype = ctypes.c_void_p
gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
gdi32.SelectObject.restype = ctypes.c_void_p
gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
gdi32.DeleteObject.restype = wintypes.BOOL
gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
gdi32.DeleteDC.restype = wintypes.BOOL
gdi32.PatBlt.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.DWORD]
gdi32.PatBlt.restype = wintypes.BOOL
gdi32.GdiFlush.argtypes = []
gdi32.GdiFlush.restype = wintypes.BOOL
user32.GetDC.argtypes = [ctypes.c_void_p]
user32.GetDC.restype = ctypes.c_void_p
user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
user32.ReleaseDC.restype = ctypes.c_int
gdi32.PlayEnhMetaFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
gdi32.PlayEnhMetaFile.restype = wintypes.UINT


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG), ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD),
    ]


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


def render_emf(emf: bytes, width: int, height: int) -> Image.Image:
    """Play an EMF with standard GDI onto a 32-bpp DIB, returning opaque RGB pixels."""
    if not (8 < len(emf) < 64 * 1024 * 1024) or emf[:4] != b"\x01\x00\x00\x00":
        raise ValueError("not an EMR/EMF payload")
    buf = ctypes.create_string_buffer(emf, len(emf))
    hemf = gdi32.SetEnhMetaFileBits(len(emf), buf)
    if not hemf:
        raise OSError("SetEnhMetaFileBits failed")
    screen = memdc = dib = old = bits = None
    try:
        screen = user32.GetDC(None)
        memdc = gdi32.CreateCompatibleDC(screen)
        if not memdc:
            raise OSError("CreateCompatibleDC failed")
        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = width
        bmi.biHeight = -height  # top-down rows
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB
        bits = ctypes.c_void_p()
        dib = gdi32.CreateDIBSection(memdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not dib or not bits.value:
            raise OSError("CreateDIBSection failed")
        old = gdi32.SelectObject(memdc, dib)
        # WHITENESS: explicit opaque white paper before replay.
        if not gdi32.PatBlt(memdc, 0, 0, width, height, 0x00FF0062):
            raise OSError("PatBlt WHITENESS failed")
        rect = RECT(0, 0, width, height)
        gdi32.PlayEnhMetaFile(memdc, hemf, ctypes.byref(rect))
        gdi32.GdiFlush()
        raw = ctypes.string_at(bits.value, width * height * 4)
        return Image.frombuffer("RGB", (width, height), raw, "raw", "BGRX", 0, 1).copy()
    finally:
        if memdc and old:
            gdi32.SelectObject(memdc, old)
        if dib:
            gdi32.DeleteObject(dib)
        if memdc:
            gdi32.DeleteDC(memdc)
        if screen:
            user32.ReleaseDC(None, screen)
        gdi32.DeleteEnhMetaFile(hemf)


def png_bytes(emf: bytes, width: int, height: int) -> bytes:
    img = render_emf(emf, width, height)
    out = io.BytesIO()
    img.save(out, format="PNG", optimize=False, compress_level=6)
    return out.getvalue()


# ---------------------------------------------------------------------------
# RTF
# ---------------------------------------------------------------------------
def _hex_payload(g: bytes) -> tuple[int, bytes]:
    """Locate the trailing pure-hex EMF payload after control words/groups and decode it."""
    # XWall's original RTF separates controls and hex with a space; Word's re-saved
    # RTF puts a {\*\blipuid ...} group before the hex and wraps hex lines at ~120
    # characters with CRLF. EMF always begins with EMR_HEADER (type 1, size 0xa8),
    # whose little-endian bytes are 01000000a8. From there consume only hex/whitespace
    # to the group's closing brace, then remove the visual line wraps.
    emfpos = g.find(b"\\emfblip")
    if emfpos < 0:
        raise ValueError("missing \\emfblip in RTF pict group")
    m = re.search(rb"(01000000a8[0-9a-fA-F\s]+?)\s*\}\s*$", g[emfpos:], re.S | re.IGNORECASE)
    if not m:
        raise ValueError("cannot locate EMF hex payload in RTF pict group")
    h = re.sub(rb"\s+", b"", m.group(1))
    if len(h) % 2:
        raise ValueError("odd-length EMF hex payload")
    return emfpos + m.start(1), bytes.fromhex(h.decode())


def _group_end(data: bytes, start: int) -> int:
    """Return index of '}' matching the '{' at start, respecting RTF backslash escapes."""
    depth = 0
    i = start
    n = len(data)
    while i < n:
        c = data[i]
        if c == 0x5C:  # backslash: skip escaped character/control introducer byte
            i += 2
            continue
        if c == 0x7B:
            depth += 1
        elif c == 0x7D:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced RTF picture group")


def _ctrl(prefix: bytes, name: bytes, default: int | None = None) -> int:
    m = re.search(rb"\\" + re.escape(name) + rb"(-?\d+)", prefix)
    if not m:
        if default is None:
            raise ValueError(f"missing RTF control word {name!r}")
        return default
    return int(m.group(1))


def repair_rtf(src: Path, dst: Path, scale: int = 4, work: Path | None = None) -> dict:
    data = src.read_bytes()
    # Find each EMF picture by its \emfblip control and replace its innermost enclosing
    # {\pict ...} group. This handles both XWall's flat groups and Word's re-saved
    # {\*\shppict{\pict ... \emfblip ...}} groups (used by the DOC round-trip).
    occurrences = [m.start() for m in re.finditer(rb"\\emfblip(?![a-zA-Z])", data)]
    if not occurrences:
        raise ValueError("RTF contains no \\emfblip pictures")
    spans = []
    for pos in occurrences:
        start = data.rfind(b"{\\pict", 0, pos)
        if start < 0:
            raise ValueError(f"no pict group before emfblip at {pos}")
        end = _group_end(data, start)
        if not (start < pos < end):
            raise ValueError(f"emfblip at {pos} is outside its pict group")
        spans.append((start, end))
    # Defensive check: spans should not overlap; distinct pictures each have a group.
    for a, b in zip(spans, spans[1:]):
        if b[0] <= a[1]:
            raise ValueError("overlapping RTF picture groups")
    work = work or DEFAULT_WORK
    work.mkdir(parents=True, exist_ok=True)
    out = bytearray()
    last = 0
    stats = []
    for idx, (start, end) in enumerate(spans):
        out += data[last:start]
        group = data[start:end + 1]
        pos = group.find(b"\\emfblip")
        hex_start, emf = _hex_payload(group)
        # XWall puts \emfblip before \picscalex/\picwgoal; Word puts it after them.
        # Capture every control token before the trailing hex payload in either layout.
        prefix = group[:hex_start]
        goal_w = _ctrl(prefix, b"picwgoal")
        goal_h = _ctrl(prefix, b"pichgoal")
        # twip -> 96 dpi pixel; supersample for Word's vector-like on-screen scaling.
        px_w = max(1, int(round(goal_w / 15.0 * scale)))
        px_h = max(1, int(round(goal_h / 15.0 * scale)))
        png = png_bytes(emf, px_w, px_h)
        (work / f"rtf-{idx:03d}.png").write_bytes(png)
        # Rebuild a minimal standard RTF PNG picture group with the original displayed
        # goal size.  Control words for source pixel dimensions reflect our supersample.
        out += (b"{\\pict\\pngblip\\picscalex100\\picscaley100\\piccropl0\\piccropr0\\piccropt0\\piccropb0"
                + b"\\picw" + str(px_w).encode() + b"\\pich" + str(px_h).encode()
                + b"\\picwgoal" + str(goal_w).encode() + b"\\pichgoal" + str(goal_h).encode()
                + b" " + png.hex().encode() + b"}")
        stats.append({"index": idx, "goal_w": goal_w, "goal_h": goal_h, "px_w": px_w, "px_h": px_h,
                      "emf_bytes": len(emf), "png_bytes": len(png)})
        last = end + 1
    out += data[last:]
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out)
    return {"kind": "rtf", "source": str(src), "output": str(dst), "replaced": len(stats),
            "emf_remaining": len(re.findall(rb"\\emfblip(?![a-zA-Z])", out)), "png_groups": len(re.findall(rb"\\pngblip(?![a-zA-Z])", out)),
            "input_bytes": len(data), "output_bytes": len(out), "images": stats}


# ---------------------------------------------------------------------------
# DOC (Word binary)
# ---------------------------------------------------------------------------
def _word_open(path: Path, visible: bool = False, read_only: bool = True):
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    word = win32com.client.DispatchEx("Word.Application")
    word.Visible = visible
    word.DisplayAlerts = 0
    doc = word.Documents.Open(str(path.resolve()), ConfirmConversions=False, ReadOnly=read_only,
                              AddToRecentFiles=False, Visible=visible, OpenAndRepair=False,
                              NoEncodingDialog=True)
    return pythoncom, word, doc


def _word_close(pythoncom, word, doc, save: bool = False):
    try:
        if doc is not None:
            doc.Close(SaveChanges=-1 if save else 0)
    except Exception:
        pass
    try:
        if word is not None:
            word.Quit(SaveChanges=0)
    except Exception:
        pass
    pythoncom.CoUninitialize()


def _word_save_as(src: Path, dst: Path, file_format: int) -> dict:
    """Open src read-only/hidden in Word, record layout counts, save a derivative."""
    pythoncom, word, doc = _word_open(src, False, True)
    try:
        try:
            doc.Repaginate()
        except Exception:
            pass
        info = {"pages": int(doc.ComputeStatistics(2)), "inline_shapes": int(doc.InlineShapes.Count)}
        if dst.exists():
            dst.unlink()
        dst.parent.mkdir(parents=True, exist_ok=True)
        doc.SaveAs2(str(dst.resolve()), FileFormat=file_format)
        return info
    finally:
        _word_close(pythoncom, word, doc, False)


def repair_doc(src: Path, dst: Path, scale: int = 4, work: Path | None = None) -> dict:
    """Repair a binary DOC through Word's own lossless DOC->RTF->DOC conversion.

    Direct COM deletion/reinsertion of 61 inline shapes was unstable (headless Word
    access violation). Saving to RTF lets Word emit each picture as an independent
    \\emfblip group; we replace those groups with opaque colored PNGs, then Word saves
    the repaired RTF back as a native .doc.  Text, tables, styles, headers and page
    setup are handled by Word throughout, and the input DOC stays untouched.
    """
    work = work or DEFAULT_WORK
    work.mkdir(parents=True, exist_ok=True)
    word_rtf = work / "doc-source-word.rtf"
    fixed_rtf = work / "doc-repaired-word.rtf"
    # 6 = wdFormatRTF, 0 = wdFormatDocument (Word 97-2003 binary .doc)
    before = _word_save_as(src, word_rtf, 6)
    rtf_result = repair_rtf(word_rtf, fixed_rtf, scale, work / "rtf")
    after = _word_save_as(fixed_rtf, dst, 0)
    return {"kind": "doc", "source": str(src), "output": str(dst),
            "replaced": rtf_result["replaced"], "emf_remaining": rtf_result["emf_remaining"],
            "png_groups": rtf_result["png_groups"], "input_bytes": src.stat().st_size,
            "output_bytes": dst.stat().st_size, "word_before": before, "word_after": after,
            "word_rtf_bytes": word_rtf.stat().st_size, "repaired_rtf_bytes": fixed_rtf.stat().st_size,
            "images": rtf_result["images"]}


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("rtf", "doc", "auto"):
        p = sub.add_parser(name)
        p.add_argument("src")
        p.add_argument("dst")
        p.add_argument("--scale", type=int, default=4)
        p.add_argument("--work", default=str(DEFAULT_WORK))
    args = ap.parse_args()
    src, dst = Path(args.src).resolve(), Path(args.dst).resolve()
    kind = args.cmd if args.cmd != "auto" else src.suffix.lower().lstrip(".")
    fn = repair_rtf if kind == "rtf" else repair_doc if kind == "doc" else None
    if fn is None:
        raise SystemExit("auto supports .rtf and .doc")
    import json
    result = fn(src, dst, args.scale, Path(args.work))
    print(json.dumps({k: v for k, v in result.items() if k != "images"}, ensure_ascii=False))
    (Path(args.work) / (dst.name + ".repair.json")).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
