"""Native-launcher sidecar: watch XWall's own completion dialog and repair its output.

DISTRIBUTION ONLY. Runs under the ordinary Python runtime embedded in the native EXE.
It never hooks XWall; it only reads visible dialog text, then calls the same verified
doc_color_repair.py pipeline on the completed native output to write colored copies
beside it. No dog identity or protocol state is involved.
"""
from __future__ import annotations
import ctypes
import datetime
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time
import traceback

import win32gui
import win32process

RUNTIME = Path(__file__).resolve().parent
OLE_RETRY_ONLY = "--ole-retry-only" in sys.argv
LOG = RUNTIME / "logs" / ("ole-retry.jsonl" if OLE_RETRY_ONLY else "autorepair.jsonl")
SUCCESS = "计算书文件创建完成!"
MUTEX_NAME = "Local\\XWallVirtualDogV5AutoRepairWatcher"


def log(event: dict) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    event = dict(event, ts=datetime.datetime.now().isoformat(timespec="seconds"))
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def notify(text: str, error: bool = False) -> None:
    # Topmost native message so a long Word repair does not finish silently behind XWall.
    # MB_TOPMOST | MB_SETFOREGROUND | MB_SYSTEMMODAL | error/information icon.
    # XWall and the launcher can both be topmost; foreground+system-modal makes
    # the repair result visible instead of letting it be obscured behind them.
    flags = 0x00040000 | 0x00010000 | 0x00001000 | (0x10 if error else 0x40)
    try:
        if error:
            ctypes.windll.user32.MessageBoxW(None, text, "XWALL 合成狗 v5 · 计算书自动彩色修复", flags)
        else:
            # Success stays topmost long enough to read, then clears itself so it
            # never becomes another dialog the user has to hunt for and dismiss.
            ctypes.windll.user32.MessageBoxTimeoutW(None, text, "XWALL 合成狗 v5 · 计算书自动彩色修复", flags, 0, 12000)
    except Exception:
        pass


def retry_ole_busy() -> int:
    """The vendor's Word/OLE export can raise the standard OLE busy dialog.

    Retry it in place (the same BM_CLICK our acceptance harness used). This does
    not forge protocol data or bypass a license warning: it only retries the
    standard OLE server-busy prompt raised by the original exporter.
    """
    retried = 0
    def cb(hwnd, _):
        nonlocal retried
        if not win32gui.IsWindowVisible(hwnd) or win32gui.GetClassName(hwnd) != "#32770":
            return True
        if win32gui.GetWindowText(hwnd) != "服务器正在运行中":
            return True
        buttons = []
        try:
            win32gui.EnumChildWindows(hwnd, lambda c, _x: buttons.append(c) or True, None)
        except Exception:
            pass
        for button in buttons:
            if "重试" in win32gui.GetWindowText(button):
                win32gui.PostMessage(button, 0x00F5, 0, 0)  # BM_CLICK
                retried += 1
                break
        return True
    win32gui.EnumWindows(cb, None)
    return retried


def success_paths():
    found = []
    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd) or win32gui.GetClassName(hwnd) != "#32770":
            return True
        texts = []
        try:
            win32gui.EnumChildWindows(hwnd, lambda c, _x: texts.append(win32gui.GetWindowText(c)) or True, None)
        except Exception:
            pass
        for text in texts:
            if SUCCESS in text:
                # Native MFC message: Chinese completion sentence, newline, then full path.
                tail = text.split(SUCCESS, 1)[1].lstrip("\r\n ")
                candidate = tail.splitlines()[0].strip() if tail else ""
                if candidate:
                    found.append((hwnd, candidate))
        return True
    win32gui.EnumWindows(cb, None)
    return found


def repair(source: Path, scale: int = 4) -> dict:
    sys.path.insert(0, str(RUNTIME))
    from doc_color_repair import repair_doc
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    work = RUNTIME / "_auto_repair_work" / stamp
    work.mkdir(parents=True, exist_ok=True)
    # Native final output may be OLE named .rtf; Word identifies it by content. Give
    # Word a .doc scratch name, keeping user's original output byte-for-byte untouched.
    scratch = work / "source-native.doc"
    shutil.copy2(source, scratch)
    base = source.stem + "-彩色修复"
    target_doc = source.parent / (base + ".doc")
    if target_doc.exists():
        target_doc = source.parent / (base + "-" + stamp + ".doc")
    target_rtf = target_doc.with_suffix(".rtf")
    info = repair_doc(scratch, target_doc, scale, work)
    word_rtf = work / "doc-repaired-word.rtf"
    shutil.copy2(word_rtf, target_rtf)
    return {"source": str(source), "doc": str(target_doc), "rtf": str(target_rtf),
            "doc_bytes": target_doc.stat().st_size, "rtf_bytes": target_rtf.stat().st_size,
            "replaced": info["replaced"], "emf_remaining": info["emf_remaining"],
            "pages": info["word_after"]["pages"], "inline_shapes": info["word_after"]["inline_shapes"]}


def main() -> int:
    scale = 4
    if "--scale" in sys.argv:
        scale = int(sys.argv[sys.argv.index("--scale") + 1])
    # One watcher per desktop, even if user clicks Start XWall multiple times.
    kernel = ctypes.windll.kernel32
    mutex = kernel.CreateMutexW(None, False, MUTEX_NAME)
    if kernel.GetLastError() == 183:
        return 0
    log({"kind": "watcher-start", "mode": "ole-retry-only" if OLE_RETRY_ONLY else "repair", "pid": os.getpid(), "runtime": str(RUNTIME)})
    seen = set()
    observed_xwall = False
    idle_since = None
    last_retry_log = 0.0
    while True:
        try:
            retried = retry_ole_busy()
            if retried:
                now = time.time()
                if now - last_retry_log > 2.5:
                    log({"kind": "ole-busy-retry", "clicked": retried})
                    last_retry_log = now
            # Native XWall 5.5.26.1201 already exports colored plots. In the
            # launcher's default ole-retry-only mode never inspect completion
            # files, never rewrite output, and never open a notification box.
            dialogs = [] if OLE_RETRY_ONLY else success_paths()
            if dialogs:
                observed_xwall = True
                idle_since = None
                for _hwnd, raw in dialogs:
                    path = Path(raw)
                    try:
                        st = path.stat()
                    except OSError:
                        continue
                    key = (str(path).lower(), st.st_size, st.st_mtime_ns)
                    if key in seen:
                        continue
                    seen.add(key)
                    log({"kind": "export-detected", "path": str(path), "bytes": st.st_size})
                    try:
                        result = repair(path, scale)
                        result["kind"] = "repair-complete"
                        log(result)
                        threading.Thread(target=notify, args=("已自动生成彩色计算书副本：\n\n彩色 RTF：\n" + result["rtf"] +
                               "\n\n彩色 DOC：\n" + result["doc"] +
                               f"\n\n图元 {result['replaced']} 个，残留 EMF {result['emf_remaining']}，共 {result['pages']} 页。\n原厂原生输出保留为灰度原件。",), daemon=True).start()
                    except Exception as exc:
                        log({"kind": "repair-error", "path": str(path), "error": repr(exc), "trace": traceback.format_exc()})
                        threading.Thread(target=notify, args=("检测到计算书导出，但自动彩色修复失败：\n" + repr(exc) + "\n请保留原输出并查看日志。", True), daemon=True).start()
            # Exit shortly after an observed XWall has disappeared. Before first observation
            # keep waiting (launcher may start this concurrently with XWall start-up).
            pids = []
            def pid_cb(hwnd, _):
                if win32gui.IsWindowVisible(hwnd):
                    pids.append(win32process.GetWindowThreadProcessId(hwnd)[1])
                return True
            win32gui.EnumWindows(pid_cb, None)
            alive = False
            import subprocess
            out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq XWall.exe", "/NH"], capture_output=True, text=True, creationflags=0x08000000).stdout
            alive = "XWall.exe" in out
            if alive:
                observed_xwall = True; idle_since = None
            elif observed_xwall:
                if idle_since is None: idle_since = time.time()
                if time.time() - idle_since > 20: break
        except Exception:
            log({"kind": "watcher-error", "trace": traceback.format_exc()})
        time.sleep(.35)
    log({"kind": "watcher-exit"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
