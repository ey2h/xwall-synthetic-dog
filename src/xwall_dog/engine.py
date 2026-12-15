"""XWALL VirtualDog v5 — synthetic authorization state, no recorded dongle replies.

Unlike v3/v4, this engine does not contain or replay any byte captured from a real
ROCKEY6 Smart.  It synthesizes the small semantic state XWall consumes:

* two 32-bit installation-identity words (sanitized constants);
* an in-process property map for HWKPlot;
* the LCG-based four-word random challenge response derived from each live seed;
* device-present and transport success values.

All hooks are user-mode, in-process Frida hooks. Original files remain untouched.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import time
from pathlib import Path

import frida

HERE = Path(__file__).resolve().parent
LOG = HERE / "logs" / "virtual-dog-runtime.jsonl"
ENGINE_VERSION = "5.5.26.0920"


def build_js(verbose: bool = False) -> str:
    return r"""
const verbose = VERBOSE;
const IDENTITY_HDSR = 0x1A2B3C4D >>> 0;
const IDENTITY_FACT = 0x5E6F7081 >>> 0;
const STATUS_FLAGS = 0x1080;
let stats = {open:0, find:0, challenge:0, status:0, query:0, hwPresent:0, propSet:0, propHit:0, propMiss:[], sanitized:0, unknown:[], netBlocked:0};
const keep = [];
let randSeed = 0;
const originalRandomTest = 0x2C3E0;
const RVA_OPEN = 0x2BFD0;
const RVA_FIND = 0x54A0;
const RVA_CMD = 0x21B0;
const RVA_GETCURRENT = 0x2CA40;
const RVA_GETNEXT = 0x2D5D0;
const RVA_XWALL_PNP = 0x1F0AC0;
const RVA_PLOT_SET = 0x200F0;
const RVA_PLOT_GET = 0x1F730;

function readKey(a) {
  try {
    const p = a.readPointer();
    const n = p.add(8).readU32();
    let s = "";
    for (let i=0; i<n && i<80; i++) {
      const c = p.add(12+i*2).readU16();
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  } catch(e) { return null; }
}

// MSVC LCG, identical to the original verifier in HWKSciCal.dll.  Only the seed is
// dynamic; no response captured from physical hardware is consulted.
function expectedRandomTest(seed) {
  let s = seed >>> 0;
  const out = [];
  for (let i=0; i<4; i++) {
    s = (Math.imul(214013, s) + 2531011) >>> 0;
    const v = (s >>> 16) & 0x7fff;
    out.push((((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >>> 8) & 0xff00) | ((v >>> 24) & 0xff)) >>> 0);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Semantic HWKPlot property map.  XWall only needs 32-bit properties here:
// HDSR/FACT (sanitized identity) and TRC/TRCv/TRC1..4 (live challenge).
// ---------------------------------------------------------------------------
const propStore = Object.create(null);
function slotName(prop, key) { return prop.toString() + "|" + key; }
function putProp(prop, key, value) {
  let v = value >>> 0;
  if (key === "HDSR") { if (v !== IDENTITY_HDSR) stats.sanitized++; v = IDENTITY_HDSR; }
  else if (key === "FACT") { if (v !== IDENTITY_FACT) stats.sanitized++; v = IDENTITY_FACT; }
  propStore[slotName(prop, key)] = v;
  stats.propSet++;
  if (verbose && stats.propSet <= 40) send({kind:"prop-set", key:key, value:v});
  return v;
}
function getProp(prop, key) {
  const k = slotName(prop, key);
  if (Object.prototype.hasOwnProperty.call(propStore, k)) {
    const v = propStore[k]; stats.propHit++;
    if (verbose && stats.propHit <= 40) send({kind:"prop-get", key:key, value:v});
    return v;
  }
  if (key && !key.startsWith("TRC") && stats.propMiss.indexOf(key) < 0) {
    stats.propMiss.push(key); send({kind:"prop-miss", key:key});
  }
  return 0;
}

function installPropertyMap() {
  const plot = Process.findModuleByName("HWKPlot.dll");
  if (!plot || !plot.base) return false;
  const setFake = new NativeCallback(function(self, keyPtr, value) {
    const key = readKey(keyPtr);
    if (key) putProp(self, key, value);
    return;
  }, "void", ["pointer", "pointer", "uint"]);
  const getFake = new NativeCallback(function(self, keyPtr) {
    const key = readKey(keyPtr);
    return key ? getProp(self, key) : 0;
  }, "uint", ["pointer", "pointer"]);
  keep.push(setFake, getFake);
  Interceptor.replace(plot.base.add(RVA_PLOT_SET), setFake);
  Interceptor.replace(plot.base.add(RVA_PLOT_GET), getFake);
  if (verbose) send({kind:"installed", module:"HWKPlot.dll", hooks:["synthetic-prop-set","synthetic-prop-get"]});
  return true;
}

// ---------------------------------------------------------------------------
// Synthetic identity enumeration.  The real GetCurrent/GetNext decrypt hardware
// blobs and build a license cache.  For XWall's calculation path the necessary
// observable result is the sanitized identity plus success.  Replacing both
// methods removes every getcurrent/getnext reply dependency.
// ---------------------------------------------------------------------------
function installIdentityStubs(sci) {
  const curFake = new NativeCallback(function(self) {
    const prop = self.add(376);
    putProp(prop, "HDSR", IDENTITY_HDSR);
    putProp(prop, "FACT", IDENTITY_FACT);
    send({kind:"synth-identity", scope:"current", keys:["HDSR","FACT"]});
    return 0;
  }, "int64", ["pointer"]);
  const nextFake = new NativeCallback(function(self) {
    send({kind:"synth-identity", scope:"next", done:true});
    return 0;
  }, "int64", ["pointer"]);
  keep.push(curFake, nextFake);
  Interceptor.replace(sci.base.add(RVA_GETCURRENT), curFake);
  Interceptor.replace(sci.base.add(RVA_GETNEXT), nextFake);
  if (verbose) send({kind:"installed", module:"HWKSciCal.dll", hooks:["synth-GetCurrent","synth-GetNext"]});
}

// ---------------------------------------------------------------------------
// Synthetic transport: generated buffers only.
// ---------------------------------------------------------------------------
function installTransport(sci) {
  const openFake = new NativeCallback(function(self) {
    ptr(self).add(72).writeS32(0);
    ptr(self).add(76).writeU8(1);
    stats.open++;
    if (verbose) send({kind:"synth-open", ret:0});
    return 0;
  }, "int", ["pointer"]);
  keep.push(openFake); Interceptor.replace(sci.base.add(RVA_OPEN), openFake);

  const findFake = new NativeCallback(function() {
    stats.find++;
    if (verbose) send({kind:"synth-find", ret:0});
    return 0;
  }, "int", ["pointer"]);
  keep.push(findFake); Interceptor.replace(sci.base.add(RVA_FIND), findFake);

  const cmdFake = new NativeCallback(function(handle, cmd, buf) {
    const c = cmd >>> 0;
    if (c === 0x03000000) {
      // Vendor status query used by the wrapper: 276-byte zeroed reply, count 8.
      if (startsWithBytes(ptr(buf), "26160800")) {
        const r = new Uint8Array(276); r[0] = 8;
        ptr(buf).writeByteArray(r); stats.query++;
        if (verbose) send({kind:"synth-query", length:276});
        return 0;
      }
      // Random challenge reply: uint16 length=32 followed by 4 x 32-bit words at
      // payload offsets 0,8,16,24. Other 4-byte gaps stay zero. Values are computed
      // fresh from the TickCount-derived seed captured at DoRandomTestValue entry.
      const answer = expectedRandomTest(randSeed);
      const r = new Uint8Array(276);
      r[0] = 32; r[1] = 0;
      for (let i=0; i<4; i++) {
        const off = 2 + i*8;
        r[off] = answer[i] & 0xff; r[off+1] = (answer[i] >>> 8) & 0xff;
        r[off+2] = (answer[i] >>> 16) & 0xff; r[off+3] = (answer[i] >>> 24) & 0xff;
      }
      ptr(buf).writeByteArray(r); stats.challenge++;
      send({kind:"synth-challenge", seed:randSeed>>>0, values:answer});
      return 0;
    }
    if (c === 0x00003000) {
      const r = new Uint8Array(276);
      r[0] = STATUS_FLAGS & 0xff; r[1] = (STATUS_FLAGS >>> 8) & 0xff;
      ptr(buf).writeByteArray(r); stats.status++;
      if (verbose) send({kind:"synth-status", value:"0x" + STATUS_FLAGS.toString(16)});
      return 0;
    }
    stats.unknown.push(c.toString(16));
    send({kind:"unknown-command", cmd:"0x" + c.toString(16)});
    return (0xa0100009 | 0);
  }, "int", ["int", "uint", "pointer"]);
  keep.push(cmdFake); Interceptor.replace(sci.base.add(RVA_CMD), cmdFake);

  try {
    Interceptor.attach(sci.base.add(originalRandomTest), {
      onEnter(args) {
        randSeed = args[1].toUInt32();
        if (verbose) send({kind:"random-seed", seed:randSeed});
      }
    });
  } catch(e) { send({kind:"rand-hook-error", error:String(e)}); }
}

function startsWithBytes(p, hexPrefix) {
  try {
    const q = [];
    for (let i=0;i<hexPrefix.length;i+=2) q.push(parseInt(hexPrefix.substr(i,2),16));
    const b = new Uint8Array(p.readByteArray(q.length));
    for (let i=0;i<q.length;i++) if (b[i] !== q[i]) return false;
    return true;
  } catch(e) { return false; }
}

// ---------------------------------------------------------------------------
// Device presence and in-process egress shield (unchanged behavior from v4).
// ---------------------------------------------------------------------------
function installXWallPresence() {
  const xw = Process.findModuleByName("XWall.exe");
  if (!xw || !xw.base) return false;
  try {
    const presentFake = new NativeCallback(function() {
      stats.hwPresent++;
      if (verbose) send({kind:"synth-presence", ret:1});
      return 1;
    }, "int", []);
    keep.push(presentFake); Interceptor.replace(xw.base.add(RVA_XWALL_PNP), presentFake);
    send({kind:"installed", module:"XWall.exe", hooks:["synth-presence"]});
    return true;
  } catch(e) { send({kind:"hw-hook-error", error:String(e)}); return false; }
}

function installNetShield() {
  const win = Process.findModuleByName("WININET.dll");
  const ws = Process.findModuleByName("WS2_32.dll");
  if (!win || !ws) return false;
  for (const name of ["InternetOpenUrlW", "InternetOpenUrlA"]) {
    try {
      const fn = win.findExportByName(name); if (!fn) continue;
      Interceptor.attach(fn, { onEnter(args) {
        let url = ""; try { url = name.endsWith("W") ? args[1].readUtf16String() : args[1].readUtf8String(); } catch(e) {}
        this.returnValue = ptr(0); stats.netBlocked++;
        send({kind:"net-block", api:name, url:url});
      }});
    } catch(e) { send({kind:"net-hook-error", api:name, error:String(e)}); }
  }
  try {
    const connectFn = ws.findExportByName("connect");
    if (connectFn) Interceptor.attach(connectFn, { onEnter(args) {
      let family = 0, address = "", port = 0, block = false;
      try {
        family = args[1].readU16();
        if (family === 2) {
          const rawPort = args[1].add(2).readU16(); port = ((rawPort & 255) << 8) | (rawPort >>> 8);
          const a = [args[1].add(4).readU8(),args[1].add(5).readU8(),args[1].add(6).readU8(),args[1].add(7).readU8()];
          address = a.join("."); block = a[0] !== 127 || port === 1433;
        } else if (family === 23) {
          port = args[1].add(2).readU16(); port = ((port & 255) << 8) | (port >>> 8);
          const b = new Uint8Array(args[1].add(8).readByteArray(16));
          let loop = true; for (let i=0;i<15;i++) if (b[i]!==0) loop=false;
          address = loop && b[15]===1 ? "::1" : "IPv6"; block = !(loop && b[15]===1) || port === 1433;
        }
      } catch(e) {}
      if (block) { this.returnValue = -1; stats.netBlocked++; send({kind:"net-block", api:"connect", address:address, port:port}); }
    }});
  } catch(e) { send({kind:"net-hook-error", api:"connect", error:String(e)}); }
  for (const entry of [["getaddrinfo",false],["GetAddrInfoW",true],["gethostbyname",false]]) {
    try {
      const dnsFn = ws.findExportByName(entry[0]); if (!dnsFn) continue;
      Interceptor.attach(dnsFn, { onEnter(args) {
        let host = ""; try { host = entry[1] ? args[0].readUtf16String() : args[0].readUtf8String(); } catch(e) {}
        if (host) send({kind:"net-dns", api:entry[0], host:host});
      }});
    } catch(e) { send({kind:"net-hook-error", api:entry[0], error:String(e)}); }
  }
  if (verbose) send({kind:"installed", module:"WININET/WS2_32", hooks:["egress-shield"]});
  return true;
}

let done = false;
const stages = {prop:false, sci:false, xw:false, net:false};
function progress() {
  if (!stages.prop) stages.prop = installPropertyMap();
  const sci = Process.findModuleByName("HWKSciCal.dll");
  if (!stages.sci && sci && sci.base) {
    installTransport(sci); installIdentityStubs(sci); stages.sci = true;
  }
  if (!stages.xw) stages.xw = installXWallPresence();
  if (!stages.net) stages.net = installNetShield();
  if (stages.prop && stages.sci && stages.xw && stages.net && !done) {
    done = true; send({kind:"ready", engine:"VirtualDog/5-synthetic", version:ENGINE_VERSION});
  }
  return done;
}
progress();
const timer = setInterval(function(){ if (progress()) clearInterval(timer); }, 10);
setTimeout(function(){ clearInterval(timer); if (!done) send({kind:"install-timeout", stages:stages}); }, 30000);
""".replace("VERBOSE", "true" if verbose else "false")


def main() -> None:
    parser = argparse.ArgumentParser(description="XWALL synthetic virtual dongle engine (no recorded replies)")
    parser.add_argument("--version", action="version", version="xwall-synthetic-dog " + ENGINE_VERSION)
    parser.add_argument("--exe", required=True, help="original XWall.exe or XStrCal.exe path")
    parser.add_argument("--app-arg", action="append", default=[], help="optional argument passed to original app")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    exe = os.path.abspath(args.exe)
    app_dir = os.path.dirname(exe)
    if not os.path.isfile(exe):
        raise SystemExit("Target executable not found: " + exe)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    log = open(LOG, "a", encoding="utf-8")

    def emit(obj):
        obj["ts"] = datetime.datetime.now().isoformat(timespec="seconds")
        log.write(json.dumps(obj, ensure_ascii=False) + "\n"); log.flush()
        if not args.quiet: print(obj, flush=True)

    emit({"kind": "launch", "exe": exe, "engine": "VirtualDog/5-synthetic", "version": ENGINE_VERSION, "python": sys.version.split()[0], "frida": frida.__version__, "recorded_dongle_bytes": False})
    os.chdir(app_dir)
    device = frida.get_local_device()
    argv = [exe] + list(args.app_arg)
    pid = device.spawn(argv, cwd=app_dir)
    emit({"kind": "spawned", "pid": pid})
    session = device.attach(pid)
    script = session.create_script(build_js(verbose=args.verbose))

    def on_message(message, data):
        if message["type"] == "error":
            emit({"kind": "frida-error", "text": message.get("stack") or message.get("description")}); return
        emit({"kind": "frida", "payload": message.get("payload", {})})

    script.on("message", on_message)
    script.load()
    device.resume(pid)
    emit({"kind": "resumed", "pid": pid})
    try:
        while True:
            time.sleep(1)
            if session.is_detached:
                emit({"kind": "detached", "pid": pid}); break
    except KeyboardInterrupt:
        emit({"kind": "interrupt"})
    finally:
        log.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        try:
            LOG.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind":"fatal","ts":datetime.datetime.now().isoformat(timespec="seconds"),"error":repr(exc)},ensure_ascii=False)+"\n")
        finally:
            raise
