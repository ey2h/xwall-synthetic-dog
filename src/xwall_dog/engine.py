"""XWALL VirtualDog v5 — synthetic authorization state, no recorded dongle replies.

Unlike v3/v4, this engine contains no recorded command response profile. It
synthesizes the semantic state XWall consumes:

* two sanitized 32-bit installation-identity words (0x1A2B3C4D / 0x5E6F7081);
* a standard-edition capability bitmap (fM/fD/fMM) synthesized from feature classes;
* typed HDSR/FACT entries written through the vendor's own HWKGlobPropMap setter;
  the original getter and its VARIANT storage stay intact for the evaluator/exporter;
* the MSVC LCG four-word random challenge answer derived from each live seed;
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


def build_js(verbose: bool = False) -> str:
    return r"""
const verbose = VERBOSE;
const IDENTITY_HDSR = 0x1A2B3C4D >>> 0;
const IDENTITY_FACT = 0x5E6F7081 >>> 0;
const STATUS_FLAGS = 0x1080;
let stats = {open:0, find:0, challenge:0, status:0, query:0, hwPresent:0, propSet:0, propHit:0, propMiss:[], sanitized:0, unknown:[], netBlocked:0};
const keep = [];
let randSeed = 0;
let traceExport = false;
const originalRandomTest = 0x2C3E0;
const RVA_OPEN = 0x2BFD0;
const RVA_FIND = 0x54A0;
const RVA_CMD = 0x21B0;
const RVA_GETCURRENT = 0x2CA40;
const RVA_GETNEXT = 0x2D5D0;
// Vendor target: XWall.exe 5.5.26.1201 x64 (SHA-256 75E3A1AD...77B4D18596).
// Located by old/new PE export comparison + Capstone address-normalized
// function fingerprint (old 0x1F0AC0 -> new 0x205180; same 777-byte /
// 190-instruction device-presence enumerator). Replacing the old RVA in
// 5.5.26.1201 corrupts unrelated code and causes poisoned calculations plus
// the vendor export rejection. The historical 5.5.26.824 binary remains
// untouched in backup and its original packaged EXE is kept separately.
const RVA_XWALL_PNP = 0x205180;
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
  if (verbose && stats.propSet <= 40) send({kind:"prop-set", key:key, value:v, receiver:prop.toString()});
  return v;
}
function getProp(prop, key) {
  const k = slotName(prop, key);
  if (Object.prototype.hasOwnProperty.call(propStore, k)) {
    const v = propStore[k]; stats.propHit++;
    if (verbose && stats.propHit <= 40) send({kind:"prop-get", key:key, value:v, receiver:prop.toString()});
    return v;
  }
  if (key && !key.startsWith("TRC") && stats.propMiss.indexOf(key) < 0) {
    stats.propMiss.push(key); send({kind:"prop-miss", key:key, receiver:prop.toString()});
  }
  return 0;
}

function installPropertyMap() {
  const plot = Process.findModuleByName("HWKPlot.dll");
  if (!plot || !plot.base) return false;
  // Keep the vendor's real HWKGlobPropMap storage and its typed VARIANT getter.
  // Downstream code (HWKUDataInfo::InitCurrent, evaluator, exporter) reads VARIANTs
  // through the original vtable; replacing that with raw JS integers breaks both
  // calculation output and export. We only attach to the genuine setter to
  // normalize the two identity words in place.
  Interceptor.attach(plot.base.add(RVA_PLOT_SET), { onEnter(args) {
    let key=null; try { key=readKey(args[1]); } catch(e) {}
    if (key === "HDSR") args[2] = ptr(IDENTITY_HDSR);
    else if (key === "FACT") args[2] = ptr(IDENTITY_FACT);
    if (verbose && stats.propSet < 40) send({kind:"prop-set", key:key, value:args[2].toUInt32()});
    stats.propSet++;
  }});
  if (verbose) send({kind:"installed", module:"HWKPlot.dll", hooks:["original-typed-prop-map","identity-normalizer"]});
  return true;
}

// Store one typed 32-bit property through the vendor's own setter using a real
// XYUtil::String key constructed by HWKUtil. This is needed because v5 no longer
// runs the original GetCurrent implementation that normally performs these writes.
function storeNativeProperty(prop, key, value) {
  const hu = Process.findModuleByName("HWKUtil.dll");
  if (!hu || !hu.base) throw new Error("HWKUtil unavailable");
  const ctor = new NativeFunction(hu.base.add(0x2540), "pointer", ["pointer", "pointer"]);
  const dtor = new NativeFunction(hu.base.add(0x1810), "void", ["pointer"]);
  const keyObj = targetMalloc(64);
  ctor(keyObj, Memory.allocUtf16String(key));
  try {
    const target = prop.readPointer().add(112).readPointer();
    const setter = new NativeFunction(target, "void", ["pointer", "pointer", "uint"]);
    setter(prop, keyObj, value >>> 0);
  } finally { dtor(keyObj); }
  if (verbose) send({kind:"native-prop-set", key:key, value:value>>>0});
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
    try {
      storeNativeProperty(prop, "HDSR", IDENTITY_HDSR);
      storeNativeProperty(prop, "FACT", IDENTITY_FACT);
    } catch(e) { send({kind:"native-prop-error", error:String(e), stack:e.stack}); }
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
// Synthetic MapInfo cache.  The vendor SDK returns pointers to interned
// length-prefixed narrow strings.  We provide our own small allocator for the
// handful of keys consumed by XWall's startup/authorization checks.  No entry
// is copied from a real token; values derive from synthetic constants.
// ---------------------------------------------------------------------------
let targetMallocFn = null;
function targetMalloc(size) {
  if (!targetMallocFn) {
    const crt = Process.findModuleByName("ucrtbase.dll");
    if (!crt) throw new Error("ucrtbase.dll not loaded");
    const f = crt.findExportByName("malloc");
    if (!f) throw new Error("malloc export not found");
    targetMallocFn = new NativeFunction(f, "pointer", ["size_t"]);
  }
  const q = targetMallocFn(size);
  if (!q || q.isNull()) throw new Error("target malloc failed");
  return q;
}
function makeInterned(s, kind, capacity) {
  const n = s.length;
  const p = targetMalloc(16 + capacity + 16);
  // The first word is the COW reference count for the one cached owner. Each
  // returned value is an additional reference (incremented in the hook).
  p.writeU32(1); p.add(4).writeU32(capacity); p.add(8).writeU32(n);
  for (let i=0;i<n;i++) p.add(12+i).writeU8(s.charCodeAt(i) & 0xff);
  p.add(12+n).writeU8(0);
  return p;
}
function makeInternedRaw(raw, capacity) {
  const p = targetMalloc(16 + capacity + 16);
  p.writeU32(1); p.add(4).writeU32(capacity); p.add(8).writeU32(raw.length);
  for (let i=0;i<raw.length;i++) p.add(12+i).writeU8(raw[i] & 0xff);
  p.add(12+raw.length).writeU8(0);
  return p;
}
const BASE_FUNC = 35815455;
const MAP_KEY_MAIN = BASE_FUNC.toString(16) + "M";       // 222801fM
const MAP_KEY_DATA = BASE_FUNC.toString(16) + "D";       // 222801fD
const SYNTH_XOR = (IDENTITY_HDSR ^ IDENTITY_FACT) >>> 0;
// Capability bitmap synthesized from the current standard-edition feature classes.
// The high nibble positions are intentionally zero: they advertise optional
// modules of other editions (e.g. wire optimization) which this edition lacks.
const SYNTH_MAIN_MASK = "01FFFF0000";
// Synthesized standard-edition detail bitmap (bits 0,1,2,4,5,7,12,13).
// Bits 0 and 13 are both required for the complete condensation/thermal section;
// unrelated edition bits stay zero.
const SYNTH_DATA = "12471";
const synthMapObjects = Object.create(null);
let mapUnknown = [];
function synthMapValue(key) {
  if (key === "FACT") return String(IDENTITY_FACT);
  if (key === "XWALLID") return String(IDENTITY_HDSR);
  if (key === MAP_KEY_DATA) return SYNTH_DATA;
  if (key === MAP_KEY_MAIN || key === MAP_KEY_MAIN + "M") return SYNTH_MAIN_MASK;
  return null;
}
function synthMapPointer(key) {
  if (Object.prototype.hasOwnProperty.call(synthMapObjects, key)) {
    const cached = synthMapObjects[key];
    if (traceExport) send({kind:"export-map-return", key:key, ptr:cached.toString(), rc:cached.readU32(), cap:cached.add(4).readU32(), len:cached.add(8).readU32()});
    return cached;
  }
  const value = synthMapValue(key);
  if (value === null) return null;
  // Narrow strings observed as kind=2, capacity=16/32; Binary main value as kind=3.
  const isBinary = (key === MAP_KEY_MAIN);
  let obj;
  if (isBinary) {
    // Synthetic 15-byte binary record: ASCII feature mask + NUL + 4-byte
    // domain-separated synthetic tag (derived only from the two custom constants).
    const raw = [];
    for (let i=0;i<SYNTH_MAIN_MASK.length;i++) raw.push(SYNTH_MAIN_MASK.charCodeAt(i));
    raw.push(0);
    const tag = (Math.imul(SYNTH_XOR, 0x9E3779B1) ^ 0xA2B3C4D5) >>> 0;
    raw.push(tag & 0xff, (tag >>> 8) & 0xff, (tag >>> 16) & 0xff, (tag >>> 24) & 0xff);
    obj = makeInternedRaw(raw, 32);
  } else obj = makeInterned(value, 2, (value.length > 10 || key === MAP_KEY_MAIN + "M") ? 32 : 16);
  synthMapObjects[key] = obj;
  if (verbose) {
    let bt = [];
    try { bt = Thread.backtrace().slice(0,12).map(function(a){ const m=Process.findModuleByAddress(a); return m ? m.name+"+"+a.sub(m.base).toString() : a.toString(); }); } catch(e) { bt = ["ERR:"+String(e)]; }
    send({kind:"synth-map-object", key:key, value:value, kindField:isBinary?3:2, bt:bt});
  }
  return obj;
}
function installSyntheticMap(sci) {
  const strFake = new NativeCallback(function(self, out, keyObj) {
    let key = null; try { key = readKey(keyObj); } catch(e) {}
    let p = synthMapPointer(key);
    if (p === null) {
      if (key && mapUnknown.indexOf(key) < 0) { mapUnknown.push(key); send({kind:"map-unknown", overload:"String", key:key}); }
      p = Memory.alloc(8); p.writePointer(ptr(0)); // prevent null deref, logged above
      out.writePointer(p); return out;
    }
    p.writeU32((p.readU32() + 1) >>> 0); out.writePointer(p); return out;
  }, "pointer", ["pointer", "pointer", "pointer"]);
  const wideFake = new NativeCallback(function(self, out, keyPtr) {
    let key = ""; try { key = keyPtr.readUtf16String(); } catch(e) {}
    let p = synthMapPointer(key);
    if (p === null) {
      if (key && mapUnknown.indexOf(key) < 0) { mapUnknown.push(key); send({kind:"map-unknown", overload:"wide", key:key}); }
      p = Memory.alloc(8); p.writePointer(ptr(0));
      out.writePointer(p); return out;
    }
    p.writeU32((p.readU32() + 1) >>> 0); out.writePointer(p); return out;
  }, "pointer", ["pointer", "pointer", "pointer"]);
  keep.push(strFake, wideFake);
  Interceptor.replace(sci.base.add(0x2DD50), strFake);
  Interceptor.replace(sci.base.add(0x2DDE0), wideFake);
  if (verbose) send({kind:"installed", module:"HWKSciCal.dll", hooks:["synth-MapInfo(String)","synth-MapInfo(wide)"]});
}

function installCallerTrace() {
  if (!verbose) return false;
  const k = Process.findModuleByName("HWKKernal.dll");
  if (!k || !k.base) return false;
  const sites = {
    "SetResultToViewEX":0x1911B3, "WriteRTF-A":0x191EAA, "WriteRTF-W":0x19264A,
    "LoadSchemaXML-A":0x216C15, "LoadSchemaXML-B":0x216D0C, "CanOutputBook":0x2A75AD, "GetOutput":0x2AA2AD
  };
  const counts = Object.create(null);
  for (const name in sites) {
    try {
      Interceptor.attach(k.base.add(sites[name]), { onEnter(args) {
        const n = counts[name] = (counts[name] || 0) + 1;
        if (n <= 3) send({kind:"caller-hit", site:name, n:n});
      }});
    } catch(e) { send({kind:"caller-hook-error", site:name, error:String(e)}); }
  }
  const entries = {"WriteRTF-A":0x191E00, "WriteRTF-W":0x1925A0, "CanOutputBook":0x2A7510, "GetOutput":0x2AA210};
  for (const name in entries) {
    try { Interceptor.attach(k.base.add(entries[name]), { onEnter(args) { if (name.startsWith("WriteRTF")) traceExport = true; send({kind:"export-entry", fn:name}); }}); }
    catch(e) { send({kind:"export-hook-error", fn:name, error:String(e)}); }
  }
  try {
    const crt = Process.findModuleByName("ucrtbase.dll");
    for (const fnName of ["abort","_invalid_parameter_noinfo_noreturn","_invoke_watson","_CxxThrowException"]) {
      const fp = crt ? crt.findExportByName(fnName) : null;
      if (!fp) continue;
      Interceptor.attach(fp, { onEnter(args) {
        let bt=[]; try { bt=Thread.backtrace(this.context,Backtracer.ACCURATE).slice(0,14).map(function(a){const m=Process.findModuleByAddress(a);return m?m.name+"+"+a.sub(m.base).toString():a.toString();}); } catch(e){bt=["ERR:"+e];}
        send({kind:"crt-fault", fn:fnName, bt:bt});
      }});
    }
    send({kind:"installed", module:"ucrtbase.dll", hooks:["crt-fault-trace"]});
  } catch(e) { send({kind:"crt-hook-error", error:String(e)}); }
  try {
    const vc = Process.findModuleByName("VCRUNTIME140.dll");
    const throwFn = vc ? vc.findExportByName("_CxxThrowException") : null;
    if (throwFn) Interceptor.attach(throwFn, { onEnter(args) {
      let bt=[]; try { bt=Thread.backtrace(this.context,Backtracer.ACCURATE).slice(0,18).map(function(a){const m=Process.findModuleByAddress(a);return m?m.name+"+"+a.sub(m.base).toString():a.toString();}); } catch(e){bt=["ERR:"+e];}
      let head=""; try { head=hexdump(args[0],{length:32,ansi:false}); } catch(e){}
      send({kind:"cxx-throw", bt:bt, head:head});
    }});
    if (throwFn) send({kind:"installed", module:"VCRUNTIME140.dll", hooks:["cxx-throw-trace"]});
  } catch(e) { send({kind:"cxx-hook-error", error:String(e)}); }
  send({kind:"installed", module:"HWKKernal.dll", hooks:["MapInfo-caller-trace"]});
  return true;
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

function installDialogTrace() {
  if (!verbose) return false;
  const u = Process.findModuleByName("user32.dll");
  if (!u) return false;
  try {
    for (const pair of [["MessageBoxW",true],["MessageBoxA",false],["MessageBoxIndirectW",null]]) {
      const fp = u.findExportByName(pair[0]);
      if (!fp) continue;
      Interceptor.attach(fp, { onEnter(args) {
        let text = "";
        try {
          if (pair[0] === "MessageBoxW") text = args[1].readUtf16String();
          else if (pair[0] === "MessageBoxA") text = args[1].readUtf8String();
          else {
            // MSGBOXPARAMSW: lpszText is at +0x10
            text = args[0].add(0x10).readPointer().readUtf16String();
          }
        } catch(e) { text = "ERR:" + e; }
        let bt = [];
        try { bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0,16).map(function(a){ const m=Process.findModuleByAddress(a); return m ? m.name+"+"+a.sub(m.base).toString() : a.toString(); }); } catch(e) { bt=["ERR:"+String(e)]; }
        send({kind:"popup-trace", api:pair[0], text:text, bt:bt});
      }});
    }
    send({kind:"installed", module:"user32.dll", hooks:["popup-trace"]});
  } catch(e) { send({kind:"popup-hook-error", error:String(e)}); }
  return true;
}

let done = false;
const stages = {prop:false, sci:false, xw:false, net:false};
function progress() {
  if (!stages.prop) stages.prop = installPropertyMap();
  const sci = Process.findModuleByName("HWKSciCal.dll");
  if (!stages.sci && sci && sci.base) {
    installTransport(sci); installIdentityStubs(sci); installSyntheticMap(sci); stages.sci = true;
  }
  if (verbose && !stages.callers) stages.callers = installCallerTrace();
  if (!stages.xw) stages.xw = installXWallPresence();
  if (!stages.net) stages.net = installNetShield();
  if (!stages.dialogs) stages.dialogs = installDialogTrace();
  if (stages.prop && stages.sci && stages.xw && stages.net && !done) {
    done = true; send({kind:"ready", engine:"VirtualDog/5-synthetic"});
  }
  return done;
}
progress();
const timer = setInterval(function(){ if (progress()) clearInterval(timer); }, 10);
setTimeout(function(){ clearInterval(timer); if (!done) send({kind:"install-timeout", stages:stages}); }, 30000);
""".replace("VERBOSE", "true" if verbose else "false")


def main() -> None:
    parser = argparse.ArgumentParser(description="XWALL synthetic virtual dongle engine (no recorded replies)")
    parser.add_argument("--version", action="version", version="XWall VirtualDog v5.5.26.1201-adapt synthetic (project 5.5.26.0920)")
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

    emit({"kind": "launch", "exe": exe, "engine": "VirtualDog/5-synthetic", "python": sys.version.split()[0], "frida": frida.__version__, "recorded_dongle_bytes": False})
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
