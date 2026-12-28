"use strict";
const fs = require("fs");
const os = require("os");

// ===== probe config: leave blank to use env KOMARI_ENDPOINT / KOMARI_TOKEN =====
const KOMARI_ENDPOINT_DEFAULT = "";   // e.g. https://komari.example.com
const KOMARI_TOKEN_DEFAULT = "";      // e.g. xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx

const ENDPOINT = (process.env.KOMARI_ENDPOINT || KOMARI_ENDPOINT_DEFAULT || "http://127.0.0.1:25774").replace(/\/+$/, "");
const TOKEN = (process.env.KOMARI_TOKEN || KOMARI_TOKEN_DEFAULT || "").trim();
const INTERVAL = Number(process.env.KOMARI_INTERVAL || 10000);
const INFO_MIN = Number(process.env.KOMARI_INFO_MIN || 5);
const DISK_PATH = process.env.KOMARI_DISK_PATH || "/";
const DEBUG = process.env.KOMARI_DEBUG === "1";
const INSECURE = process.env.KOMARI_TLS_INSECURE === "1";

let timer = null;
let infoTimer = null;
let prevNet = null;
let prevT = 0;
let prevCpu = null;
const lock = { busy: false };

if (INSECURE && ENDPOINT.startsWith("https")) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

function readFile(p, d = "") {
  try { return fs.readFileSync(p, "utf8"); } catch { return d; }
}

function log(msg) {
  try { console.log("[komari] " + msg); } catch {}
}

async function rpc(method, params) {
  const url = `${ENDPOINT}/api/clients/v2/rpc?token=${encodeURIComponent(TOKEN)}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "komari-node-agent-min/1.0" },
    body: JSON.stringify({ jsonrpc: "2.0", method, params: params || {}, id: 1 }),
    signal: AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined,
  });
  const text = await res.text().catch(() => "");
  if (DEBUG) log(`${method} -> ${res.status} ${text.slice(0, 300)}`);
  try { return JSON.parse(text || "{}"); } catch { return {}; }
}

async function publicIp() {
  const services = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://ipinfo.io/ip",
  ];
  for (const svc of services) {
    try {
      const res = await fetch(svc, {
        signal: AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined,
      });
      if (!res.ok) continue;
      const ip = (await res.text()).trim();
      if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return ip;
    } catch {}
  }
  try {
    const nets = os.networkInterfaces();
    for (const name of Object.keys(nets)) {
      for (const ni of nets[name] || []) {
        if (ni.family === "IPv4" && !ni.internal) return ni.address;
      }
    }
  } catch {}
  return "";
}

function cpuUsage() {
  const line = readFile("/proc/stat").split("\n")[0];
  const v = line.trim().split(/\s+/).slice(1).map(Number);
  if (!v.length || v.some(isNaN)) {
    try { return Math.min(100, Math.round((os.loadavg()[0] / os.cpus().length) * 100)); } catch { return 0; }
  }
  const idle = v[3] + (v[4] || 0);
  const total = v.reduce((a, b) => a + b, 0);
  let pct = 0;
  if (prevCpu) {
    const di = idle - prevCpu.idle;
    const dt = total - prevCpu.total;
    if (dt > 0) pct = 100 * (1 - di / dt);
  }
  prevCpu = { idle, total };
  return Math.round(pct * 100) / 100;
}

function mem() {
  const info = {};
  for (const l of readFile("/proc/meminfo").split("\n")) {
    const m = l.match(/^(\w+):\s+(\d+)/);
    if (m) info[m[1]] = Number(m[2]) * 1024;
  }
  const total = info.MemTotal || 0;
  const avail = info.MemAvailable !== undefined
    ? info.MemAvailable
    : (info.MemFree || 0) + (info.Buffers || 0) + (info.Cached || 0);
  const st = info.SwapTotal || 0;
  const sf = info.SwapFree || 0;
  return { total, used: Math.max(0, total - avail), swapTotal: st, swapUsed: Math.max(0, st - sf) };
}

function disk() {
  try {
    const s = fs.statfsSync(DISK_PATH);
    const total = s.blocks * s.bsize;
    const free = s.bavail * s.bsize;
    return { total, used: Math.max(0, total - free) };
  } catch { return { total: 0, used: 0 }; }
}

function net() {
  let up = 0, down = 0;
  for (const l of readFile("/proc/net/dev").split("\n").slice(2)) {
    const idx = l.indexOf(":");
    if (idx < 0) continue;
    if (l.slice(0, idx).trim() === "lo") continue;
    const p = l.slice(idx + 1).trim().split(/\s+/).map(Number);
    down += p[0] || 0;
    up += p[8] || 0;
  }
  const now = Date.now() / 1000;
  let upRate = 0, downRate = 0;
  if (prevNet && now > prevT) {
    const dt = now - prevT;
    upRate = Math.max(0, Math.round((up - prevNet.up) / dt));
    downRate = Math.max(0, Math.round((down - prevNet.down) / dt));
  }
  prevNet = { up, down };
  prevT = now;
  return { up: upRate, down: downRate, totalUp: up, totalDown: down };
}

function uptime() {
  const t = parseFloat(readFile("/proc/uptime").split(" ")[0] || "0");
  return isFinite(t) ? Math.floor(t) : Math.floor(process.uptime());
}

function procCount() {
  try { return fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d)).length; } catch { return 0; }
}

function cpuName() {
  for (const l of readFile("/proc/cpuinfo").split("\n")) {
    if (l.toLowerCase().startsWith("model name")) return l.split(":")[1].trim();
  }
  return (os.cpus()[0] || {}).model || "unknown";
}

function osPretty() {
  for (const l of readFile("/etc/os-release").split("\n")) {
    if (l.startsWith("PRETTY_NAME=")) {
      return l.slice("PRETTY_NAME=".length).trim().replace(/^["']|["']$/g, "");
    }
  }
  const issue = readFile("/etc/issue").split("\n")[0]
    .replace(/\\[lnmrsv]/g, "").trim();
  if (issue) return issue;
  return `${os.type()} ${os.release()}`;
}

function report() {
  const m = mem();
  const d = disk();
  let load = [0, 0, 0];
  try { load = os.loadavg(); } catch {}
  return {
    cpu: { usage: cpuUsage() },
    ram: { total: m.total, used: m.used },
    swap: { total: m.swapTotal, used: m.swapUsed },
    load: { load1: +load[0].toFixed(2), load5: +load[1].toFixed(2), load15: +load[2].toFixed(2) },
    disk: d,
    network: net(),
    connections: { tcp: 0, udp: 0 },
    uptime: uptime(),
    process: procCount(),
    message: "",
  };
}

async function basicInfo() {
  const m = mem();
  const d = disk();
  return {
    arch: os.arch(),
    cpu_cores: os.cpus().length,
    cpu_physical_cores: os.cpus().length,
    cpu_name: cpuName(),
    disk_total: d.total,
    gpu_name: "",
    ipv4: await publicIp(),
    ipv6: "",
    mem_total: m.total,
    os: osPretty(),
    kernel_version: os.release(),
    swap_total: m.swapTotal,
    version: "node-agent-min/1.0",
    virtualization: "container",
  };
}

async function sendBasicInfo() {
  try {
    await rpc("agent.basicInfo", { info: await basicInfo() });
  } catch (e) {
    log("basicInfo fail: " + e.message);
  }
}

function start() {
  if (timer) return false;
  if (!TOKEN) { log("EMPTY KOMARI_TOKEN"); return false; }

  sendBasicInfo();
  infoTimer = setInterval(sendBasicInfo, INFO_MIN * 60 * 1000);
  timer = setInterval(() => {
    if (lock.busy) return;
    lock.busy = true;
    rpc("agent.report", { report: report() })
      .catch((e) => log("report fail: " + e.message))
      .finally(() => { lock.busy = false; });
  }, INTERVAL);

  if (timer.unref) timer.unref();
  if (infoTimer.unref) infoTimer.unref();

  return true;
}

function stop() {
  if (timer) { clearInterval(timer); timer = null; }
  if (infoTimer) { clearInterval(infoTimer); infoTimer = null; }
}

module.exports = { start, stop, report, basicInfo };

if (require.main === module) {
  start();
  setInterval(() => {}, 1 << 30);
}
