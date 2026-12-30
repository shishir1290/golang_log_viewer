(() => {
  "use strict";

  const ROW = 30;
  const BIG = 200000;
  const MASK = "••••••";
  const JWT = /eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g;
  const SECRET_KEY = /pass(word|wd)?$|^pwd$|token$|secret|authorization|api[_-]?key|^otp$|^pin$|cookie/i;

  const FORMAT_LABEL = {
    "http-json": "HTTP JSON",
    json: "JSON",
    access: "Access log",
    logfmt: "logfmt",
    syslog: "Timestamped / Syslog",
    text: "Plain text",
  };

  const LEVEL_RANK = { "": 0, TRACE: 1, DEBUG: 2, INFO: 3, WARN: 4, ERROR: 5, FATAL: 6 };
  const LEVEL_MAP = {
    trace: "TRACE", trc: "TRACE", verbose: "TRACE",
    debug: "DEBUG", dbg: "DEBUG",
    info: "INFO", inf: "INFO", information: "INFO", notice: "INFO", log: "INFO",
    warn: "WARN", warning: "WARN", wrn: "WARN",
    err: "ERROR", error: "ERROR", fail: "ERROR", failed: "ERROR",
    fatal: "FATAL", crit: "FATAL", critical: "FATAL", emerg: "FATAL",
    emergency: "FATAL", alert: "FATAL", panic: "FATAL", severe: "FATAL",
  };
  const MONTHS = {
    jan: "01", feb: "02", mar: "03", apr: "04", may: "05", jun: "06",
    jul: "07", aug: "08", sep: "09", oct: "10", nov: "11", dec: "12",
  };
  const UNITS = { ns: 1e-6, "µs": 1e-3, "μs": 1e-3, us: 1e-3, ms: 1, s: 1000, m: 60000, h: 3600000 };
  const HTTP_USED = new Set(["timestamp", "latency", "ip", "user_name", "method", "path", "query", "status_code", "request_body", "response_body"]);
  const LOG_USED = new Set(["timestamp", "time", "ts", "@timestamp", "message", "msg", "line"]);
  const HTTP_CSV = ["timestamp", "method", "status_code", "path", "query", "user_name", "user_id", "company_id", "ip", "latency", "user_agent", "request_body", "response_body"];

  const $ = (id) => document.getElementById(id);
  const str = (v) => (v === null || v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v));
  const pad = (n) => String(n).padStart(2, "0");
  const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function formatBytes(n) {
    if (!Number.isFinite(n)) return "-";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatTime(t, utc) {
    if (!Number.isFinite(t)) return "-";
    const d = new Date(t);
    const arr = utc
      ? [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]
      : [d.getFullYear(), d.getMonth() + 1, d.getDate(), d.getHours(), d.getMinutes(), d.getSeconds()];
    return `${arr[0]}-${pad(arr[1])}-${pad(arr[2])} ${pad(arr[3])}:${pad(arr[4])}:${pad(arr[5])}`;
  }

  function formatDuration(ms) {
    if (!Number.isFinite(ms)) return "-";
    if (ms < 1) return `${(ms * 1000).toFixed(0)} µs`;
    return ms < 1000 ? `${ms.toFixed(1)} ms` : `${(ms / 1000).toFixed(2)} s`;
  }

  function parseDuration(v) {
    if (typeof v === "number") return v;
    let total = 0;
    let found = false;
    for (const m of str(v).matchAll(/([\d.]+)(ns|µs|μs|us|ms|s|m|h)/g)) {
      total += parseFloat(m[1]) * UNITS[m[2]];
      found = true;
    }
    return found ? total : NaN;
  }

  function parseJson(s) {
    if (typeof s !== "string") return null;
    try {
      const v = JSON.parse(s);
      return v && typeof v === "object" ? v : null;
    } catch {
      return null;
    }
  }

  function maskText(s) {
    return String(s)
      .replace(JWT, MASK)
      .replace(/((?:pass(?:word|wd)?|pwd|[a-z_]*token|[a-z_]*secret|api[_-]?key|otp)=)[^&\s"]+/gi, `$1${MASK}`)
      .replace(/("(?:[a-z_]*pass(?:word|wd)?|pwd|[a-z_]*token|[a-z_]*secret|api[_-]?key|otp)"\s*:\s*")(?:[^"\\]|\\.)*/gi, `$1${MASK}`);
  }

  function maskValue(v, key = "") {
    if (key && SECRET_KEY.test(key) && (typeof v === "string" || typeof v === "number") && v !== "") return MASK;
    if (typeof v === "string") {
      const nested = /^\s*[[{]/.test(v) ? parseJson(v) : null;
      return nested ? JSON.stringify(maskValue(nested)) : maskText(v);
    }
    if (Array.isArray(v)) return v.map((x) => maskValue(x));
    if (v && typeof v === "object") {
      const out = {};
      for (const [k, x] of Object.entries(v)) out[k] = maskValue(x, k);
      return out;
    }
    return v;
  }

  const safeRaw = (raw, mask) => (mask ? maskValue(raw) : raw);

  function parseMultipart(body) {
    if (!body || typeof body !== "string" || !body.startsWith("--")) return null;
    const firstNl = body.indexOf("\n");
    if (firstNl < 0) return null;
    const boundary = body.slice(0, firstNl).replace(/\r$/, "");
    if (boundary.length < 6 || !/^--[A-Za-z0-9'()+_,\-./:=? ]+$/.test(boundary)) return null;
    const chunks = body.split(boundary);
    if (chunks.length < 3) return null;
    const parts = [];
    for (let i = 1; i < chunks.length; i++) {
      let chunk = chunks[i];
      if (chunk.startsWith("--")) break;
      chunk = chunk.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
      if (!chunk) continue;
      let sepIdx = chunk.indexOf("\r\n\r\n");
      let sepLen = 4;
      if (sepIdx < 0) { sepIdx = chunk.indexOf("\n\n"); sepLen = 2; }
      if (sepIdx < 0) continue;
      const headersRaw = chunk.slice(0, sepIdx);
      const content = chunk.slice(sepIdx + sepLen);
      const headers = {};
      for (const line of headersRaw.split(/\r?\n/)) {
        const col = line.indexOf(":");
        if (col > 0) headers[line.slice(0, col).trim().toLowerCase()] = line.slice(col + 1).trim();
      }
      const disp = headers["content-disposition"] || "";
      const nameM = disp.match(/name="([^"]*)"/i);
      const fileM = disp.match(/filename="([^"]*)"/i);
      const ct = headers["content-type"] || "";
      const isBinary = !!fileM || (ct && !/^text\//i.test(ct) && !/json|xml|form-urlencoded/i.test(ct));
      parts.push({
        name: nameM ? nameM[1] : `part_${i}`,
        filename: fileM ? fileM[1] : undefined,
        contentType: ct || undefined,
        value: content,
        isBinary,
        size: content.length,
        hasReplacementChars: isBinary && content.includes("\uFFFD"),
      });
    }
    return parts.length ? parts : null;
  }

  function normalizeLevel(v) {
    if (typeof v === "number") {
      if (v >= 60) return "FATAL";
      if (v >= 50) return "ERROR";
      if (v >= 40) return "WARN";
      if (v >= 30) return "INFO";
      if (v >= 20) return "DEBUG";
      if (v >= 10) return "TRACE";
      return "";
    }
    return LEVEL_MAP[str(v).trim().toLowerCase()] || "";
  }

  function inferLevelFromStatus(s) {
    if (s >= 500) return "ERROR";
    if (s >= 400) return "WARN";
    return s > 0 ? "INFO" : "";
  }

  function levelClass(lvl) {
    if (lvl === "FATAL" || lvl === "ERROR") return "lvl-err";
    if (lvl === "WARN") return "lvl-warn";
    if (lvl === "INFO") return "lvl-info";
    if (lvl === "DEBUG" || lvl === "TRACE") return "lvl-dbg";
    return "";
  }

  function parseTime(v) {
    if (v === null || v === undefined || v === "") return NaN;
    if (typeof v === "number") {
      if (!Number.isFinite(v)) return NaN;
      if (v >= 1e12) return v;
      if (v >= 1e9 && v < 1e11) return v * 1000;
      return NaN;
    }
    const s = String(v).trim();
    if (!s) return NaN;
    if (/^\d{10}(\.\d+)?$/.test(s)) return Math.round(parseFloat(s) * 1000);
    if (/^\d{13}$/.test(s)) return parseInt(s, 10);
    const clf = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s*([+-]\d{4})?$/.exec(s);
    if (clf && MONTHS[clf[2].toLowerCase()]) {
      const tz = clf[5] ? `${clf[5].slice(0, 3)}:${clf[5].slice(3)}` : "Z";
      return Date.parse(`${clf[3]}-${MONTHS[clf[2].toLowerCase()]}-${clf[1]}T${clf[4]}${tz}`);
    }
    const slash = /^(\d{4})[/-](\d{2})[/-](\d{2})[ T](\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)(\s*(?:Z|[+-]\d{2}:?\d{2}))?$/.exec(s);
    if (slash) {
      return Date.parse(`${slash[1]}-${slash[2]}-${slash[3]}T${slash[4].replace(",", ".")}${(slash[5] || "").trim()}`);
    }
    const bsd = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/.exec(s);
    if (bsd && MONTHS[bsd[1].toLowerCase()]) {
      return Date.parse(`${new Date().getFullYear()}-${MONTHS[bsd[1].toLowerCase()]}-${pad(bsd[2])}T${bsd[3]}`);
    }
    const p = Date.parse(s);
    return Number.isFinite(p) ? p : NaN;
  }

  function firstStr(o, keys) {
    for (const k of keys) {
      const v = o[k];
      if (v !== undefined && v !== null && v !== "") return str(v);
    }
    return "";
  }

  function splitPathQuery(rawPath, existingQuery = "") {
    if (!rawPath) return { path: "", query: existingQuery };
    const idx = rawPath.indexOf("?");
    if (idx < 0) return { path: rawPath, query: existingQuery };
    return { path: rawPath.slice(0, idx), query: existingQuery || rawPath.slice(idx + 1) };
  }

  function previewObject(o) {
    const parts = [];
    for (const [k, v] of Object.entries(o)) {
      if (parts.length >= 6) break;
      if (k === "timestamp" || k === "time" || k === "ts" || k === "@timestamp" || k === "level" || k === "severity") continue;
      const s = str(v);
      if (s) parts.push(`${k}=${s.length > 80 ? `${s.slice(0, 80)}…` : s}`);
    }
    return parts.join(" ");
  }

  function extractMessage(o) {
    const d = firstStr(o, ["message", "msg", "short_message", "detail", "summary", "event", "title", "text"]);
    if (d) return d;
    const err = o.error ?? o.err;
    if (typeof err === "string" && err) return err;
    if (isObj(err) && typeof err.message === "string" && err.message) return err.message;
    return "";
  }

  let nextId = 1;
  function toEntry(o, file, opts = {}) {
    const time = parseTime(o.timestamp ?? o.time ?? o.ts ?? o["@timestamp"] ?? o.date ?? o.datetime ?? o.created_at ?? o.logged_at ?? o.timeMillis ?? o.t);
    const method = firstStr(o, ["method", "http_method", "req_method"]).toUpperCase();
    const status = Number(o.status_code ?? o.status ?? o.http_status ?? o.response_status ?? o.code) || 0;
    const { path, query } = splitPathQuery(firstStr(o, ["path", "url", "uri", "endpoint", "route", "request_uri"]), firstStr(o, ["query", "query_string"]));
    const user = firstStr(o, ["user_name", "username", "user_id", "user", "email", "actor"]);
    const ip = firstStr(o, ["ip", "remote_addr", "client_ip", "remote_ip", "host_ip"]);
    const latency = parseDuration(o.latency ?? o.duration ?? o.elapsed ?? o.response_time ?? o.rt ?? o.took);
    const level = normalizeLevel(o.level ?? o.severity ?? o.lvl ?? o.log_level ?? o.logLevel ?? o.level_name ?? o.priority ?? o.prio) || inferLevelFromStatus(status);
    const source = firstStr(o, ["service", "logger", "component", "module", "source", "app", "hostname", "host", "container", "process", "tag", "category", "channel", "name"]);
    const isHttpObj = typeof o.method === "string" && o.method.length > 0 && o.method.length <= 10 &&
      ("path" in o || "url" in o || "uri" in o || "request_body" in o || "response_body" in o || "status_code" in o || "status" in o);
    const format = opts.format || (isHttpObj ? "http-json" : "json");
    let message = extractMessage(o);
    if (!message && format !== "http-json") message = path ? `${method ? `${method} ` : ""}${path}` : previewObject(o);
    if (!message && format === "http-json") message = `${method} ${path}${query ? `?${query}` : ""}`.trim();
    return {
      id: nextId++,
      raw: o,
      rawLine: opts.rawLine ?? JSON.stringify(o),
      lineNo: opts.lineNo ?? 0,
      format,
      file,
      time,
      level,
      source,
      message,
      method,
      status,
      path,
      query,
      user,
      ip,
      latency,
    };
  }

  const ACCESS_RE = /^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+?)(?:\s+HTTP\/([\d.]+))?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/;
  const LOGFMT_RE = /([A-Za-z_@][\w.-]*)=(?:"((?:\\.|[^"\\])*)"|([^\s]+))/g;
  const BSD_RE = /^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:]+)(?:\[(\d+)\])?:\s*(.*)$/;
  const TS_RE = /^\[?(\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?)\]?\s*(?:[-|:]\s*)?(.*)$/;
  const LVL_RE = /^\[?(TRACE|TRC|VERBOSE|DEBUG|DBG|INFO|INF|INFORMATION|NOTICE|WARN|WARNING|WRN|ERROR|ERR|FATAL|CRIT|CRITICAL|EMERG|EMERGENCY|ALERT|PANIC|SEVERE)\]?(?:[\s:|\-\]]+)\s*(.*)$/i;
  const SRC_RE = /^\[([^\]]{1,48})\]\s*(.*)$/;
  const INLINE_LVL_RE = /\b(FATAL|CRITICAL|PANIC|ERROR|WARN|WARNING|DEBUG|TRACE)\b/i;
  const CONT_RE = /^(?:\s+|at\s+|Caused by:|Traceback|File\s+"|\.\.\.\s*\d+\s+more|goroutine\s+\d+|panic:)/;

  function createLineParser(file) {
    const entries = [];
    let lineNo = 0;

    const pushLine = (rawInput) => {
      lineNo++;
      const line = rawInput.replace(/\r$/, "");
      const trimmed = line.trim();
      if (!trimmed) return;

      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        try {
          const parsed = JSON.parse(trimmed);
          for (const x of Array.isArray(parsed) ? parsed : [parsed]) {
            if (isObj(x)) entries.push(toEntry(x, file, { rawLine: line, lineNo }));
            else {
              const msg = str(x);
              entries.push({ id: nextId++, raw: { message: msg, line: lineNo }, rawLine: line, lineNo, format: "text", file, time: NaN, level: "", source: "", message: msg, method: "", status: 0, path: "", query: "", user: "", ip: "", latency: NaN });
            }
          }
          return;
        } catch { /* fall through */ }
      }

      const am = ACCESS_RE.exec(trimmed);
      if (am) {
        const [, ip, ident, authUser, ts, method, target, httpVer, stStr, bStr, ref, ua] = am;
        const { path, query } = splitPathQuery(target);
        const status = Number(stStr) || 0;
        const user = authUser !== "-" ? authUser : ident !== "-" ? ident : "";
        const raw = { timestamp: ts, ip, method, path, ...(query ? { query } : {}), status_code: status };
        if (bStr !== "-" && Number.isFinite(Number(bStr))) raw.bytes = Number(bStr);
        if (httpVer) raw.http_version = httpVer;
        if (user) raw.user_name = user;
        if (ref && ref !== "-") raw.referer = ref;
        if (ua && ua !== "-") raw.user_agent = ua;
        entries.push(toEntry(raw, file, { rawLine: line, lineNo, format: "access" }));
        return;
      }

      const bm = BSD_RE.exec(trimmed);
      if (bm) {
        const [, ts, host, proc, pid, rest] = bm;
        let msg = rest;
        let level = "";
        const lm = LVL_RE.exec(msg);
        if (lm) { level = normalizeLevel(lm[1]); msg = lm[2]; }
        else { const im = INLINE_LVL_RE.exec(msg); if (im) level = normalizeLevel(im[1]); }
        entries.push({
          id: nextId++,
          raw: { timestamp: ts, host, process: pid ? `${proc}[${pid}]` : proc, ...(level ? { level } : {}), message: msg },
          rawLine: line, lineNo, format: "syslog", file, time: parseTime(ts), level, source: proc, message: msg,
          method: "", status: 0, path: "", query: "", user: "", ip: "", latency: NaN,
        });
        return;
      }

      const tm = TS_RE.exec(trimmed);
      if (tm) {
        const [, ts, afterTs] = tm;
        const time = parseTime(ts);
        if (Number.isFinite(time)) {
          let rest = afterTs.trim();
          let level = "";
          let source = "";
          const lm = LVL_RE.exec(rest);
          if (lm) { level = normalizeLevel(lm[1]); rest = lm[2].trim(); }
          const sm = SRC_RE.exec(rest);
          if (sm) {
            const maybe = !level ? normalizeLevel(sm[1]) : "";
            if (maybe) { level = maybe; rest = sm[2].trim(); }
            else { source = sm[1].trim(); rest = sm[2].trim(); }
          }
          if (!level) { const im = INLINE_LVL_RE.exec(rest); if (im) level = normalizeLevel(im[1]); }
          entries.push({
            id: nextId++,
            raw: { timestamp: ts, ...(level ? { level } : {}), ...(source ? { source } : {}), message: rest || line },
            rawLine: line, lineNo, format: "syslog", file, time, level, source, message: rest || line,
            method: "", status: 0, path: "", query: "", user: "", ip: "", latency: NaN,
          });
          return;
        }
      }

      if (trimmed.includes("=") && !/^\s*(?:at |Caused by:|Traceback|File "|http)/i.test(trimmed)) {
        const pairs = {};
        let count = 0;
        let matched = 0;
        let m;
        LOGFMT_RE.lastIndex = 0;
        while ((m = LOGFMT_RE.exec(trimmed))) {
          pairs[m[1]] = m[2] !== undefined ? m[2].replace(/\\"/g, '"').replace(/\\\\/g, "\\") : m[3];
          count++;
          matched += m[0].length;
        }
        if (count >= 2 && (count >= 3 || matched / Math.max(1, trimmed.length) >= 0.5)) {
          const idx = trimmed.search(/[A-Za-z_@][\w.-]*=/);
          if (idx > 0) {
            const pfx = trimmed.slice(0, idx).trim().replace(/^\[|\]$/g, "");
            if (Number.isFinite(parseTime(pfx)) && !pairs.timestamp && !pairs.time && !pairs.ts) pairs.timestamp = pfx;
          }
          entries.push(toEntry(pairs, file, { rawLine: line, lineNo, format: "logfmt" }));
          return;
        }
      }

      const prev = entries[entries.length - 1];
      if (prev && (prev.format === "syslog" || prev.format === "text" || prev.format === "logfmt") && CONT_RE.test(line)) {
        prev.rawLine = `${prev.rawLine}\n${line}`;
        prev.message = `${prev.message}\n${line}`;
        prev.raw = { ...prev.raw, message: prev.message };
        if (!prev.level) { const im = INLINE_LVL_RE.exec(line); if (im) prev.level = normalizeLevel(im[1]); }
        return;
      }

      const im = INLINE_LVL_RE.exec(trimmed);
      const level = im ? normalizeLevel(im[1]) : "";
      entries.push({
        id: nextId++,
        raw: { message: trimmed, ...(level ? { level } : {}), line: lineNo },
        rawLine: line, lineNo, format: "text", file, time: NaN, level, source: "", message: trimmed,
        method: "", status: 0, path: "", query: "", user: "", ip: "", latency: NaN,
      });
    };

    return { entries, pushLine };
  }

  async function readStreamLines(stream, totalSize, isGz, onLine, onProgress) {
    if (isGz) {
      if (typeof DecompressionStream === "undefined") {
        throw new Error("This browser cannot decompress .gz files.");
      }
      stream = stream.pipeThrough(new DecompressionStream("gzip"));
    }
    const reader = stream.getReader();
    const dec = new TextDecoder();
    let parts = [];
    let bytes = 0;
    let last = Date.now();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length;
      const chunk = dec.decode(value, { stream: true });
      let start = 0;
      let nl;
      while ((nl = chunk.indexOf("\n", start)) >= 0) {
        parts.push(chunk.slice(start, nl));
        onLine(parts.join(""));
        parts = [];
        start = nl + 1;
      }
      parts.push(chunk.slice(start));
      if (Date.now() - last > 60) {
        onProgress(Math.min(95, (bytes / Math.max(1, totalSize)) * 100));
        await new Promise((r) => setTimeout(r, 0));
        last = Date.now();
      }
    }
    parts.push(dec.decode());
    onLine(parts.join(""));
  }

  function highlightJson(text) {
    if (text.length > 100000) return esc(text);
    const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)/g;
    let out = "";
    let at = 0;
    let m;
    while ((m = re.exec(text))) {
      if (m.index > at) out += esc(text.slice(at, m.index));
      const cls = m[2] ? "k" : m[1] ? "v" : "n";
      out += `<span class="${cls}">${esc(m[1] || m[0])}</span>`;
      if (m[2]) out += esc(m[2]);
      at = re.lastIndex;
    }
    if (at < text.length) out += esc(text.slice(at));
    return out;
  }

  // ---- App State ----
  const state = {
    all: [],
    view: [],
    names: [],
    serverFiles: [],
    serverRoots: [],
    activeIds: new Set(),
    collapsed: new Set(),
    filters: emptyFilters(),
    sort: { key: "time", dir: -1 },
    modeOverride: null,
    selected: null,
    tab: "list",
    mask: true,
    utc: false,
    loading: false,
    top: 0,
    hayCache: new WeakMap(),
    toastTimer: null,
    qTimer: null,
    rafId: null,
  };

  function emptyFilters() {
    return { text: "", level: "", source: "", method: "", status: "", user: "", ip: "", file: "", from: "", to: "" };
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { el.hidden = true; }, 3500);
  }

  function setProgress(pct) {
    $("progress").style.width = `${pct}%`;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast("Copied");
    } catch {
      const t = document.createElement("textarea");
      t.value = text;
      document.body.append(t);
      t.select();
      const ok = document.execCommand("copy");
      t.remove();
      toast(ok ? "Copied" : "Copy failed.");
    }
  }

  function getHay(r) {
    let h = state.hayCache.get(r);
    if (h === undefined) {
      h = [r.method, r.file, r.level, r.source, r.message, ...Object.values(r.raw).map(str)].join("\n").toLowerCase();
      state.hayCache.set(r, h);
    }
    return h;
  }

  function detectMode() {
    const sample = state.all.slice(0, 500);
    let httpCount = 0;
    for (const r of sample) {
      if (r.format === "http-json" || r.format === "access" || (r.method && r.path)) httpCount++;
    }
    return {
      hasHttp: httpCount > 0,
      mode: state.modeOverride || (sample.length > 0 && httpCount / sample.length >= 0.5 ? "http" : "log"),
    };
  }

  function countBy(list, fn) {
    const m = new Map();
    for (const e of list) {
      const k = fn(e);
      if (k) m.set(k, (m.get(k) || 0) + 1);
    }
    return [...m].sort((a, b) => b[1] - a[1]);
  }

  function applyFilters() {
    const f = state.filters;
    const rawTerms = f.text.toLowerCase().match(/-?"[^"]*"|\S+/g) || [];
    const terms = rawTerms
      .map((t) => {
        const not = t.length > 1 && t.startsWith("-");
        return { not, s: (not ? t.slice(1) : t).replace(/^"|"$/g, "") };
      })
      .filter((t) => t.s);
    const toTime = (v) => (v ? Date.parse(state.utc ? `${v}Z` : v) : NaN);
    const from = toTime(f.from);
    const to = toTime(f.to) + 999;

    const statusOk = (c) => {
      if (!f.status) return true;
      if (f.status === "err") return c >= 400;
      if (f.status === "no404") return c !== 404;
      if (f.status.endsWith("xx")) return Math.floor(c / 100) === Number(f.status[0]);
      return c === Number(f.status);
    };
    const levelOk = (l) => {
      if (!f.level) return true;
      if (f.level === "err+") return l === "ERROR" || l === "FATAL";
      if (f.level === "warn+") return l === "WARN" || l === "ERROR" || l === "FATAL";
      if (f.level === "dbg") return l === "DEBUG" || l === "TRACE";
      return l === f.level;
    };

    const filtered = state.all.filter(
      (r) =>
        (!f.method || r.method === f.method) &&
        statusOk(r.status) &&
        levelOk(r.level) &&
        (!f.source || r.source === f.source) &&
        (!f.user || r.user === f.user) &&
        (!f.ip || r.ip === f.ip) &&
        (!f.file || r.file === f.file) &&
        (!from || r.time >= from) &&
        (!to || r.time <= to) &&
        terms.every((t) => getHay(r).includes(t.s) !== t.not),
    );

    const { key, dir } = state.sort;
    filtered.sort((a, b) => {
      if (key === "level") return dir * ((LEVEL_RANK[a.level] || 0) - (LEVEL_RANK[b.level] || 0));
      const x = a[key];
      const y = b[key];
      if (typeof x === "number") return dir * ((x || 0) - (y || 0));
      return dir * String(x).localeCompare(String(y));
    });

    state.view = filtered;
    renderStats();
    renderFilterControls();
    if (state.tab === "list") renderTable();
    else renderSummary();
  }

  function renderAll() {
    const has = state.all.length > 0;
    $("drop").hidden = has;
    $("app").hidden = !has;
    $("addLocal").hidden = !has;
    $("files").textContent = state.names.length ? state.names.join(", ") : "No file loaded";
    $("files").title = state.names.join("\n");
    if (!has) return;
    applyFilters();
    renderDetail();
  }

  function renderStats() {
    const { mode } = detectMode();
    const view = state.view;
    let ok = 0, c4 = 0, c5 = 0, errL = 0, warnL = 0, infoL = 0, dbgL = 0;
    const ips = new Set(), users = new Set(), sources = new Set(), formats = new Map(), lat = [];
    for (const r of view) {
      if (r.status >= 500) c5++;
      else if (r.status >= 400) c4++;
      else if (r.status >= 200 && r.status < 300) ok++;
      if (r.level === "ERROR" || r.level === "FATAL") errL++;
      else if (r.level === "WARN") warnL++;
      else if (r.level === "INFO") infoL++;
      else if (r.level === "DEBUG" || r.level === "TRACE") dbgL++;
      if (r.ip) ips.add(r.ip);
      if (r.user) users.add(r.user);
      if (r.source) sources.add(r.source);
      formats.set(r.format, (formats.get(r.format) || 0) + 1);
      if (Number.isFinite(r.latency)) lat.push(r.latency);
    }
    lat.sort((a, b) => a - b);
    const fmtText = [...formats.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k]) => FORMAT_LABEL[k] || k).join(" + ") || "-";
    const cards = mode === "http"
      ? [
          { label: `of ${state.all.length.toLocaleString()} requests`, val: view.length.toLocaleString() },
          { label: "success (2xx)", val: ok, cls: "s2", k: "status", v: "2xx" },
          { label: "client errors (4xx)", val: c4, cls: "s4", k: "status", v: "4xx" },
          { label: "server errors (5xx)", val: c5, cls: "s5", k: "status", v: "5xx" },
          { label: "unique IPs", val: ips.size },
          { label: "users", val: users.size },
          { label: "median latency", val: formatDuration(lat[Math.floor(lat.length / 2)]) },
          { label: "95th percentile", val: formatDuration(lat[Math.floor(lat.length * 0.95)]) },
          { label: "format", val: fmtText },
        ]
      : [
          { label: `of ${state.all.length.toLocaleString()} entries`, val: view.length.toLocaleString() },
          { label: "errors / fatal", val: errL, cls: "s5", k: "level", v: "err+" },
          { label: "warnings", val: warnL, cls: "s4", k: "level", v: "WARN" },
          { label: "info", val: infoL, cls: "s3", k: "level", v: "INFO" },
          { label: "debug / trace", val: dbgL, cls: "", k: "level", v: "dbg" },
          { label: "sources", val: sources.size },
          { label: "format", val: fmtText },
        ];

    const host = $("stats");
    host.innerHTML = cards
      .map((c) => {
        if (c.k) {
          const active = state.filters[c.k] === c.v ? " on" : "";
          return `<button type="button" class="stat${active}" data-fk="${c.k}" data-fv="${c.v}"><b class="${c.cls || ""}">${esc(c.val)}</b><span>${esc(c.label)}</span></button>`;
        }
        return `<div class="stat"><b class="${c.cls || ""}">${esc(c.val)}</b><span>${esc(c.label)}</span></div>`;
      })
      .join("");
    host.querySelectorAll("button.stat").forEach((b) => {
      b.addEventListener("click", () => {
        const k = b.dataset.fk;
        const v = b.dataset.fv;
        state.filters[k] = state.filters[k] === v ? "" : v;
        applyFilters();
      });
    });
  }

  function fillSelect(id, label, key, entries, extraHtml = "", forceHide = false) {
    const el = $(id);
    el.hidden = forceHide || entries.length === 0;
    const cur = state.filters[key];
    el.innerHTML = `<option value="">${esc(label)}</option>${extraHtml}` +
      entries.map(([v, n]) => `<option value="${esc(v)}">${esc(v.slice(0, 60))} (${n})</option>`).join("");
    el.value = cur;
  }

  function renderFilterControls() {
    const { hasHttp, mode } = detectMode();
    $("tabList").textContent = mode === "http" ? "Requests" : "Entries";
    $("tabList").classList.toggle("on", state.tab === "list");
    $("tabSum").classList.toggle("on", state.tab === "sum");
    $("left").hidden = state.tab !== "list";
    $("summary").hidden = state.tab !== "sum";
    $("modeToggle").hidden = !hasHttp;
    $("modeToggle").textContent = mode === "http" ? "Log view" : "HTTP view";

    fillSelect("fLevel", "All levels", "level", countBy(state.all, (r) => r.level),
      `<option value="err+">ERROR + FATAL</option><option value="warn+">WARN+</option><option value="dbg">DEBUG + TRACE</option>`);
    fillSelect("fSource", "All sources", "source", countBy(state.all, (r) => r.source));
    fillSelect("fMethod", "All methods", "method", countBy(state.all, (r) => r.method));
    fillSelect("fStatus", "All status", "status", countBy(state.all, (r) => (r.status ? String(r.status) : "")),
      `<option value="2xx">2xx success</option><option value="4xx">4xx client error</option><option value="5xx">5xx server error</option><option value="err">All errors (400+)</option><option value="no404">Hide 404</option>`);
    fillSelect("fUser", "All users", "user", countBy(state.all, (r) => r.user));
    fillSelect("fIp", "All IPs", "ip", countBy(state.all, (r) => r.ip));
    fillSelect("fFile", "All files", "file", countBy(state.all, (r) => r.file), "", state.names.length < 2);
  }

  const DEFAULT_HTTP_COLS = [150, 58, 52, 260, 150, 120, 88];
  const DEFAULT_LOG_COLS = [56, 150, 68, 150, 320];

  function loadColWidths(mode) {
    const def = mode === "http" ? DEFAULT_HTTP_COLS : DEFAULT_LOG_COLS;
    try {
      const saved = JSON.parse(localStorage.getItem(`logviewer-cols-${mode}`) || "null");
      if (Array.isArray(saved) && saved.length === def.length && saved.every((n) => Number.isFinite(n) && n >= 40)) {
        return saved;
      }
    } catch {}
    return null;
  }

  function applyColWidths(mode, widths) {
    const prop = mode === "http" ? "--http-cols" : "--log-cols";
    const flexIdx = mode === "http" ? 3 : 4;
    if (!widths) {
      $("left").style.removeProperty(prop);
      return;
    }
    const tpl = widths.map((w, i) => (i === flexIdx ? `minmax(${Math.round(w)}px, 1fr)` : `${Math.round(w)}px`)).join(" ");
    $("left").style.setProperty(prop, tpl);
  }

  function renderTable() {
    const { mode } = detectMode();
    const cols = mode === "http"
      ? [["time", "Time"], ["method", "Method"], ["status", "Code"], ["path", "Path"], ["user", "User"], ["ip", "IP"], ["latency", "Latency"]]
      : [["lineNo", "#"], ["time", "Time"], ["level", "Level"], ["source", "Source"], ["message", "Message"]];
    applyColWidths(mode, loadColWidths(mode));
    const head = $("head");
    head.className = mode === "http" ? "row" : "row log-row";
    head.innerHTML = cols.map(([k, lbl], idx) =>
      `<div data-sort="${k}"><span>${lbl}${state.sort.key === k ? (state.sort.dir > 0 ? " ▲" : " ▼") : ""}</span><span class="col-resizer" data-col="${idx}" title="Drag to resize column (double-click to reset)"></span></div>`
    ).join("");
    head.querySelectorAll("[data-sort]").forEach((d) => {
      d.addEventListener("click", (e) => {
        if (e.target.closest(".col-resizer")) return;
        const k = d.dataset.sort;
        state.sort = { key: k, dir: state.sort.key === k ? (state.sort.dir === 1 ? -1 : 1) : (k === "time" || k === "latency" || k === "level" ? -1 : 1) };
        applyFilters();
      });
    });
    head.querySelectorAll(".col-resizer").forEach((handle) => {
      const colIdx = Number(handle.dataset.col);
      handle.addEventListener("dblclick", (e) => {
        e.stopPropagation();
        try { localStorage.removeItem(`logviewer-cols-${mode}`); } catch {}
        applyColWidths(mode, null);
      });
      handle.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const cells = [...head.children];
        const widths = cells.map((c) => Math.max(44, Math.round(c.getBoundingClientRect().width)));
        const startX = e.clientX;
        const startW = widths[colIdx];
        handle.classList.add("active");
        document.body.classList.add("resizing");
        handle.setPointerCapture(e.pointerId);

        const onMove = (ev) => {
          widths[colIdx] = Math.max(44, Math.min(1200, Math.round(startW + (ev.clientX - startX))));
          applyColWidths(mode, widths);
        };
        const onUp = () => {
          handle.classList.remove("active");
          document.body.classList.remove("resizing");
          handle.removeEventListener("pointermove", onMove);
          handle.removeEventListener("pointerup", onUp);
          handle.removeEventListener("pointercancel", onUp);
          try { localStorage.setItem(`logviewer-cols-${mode}`, JSON.stringify(widths)); } catch {}
        };
        handle.addEventListener("pointermove", onMove);
        handle.addEventListener("pointerup", onUp);
        handle.addEventListener("pointercancel", onUp);
      });
    });
    renderVisibleRows();
  }

  function renderVisibleRows() {
    const { mode } = detectMode();
    const scroll = $("scroll");
    const rows = state.view;
    $("space").style.height = `${rows.length * ROW || 120}px`;
    if (!rows.length) {
      $("rows").style.transform = "translateY(0)";
      $("rows").innerHTML = `<div class="empty">No entries match these filters.</div>`;
      return;
    }
    const first = Math.max(0, Math.floor(state.top / ROW) - 8);
    const last = Math.min(rows.length, first + Math.ceil((scroll.clientHeight || 600) / ROW) + 16);
    const visible = rows.slice(first, last);
    const cls = mode === "http" ? "row" : "row log-row";
    $("rows").style.transform = `translateY(${first * ROW}px)`;
    $("rows").innerHTML = visible.map((r) => {
      const sel = r === state.selected ? " sel" : "";
      if (mode === "http") {
        const p = r.path + (r.query ? `?${r.query}` : "") || r.message;
        const shown = state.mask ? maskText(p) : p;
        const stCls = r.status ? `s${String(r.status)[0]}` : "";
        return `<div class="${cls}${sel}" data-id="${r.id}"><div>${esc(formatTime(r.time, state.utc))}</div><div class="m">${esc(r.method)}</div><div class="${stCls}">${r.status || "-"}</div><div class="path" title="${esc(shown)}">${esc(shown)}</div><div title="${esc(r.user)}">${esc(r.user || "-")}</div><div>${esc(r.ip)}</div><div>${esc(formatDuration(r.latency))}</div></div>`;
      }
      const line1 = r.message.split("\n", 1)[0];
      const shown = state.mask ? maskText(line1) : line1;
      const ml = r.message.includes("\n") ? `<span class="ml-badge" title="Multiline entry"> ↵</span>` : "";
      return `<div class="${cls}${sel}" data-id="${r.id}"><div class="muted-col">${r.lineNo || "-"}</div><div>${esc(formatTime(r.time, state.utc))}</div><div class="m ${levelClass(r.level)}">${esc(r.level || "-")}</div><div title="${esc(r.source)}">${esc(r.source || "-")}</div><div class="path" title="${esc(shown)}">${esc(shown)}${ml}</div></div>`;
    }).join("");
    $("rows").querySelectorAll("[data-id]").forEach((el) => {
      el.addEventListener("click", () => {
        const id = Number(el.dataset.id);
        state.selected = state.view.find((x) => x.id === id) || null;
        renderVisibleRows();
        renderDetail();
      });
    });
  }

  function renderDetail() {
    const panel = $("detail");
    const resizer = $("detailResizer");
    const entry = state.selected;
    if (!entry) {
      panel.hidden = true;
      if (resizer) resizer.hidden = true;
      return;
    }
    panel.hidden = false;
    if (resizer) resizer.hidden = false;

    const isHttp = entry.format === "http-json" || entry.format === "access" || !!(entry.method && entry.path);
    const safe = safeRaw(entry.raw, state.mask);
    const fullPath = entry.path + (entry.query ? `?${entry.query}` : "");
    const shownPath = state.mask ? maskText(fullPath) : fullPath;
    const stCls = entry.status ? `s${String(entry.status)[0]}` : "";

    $("dtitle").innerHTML = isHttp
      ? `<span class="${stCls}">${entry.status ? `${entry.status} ` : ""}</span>${esc(`${entry.method} ${shownPath}`)}`
      : `${entry.level ? `<span class="m ${levelClass(entry.level)}">${esc(entry.level)} </span>` : ""}${entry.source ? `[${esc(entry.source)}] ` : ""}${entry.lineNo ? `Line ${entry.lineNo}` : esc(FORMAT_LABEL[entry.format] || entry.format)}`;

    const body = $("dbody");
    body.scrollTop = 0;
    const skip = isHttp ? HTTP_USED : LOG_USED;
    const meta = [];
    const addMeta = (k, v, fk, fv) => {
      if (!v) return;
      const link = fk ? ` <a data-fk="${esc(fk)}" data-fv="${esc(fv)}">filter</a>` : "";
      meta.push(`<dt>${esc(k)}</dt><dd>${esc(v)}${link}</dd>`);
    };
    addMeta("Format", FORMAT_LABEL[entry.format] || entry.format);
    if (entry.lineNo > 0) addMeta("Line", String(entry.lineNo));
    if (Number.isFinite(entry.time)) addMeta("Time", formatTime(entry.time, state.utc) + (state.utc ? " UTC" : ""));
    if (entry.level) addMeta("Level", entry.level, "level", entry.level);
    if (entry.source) addMeta("Source", entry.source, "source", entry.source);
    if (isHttp && Number.isFinite(entry.latency)) addMeta("Latency", formatDuration(entry.latency));
    if (entry.ip) addMeta("IP", entry.ip, "ip", entry.ip);
    if (entry.user) addMeta("User", entry.user, "user", entry.user);
    for (const k of Object.keys(safe)) {
      if (!skip.has(k)) {
        const v = str(safe[k]);
        if (v) addMeta(k, v, "text", `"${v}"`);
      }
    }
    addMeta("File", entry.file);

    const copyWhole = isHttp || entry.format === "json" || entry.format === "logfmt"
      ? JSON.stringify(safe, null, 2)
      : (state.mask ? maskText(entry.rawLine) : entry.rawLine);

    const sections = [];
    const fmtBody = (v) => {
      const s = str(v);
      if (!s) return "";
      const j = parseJson(s);
      return j ? JSON.stringify(safeRaw(j, state.mask), null, 2) : (state.mask ? maskText(s) : s);
    };
    const pushSection = (title, text, hl = true) => {
      if (!text) return;
      const mp = hl ? parseMultipart(text) : null;
      const id = `sec_${sections.length}`;
      const cut = text.length > BIG ? text.slice(0, BIG) : text;
      const rawHtml = `<pre>${hl ? highlightJson(cut) : esc(cut)}</pre>${text.length > BIG ? `<button type="button" data-expand="${id}">Show all (${(text.length / 1048576).toFixed(1)} MB)</button>` : ""}`;
      if (mp) {
        const items = mp.map((p) => {
          if (p.isBinary) {
            return `<div class="mp-item"><div class="mp-head"><span class="mp-badge">File</span><b>${esc(p.name)}</b></div><dl class="mp-meta">${p.filename ? `<dt>Filename</dt><dd>${esc(p.filename)}</dd>` : ""}${p.contentType ? `<dt>Content-Type</dt><dd>${esc(p.contentType)}</dd>` : ""}<dt>Logged size</dt><dd>${formatBytes(p.size)}</dd></dl>${p.hasReplacementChars ? `<div class="mp-warn">Binary content was corrupted by UTF-8 logging.</div>` : ""}</div>`;
          }
          return `<div class="mp-item"><div class="mp-head"><span class="mp-badge">Field</span><b>${esc(p.name)}</b></div><pre>${esc(p.value)}</pre></div>`;
        }).join("");
        sections.push({ id, text, hl, html: `<h3>${esc(title)} <button type="button" data-copy="${id}">Copy</button> <button type="button" data-raw="${id}">Show raw</button></h3><div class="mp-list">${items}</div><div class="mp-raw" id="${id}_raw" hidden>${rawHtml}</div>` });
      } else {
        sections.push({ id, text, hl, html: `<h3>${esc(title)} <button type="button" data-copy="${id}">Copy</button></h3><div id="${id}_box">${rawHtml}</div>` });
      }
    };

    if (isHttp) {
      pushSection("Query", safe.query ? str(safe.query) : "", true);
      pushSection("Request body", fmtBody(entry.raw.request_body), true);
      pushSection("Response body", fmtBody(entry.raw.response_body), true);
    } else {
      pushSection("Message", state.mask ? maskText(entry.message) : entry.message, false);
      if (entry.format === "json" || entry.format === "logfmt") {
        pushSection("Parsed JSON", JSON.stringify(safe, null, 2), true);
      }
      pushSection("Raw line", state.mask ? maskText(entry.rawLine) : entry.rawLine, false);
    }

    body.innerHTML = `<dl>${meta.join("")}</dl><button type="button" id="copyWhole">Copy whole entry</button>${sections.map((s) => s.html).join("")}`;
    $("copyWhole").addEventListener("click", () => copyText(copyWhole));
    body.querySelectorAll("a[data-fk]").forEach((a) => {
      a.addEventListener("click", () => {
        const k = a.dataset.fk;
        state.filters[k] = a.dataset.fv;
        if (k === "text") $("q").value = a.dataset.fv;
        state.tab = "list";
        applyFilters();
      });
    });
    for (const s of sections) {
      const cbtn = body.querySelector(`[data-copy="${s.id}"]`);
      if (cbtn) cbtn.addEventListener("click", () => copyText(s.text));
      const rbtn = body.querySelector(`[data-raw="${s.id}"]`);
      if (rbtn) rbtn.addEventListener("click", () => {
        const box = $(`${s.id}_raw`);
        box.hidden = !box.hidden;
        rbtn.textContent = box.hidden ? "Show raw" : "Hide raw";
      });
      const ebtn = body.querySelector(`[data-expand="${s.id}"]`);
      if (ebtn) ebtn.addEventListener("click", () => {
        const box = $(`${s.id}_box`);
        box.innerHTML = `<pre>${s.hl ? highlightJson(s.text) : esc(s.text)}</pre>`;
      });
    }
  }

  function renderSummary() {
    const view = state.view;
    const isErr = (r) => r.status >= 400 || r.level === "ERROR" || r.level === "FATAL";
    const timed = view.filter((r) => Number.isFinite(r.time));
    let html = "";
    if (!timed.length) {
      html += `<div class="box wide">No timestamps to chart.</div>`;
    } else {
      let min = Infinity, max = -Infinity;
      for (const r of timed) { if (r.time < min) min = r.time; if (r.time > max) max = r.time; }
      const N = 96;
      const step = Math.max(1000, (max - min + 1) / N);
      const buckets = Array.from({ length: N }, () => [0, 0]);
      for (const r of timed) buckets[Math.min(N - 1, Math.floor((r.time - min) / step))][isErr(r) ? 1 : 0]++;
      const top = Math.max(...buckets.map((x) => x[0] + x[1]), 1);
      const bars = buckets.map(([ok, err], i) => {
        const st = min + i * step;
        return `<div data-from="${st}" data-to="${st + step}" title="${esc(formatTime(st, state.utc))}\n${ok} normal, ${err} errors"><em class="e" style="height:${(err / top) * 100}%"></em><em style="height:${(ok / top) * 100}%"></em></div>`;
      }).join("");
      html += `<div class="box wide"><h4>Activity over time (orange = errors). Click a bar to zoom.</h4><div id="chart">${bars}</div><div class="axis"><span>${esc(formatTime(min, state.utc))}</span><span>${esc(formatTime(max, state.utc))}</span></div></div>`;
    }

    const barCard = (title, entries, fk) => {
      if (!entries.length) return "";
      const mx = entries[0][1] || 1;
      const rows = entries.slice(0, 12).map(([k, n]) => {
        const lbl = state.mask ? maskText(k) : k;
        return `<div class="bar" data-fk="${esc(fk || "")}" data-fv="${esc(fk === "text" ? `"${k}"` : k)}" title="${esc(lbl)}"><i style="width:${(n / mx) * 100}%"></i><span>${esc(lbl)}</span><span>${n.toLocaleString()}</span></div>`;
      }).join("");
      return `<div class="box"><h4>${esc(title)}</h4>${rows}</div>`;
    };

    html += barCard("Levels", countBy(view, (r) => r.level), "level");
    html += barCard("Top sources", countBy(view, (r) => r.source), "source");
    html += barCard("Formats", countBy(view, (r) => FORMAT_LABEL[r.format] || r.format), "");
    html += barCard("Top paths", countBy(view, (r) => r.path), "text");
    html += barCard("Error paths (400+)", countBy(view.filter((r) => r.status >= 400), (r) => r.path), "text");
    html += barCard("Top IPs", countBy(view, (r) => r.ip), "ip");
    html += barCard("Top users", countBy(view, (r) => r.user), "user");
    html += barCard("Status codes", countBy(view, (r) => (r.status ? String(r.status) : "")), "status");
    html += barCard("User agents", countBy(view, (r) => str(r.raw.user_agent)), "text");

    const slow = view.filter((r) => Number.isFinite(r.latency)).sort((a, b) => b.latency - a.latency).slice(0, 12);
    if (slow.length) {
      html += `<div class="box wide"><h4>Slowest requests</h4>${slow.map((r) => `<div class="bar" data-pick="${r.id}"><span>${esc(r.method)} ${esc(r.path || r.message)}</span><span>${esc(r.user)}</span><span>${esc(formatDuration(r.latency))}</span></div>`).join("")}</div>`;
    } else {
      const errs = view.filter(isErr).slice(0, 12);
      if (errs.length) {
        html += `<div class="box wide"><h4>Sample errors</h4>${errs.map((r) => {
          const l1 = state.mask ? maskText(r.message.split("\n", 1)[0]) : r.message.split("\n", 1)[0];
          return `<div class="bar" data-pick="${r.id}"><span class="m ${levelClass(r.level)}">${esc(r.level || "ERR")}</span><span>${esc(l1)}</span><span>${esc(Number.isFinite(r.time) ? formatTime(r.time, state.utc) : `L${r.lineNo}`)}</span></div>`;
        }).join("")}</div>`;
      }
    }

    const box = $("summary");
    box.innerHTML = html;
    box.querySelectorAll("#chart [data-from]").forEach((el) => {
      el.addEventListener("click", () => {
        const toIn = (t) => new Date(state.utc ? t : t - new Date(t).getTimezoneOffset() * 60000).toISOString().slice(0, 19);
        state.filters.from = toIn(Number(el.dataset.from));
        state.filters.to = toIn(Number(el.dataset.to));
        $("from").value = state.filters.from;
        $("to").value = state.filters.to;
        state.tab = "list";
        applyFilters();
      });
    });
    box.querySelectorAll(".bar[data-fk]").forEach((el) => {
      if (!el.dataset.fk) return;
      el.addEventListener("click", () => {
        const k = el.dataset.fk;
        state.filters[k] = el.dataset.fv;
        if (k === "text") $("q").value = el.dataset.fv;
        state.tab = "list";
        applyFilters();
      });
    });
    box.querySelectorAll("[data-pick]").forEach((el) => {
      el.addEventListener("click", () => {
        state.selected = state.view.find((x) => x.id === Number(el.dataset.pick)) || null;
        renderDetail();
      });
    });
  }

  function exportCsv() {
    const list = state.view;
    let httpCount = 0;
    for (const e of list) if (e.format === "http-json" || e.format === "access") httpCount++;
    let cols;
    if (list.length > 0 && httpCount / list.length >= 0.5) cols = HTTP_CSV;
    else {
      const freq = new Map();
      for (const e of list.slice(0, 500)) for (const k of Object.keys(e.raw)) freq.set(k, (freq.get(k) || 0) + 1);
      const prio = ["timestamp", "time", "ts", "level", "severity", "source", "service", "logger", "message", "msg"];
      const ord = [...freq.keys()].sort((a, b) => {
        const pa = prio.indexOf(a), pb = prio.indexOf(b);
        if (pa >= 0 && pb >= 0) return pa - pb;
        if (pa >= 0) return -1;
        if (pb >= 0) return 1;
        return freq.get(b) - freq.get(a);
      });
      cols = ["_file", "_line", ...ord.slice(0, 20)];
    }
    const cell = (v) => {
      let s = str(v);
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      if (s.length > 32000) s = `${s.slice(0, 32000)}...[cut]`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = list.map((e) => {
      const r = safeRaw(e.raw, state.mask);
      return cols.map((c) => cell(c === "_file" ? e.file : c === "_line" ? e.lineNo || "" : r[c])).join(",");
    });
    download("logs-filtered.csv", `\ufeff${cols.join(",")}\r\n${rows.join("\r\n")}`, "text/csv;charset=utf-8");
  }

  function download(name, text, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  function stepSelected(d) {
    if (!state.view.length) return;
    const i = state.selected ? state.view.indexOf(state.selected) : -1;
    state.selected = state.view[i < 0 ? 0 : Math.min(state.view.length - 1, Math.max(0, i + d))];
    const idx = state.view.indexOf(state.selected);
    const sc = $("scroll");
    if (idx * ROW < sc.scrollTop) sc.scrollTop = idx * ROW;
    else if ((idx + 1) * ROW > sc.scrollTop + sc.clientHeight) sc.scrollTop = (idx + 1) * ROW - sc.clientHeight;
    renderVisibleRows();
    renderDetail();
  }

  // ---- Server Folder Tree (Swagger-style nested groups) ----
  async function loadServerFileList() {
    try {
      const res = await fetch("./api/files", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data.title) {
        $("brand").textContent = data.title;
        document.title = data.title;
      }
      state.serverRoots = data.roots || [];
      state.serverFiles = data.files || [];
      $("sbMeta").innerHTML = `<span>${state.serverFiles.length} file${state.serverFiles.length === 1 ? "" : "s"} in ${state.serverRoots.length} folder${state.serverRoots.length === 1 ? "" : "s"}</span>${data.truncated ? `<span>(limit reached)</span>` : ""}`;
      renderTree();

      // Auto-open file from URL hash (#/file/<id>) or single file
      const m = /^#\/file\/([a-f0-9]+)/i.exec(location.hash);
      if (m && !state.all.length) {
        const hit = state.serverFiles.find((f) => f.id === m[1]);
        if (hit) void openServerFiles([hit], false);
      }
    } catch {
      $("sbMeta").textContent = "Server folder API unavailable";
      $("sbTree").innerHTML = `<div class="tree-empty">No server folders configured. Use drag-and-drop or "Open local file".</div>`;
    }
  }

  function buildTree(files) {
    const root = { name: "", path: "", children: new Map(), files: [] };
    for (const f of files) {
      const segs = [f.root, ...(f.dir ? f.dir.split("/") : [])].filter(Boolean);
      let node = root;
      let curPath = "";
      for (const seg of segs) {
        curPath = curPath ? `${curPath}/${seg}` : seg;
        if (!node.children.has(seg)) {
          node.children.set(seg, { name: seg, path: curPath, children: new Map(), files: [] });
        }
        node = node.children.get(seg);
      }
      node.files.push(f);
    }
    return root;
  }

  function collectNodeFiles(node, out = []) {
    for (const f of node.files) out.push(f);
    for (const c of node.children.values()) collectNodeFiles(c, out);
    return out;
  }

  function renderTree() {
    const q = $("sbSearch").value.trim().toLowerCase();
    const filtered = q
      ? state.serverFiles.filter((f) => (`${f.root}/${f.relPath}`).toLowerCase().includes(q))
      : state.serverFiles;
    const host = $("sbTree");
    if (!filtered.length) {
      host.innerHTML = `<div class="tree-empty">${state.serverFiles.length ? "No matching files." : "No log files found in configured folders."}</div>`;
      return;
    }
    const tree = buildTree(filtered);
    const nodeMap = new Map();

    const renderNode = (node) => {
      const allInNode = collectNodeFiles(node);
      nodeMap.set(node.path, allInNode);
      const isCol = !q && state.collapsed.has(node.path);
      const childDirs = [...node.children.values()].sort((a, b) => a.name.localeCompare(b.name));
      const files = [...node.files].sort((a, b) => b.modTime.localeCompare(a.modTime));
      return `<div class="tree-folder">
        <div class="tree-fhead" data-folder="${esc(node.path)}">
          <span class="caret">${isCol ? "▸" : "▾"}</span>
          <span class="fname" title="${esc(node.path)}">${esc(node.name)}</span>
          <button type="button" class="fload" data-loadfolder="${esc(node.path)}" title="Load all files in this folder">Load</button>
          <span class="fcnt">${allInNode.length}</span>
        </div>
        <div class="tree-children" ${isCol ? "hidden" : ""}>
          ${childDirs.map(renderNode).join("")}
          ${files.map((f) => {
            const dt = f.modTime ? formatTime(Date.parse(f.modTime), state.utc).slice(5, 16) : "";
            const ext = (f.ext || "").replace(/^\./, "");
            return `<div class="tree-file${state.activeIds.has(f.id) ? " on" : ""}" data-fid="${esc(f.id)}" title="${esc(`${f.root}/${f.relPath}`)}">
              <div class="tree-file-top">
                <span class="tree-file-name">${esc(f.name)}</span>
                ${ext ? `<span class="tree-ext">${esc(ext)}</span>` : ""}
              </div>
              <div class="tree-file-meta"><span>${formatBytes(f.size)}</span><span>${esc(dt)}</span></div>
            </div>`;
          }).join("")}
        </div>
      </div>`;
    };

    host.innerHTML = [...tree.children.values()].sort((a, b) => a.name.localeCompare(b.name)).map(renderNode).join("");
    host.querySelectorAll(".tree-fhead").forEach((el) => {
      el.addEventListener("click", (e) => {
        if (e.target.closest("[data-loadfolder]")) return;
        const p = el.dataset.folder;
        if (state.collapsed.has(p)) state.collapsed.delete(p);
        else state.collapsed.add(p);
        renderTree();
      });
    });
    host.querySelectorAll("[data-loadfolder]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const files = nodeMap.get(btn.dataset.loadfolder) || [];
        if (files.length > 20) toast(`Loading first 20 of ${files.length} files…`);
        void openServerFiles(files.slice(0, 20), false);
      });
    });
    host.querySelectorAll(".tree-file[data-fid]").forEach((el) => {
      el.addEventListener("click", (e) => {
        const hit = state.serverFiles.find((f) => f.id === el.dataset.fid);
        if (!hit) return;
        void openServerFiles([hit], e.ctrlKey || e.metaKey || e.shiftKey);
      });
    });
  }

  async function openServerFiles(files, append) {
    if (state.loading || !files.length) return;
    state.loading = true;
    const rows = [];
    const names = [];
    const ids = new Set(append ? state.activeIds : []);
    try {
      for (const f of files) {
        const res = await fetch(`./api/file?id=${encodeURIComponent(f.id)}`, { cache: "no-store" });
        if (!res.ok) {
          toast(`${f.name}: ${res.status === 413 ? "file exceeds server size limit" : `HTTP ${res.status}`}`);
          continue;
        }
        const label = f.relPath || f.name;
        const parser = createLineParser(label);
        await readStreamLines(res.body, f.size || 1, !!f.gzipped, parser.pushLine, setProgress);
        if (!parser.entries.length) {
          toast(`No log entries found in ${f.name}`);
          continue;
        }
        for (const r of parser.entries) rows.push(r);
        names.push(label);
        ids.add(f.id);
      }
      if (!rows.length) return;
      state.all = append ? state.all.concat(rows) : rows;
      state.names = append ? state.names.concat(names) : names;
      state.activeIds = ids;
      state.selected = null;
      if (!append) {
        state.filters = emptyFilters();
        $("q").value = ""; $("from").value = ""; $("to").value = "";
        state.modeOverride = null;
        state.sort = rows.some((r) => Number.isFinite(r.time)) ? { key: "time", dir: -1 } : { key: "lineNo", dir: 1 };
        if (files.length === 1) location.hash = `#/file/${files[0].id}`;
      }
      renderTree();
      renderAll();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Failed to load log file");
    } finally {
      state.loading = false;
      setProgress(0);
    }
  }

  async function openLocalFiles(files, append) {
    if (state.loading || !files.length) return;
    state.loading = true;
    const rows = [];
    const names = [];
    try {
      for (const f of files) {
        let mine = [];
        const isGz = /\.gz$/i.test(f.name);
        if (!isGz && /\.json$/i.test(f.name) && f.size < 25 * 1024 * 1024) {
          const text = await f.text();
          if (text.trimStart().startsWith("[")) {
            try {
              const arr = JSON.parse(text);
              if (Array.isArray(arr)) {
                arr.forEach((x, idx) => { if (isObj(x)) mine.push(toEntry(x, f.name, { lineNo: idx + 1 })); });
              }
            } catch { /* fall through */ }
          }
        }
        if (!mine.length) {
          const parser = createLineParser(f.name);
          await readStreamLines(f.stream(), f.size || 1, isGz, parser.pushLine, setProgress);
          mine = parser.entries;
        }
        if (!mine.length) { toast(`No log entries found in ${f.name}`); continue; }
        for (const r of mine) rows.push(r);
        names.push(f.name);
      }
      if (!rows.length) return;
      state.all = append ? state.all.concat(rows) : rows;
      state.names = append ? state.names.concat(names) : names;
      if (!append) state.activeIds = new Set();
      state.selected = null;
      if (!append) {
        state.filters = emptyFilters();
        $("q").value = ""; $("from").value = ""; $("to").value = "";
        state.modeOverride = null;
        state.sort = rows.some((r) => Number.isFinite(r.time)) ? { key: "time", dir: -1 } : { key: "lineNo", dir: 1 };
      }
      renderTree();
      renderAll();
    } catch (err) {
      toast(err instanceof Error ? err.message : "Failed to read file");
    } finally {
      state.loading = false;
      setProgress(0);
      $("fileInput").value = "";
    }
  }

  // ---- Wire up events ----
  let theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  try { const s = localStorage.getItem("logviewer-theme"); if (s === "dark" || s === "light") theme = s; } catch {}
  document.documentElement.dataset.theme = theme;

  $("theme").addEventListener("click", () => {
    theme = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("logviewer-theme", theme); } catch {}
  });
  $("toggleSidebar").addEventListener("click", () => document.body.classList.toggle("no-sidebar"));
  $("sbSearch").addEventListener("input", renderTree);
  $("sbRefresh").addEventListener("click", loadServerFileList);
  $("mask").addEventListener("change", (e) => { state.mask = e.target.checked; if (state.all.length) { renderVisibleRows(); renderDetail(); if (state.tab === "sum") renderSummary(); } });
  $("utc").addEventListener("change", (e) => { state.utc = e.target.checked; renderTree(); if (state.all.length) applyFilters(); });

  let appendLocal = false;
  $("openLocal").addEventListener("click", () => { appendLocal = false; $("fileInput").click(); });
  $("addLocal").addEventListener("click", () => { appendLocal = true; $("fileInput").click(); });
  $("dropPick").addEventListener("click", () => { appendLocal = false; $("fileInput").click(); });
  $("fileInput").addEventListener("change", (e) => void openLocalFiles([...(e.target.files || [])], appendLocal));

  $("tabList").addEventListener("click", () => { state.tab = "list"; renderFilterControls(); renderTable(); });
  $("tabSum").addEventListener("click", () => { state.tab = "sum"; renderFilterControls(); renderSummary(); });
  $("modeToggle").addEventListener("click", () => {
    const { mode } = detectMode();
    state.modeOverride = mode === "http" ? "log" : "http";
    applyFilters();
  });
  $("q").addEventListener("input", (e) => {
    const v = e.target.value;
    clearTimeout(state.qTimer);
    state.qTimer = setTimeout(() => { state.filters.text = v; applyFilters(); }, 200);
  });
  for (const [id, key] of [["fLevel", "level"], ["fSource", "source"], ["fMethod", "method"], ["fStatus", "status"], ["fUser", "user"], ["fIp", "ip"], ["fFile", "file"], ["from", "from"], ["to", "to"]]) {
    $(id).addEventListener("change", (e) => { state.filters[key] = e.target.value; applyFilters(); });
  }
  $("reset").addEventListener("click", () => {
    state.filters = emptyFilters();
    $("q").value = ""; $("from").value = ""; $("to").value = "";
    applyFilters();
  });
  $("csv").addEventListener("click", exportCsv);
  $("jsonl").addEventListener("click", () => download("logs-filtered.jsonl", state.view.map((e) => JSON.stringify(safeRaw(e.raw, state.mask))).join("\n"), "application/x-ndjson"));

  $("prev").addEventListener("click", () => stepSelected(-1));
  $("next").addEventListener("click", () => stepSelected(1));
  $("close").addEventListener("click", () => { state.selected = null; renderVisibleRows(); renderDetail(); });

  $("scroll").addEventListener("scroll", () => {
    if (state.rafId !== null) cancelAnimationFrame(state.rafId);
    state.rafId = requestAnimationFrame(() => { state.top = $("scroll").scrollTop; renderVisibleRows(); });
  });

  window.addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
  window.addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
  window.addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("over");
    void openLocalFiles([...(e.dataTransfer?.files || [])], false);
  });

  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|SELECT|TEXTAREA/.test(document.activeElement?.tagName || "");
    if (e.key === "Escape") {
      if (typing) document.activeElement.blur();
      else { state.selected = null; renderVisibleRows(); renderDetail(); }
    } else if (!typing && e.key === "/") {
      e.preventDefault();
      $("q").focus();
    } else if (!typing && state.all.length && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      stepSelected(e.key === "ArrowDown" ? 1 : -1);
    }
  });

  function initResizers() {
    const root = document.documentElement;
    const clampSidebar = (w) => Math.max(180, Math.min(Math.floor(window.innerWidth * 0.75), Math.round(w)));
    const clampDetail = (w) => {
      const mainW = $("main")?.clientWidth || window.innerWidth;
      return Math.max(260, Math.min(Math.floor(mainW * 0.8), Math.round(w)));
    };

    try {
      const sw = Number(localStorage.getItem("logviewer-sidebar-w"));
      if (Number.isFinite(sw) && sw >= 180) root.style.setProperty("--sidebar-w", `${clampSidebar(sw)}px`);
      const dw = Number(localStorage.getItem("logviewer-detail-w"));
      if (Number.isFinite(dw) && dw >= 260) root.style.setProperty("--detail-w", `${clampDetail(dw)}px`);
    } catch {}

    const sbResizer = $("sidebarResizer");
    if (sbResizer) {
      sbResizer.addEventListener("dblclick", () => {
        root.style.removeProperty("--sidebar-w");
        try { localStorage.removeItem("logviewer-sidebar-w"); } catch {}
      });
      sbResizer.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        const startX = e.clientX;
        const startW = $("sidebar").getBoundingClientRect().width;
        let lastW = startW;
        sbResizer.classList.add("active");
        document.body.classList.add("resizing");
        sbResizer.setPointerCapture(e.pointerId);

        const onMove = (ev) => {
          lastW = clampSidebar(startW + (ev.clientX - startX));
          root.style.setProperty("--sidebar-w", `${lastW}px`);
        };
        const onUp = () => {
          sbResizer.classList.remove("active");
          document.body.classList.remove("resizing");
          sbResizer.removeEventListener("pointermove", onMove);
          sbResizer.removeEventListener("pointerup", onUp);
          sbResizer.removeEventListener("pointercancel", onUp);
          try { localStorage.setItem("logviewer-sidebar-w", String(lastW)); } catch {}
        };
        sbResizer.addEventListener("pointermove", onMove);
        sbResizer.addEventListener("pointerup", onUp);
        sbResizer.addEventListener("pointercancel", onUp);
      });
    }

    const dtResizer = $("detailResizer");
    if (dtResizer) {
      dtResizer.addEventListener("dblclick", () => {
        root.style.removeProperty("--detail-w");
        try { localStorage.removeItem("logviewer-detail-w"); } catch {}
      });
      dtResizer.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        const startX = e.clientX;
        const startW = $("detail").getBoundingClientRect().width;
        let lastW = startW;
        dtResizer.classList.add("active");
        document.body.classList.add("resizing");
        dtResizer.setPointerCapture(e.pointerId);

        const onMove = (ev) => {
          lastW = clampDetail(startW - (ev.clientX - startX));
          root.style.setProperty("--detail-w", `${lastW}px`);
        };
        const onUp = () => {
          dtResizer.classList.remove("active");
          document.body.classList.remove("resizing");
          dtResizer.removeEventListener("pointermove", onMove);
          dtResizer.removeEventListener("pointerup", onUp);
          dtResizer.removeEventListener("pointercancel", onUp);
          try { localStorage.setItem("logviewer-detail-w", String(lastW)); } catch {}
        };
        dtResizer.addEventListener("pointermove", onMove);
        dtResizer.addEventListener("pointerup", onUp);
        dtResizer.addEventListener("pointercancel", onUp);
      });
    }

    window.addEventListener("resize", () => {
      const curSb = parseFloat(root.style.getPropertyValue("--sidebar-w"));
      if (Number.isFinite(curSb)) root.style.setProperty("--sidebar-w", `${clampSidebar(curSb)}px`);
      const curDt = parseFloat(root.style.getPropertyValue("--detail-w"));
      if (Number.isFinite(curDt)) root.style.setProperty("--detail-w", `${clampDetail(curDt)}px`);
    });
  }

  initResizers();
  void loadServerFileList();
})();

