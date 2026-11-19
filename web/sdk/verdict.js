(function (global) {
  "use strict";

  const STORAGE_KEY = "_vdc_pid";

  async function sha256Hex(str) {
    const buf = new TextEncoder().encode(str);
    const hash = await crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(hash))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function getCookie(name) {
    const m = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
    return m ? decodeURIComponent(m[2]) : "";
  }

  function setCookie(name, val) {
    document.cookie = `${name}=${encodeURIComponent(val)}; path=/; max-age=31536000; SameSite=Lax`;
  }

  function openIDB() {
    return new Promise((resolve) => {
      if (!window.indexedDB) return resolve(null);
      const req = indexedDB.open("verdict_fp", 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains("ids")) {
          req.result.createObjectStore("ids");
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    });
  }

  async function getPersistentID() {
    let pid = "";
    try { pid = localStorage.getItem(STORAGE_KEY) || ""; } catch (_) {}
    if (!pid) pid = getCookie(STORAGE_KEY);

    const db = await openIDB();
    if (!pid && db) {
      pid = await new Promise((resolve) => {
        const tx = db.transaction("ids", "readonly");
        const req = tx.objectStore("ids").get(STORAGE_KEY);
        req.onsuccess = () => resolve(req.result || "");
        req.onerror = () => resolve("");
      });
    }

    if (!pid) {
      pid = "pid_" + crypto.randomUUID().replace(/-/g, "");
    }

    // Re-hydrate across all storages.
    try { localStorage.setItem(STORAGE_KEY, pid); } catch (_) {}
    setCookie(STORAGE_KEY, pid);
    if (db) {
      try {
        const tx = db.transaction("ids", "readwrite");
        tx.objectStore("ids").put(pid, STORAGE_KEY);
      } catch (_) {}
    }
    return pid;
  }

  async function getCanvasHash() {
    try {
      const c = document.createElement("canvas");
      c.width = 240;
      c.height = 60;
      const ctx = c.getContext("2d");
      ctx.textBaseline = "top";
      ctx.font = "14px 'Arial'";
      ctx.fillStyle = "#f60";
      ctx.fillRect(10, 5, 80, 30);
      ctx.fillStyle = "#069";
      ctx.fillText("VerdictFP 🛡️ 123", 12, 12);
      ctx.strokeStyle = "rgba(102, 204, 0, 0.7)";
      ctx.beginPath();
      ctx.arc(160, 30, 20, 0, Math.PI * 2);
      ctx.stroke();
      return await sha256Hex(c.toDataURL());
    } catch (_) {
      return "";
    }
  }

  async function getWebGLInfo() {
    try {
      const c = document.createElement("canvas");
      const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return { vendor: "", renderer: "", hash: "" };
      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      const vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      const renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
      const params = [vendor, renderer, gl.getParameter(gl.MAX_TEXTURE_SIZE), gl.getParameter(gl.VERSION)].join("|");
      return { vendor: String(vendor || ""), renderer: String(renderer || ""), hash: await sha256Hex(params) };
    } catch (_) {
      return { vendor: "", renderer: "", hash: "" };
    }
  }

  async function getAudioHash() {
    try {
      const Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!Ctx) return "";
      const ctx = new Ctx(1, 44100, 44100);
      const osc = ctx.createOscillator();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(10000, ctx.currentTime);
      const comp = ctx.createDynamicsCompressor();
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      const buf = await ctx.startRendering();
      const data = buf.getChannelData(0).slice(4500, 5000);
      let acc = 0;
      for (let i = 0; i < data.length; i++) acc += Math.abs(data[i]);
      return await sha256Hex(acc.toFixed(12));
    } catch (_) {
      return "";
    }
  }

  async function getFontsHash() {
    try {
      const fonts = ["Arial", "Verdana", "Times New Roman", "Courier New", "Georgia", "Segoe UI", "Roboto", "Ubuntu", "Consolas"];
      const c = document.createElement("canvas");
      const ctx = c.getContext("2d");
      const widths = fonts.map((f) => {
        ctx.font = `16px "${f}", monospace`;
        return ctx.measureText("mmmmmmmmmmlli").width.toFixed(2);
      });
      return await sha256Hex(widths.join(","));
    } catch (_) {
      return "";
    }
  }

  async function detectIncognito() {
    try {
      if (navigator.storage && navigator.storage.estimate) {
        const est = await navigator.storage.estimate();
        return est.quota > 0 && est.quota < 250 * 1024 * 1024;
      }
    } catch (_) {}
    return false;
  }

  async function getMediaCount() {
    try {
      if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return 0;
      const devs = await navigator.mediaDevices.enumerateDevices();
      return devs.length;
    } catch (_) {
      return 0;
    }
  }

  // Passive micro-behavioral entropy tracker (keystroke intervals + mouse moves).
  const keyTimes = [];
  let mouseMoves = 0;
  let lastMouse = { x: 0, y: 0 };
  let mouseDist = 0;

  if (typeof window !== "undefined") {
    window.addEventListener("keydown", () => {
      if (keyTimes.length < 40) keyTimes.push(performance.now());
    }, { passive: true });
    window.addEventListener("mousemove", (e) => {
      mouseMoves++;
      const dx = e.clientX - lastMouse.x;
      const dy = e.clientY - lastMouse.y;
      mouseDist += Math.hypot(dx, dy);
      lastMouse = { x: e.clientX, y: e.clientY };
    }, { passive: true });
  }

  function getBehavioralMetrics() {
    let kv = 0;
    if (keyTimes.length >= 3) {
      const diffs = [];
      for (let i = 1; i < keyTimes.length; i++) diffs.push(keyTimes[i] - keyTimes[i - 1]);
      const mean = diffs.reduce((a, b) => a + b, 0) / diffs.length;
      kv = diffs.reduce((a, b) => a + Math.pow(b - mean, 2), 0) / diffs.length;
    }
    const me = mouseMoves > 0 ? Math.round((mouseDist / mouseMoves) * 100) / 100 : 0;
    return {
      behavioral_sampled: true,
      keystroke_variance: Math.round(kv * 100) / 100,
      mouse_entropy: me,
    };
  }

  async function collect(baseUrl = "") {
    const [pid, canvasHash, webgl, audioHash, fontsHash, incognito, mediaCount] = await Promise.all([
      getPersistentID(),
      getCanvasHash(),
      getWebGLInfo(),
      getAudioHash(),
      getFontsHash(),
      detectIncognito(),
      getMediaCount(),
    ]);

    const behav = getBehavioralMetrics();
    const signals = {
      platform: "web",
      os_platform: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "",
      user_agent: navigator.userAgent,
      persistent_id: pid,
      canvas_hash: canvasHash,
      webgl_vendor: webgl.vendor,
      webgl_renderer: webgl.renderer,
      webgl_hash: webgl.hash,
      audio_hash: audioHash,
      hardware_concurrency: navigator.hardwareConcurrency || 0,
      device_memory: navigator.deviceMemory || 0,
      screen_width: screen.width || 0,
      screen_height: screen.height || 0,
      device_pixel_ratio: window.devicePixelRatio || 1,
      color_depth: screen.colorDepth || 0,
      max_touch_points: navigator.maxTouchPoints || 0,
      media_devices_count: mediaCount,
      fonts_hash: fontsHash,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
      languages: Array.from(navigator.languages || []),
      incognito_detected: incognito,
      webdriver_detected: Boolean(navigator.webdriver),
      emulator_detected: false,
      rooted_or_jailbroken: false,
      tampering_detected: false,
      behavioral_sampled: behav.behavioral_sampled,
      keystroke_variance: behav.keystroke_variance,
      mouse_entropy: behav.mouse_entropy,
    };

    const chRes = await fetch(`${baseUrl}/v1/challenge`);
    if (!chRes.ok) throw new Error("Failed to fetch challenge");
    const { nonce } = await chRes.json();

    const colRes = await fetch(`${baseUrl}/v1/collect`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nonce, signals }),
    });
    if (!colRes.ok) throw new Error("Failed to collect signals");
    const collected = await colRes.json();
    return { ...collected, signals };
  }

  global.VerdictSDK = { collect };
})(window);
