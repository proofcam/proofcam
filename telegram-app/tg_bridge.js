/**
 * Hardened Zero-CDN Native Telegram WebApp Bridge (`telegram-app/tg_bridge.js` — H84.1).
 *
 * Security & Production Transport Invariants:
 * - Zero external CDN script loads (never fetches telegram-web-app.js from third-party hosts).
 * - Works on REAL Telegram iOS WKWebView (`window.TelegramWebviewProxy.postEvent`),
 *   Android/Windows (`window.external.notify`), Telegram Web (`window.parent.postMessage`),
 *   AND environments where `window.Telegram.WebApp` is already injected!
 * - Parses `#tgWebAppThemeParams`, `#tgWebAppData` (`start_param` ONLY — NEVER transmitted!),
 *   and `#s=...` (in-memory only), then IMMEDIATELY scrubs `location.hash` via `history.replaceState`
 *   so neither Telegram user data nor capability secrets ever persist in URLs/history.
 * - Strictly validates hex colors (`^#[0-9a-fA-F]{6}$`) before setting CSS custom properties.
 * - Hardened `sanitizeDisplayText` defending against bidi overrides (`U+061C`, `U+202A..202E`, `U+2066..2069`),
 *   zero-width/tag spoofing, Zalgo combining marks, and UTF-16 surrogate pair splitting.
 */

const SAFE_HEX_RE = /^#[0-9a-fA-F]{6}$/;
const START_PROFILE_RE = /^p_([A-Za-z0-9._-]{2,32})$/;
const START_PROFILE_B64_RE = /^pb64_([A-Za-z0-9_-]{3,48})$/;
const START_REQUEST_RE = /^req_([0-9a-fA-F]{32})$/;
const HANDLE_BODY_RE = /^[A-Za-z0-9._-]{2,32}$/;

function decodeBase64UrlAscii(b64u) {
  try {
    const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
    return atob(padded);
  } catch {
    return "";
  }
}

const TELEGRAM_WEB_ORIGINS = Object.freeze(
  new Set([
    "https://web.telegram.org",
    "https://webk.telegram.org",
    "https://webz.telegram.org",
  ])
);

function getInjectedWebApp() {
  try {
    return typeof window !== "undefined" && window.Telegram && window.Telegram.WebApp
      ? window.Telegram.WebApp
      : null;
  } catch {
    return null;
  }
}

let cachedTelegramWebOrigin = "";

function postNativeTelegramEvent(eventType, eventData = {}) {
  const payload = typeof eventData === "string" ? eventData : JSON.stringify(eventData ?? {});
  try {
    if (window.TelegramWebviewProxy && typeof window.TelegramWebviewProxy.postEvent === "function") {
      window.TelegramWebviewProxy.postEvent(eventType, payload);
      return true;
    }
  } catch {}
  try {
    if (window.external && typeof window.external.notify === "function") {
      window.external.notify(JSON.stringify({ eventType, eventData }));
      return true;
    }
  } catch {}
  try {
    if (window.parent && window.parent !== window) {
      const msgStr = JSON.stringify({ eventType, eventData });
      let targetOrigin = cachedTelegramWebOrigin;
      if (!targetOrigin && document.referrer) {
        try {
          const refOrigin = new URL(document.referrer).origin;
          if (TELEGRAM_WEB_ORIGINS.has(refOrigin)) targetOrigin = refOrigin;
        } catch {}
      }
      if (targetOrigin) {
        window.parent.postMessage(msgStr, targetOrigin);
        return true;
      }
      // When Referrer-Policy: no-referrer hides document.referrer, target each explicit Telegram Web origin.
      // Browsers strictly enforce targetOrigin so messages NEVER leak to non-Telegram embedding origins!
      for (const origin of TELEGRAM_WEB_ORIGINS) {
        try { window.parent.postMessage(msgStr, origin); } catch {}
      }
      return true;
    }
  } catch {}
  return false;
}

function isValidHandleBody(body) {
  return typeof body === "string" && HANDLE_BODY_RE.test(body) && body !== "." && body !== ".." && !body.includes("..");
}

export function sanitizeDisplayText(raw, maxLen = 120) {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    // Strip C0/C1 controls, bidi controls (incl. U+061C), zero-width/invisible format chars, line/para seps, & Unicode tags
    .replace(
      /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFEFF\u{E0000}-\u{E007F}]/gu,
      ""
    )
    // Cap consecutive combining marks (Zalgo overlay defense)
    .replace(/\p{M}{3,}/gu, "")
    .trim();
  // Code-point safe truncation (never splits UTF-16 emoji surrogate pairs)
  return Array.from(cleaned).slice(0, maxLen).join("");
}

function parseHexBrightness(hex) {
  if (!SAFE_HEX_RE.test(hex)) return null;
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  return 0.299 * r + 0.587 * g + 0.114 * b;
}

function parseLaunchHashAndScrub() {
  const result = {
    themeParams: null,
    startParam: "",
    shareSecret: null,
    hadTelegramHash: false,
  };
  if (typeof location === "undefined" || !location.hash || location.hash.length <= 1) {
    return result;
  }
  const rawHash = location.hash.slice(1);
  const hashParams = new URLSearchParams(rawHash);

  if (hashParams.has("tgWebAppThemeParams")) {
    result.hadTelegramHash = true;
    try {
      const parsed = JSON.parse(hashParams.get("tgWebAppThemeParams") || "{}");
      if (parsed && typeof parsed === "object") result.themeParams = parsed;
    } catch {}
  }

  if (hashParams.has("tgWebAppData")) {
    result.hadTelegramHash = true;
    try {
      // Extract ONLY allowlisted `start_param` locally; discard user/auth fields immediately!
      const initParams = new URLSearchParams(hashParams.get("tgWebAppData") || "");
      const sp = initParams.get("start_param");
      if (typeof sp === "string") result.startParam = sp.trim();
    } catch {}
  }

  if (hashParams.has("tgWebAppVersion") || hashParams.has("tgWebAppPlatform")) {
    result.hadTelegramHash = true;
  }

  if (hashParams.has("s")) {
    const sVal = hashParams.get("s") || "";
    if (/^[A-Za-z0-9_-]{21}[AQgw]$/.test(sVal)) {
      result.shareSecret = sVal;
    }
  }

  // Immediately scrub sensitive hash data (`tgWebAppData` & `#s=`) from URL / session history!
  try {
    if (typeof history !== "undefined" && typeof history.replaceState === "function") {
      history.replaceState(null, "", location.pathname + location.search);
    }
  } catch {}

  return result;
}

const LAUNCH_HASH = parseLaunchHashAndScrub();

export function getCapturedHashSecret() {
  return LAUNCH_HASH.shareSecret;
}

export function parseStartIntent() {
  const tg = getInjectedWebApp();
  const params = new URLSearchParams(typeof location !== "undefined" ? location.search : "");
  const rawStart =
    params.get("tgWebAppStartParam") ||
    params.get("startapp") ||
    LAUNCH_HASH.startParam ||
    (typeof tg?.initDataUnsafe?.start_param === "string" ? tg.initDataUnsafe.start_param : "");

  if (rawStart) {
    const clean = rawStart.trim();
    const pm = clean.match(START_PROFILE_RE);
    if (pm && isValidHandleBody(pm[1])) return { kind: "profile", handle: `@${pm[1]}` };
    const pbm = clean.match(START_PROFILE_B64_RE);
    if (pbm) {
      const dec = decodeBase64UrlAscii(pbm[1]);
      if (isValidHandleBody(dec)) return { kind: "profile", handle: `@${dec}` };
    }
    const rm = clean.match(START_REQUEST_RE);
    if (rm) return { kind: "live_request", requestId: rm[1].toLowerCase() };
    if (clean === "tab_proofile") return { kind: "tab_proofile" };
  }

  const rawTab = (params.get("tab") || "").trim().toLowerCase();
  if (rawTab === "proofile") return { kind: "tab_proofile" };

  const rawProfile = params.get("profile");
  if (rawProfile) {
    const body = rawProfile.trim().replace(/^@/, "");
    if (isValidHandleBody(body)) return { kind: "profile", handle: `@${body}` };
  }

  const rawExpected = params.get("expected");
  if (rawExpected) {
    const body = rawExpected.trim().replace(/^@/, "");
    if (isValidHandleBody(body)) return { kind: "expected", handle: `@${body}` };
  }

  return { kind: "home" };
}

export function applyThemeFromTelegram(overrideThemeParams = null) {
  const tg = getInjectedWebApp();
  const root = document.documentElement;
  const prefersDark =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;

  const tp = overrideThemeParams || tg?.themeParams || LAUNCH_HASH.themeParams || null;
  let isDark = prefersDark;
  if (tg && (tg.colorScheme === "dark" || tg.colorScheme === "light")) {
    isDark = tg.colorScheme === "dark";
  } else if (tp && typeof tp.bg_color === "string" && SAFE_HEX_RE.test(tp.bg_color)) {
    const lum = parseHexBrightness(tp.bg_color);
    if (lum !== null) isDark = lum < 128;
  }
  root.dataset.theme = isDark ? "dark" : "light";

  if (tp && typeof tp === "object") {
    const bg = tp.bg_color;
    const secBg = tp.secondary_bg_color;
    if (typeof bg === "string" && SAFE_HEX_RE.test(bg)) {
      root.style.setProperty("--tg-host-bg", bg);
    }
    if (typeof secBg === "string" && SAFE_HEX_RE.test(secBg)) {
      root.style.setProperty("--tg-host-secondary-bg", secBg);
    }
  }
}

function applySafeAreaInsets(insets, kind = "content") {
  if (!insets || typeof insets !== "object") return;
  const root = document.documentElement;
  const clampPx = (v) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 && n <= 160 ? `${Math.round(n)}px` : null;
  };
  const top = clampPx(insets.top);
  const bottom = clampPx(insets.bottom);
  const prefix = kind === "device" ? "--tg-safe" : "--tg-content-safe";
  if (top) root.style.setProperty(`${prefix}-top`, top);
  if (bottom) root.style.setProperty(`${prefix}-bottom`, bottom);
}

export function initTelegramBridge({ onBack = null } = {}) {
  const tg = getInjectedWebApp();
  applyThemeFromTelegram();

  const hasNativeTransport = Boolean(
    tg ||
      LAUNCH_HASH.hadTelegramHash ||
      (typeof window !== "undefined" &&
        (window.TelegramWebviewProxy || window.external?.notify || (window.parent && window.parent !== window)))
  );

  // Register lightweight native Telegram WebView event receiver (for real iOS/Android/Desktop/Web hosts)
  if (typeof window !== "undefined") {
    const handleHostEvent = (eventType, rawEventData) => {
      let eventData = rawEventData;
      if (typeof rawEventData === "string") {
        try { eventData = JSON.parse(rawEventData); } catch { eventData = {}; }
      }
      if (eventType === "theme_changed" && eventData?.theme_params) {
        applyThemeFromTelegram(eventData.theme_params);
      } else if (eventType === "back_button_pressed" && typeof onBack === "function") {
        onBack();
      } else if (eventType === "safe_area_changed") {
        applySafeAreaInsets(eventData, "device");
      } else if (eventType === "content_safe_area_changed") {
        applySafeAreaInsets(eventData, "content");
      }
    };

    if (!window.Telegram) window.Telegram = {};
    if (!window.Telegram.WebView) {
      window.Telegram.WebView = {
        receiveEvent(eventType, eventData) {
          handleHostEvent(eventType, eventData);
        },
      };
    } else if (!tg && typeof window.Telegram.WebView.receiveEvent === "function") {
      const prevReceive = window.Telegram.WebView.receiveEvent.bind(window.Telegram.WebView);
      window.Telegram.WebView.receiveEvent = (eventType, eventData) => {
        try { prevReceive(eventType, eventData); } catch {}
        handleHostEvent(eventType, eventData);
      };
    }

    window.addEventListener("message", (ev) => {
      if (ev.source !== window.parent || !TELEGRAM_WEB_ORIGINS.has(ev.origin)) return;
      cachedTelegramWebOrigin = ev.origin;
      try {
        const msg = typeof ev.data === "string" ? JSON.parse(ev.data) : ev.data;
        if (msg && typeof msg.eventType === "string") {
          handleHostEvent(msg.eventType, msg.eventData);
        }
      } catch {}
    });
  }

  if (tg) {
    try { tg.ready?.(); } catch {}
    try { tg.expand?.(); } catch {}
    try { tg.onEvent?.("themeChanged", () => applyThemeFromTelegram()); } catch {}
    try {
      if (tg.contentSafeAreaInset) applySafeAreaInsets(tg.contentSafeAreaInset);
    } catch {}
    if (typeof onBack === "function" && tg.BackButton) {
      try { tg.BackButton.onClick(onBack); } catch {}
    }
  } else if (hasNativeTransport) {
    postNativeTelegramEvent("web_app_ready", {});
    postNativeTelegramEvent("web_app_expand", {});
    postNativeTelegramEvent("web_app_request_content_safe_area", {});
  }

  return {
    isInTelegram: hasNativeTransport,
    setBackVisible(visible) {
      if (tg?.BackButton) {
        try {
          if (visible) tg.BackButton.show();
          else tg.BackButton.hide();
          return;
        } catch {}
      }
      if (hasNativeTransport) {
        postNativeTelegramEvent("web_app_setup_back_button", { is_visible: Boolean(visible) });
      }
    },
    haptic(type = "light") {
      if (tg?.HapticFeedback) {
        try {
          if (type === "success" || type === "warning" || type === "error") {
            tg.HapticFeedback.notificationOccurred(type);
          } else {
            tg.HapticFeedback.impactOccurred("light");
          }
          return;
        } catch {}
      }
      if (hasNativeTransport) {
        if (type === "success" || type === "warning" || type === "error") {
          postNativeTelegramEvent("web_app_trigger_haptic_feedback", {
            type: "notification",
            notification_type: type,
          });
        } else {
          postNativeTelegramEvent("web_app_trigger_haptic_feedback", {
            type: "impact",
            impact_style: "light",
          });
        }
      }
    },
    openShareUrl(shareText, shareUrl) {
      const pathAndQuery = `/share/url?url=${encodeURIComponent(shareUrl)}&text=${encodeURIComponent(shareText)}`;
      const fullUrl = `https://t.me${pathAndQuery}`;
      if (tg && typeof tg.openTelegramLink === "function") {
        try {
          tg.openTelegramLink(fullUrl);
          return true;
        } catch {}
      }
      if (hasNativeTransport) {
        return postNativeTelegramEvent("web_app_open_tg_link", { path_full: pathAndQuery });
      }
      return false;
    },
  };
}
