// ============================================================================
// CLOUDFLARE WORKER: CORS PROXY PRIVADO + ADAPTADOR CESBO ASTRA & HLS/DASH
// Cerrado exclusivamente para:
//   - https://el20chinitdt.github.io
//   - https://canalesenvivodeargentina.blogspot.com
// Bloquea acceso directo, enlaces, iframes, otras webs, VLC/IPTV/curl y bots.
// ============================================================================

// ---------------------------------------------------------------------------
// 0. CONFIGURACIÓN DE SEGURIDAD Y RESTRICCIÓN POR DOMINIO
// ---------------------------------------------------------------------------
const DEFAULT_ALLOWED_ORIGINS = new Set([
  "https://el20chinitdt.github.io",
  "https://canalesenvivodeargentina.blogspot.com",
]);

// Exige cabeceras Fetch Metadata del navegador (Sec-Fetch-Mode / Dest / Site),
// imposibles de falsificar desde JS en un navegador e ignoradas por VLC/curl/IPTV.
const REQUIRE_BROWSER_METADATA = true;

const ALLOWED_FETCH_MODES = new Set(["cors", "no-cors", "same-origin"]);
const ALLOWED_FETCH_DESTS = new Set(["empty", "video", "audio", "track"]);
const ALLOWED_FETCH_SITES = new Set(["cross-site", "same-site", "same-origin"]);

const NON_BROWSER_UA_RE =
  /\b(curl|wget|python|aiohttp|httpx|requests|urllib|go-http-client|node-fetch|undici|axios|postman|insomnia|httpie|aria2|vlc|libvlc|lavf|ffmpeg|ffprobe|mpv|libmpv|kodi|xbmc|tivimate|ott|exoplayer|dalvik|okhttp|stagefright|nsplayer|applecoremedia|cfnetwork)\b/i;

function getAllowedOrigins(env) {
  if (env && env.ALLOWED_ORIGINS) {
    const list = env.ALLOWED_ORIGINS.split(",")
      .map((s) => normalizeOrigin(s.trim()))
      .filter(Boolean);
    if (list.length > 0) return new Set(list);
  }
  return DEFAULT_ALLOWED_ORIGINS;
}

// ---------------------------------------------------------------------------
// 1. CONFIGURACIÓN DE CACHÉ Y RESILIENCIA (ajusta a la duración de segmentos)
// ---------------------------------------------------------------------------
const SEGMENT_TTL_S = 60;         // vida de un segmento en el edge (> ventana del playlist)
const MANIFEST_TTL_S = 1;         // micro-caché del manifiesto live (<= 1/2 duración del segmento)
const STALE_MAX_MS = 30000;       // tiempo máximo sirviendo último manifiesto bueno si cae el origen
const UPSTREAM_TIMEOUT_MS = 6000; // ms máximos para recibir cabeceras del origen
const UPSTREAM_RETRIES = 2;       // reintentos ante 5xx / timeout / (404 en segmentos)
const PREFETCH_COUNT = 2;         // últimos N segmentos del media playlist a precalentar (0 = off)

// ---------------------------------------------------------------------------
// 2. IDENTIDAD DE NAVEGADOR COHERENTE (UA + Client Hints + Sec-Fetch-*)
// ---------------------------------------------------------------------------

// Versión mayor de Chrome (configurable vía variable CHROME_MAJOR en Cloudflare).
// Desde Chrome 153 (8 sep 2026) Chrome lanza versión mayor cada 2 semanas.
function currentChromeMajor(env) {
  const fromEnv = parseInt(env && env.CHROME_MAJOR, 10);
  if (fromEnv > 0) return fromEnv;
  const anchor = Date.UTC(2026, 8, 8); // 8 sep 2026 -> Chrome 153
  const cycles = Math.max(0, Math.floor((Date.now() - anchor) / (14 * 24 * 60 * 60 * 1000)));
  return 153 + Math.max(0, cycles - 1);
}

// Algoritmo GREASE de Chromium para sec-ch-ua
function chromeBrandList(major) {
  const chars = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
  const versions = ["8", "99", "24"];
  const orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
  const greaseBrand = `Not${chars[major % chars.length]}A${chars[(major + 1) % chars.length]}Brand`;
  const order = orders[major % orders.length];
  const list = [];
  list[order[0]] = `"${greaseBrand}";v="${versions[major % 3]}"`;
  list[order[1]] = `"Chromium";v="${major}"`;
  list[order[2]] = `"Google Chrome";v="${major}"`;
  return list.join(", ");
}

function chromeHintsFromUa(ua) {
  const m = ua.match(/Chrome\/(\d+)/);
  if (!m || /Edg\/|OPR\/|Firefox\//.test(ua)) return null;
  const platform = /Android/.test(ua) ? "Android"
    : /Windows/.test(ua) ? "Windows"
    : /Macintosh/.test(ua) ? "macOS"
    : /CrOS/.test(ua) ? "Chrome OS"
    : /Linux|X11/.test(ua) ? "Linux" : null;
  if (!platform) return null;
  return {
    secChUa: chromeBrandList(parseInt(m[1], 10)),
    mobile: /Mobile/.test(ua) ? "?1" : "?0",
    platform: `"${platform}"`,
  };
}

// Identidad del upstream codificada en /i/<id>/<url> para preservarse en rutas relativas
function encodeIdentity(id) {
  const json = JSON.stringify({ o: id.o || undefined, r: id.r || undefined, u: id.u || undefined });
  const bytes = new TextEncoder().encode(json);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeIdentity(str) {
  try {
    const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    const json = new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    const o = JSON.parse(json);
    return { o: o.o || null, r: o.r || null, u: o.u || null };
  } catch (_) {
    return { o: null, r: null, u: null };
  }
}

function normalizeOrigin(value) {
  if (!value || value === "null") return null;
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.origin;
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3. AUTORIZACIÓN ESTRICTA Y CABECERAS CORS PRIVADAS
// ---------------------------------------------------------------------------
function authorizeRequest(request, allowedOrigins) {
  const deny = { allowed: false, corsOrigin: null, hasOriginHeader: false };

  // 1) Exigir User-Agent de navegador real (bloquea VLC, curl, ffmpeg, TiviMate, bots)
  const ua = request.headers.get("User-Agent") || "";
  if (!ua || !/^Mozilla\/5\.0/.test(ua) || NON_BROWSER_UA_RE.test(ua)) {
    return deny;
  }

  // 2) Exigir y validar Fetch Metadata del navegador (bloquea pestaña directa, links, iframes y herramientas externas)
  const sfMode = (request.headers.get("Sec-Fetch-Mode") || "").toLowerCase();
  const sfDest = (request.headers.get("Sec-Fetch-Dest") || "").toLowerCase();
  const sfSite = (request.headers.get("Sec-Fetch-Site") || "").toLowerCase();

  if (REQUIRE_BROWSER_METADATA && (!sfMode || !sfDest || !sfSite)) {
    return deny;
  }
  if (sfMode && !ALLOWED_FETCH_MODES.has(sfMode)) return deny;
  if (sfDest && !ALLOWED_FETCH_DESTS.has(sfDest)) return deny;
  if (sfSite && !ALLOWED_FETCH_SITES.has(sfSite)) return deny;

  // 3) Validar Origin y Referer contra la allowlist (sin contradicciones)
  const rawOrigin = request.headers.get("Origin");
  const rawReferer = request.headers.get("Referer");

  if (rawOrigin !== null) {
    const origin = normalizeOrigin(rawOrigin);
    if (!origin || !allowedOrigins.has(origin)) {
      return deny;
    }
    // Si también viene Referer, debe coincidir con un origen permitido
    if (rawReferer) {
      const refOrigin = normalizeOrigin(rawReferer);
      if (!refOrigin || !allowedOrigins.has(refOrigin)) {
        return deny;
      }
    }
    return { allowed: true, corsOrigin: origin, hasOriginHeader: true };
  }

  // Sin Origin: jamás permitido en OPTIONS ni en modo cors
  if (request.method === "OPTIONS" || sfMode === "cors") {
    return deny;
  }

  // Solo permitido para <video src> / <audio src> nativos (no-cors) con Referer válido
  if (rawReferer) {
    const refOrigin = normalizeOrigin(rawReferer);
    if (
      refOrigin &&
      allowedOrigins.has(refOrigin) &&
      (!sfDest || sfDest === "video" || sfDest === "audio" || sfDest === "track")
    ) {
      return { allowed: true, corsOrigin: refOrigin, hasOriginHeader: false };
    }
  }

  return deny;
}

function buildCorsHeaders(request, corsOrigin, hasOriginHeader) {
  const reqHeaders = request.headers.get("Access-Control-Request-Headers");
  const h = {
    "Access-Control-Allow-Methods": "GET, HEAD, POST, PUT, OPTIONS",
    "Access-Control-Allow-Headers":
      reqHeaders || "Origin, Accept, Content-Type, Range, Authorization, X-Requested-With",
    "Access-Control-Expose-Headers":
      "Content-Length, Content-Range, Content-Type, Accept-Ranges, Date, Set-Cookie, X-Proxy-Cache",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Robots-Tag": "noindex, nofollow",
    "Vary": "Origin, Referer, Access-Control-Request-Headers, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site",
  };
  if (corsOrigin) {
    h["Access-Control-Allow-Origin"] = corsOrigin;
    if (hasOriginHeader) {
      h["Access-Control-Allow-Credentials"] = "true";
    }
  }
  return h;
}

function buildUpstreamHeaders({ request, parsedTarget, ua, origin, referer, chromeMajor }) {
  const finalUa =
    ua ||
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`;

  const h = new Headers();
  h.set("User-Agent", finalUa);
  h.set("Accept", "*/*");

  const isBrowser = /^Mozilla\/5\.0/.test(finalUa);

  if (origin || referer || isBrowser) {
    const effOrigin = origin || parsedTarget.origin;
    h.set("Origin", effOrigin);
    h.set("Referer", referer || `${effOrigin}/`);
  }

  if (isBrowser) {
    h.set("Accept-Language", "es-ES,es;q=0.9,en;q=0.8");

    if (parsedTarget.protocol === "https:") {
      const effOrigin = origin || parsedTarget.origin;
      h.set("Sec-Fetch-Site", effOrigin === parsedTarget.origin ? "same-origin" : "cross-site");
      h.set("Sec-Fetch-Mode", "cors");
      h.set("Sec-Fetch-Dest", "empty");

      const hints = chromeHintsFromUa(finalUa);
      if (hints) {
        h.set("sec-ch-ua", hints.secChUa);
        h.set("sec-ch-ua-mobile", hints.mobile);
        h.set("sec-ch-ua-platform", hints.platform);
      }
    }
  }

  if (request.headers.has("cookie")) h.set("Cookie", request.headers.get("cookie"));
  if (request.headers.has("range")) h.set("Range", request.headers.get("range"));
  return h;
}

// ---------------------------------------------------------------------------
// 4. ADAPTADORES HLS (CESBO ASTRA + LL-HLS + fMP4) Y MPEG-DASH (.mpd)
// ---------------------------------------------------------------------------
function shouldProxyUri(uri) {
  const trimmed = uri.trim();
  if (!trimmed) return false;
  return !/^(?:data|skd|blob|urn|javascript):/i.test(trimmed);
}

function patchAstraHlsManifest(text, makeProxied) {
  const normalized = text.replace(/\r\n?/g, "\n");

  const patched = normalized.replace(/URI="([^"]+)"/g, (m, uri) =>
    shouldProxyUri(uri) ? `URI="${makeProxied(uri)}"` : m
  );

  const lines = patched.split("\n");
  const processedLines = [];

  for (let line of lines) {
    const trimmed = line.trim();

    if (!trimmed) {
      processedLines.push(line);
      continue;
    }

    if (trimmed.startsWith("#EXT-X-MEDIA:TYPE=AUDIO")) {
      if (/mp4a\.6[9b]/i.test(trimmed)) {
        line = line.replace(/mp4a\.6[9b]/gi, "mp4a.40.2");
      }
    } else if (trimmed.startsWith("#EXT-X-STREAM-INF:")) {
      if (!/CODECS=/i.test(trimmed)) {
        line = `${trimmed},CODECS="avc1.4d401f,mp4a.40.2"`;
      } else {
        line = line.replace(/mp4a\.6[9b]/gi, "mp4a.40.2");
      }
    } else if (!trimmed.startsWith("#") && shouldProxyUri(trimmed)) {
      line = makeProxied(trimmed);
    }

    processedLines.push(line);
  }

  return processedLines.join("\n");
}

function patchDashManifest(text, { baseUrl, targetOrigin, manifestSearchParams, proxyPrefix }) {
  const escapeXml = (s) => s.replace(/&/g, "&amp;");
  const decodeXml = (s) => s.replace(/&amp;/g, "&");

  const stack = [];
  let mpdHasDirectBaseUrl = false;

  const xmlTokenRe =
    /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<!DOCTYPE[\s\S]*?>|<BaseURL\b((?:[^>"'/]|\/(?!>)|"[^"]*"|'[^']*')*)\/>|<BaseURL\b((?:[^>"'/]|\/(?!>)|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/BaseURL>|<(\/?)([A-Za-z_][\w:.-]*)((?:[^>"'/]|\/(?!>)|"[^"]*"|'[^']*')*)(\/?)>/gi;

  let patched = text.replace(
    xmlTokenRe,
    (full, scAttrs, openAttrs, innerText, closeSlash, tagName, tagAttrs, selfClose) => {
      if (scAttrs !== undefined || openAttrs !== undefined) {
        const rawAttrs = scAttrs !== undefined ? scAttrs.replace(/\s+$/, "") : openAttrs;
        const rawContent = innerText !== undefined ? innerText : "";
        const top = stack[stack.length - 1];
        const parentBase = top ? top.parentBase : baseUrl;

        const trimmed = decodeXml(rawContent.trim());
        let proxied;
        try {
          const resolved = trimmed ? new URL(trimmed, parentBase) : new URL(parentBase);
          if (!resolved.search && manifestSearchParams) {
            resolved.search = manifestSearchParams;
          }
          if (top && !top.hasDirectBaseUrl) {
            top.hasDirectBaseUrl = true;
            top.effectiveBase = resolved.href;
          }
          proxied = `${proxyPrefix}${resolved.href}`;
        } catch (_) {
          proxied = `${proxyPrefix}${trimmed || parentBase}`;
        }

        if (top && top.tagLower === "mpd") {
          mpdHasDirectBaseUrl = true;
        }

        return `<BaseURL${rawAttrs}>${escapeXml(proxied)}</BaseURL>`;
      }

      if (tagName) {
        const tagLower = tagName.toLowerCase();
        if (closeSlash) {
          for (let i = stack.length - 1; i >= 0; i--) {
            if (stack[i].tagLower === tagLower) {
              stack.length = i;
              break;
            }
          }
        } else {
          const fixedAttrs = tagAttrs.replace(
            /\b(media|initialization|sourceURL|index|xlink:href)\s*=\s*(["'])([^"']+)\2/gi,
            (m, attr, quote, val) => {
              const decodedVal = decodeXml(val.trim());
              if (/^https?:\/\//i.test(decodedVal)) {
                return `${attr}=${quote}${escapeXml(`${proxyPrefix}${decodedVal}`)}${quote}`;
              }
              if (decodedVal.startsWith("/") && !decodedVal.startsWith("//")) {
                return `${attr}=${quote}${escapeXml(`${proxyPrefix}${targetOrigin}${decodedVal}`)}${quote}`;
              }
              if (decodedVal.startsWith("//")) {
                const proto = targetOrigin.startsWith("https:") ? "https:" : "http:";
                return `${attr}=${quote}${escapeXml(`${proxyPrefix}${proto}${decodedVal}`)}${quote}`;
              }
              return m;
            }
          );

          if (!selfClose) {
            const parentEffective = stack.length ? stack[stack.length - 1].effectiveBase : baseUrl;
            stack.push({
              tagLower,
              parentBase: parentEffective,
              effectiveBase: parentEffective,
              hasDirectBaseUrl: false,
            });
          }

          return `<${tagName}${fixedAttrs}${selfClose}>`;
        }
        return full;
      }

      return full;
    }
  );

  if (!mpdHasDirectBaseUrl) {
    const proxiedBase = `<BaseURL>${escapeXml(`${proxyPrefix}${baseUrl}`)}</BaseURL>`;
    patched = patched.replace(
      /<MPD\b((?:[^>"'/]|\/(?!>)|"[^"]*"|'[^']*')*)>/i,
      `<MPD$1>\n  ${proxiedBase}`
    );
  }

  return patched;
}

// ---------------------------------------------------------------------------
// 5. SEGURIDAD (SSRF), CLASIFICACIÓN, CACHÉ Y REINTENTOS
// ---------------------------------------------------------------------------
function isBlockedHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "0.0.0.0" ||
    h === "::1" ||
    /^fe[89ab][0-9a-f]:/i.test(h) ||
    /^f[cd][0-9a-f]{2}:/i.test(h) ||
    /^::ffff:/i.test(h)
  ) {
    return true;
  }
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [, a, b] = m.map(Number);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    ) {
      return true;
    }
  }
  return false;
}

function stripControlParams(url) {
  return url
    .replace(/([?&])(?:origin|referer|ua|user-agent)=[^&]*/gi, (_, sep) => (sep === "?" ? "?" : ""))
    .replace(/\?&+/, "?")
    .replace(/\?$/, "");
}

function isContinuousTs(path) {
  return /\/play\/[^/]+\/?$/.test(path);
}

const SEGMENT_EXT_RE =
  /\.(ts|m4s|mp4|m4a|m4v|cmfv|cmfa|cmft|aac|mp3|ac3|ec3|vtt|webvtt|key)$/i;

function classify(path) {
  if (path.endsWith(".m3u8") || path.endsWith(".m3u") || path.endsWith(".mpd")) return "manifest";
  if (isContinuousTs(path)) return "stream";
  if (SEGMENT_EXT_RE.test(path)) return "segment";
  return "other";
}

function cfOptions(kind) {
  if (kind === "segment") {
    return {
      cacheEverything: true,
      cacheTtlByStatus: { "200-299": SEGMENT_TTL_S, "404": -1, "500-599": -1 },
    };
  }
  if (kind === "manifest") {
    return {
      cacheEverything: true,
      cacheTtlByStatus: { "200-299": MANIFEST_TTL_S, "404": -1, "500-599": -1 },
    };
  }
  return { cacheEverything: false };
}

function toFetchUrl(urlStr) {
  const u = new URL(urlStr);
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(u.hostname)) {
    u.hostname = `${u.hostname}.sslip.io`;
    return u.href;
  }
  return urlStr;
}

function restoreIpFromFetchUrl(resUrl, fallbackUrl) {
  try {
    const finalU = new URL(resUrl);
    if (finalU.hostname.endsWith(".sslip.io")) {
      const stripped = finalU.hostname.slice(0, -".sslip.io".length);
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(stripped)) {
        finalU.hostname = stripped;
        return finalU;
      }
    }
    return finalU;
  } catch (_) {
    return fallbackUrl;
  }
}

async function fetchWithRetry(url, options, { retry404 = false } = {}) {
  const canRetry = options.method === "GET" || options.method === "HEAD";
  const max = canRetry ? UPSTREAM_RETRIES : 0;
  let lastErr;

  for (let i = 0; i <= max; i++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), UPSTREAM_TIMEOUT_MS);
    try {
      const res = await fetch(url, { ...options, signal: ctrl.signal });
      clearTimeout(timer);
      const bad = res.status >= 500 || (retry404 && res.status === 404);
      if (!bad || i === max) return res;
      res.body?.cancel();
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (i === max) throw err;
    }
    const jitter = Math.floor(Math.random() * 80);
    await new Promise((r) => setTimeout(r, 200 * (i + 1) + jitter));
  }
  throw lastErr;
}

const STRIP_REWRITTEN_HEADERS = [
  "content-length",
  "content-encoding",
  "transfer-encoding",
  "etag",
  "content-security-policy",
  "content-security-policy-report-only",
  "x-frame-options",
  "clear-site-data",
];

// ---------------------------------------------------------------------------
// 6. ENTRYPOINT PRINCIPAL
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const reqUrl = new URL(request.url);
    const allowedOrigins = getAllowedOrigins(env);
    const auth = authorizeRequest(request, allowedOrigins);

    // Bloqueo total desde el primer byte: nada se abre por fuera (ni /ping)
    if (!auth.allowed) {
      return new Response("Acceso denegado.", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Robots-Tag": "noindex, nofollow",
          "Vary": "Origin, Referer, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site",
        },
      });
    }

    const corsHeaders = buildCorsHeaders(request, auth.corsOrigin, auth.hasOriginHeader);

    if (reqUrl.pathname === "/ping" || reqUrl.pathname === "/heartbeat") {
      return new Response("OK", { status: 200, headers: corsHeaders });
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders,
          "Access-Control-Max-Age": "86400",
        },
      });
    }

    try {
      // 1+2. IDENTIDAD (origin/referer/ua) Y URL DESTINO
      // Formatos aceptados:
      //   /i/<identidad>/<url>
      //   /p/<url>?origin=&referer=&ua=
      //   /?url=<url>&origin=&referer=&ua=
      let identity;
      let targetUrl = "";
      const idMatch = reqUrl.pathname.match(/^\/i\/([A-Za-z0-9_-]+)\/(.+)$/);

      if (idMatch) {
        identity = decodeIdentity(idMatch[1]);
        targetUrl = (idMatch[2] + reqUrl.search).replace(/^(https?):\/+([^/])/i, "$1://$2");
        if (/^https?%3A/i.test(targetUrl)) {
          try { targetUrl = decodeURIComponent(targetUrl); } catch (_) {}
        }
      } else {
        const sp = reqUrl.searchParams;
        identity = {
          o: sp.get("origin"),
          r: sp.get("referer"),
          u: sp.get("ua") || sp.get("user-agent"),
        };

        if (reqUrl.pathname.startsWith("/p/")) {
          targetUrl = reqUrl.pathname.substring(3) + reqUrl.search;
          targetUrl = targetUrl.replace(/^(https?):\/+([^/])/i, "$1://$2");
          if (/^https?%3A/i.test(targetUrl)) {
            try { targetUrl = decodeURIComponent(targetUrl); } catch (_) {}
          }
          targetUrl = stripControlParams(targetUrl);
        } else {
          const rawMatch = request.url.match(/[?&]url=([^#]*)/i);
          if (rawMatch && /^https?%3A/i.test(rawMatch[1])) {
            targetUrl = sp.get("url") || "";
          } else {
            targetUrl = rawMatch ? rawMatch[1] : sp.get("url") || "";
            if (targetUrl) targetUrl = stripControlParams(targetUrl);
          }
        }
      }

      if (!targetUrl) {
        return new Response("Falta el parámetro ?url= o la ruta /p/URL", {
          status: 400,
          headers: corsHeaders,
        });
      }

      if (!/^https?:\/\//i.test(targetUrl)) {
        if (/^[a-z][a-z0-9+.-]*:/i.test(targetUrl)) {
          return new Response("Protocolo no permitido", { status: 400, headers: corsHeaders });
        }
        targetUrl = "https://" + targetUrl.replace(/^\/+/, "");
      }

      const parsedTarget = new URL(targetUrl);
      if (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") {
        return new Response("Protocolo no permitido", { status: 400, headers: corsHeaders });
      }
      if (isBlockedHost(parsedTarget.hostname)) {
        return new Response("Host de destino no permitido", { status: 403, headers: corsHeaders });
      }

      const customOrigin = normalizeOrigin(identity.o);
      const customReferer = identity.r || null;
      const customUa = identity.u || null;
      const fetchUrl = toFetchUrl(parsedTarget.href);

      // 3. CABECERAS UPSTREAM
      const upstreamHeaders = buildUpstreamHeaders({
        request,
        parsedTarget,
        ua: customUa,
        origin: customOrigin,
        referer: customReferer,
        chromeMajor: currentChromeMajor(env),
      });

      // 4. FETCH AL ORIGEN (CACHÉ POR TIPO + REINTENTOS + STALE-IF-ERROR)
      const cleanTarget = parsedTarget.pathname.toLowerCase();
      const kind = classify(cleanTarget);

      const hasIdentity = Boolean(customOrigin || customReferer || customUa);
      const proxyPrefix = hasIdentity
        ? `${reqUrl.origin}/i/${encodeIdentity({ o: customOrigin, r: customReferer, u: customUa })}/`
        : `${reqUrl.origin}/p/`;

      const staleKey = new Request(
        new URL(`/__stale/${encodeURIComponent(proxyPrefix + fetchUrl)}`, reqUrl.origin).href
      );

      const fetchOptions = {
        method: request.method,
        headers: upstreamHeaders,
        redirect: "follow",
        cf: cfOptions(kind),
      };

      if (request.method !== "GET" && request.method !== "HEAD") {
        fetchOptions.body = request.body;
      }

      let res = null;
      try {
        res = await fetchWithRetry(fetchUrl, fetchOptions, { retry404: kind === "segment" });
      } catch (_) {
        res = null;
      }

      // Fallback Stale-if-Error si el origen cae
      if ((!res || res.status >= 500) && request.method === "GET") {
        const stale = await caches.default.match(staleKey);
        if (stale) {
          const age = Date.now() - Number(stale.headers.get("X-Cached-At") || 0);
          if (age < STALE_MAX_MS) {
            res?.body?.cancel();
            const h = new Headers(stale.headers);
            for (const [k, v] of Object.entries(corsHeaders)) h.set(k, v);
            h.set("Cache-Control", "no-cache, no-store, must-revalidate");
            h.set("X-Proxy-Cache", "STALE");
            return new Response(stale.body, { status: 200, headers: h });
          }
        }
      }

      if (!res) {
        return new Response("Origen no disponible", {
          status: 502,
          headers: { ...corsHeaders, "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      if (request.method === "HEAD") {
        const headHeaders = new Headers(res.headers);
        headHeaders.delete("content-security-policy");
        headHeaders.delete("x-frame-options");
        for (const [k, v] of Object.entries(corsHeaders)) headHeaders.set(k, v);
        return new Response(null, { status: res.status, headers: headHeaders });
      }

      if (!res.ok && res.status !== 206) {
        const errorText = await res.text();
        return new Response(errorText, {
          status: res.status,
          headers: { ...corsHeaders, "Content-Type": "text/plain; charset=utf-8" },
        });
      }

      // 5. RESOLUCIÓN POST-REDIRECCIÓN PARA RUTAS RELATIVAS DE MANIFIESTOS
      const finalTarget = res.url ? restoreIpFromFetchUrl(res.url, parsedTarget) : parsedTarget;
      const baseUrl = new URL("./", finalTarget).href;
      const manifestSearchParams = finalTarget.search || parsedTarget.search;

      function resolveUpstream(pathOrUrl) {
        const resolved = new URL(pathOrUrl.trim(), baseUrl);
        if (!resolved.search && manifestSearchParams) {
          resolved.search = manifestSearchParams;
        }
        return resolved;
      }

      function makeProxied(pathOrUrl) {
        const trimmed = pathOrUrl.trim();
        if (!trimmed) return "";
        try {
          const resolved = resolveUpstream(trimmed);
          return `${proxyPrefix}${resolved.href}`;
        } catch (_) {
          return `${proxyPrefix}${trimmed}`;
        }
      }

      function rememberManifest(text, contentType) {
        ctx.waitUntil(
          caches.default
            .put(
              staleKey,
              new Response(text, {
                headers: {
                  "Content-Type": contentType,
                  "Cache-Control": "public, max-age=120",
                  "X-Cached-At": String(Date.now()),
                },
              })
            )
            .catch(() => {})
        );
      }

      function prefetchSegments(manifestText) {
        if (!PREFETCH_COUNT) return;
        if (/#EXT-X-STREAM-INF:/i.test(manifestText) || !/#EXTINF:/i.test(manifestText)) {
          return;
        }

        const uris = manifestText
          .replace(/\r\n?/g, "\n")
          .split("\n")
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith("#") && !/\.(m3u8|m3u|mpd)(\?|$)/i.test(l) && shouldProxyUri(l))
          .slice(-PREFETCH_COUNT);

        const mapMatch = manifestText.match(/#EXT-X-MAP:[^\n]*URI="([^"]+)"/i);
        if (mapMatch && shouldProxyUri(mapMatch[1])) {
          uris.unshift(mapMatch[1]);
        }

        const prefetchHeaders = new Headers(upstreamHeaders);
        prefetchHeaders.delete("range");

        for (const uri of uris) {
          try {
            const target = resolveUpstream(uri).href;
            ctx.waitUntil(
              fetch(toFetchUrl(target), {
                headers: prefetchHeaders,
                redirect: "follow",
                cf: cfOptions("segment"),
              })
                .then((r) => (r.ok ? r.arrayBuffer() : r.body?.cancel()))
                .catch(() => {})
            );
          } catch (_) {}
        }
      }

      // 6. DETECCIÓN DE CONTENIDO Y RESPUESTA
      const rawContentType = (res.headers.get("content-type") || "").toLowerCase();
      const finalCleanPath = finalTarget.pathname.toLowerCase();

      let isHls =
        finalCleanPath.endsWith(".m3u8") ||
        finalCleanPath.endsWith(".m3u") ||
        rawContentType.includes("mpegurl");
      let isDash =
        finalCleanPath.endsWith(".mpd") || rawContentType.includes("dash+xml");

      let responseText = null;
      if (
        !isHls &&
        !isDash &&
        (rawContentType.includes("xml") ||
          rawContentType.includes("text") ||
          finalCleanPath.includes("manifest") ||
          finalCleanPath.includes("playlist"))
      ) {
        responseText = await res.text();
        if (responseText.includes("#EXTM3U")) {
          isHls = true;
        } else if (responseText.includes("<MPD") || responseText.includes("<mpd")) {
          isDash = true;
        }
      }

      function createResponseHeaders(defaultContentType, isRewrittenText = false) {
        const h = new Headers(res.headers);
        if (isRewrittenText) {
          for (const hdr of STRIP_REWRITTEN_HEADERS) h.delete(hdr);
        } else {
          h.delete("content-security-policy");
          h.delete("x-frame-options");
        }
        for (const [k, v] of Object.entries(corsHeaders)) {
          h.set(k, v);
        }
        if (defaultContentType) {
          h.set("Content-Type", defaultContentType);
        }
        if (typeof res.headers.getSetCookie === "function") {
          const cookies = res.headers.getSetCookie();
          if (cookies.length) {
            h.delete("Set-Cookie");
            for (const cookie of cookies) h.append("Set-Cookie", cookie);
          }
        }
        return h;
      }

      const cacheStatus = res.headers.get("cf-cache-status");

      // CASO A: HLS (.m3u8) CON ADAPTADOR CESBO ASTRA
      if (isHls) {
        const original = responseText !== null ? responseText : await res.text();
        const text = patchAstraHlsManifest(original, makeProxied);

        if (request.method === "GET" && res.status === 200) {
          rememberManifest(text, "application/vnd.apple.mpegurl; charset=utf-8");
          if (cacheStatus !== "HIT") prefetchSegments(original);
        }

        const hlsHeaders = createResponseHeaders("application/vnd.apple.mpegurl; charset=utf-8", true);
        hlsHeaders.set("Cache-Control", "no-cache, no-store, must-revalidate");
        if (cacheStatus) hlsHeaders.set("X-Proxy-Cache", cacheStatus);

        return new Response(text, { status: res.status, headers: hlsHeaders });
      }

      // CASO B: MPEG-DASH (.mpd)
      if (isDash) {
        const rawDash = responseText !== null ? responseText : await res.text();
        const text = patchDashManifest(rawDash, {
          baseUrl,
          targetOrigin: finalTarget.origin,
          manifestSearchParams,
          proxyPrefix,
        });

        if (request.method === "GET" && res.status === 200) {
          rememberManifest(text, "application/dash+xml; charset=utf-8");
        }

        const dashHeaders = createResponseHeaders("application/dash+xml; charset=utf-8", true);
        dashHeaders.set("Cache-Control", "no-cache, no-store, must-revalidate");
        if (cacheStatus) dashHeaders.set("X-Proxy-Cache", cacheStatus);

        return new Response(text, { status: res.status, headers: dashHeaders });
      }

      // CASO C: SEGMENTOS BINARIOS (.ts, .m4s, etc.) O STREAM CONTINUO MPEG-TS
      const binaryHeaders = createResponseHeaders(null, responseText !== null);
      if (cacheStatus) binaryHeaders.set("X-Proxy-Cache", cacheStatus);

      if (kind === "stream") {
        binaryHeaders.set("Content-Type", "video/mp2t");
        binaryHeaders.set("Cache-Control", "no-cache, no-store, must-revalidate");
      } else if (finalCleanPath.endsWith(".ts")) {
        binaryHeaders.set("Content-Type", "video/mp2t");
        binaryHeaders.set("Cache-Control", `public, max-age=${SEGMENT_TTL_S}`);
      } else if (finalCleanPath.endsWith(".m4s")) {
        binaryHeaders.set("Content-Type", "video/iso.segment");
        binaryHeaders.set("Cache-Control", `public, max-age=${SEGMENT_TTL_S}`);
      } else if (rawContentType.includes("mp2t") || rawContentType.includes("octet-stream")) {
        binaryHeaders.set("Content-Type", "video/mp2t");
        binaryHeaders.set("Cache-Control", "no-cache, no-store, must-revalidate");
      }

      const body = responseText !== null ? responseText : res.body;
      return new Response(body, {
        status: res.status,
        headers: binaryHeaders,
      });
    } catch (err) {
      return new Response("Error al procesar stream: " + err.message, {
        status: 500,
        headers: corsHeaders,
      });
    }
  },
};
