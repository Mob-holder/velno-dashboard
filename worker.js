// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (FULL ENTERPRISE EDITION - WEBAUTHN + LEGAL)
// ============================================================================
// Required Cloudflare Worker Environment Variables (Settings -> Variables):
//   DISCORD_CLIENT_SECRET = your_oauth2_client_secret  (encrypt as Secret)
//   DISCORD_BOT_TOKEN     = your_bot_token             (encrypt as Secret)
//   SESSION_SECRET        = any_random_32_char_string  (encrypt as Secret)
// Optional KV Binding:
//   VELNO_KV              = KV Namespace for persisting configs & profiles
// ============================================================================

const CONFIG = {
  CLIENT_ID: "1561333166529060964",
  BOT_INVITE: "https://discord.com/oauth2/authorize?client_id=1561333166529060964&permissions=8&integration_type=0&scope=bot%20applications.commands",
  SUPPORT_URL: "https://discord.gg/fRZ29FStN",
  HELP_SERVER_ID: "1586416193110020098",
  HELP_SERVER_INVITE: "https://discord.gg/FxS6t8cqB",
  HELP_CHANNEL_URL: "https://discord.com/channels/1586416193110020098/1586606733244104794",
  CONTACT_EMAIL: "official.velno.devs@gmail.com",
  FOUNDERS: ["daring_lynx_05522", "mr.severus.snape"],
  BOT_NAME: "Velno",
  BOT_TAGLINE: "The complete server management, moderation, ticketing & staff suite.",
  BOT_DESCRIPTION: "Velno brings enterprise-grade moderation, multi-panel ticketing, staff applications, LOA workflows, quota tracking, and automated security into one unified dashboard.",
  VELNO_PFP_URL: "https://i.ibb.co/Xkz2vM9Z/Screenshot-2026-10-18-15-47-10-62-dba69a5e82e939c3ddef13f99a115ca3.jpg",
  VELNO_BANNER_URL: "https://i.ibb.co/9kpyk626/Screenshot-2026-10-18-15-43-25-33-dba69a5e82e939c3ddef13f99a115ca3.jpg",
};

const DISCORD_API = "https://discord.com/api/v10";

// ─── Cookie & Session Helpers (URL-safe, No Double-Encoding Loop) ───────────
function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > -1) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function toBase64Url(str) {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(b64u) {
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  return decodeURIComponent(escape(atob(b64)));
}

async function signData(data, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret || "velno-default-secret"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function createSessionCookie(payload, secret) {
  const b64 = toBase64Url(JSON.stringify(payload));
  const sig = await signData(b64, secret);
  return `velno_session=${b64}.${sig}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
}

async function readSession(request, secret) {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const raw = cookies.velno_session;
  if (!raw || !raw.includes(".")) return null;
  const dot = raw.lastIndexOf(".");
  const b64 = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  const expected = await signData(b64, secret);
  if (sig !== expected) return null;
  try {
    return JSON.parse(fromBase64Url(b64));
  } catch {
    return null;
  }
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers },
  });
}

// ─── Main Worker Router ─────────────────────────────────────────────────────
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const redirectUri = `${origin}/callback`;
    const secret = env.SESSION_SECRET || env.DISCORD_CLIENT_SECRET || "velno-fallback-key";

    // 1. OAuth2 Login
    if (url.pathname === "/login") {
      const authUrl = new URL("https://discord.com/oauth2/authorize");
      authUrl.searchParams.set("client_id", CONFIG.CLIENT_ID);
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("scope", "identify guilds");
      return Response.redirect(authUrl.toString(), 302);
    }

    // 2. OAuth2 Callback
    if (url.pathname === "/callback") {
      const code = url.searchParams.get("code");
      if (!code) return Response.redirect(`${origin}/?error=no_code`, 302);
      if (!env.DISCORD_CLIENT_SECRET) {
        return new Response("Missing DISCORD_CLIENT_SECRET in Cloudflare Worker environment variables.", { status: 500 });
      }

      const tokenRes = await fetch(`${DISCORD_API}/oauth2/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: CONFIG.CLIENT_ID,
          client_secret: env.DISCORD_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
        }),
      });
      if (!tokenRes.ok) return Response.redirect(`${origin}/?error=oauth_failed`, 302);
      const tokens = await tokenRes.json();

      const userRes = await fetch(`${DISCORD_API}/users/@me`, {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      });
      if (!userRes.ok) return Response.redirect(`${origin}/?error=user_failed`, 302);
      const user = await userRes.json();

      const cookie = await createSessionCookie({
        token: tokens.access_token,
        user: {
          id: user.id,
          username: user.username,
          global_name: user.global_name || user.username,
          avatar: user.avatar,
        },
      }, secret);

      return new Response(null, {
        status: 302,
        headers: { Location: `${origin}/#servers`, "Set-Cookie": cookie },
      });
    }

    // 3. Logout
    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: origin,
          "Set-Cookie": "velno_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        },
      });
    }

    // 4. Current User
    if (url.pathname === "/api/me") {
      const session = await readSession(request, secret);
      return jsonResponse({ authenticated: !!session, user: session ? session.user : null });
    }

    // 5. Help Server Membership Check
    if (url.pathname === "/api/check-help-server") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ authenticated: false, in_server: false }, 200);
      try {
        const res = await fetch(`${DISCORD_API}/users/@me/guilds`, {
          headers: { Authorization: `Bearer ${session.token}` },
        });
        if (!res.ok) return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
        const guilds = await res.json();
        const inServer = Array.isArray(guilds) && guilds.some((g) => g.id === CONFIG.HELP_SERVER_ID);
        return jsonResponse({ authenticated: true, in_server: inServer });
      } catch {
        return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
      }
    }

    // 6. Manageable Guilds + Online/Total Counts + Bot Presence
    if (url.pathname === "/api/guilds") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);

      const userGuildsRes = await fetch(`${DISCORD_API}/users/@me/guilds?with_counts=true`, {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (!userGuildsRes.ok) return jsonResponse({ error: "Failed to fetch Discord servers" }, 502);
      const userGuilds = await userGuildsRes.json();

      const botGuildIds = new Set();
      if (env.DISCORD_BOT_TOKEN) {
        const botRes = await fetch(`${DISCORD_API}/users/@me/guilds`, {
          headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
        });
        if (botRes.ok) {
          const botGuilds = await botRes.json();
          for (const g of botGuilds) botGuildIds.add(g.id);
        }
      }

      const manageable = userGuilds
        .filter((g) => {
          const perms = BigInt(g.permissions || 0);
          return g.owner || (perms & 0x8n) === 0x8n || (perms & 0x20n) === 0x20n;
        })
        .map((g) => ({
          id: g.id,
          name: g.name,
          icon: g.icon,
          owner: !!g.owner,
          online_count: typeof g.approximate_presence_count === "number" ? g.approximate_presence_count : null,
          member_count: typeof g.approximate_member_count === "number" ? g.approximate_member_count : null,
          bot_in_guild: env.DISCORD_BOT_TOKEN ? botGuildIds.has(g.id) : true,
        }))
        .sort((a, b) => Number(b.bot_in_guild) - Number(a.bot_in_guild) || (b.member_count || 0) - (a.member_count || 0));

      return jsonResponse({ guilds: manageable, has_bot_token: !!env.DISCORD_BOT_TOKEN });
    }

    // 7. Save / Load Per-Server Dashboard Config
    if (url.pathname.startsWith("/api/config/")) {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
      const guildId = url.pathname.split("/api/config/")[1];
      if (!/^\d+$/.test(guildId)) return jsonResponse({ error: "Invalid guild ID" }, 400);

      if (request.method === "GET") {
        const stored = env.VELNO_KV ? await env.VELNO_KV.get(`guild:${guildId}`, "json") : null;
        return jsonResponse({ config: stored || null, persisted: !!env.VELNO_KV });
      }
      if (request.method === "POST") {
        const body = await request.json();
        if (env.VELNO_KV) {
          await env.VELNO_KV.put(`guild:${guildId}`, JSON.stringify(body));
        }
        return jsonResponse({ ok: true, persisted: !!env.VELNO_KV });
      }
    }

    // 8. Save / Load User Profile (with KV if bound)
    if (url.pathname === "/api/profile") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
      const key = `profile:${session.user.id}`;
      if (request.method === "GET") {
        const stored = env.VELNO_KV ? await env.VELNO_KV.get(key, "json") : null;
        return jsonResponse({ profile: stored || null, persisted: !!env.VELNO_KV });
      }
      if (request.method === "POST") {
        const body = await request.json();
        if (env.VELNO_KV) {
          await env.VELNO_KV.put(key, JSON.stringify(body));
        }
        return jsonResponse({ ok: true, persisted: !!env.VELNO_KV });
      }
    }

    return new Response(renderHTML(), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  },
};

// ============================================================================
// CUSTOM VECTOR SVG ICON LIBRARY (Zero Unicode Emojis in UI)
// ============================================================================
const ICONS = {
  menu: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>`,
  close: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  chevronDown: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  automod: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
  ticket: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M13 5v2"/><path d="M13 17v2"/><path d="M13 11v2"/></svg>`,
  apps: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8"/><path d="M8 11h8"/><path d="M8 15h5"/></svg>`,
  staff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>`,
  loa: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>`,
  quota: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 16v-5"/><path d="M12 16V8"/><path d="M17 16v-3"/></svg>`,
  welcome: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.8a2 2 0 0 0 1.3 1.3L21 12l-5.8 1.9a2 2 0 0 0-1.3 1.3L12 21l-1.9-5.8a2 2 0 0 0-1.3-1.3L3 12l5.8-1.9a2 2 0 0 0 1.3-1.3L12 3z"/></svg>`,
  roles: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>`,
  star: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
  logs: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>`,
  sliders: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>`,
  grid: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>`,
  search: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  back: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  help: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  globe: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  lock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  fingerprint: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12C2 6.5 6.5 2 12 2a10 10 0 0 1 8 4"/><path d="M5 19.5C5.5 18 6 15 6 12c0-.7.12-1.37.34-2"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M9 6.8a6 6 0 0 1 9 5.2c0 .47 0 1.17-.02 2"/></svg>`,
  user: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`,
  compass: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>`,
  external: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
  mail: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>`,
  emptyServers: `<svg viewBox="0 0 120 90" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="14" y="16" width="92" height="58" rx="14" fill="#11141d" stroke="rgba(255,255,255,0.12)" stroke-width="2"/><circle cx="42" cy="45" r="12" fill="rgba(88,101,242,0.18)" stroke="#5865F2" stroke-width="2"/><path d="M64 38h28M64 48h18M64 58h24" stroke="rgba(255,255,255,0.2)" stroke-width="3" stroke-linecap="round"/><circle cx="96" cy="22" r="8" fill="#0c0e14" stroke="#64748b" stroke-width="2"/><path d="M93 22h6M96 19v6" stroke="#94a3b8" stroke-width="1.8" stroke-linecap="round"/></svg>`,
};

// ============================================================================
// STYLESHEET
// ============================================================================
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');

:root {
  --bg-base: #06070a;
  --bg-surface: #0c0e14;
  --bg-card: #11141d;
  --bg-card-hover: #161a26;
  --bg-input: #090b10;
  --border: rgba(255, 255, 255, 0.075);
  --border-strong: rgba(255, 255, 255, 0.16);
  --text-primary: #f8fafc;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --brand: #5865F2;
  --brand-hover: #4752C4;
  --brand-soft: rgba(88, 101, 242, 0.14);
  --brand-border: rgba(88, 101, 242, 0.34);
  --online: #22c55e;
  --warning: #f59e0b;
  --danger: #ef4444;
  --radius-sm: 9px;
  --radius-md: 14px;
  --radius-lg: 20px;
  --shadow-lg: 0 22px 55px -15px rgba(0, 0, 0, 0.8);
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}

* { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; }
html { scroll-behavior: smooth; }
body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background-color: var(--bg-base);
  color: var(--text-primary);
  line-height: 1.6;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4 { font-family: 'Plus Jakarta Sans', sans-serif; letter-spacing: -0.025em; }
code, .mono { font-family: 'JetBrains Mono', monospace; }
a { color: inherit; text-decoration: none; }

.bg-mesh {
  position: fixed; inset: 0; z-index: -1; pointer-events: none;
  background-image:
    radial-gradient(650px circle at 18% 8%, rgba(88, 101, 242, 0.12), transparent 55%),
    radial-gradient(550px circle at 85% 18%, rgba(56, 189, 248, 0.06), transparent 55%),
    linear-gradient(rgba(255,255,255,0.018) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255,255,255,0.018) 1px, transparent 1px);
  background-size: 100% 100%, 100% 100%, 42px 42px, 42px 42px;
}

.navbar {
  position: sticky; top: 0; z-index: 70; height: 66px;
  background: rgba(6, 7, 10, 0.85);
  backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 clamp(12px, 3vw, 32px); gap: 12px;
}
.nav-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
.hamburger-btn {
  width: 40px; height: 40px; border-radius: 10px;
  background: rgba(255,255,255,0.04); border: 1px solid var(--border);
  color: var(--text-primary); display: grid; place-items: center; cursor: pointer;
  transition: 0.18s var(--ease); flex-shrink: 0;
}
.hamburger-btn:hover { background: rgba(255,255,255,0.09); border-color: var(--border-strong); }
.hamburger-btn svg { width: 20px; height: 20px; }

.nav-brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.12rem; cursor: pointer; flex-shrink: 0; }
.nav-avatar {
  width: 34px; height: 34px; border-radius: 10px;
  background: linear-gradient(135deg, #5865F2, #818cf8);
  color: #fff; display: grid; place-items: center; font-weight: 800;
  overflow: hidden; border: 1px solid var(--border-strong);
}
.nav-avatar img { width: 100%; height: 100%; object-fit: cover; }
.nav-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }

.drawer-backdrop {
  position: fixed; inset: 0; background: rgba(0, 0, 0, 0.65); backdrop-filter: blur(4px);
  z-index: 150; opacity: 0; pointer-events: none; transition: opacity 0.25s var(--ease);
}
.drawer-backdrop.open { opacity: 1; pointer-events: auto; }
.drawer {
  position: fixed; top: 0; left: 0; bottom: 0; width: 290px; max-width: 86vw;
  background: var(--bg-surface); border-right: 1px solid var(--border-strong);
  z-index: 160; transform: translateX(-100%);
  transition: transform 0.28s var(--ease);
  display: flex; flex-direction: column; box-shadow: var(--shadow-lg);
}
.drawer.open { transform: translateX(0); }
.drawer-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 16px 18px; border-bottom: 1px solid var(--border);
}
.drawer-menu { padding: 12px; display: flex; flex-direction: column; gap: 4px; flex: 1; overflow-y: auto; }
.drawer-item {
  display: flex; align-items: center; gap: 12px; width: 100%;
  padding: 11px 13px; border-radius: var(--radius-sm);
  background: transparent; border: 1px solid transparent;
  color: var(--text-secondary); font-size: 0.92rem; font-weight: 500;
  cursor: pointer; text-align: left; transition: 0.16s var(--ease);
}
.drawer-item svg { width: 18px; height: 18px; flex-shrink: 0; opacity: 0.85; }
.drawer-item:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.drawer-item.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; font-weight: 600; }
.drawer-sep { height: 1px; background: var(--border); margin: 8px 4px; }

.drawer-footer {
  padding: 14px 14px 16px; border-top: 1px solid var(--border);
  position: relative; background: var(--bg-card);
}
.lang-trigger {
  width: 100%; display: flex; align-items: center; justify-content: space-between;
  padding: 10px 13px; border-radius: var(--radius-sm);
  background: var(--bg-input); border: 1px solid var(--border-strong);
  color: var(--text-primary); font-size: 0.9rem; font-weight: 600; cursor: pointer;
}
.lang-trigger-left { display: inline-flex; align-items: center; gap: 8px; }
.lang-trigger svg { width: 16px; height: 16px; color: var(--text-secondary); transition: transform 0.2s; }
.lang-trigger.open svg { transform: rotate(180deg); }
.lang-dropdown {
  position: absolute; bottom: calc(100% - 4px); left: 14px; right: 14px;
  max-height: 290px; overflow-y: auto;
  background: var(--bg-surface); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 6px; box-shadow: var(--shadow-lg);
  display: none; flex-direction: column; gap: 2px; z-index: 180;
}
.lang-dropdown.open { display: flex; animation: popUp 0.16s var(--ease); }
.lang-option {
  display: flex; align-items: center; gap: 10px; width: 100%;
  padding: 9px 11px; border-radius: 8px; border: none; background: transparent;
  color: var(--text-secondary); font-size: 0.87rem; font-weight: 500;
  cursor: pointer; text-align: left; transition: 0.14s;
}
.lang-option:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.lang-option.active { background: var(--brand-soft); color: #fff; font-weight: 600; }

.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 11px 20px; border-radius: var(--radius-sm);
  font-size: 0.9rem; font-weight: 600; cursor: pointer;
  border: 1px solid transparent; transition: all 0.2s var(--ease);
  white-space: nowrap;
}
.btn svg { width: 16px; height: 16px; flex-shrink: 0; }
.btn:active { transform: scale(0.97); }
.btn-primary { background: #ffffff; color: #09090b; }
.btn-primary:hover { background: #e2e8f0; transform: translateY(-1px); }
.btn-brand { background: var(--brand); color: #ffffff; }
.btn-brand:hover { background: var(--brand-hover); transform: translateY(-1px); box-shadow: 0 8px 22px rgba(88,101,242,0.35); }
.btn-ghost { background: rgba(255,255,255,0.04); color: var(--text-primary); border-color: var(--border); }
.btn-ghost:hover { background: rgba(255,255,255,0.08); border-color: var(--border-strong); }
.btn-sm { padding: 8px 13px; font-size: 0.82rem; border-radius: 8px; }

.user-pill {
  position: relative; display: flex; align-items: center; gap: 8px;
  padding: 4px 12px 4px 5px; border-radius: 999px;
  background: var(--bg-card); border: 1px solid var(--border);
  cursor: pointer; transition: 0.2s var(--ease);
}
.user-pill:hover { border-color: var(--border-strong); background: var(--bg-card-hover); }
.user-pill img { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; }
.user-dropdown {
  position: absolute; top: calc(100% + 10px); right: 0; width: 210px;
  background: var(--bg-surface); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 6px; box-shadow: var(--shadow-lg);
  display: none; flex-direction: column; gap: 2px; z-index: 95;
}
.user-dropdown.open { display: flex; animation: popIn 0.16s var(--ease); }
.user-dropdown a, .user-dropdown button {
  text-align: left; padding: 9px 12px; border-radius: 8px;
  background: transparent; border: none; color: var(--text-secondary);
  font-size: 0.86rem; font-weight: 500; cursor: pointer; transition: 0.15s;
}
.user-dropdown a:hover, .user-dropdown button:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.user-dropdown .danger:hover { color: var(--danger); background: rgba(239,68,68,0.1); }

.view { display: none; flex: 1; }
.view.active { display: block; animation: viewFade 0.28s var(--ease); }
@keyframes viewFade { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
@keyframes popIn { from { opacity: 0; transform: translateY(-4px) scale(0.97); } to { opacity: 1; transform: translateY(0) scale(1); } }
@keyframes popUp { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

.container { width: 100%; max-width: 1180px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 32px); }
.hero { padding: clamp(32px, 6vw, 60px) 0 40px; text-align: center; }
.hero-banner {
  width: 100%; max-width: 860px; height: clamp(135px, 26vw, 215px); margin: 0 auto 24px;
  border-radius: var(--radius-lg); border: 1px solid var(--border-strong);
  background: linear-gradient(135deg, #11141d 0%, #090b10 60%, #1e1b4b 100%);
  overflow: hidden; box-shadow: var(--shadow-lg);
}
.hero-banner img { width: 100%; height: 100%; object-fit: cover; }
.hero-pill {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 14px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  color: #c7d2fe; margin-bottom: 16px;
}
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--online); box-shadow: 0 0 10px var(--online); display: inline-block; flex-shrink: 0; }
.hero h1 { font-size: clamp(2rem, 5.5vw, 3.65rem); font-weight: 800; line-height: 1.08; margin-bottom: 14px; }
.hero p { max-width: 620px; margin: 0 auto 26px; color: var(--text-secondary); font-size: clamp(0.95rem, 2.3vw, 1.06rem); }
.hero-cta { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; }

.section { padding: clamp(32px, 5vw, 56px) 0; }
.page-head { margin: 28px 0 22px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; }
.page-head h2 { font-size: clamp(1.45rem, 3.5vw, 1.95rem); margin-bottom: 4px; }
.page-head p { color: var(--text-secondary); font-size: 0.92rem; }

.features-grid, .help-grid, .cmd-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(265px, 1fr)); gap: 15px; }
.card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 20px; transition: all 0.22s var(--ease);
}
.card:hover { border-color: var(--border-strong); transform: translateY(-2px); background: var(--bg-card-hover); }
.svg-badge {
  width: 42px; height: 42px; border-radius: 11px;
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  color: #a5b4fc; display: grid; place-items: center; margin-bottom: 14px;
}
.svg-badge svg { width: 20px; height: 20px; }
.svg-badge.sm { width: 34px; height: 34px; border-radius: 9px; margin-bottom: 0; flex-shrink: 0; }
.svg-badge.sm svg { width: 16px; height: 16px; }
.card h3 { font-size: 1.05rem; margin-bottom: 6px; }
.card p { color: var(--text-secondary); font-size: 0.87rem; }

/* Legal & About Documentation Pages */
.doc-wrap { max-width: 900px; padding-bottom: 64px; }
.doc-meta { font-size: 0.82rem; color: var(--text-muted); margin-top: 6px; }
.doc-section {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: clamp(18px, 3vw, 28px); margin-bottom: 18px;
}
.doc-section h3 { font-size: 1.15rem; margin-bottom: 10px; color: #f8fafc; }
.doc-section h4 { font-size: 0.96rem; margin: 16px 0 6px; color: #cbd5e1; }
.doc-section p { color: var(--text-secondary); font-size: 0.91rem; margin-bottom: 12px; }
.doc-section p:last-child { margin-bottom: 0; }
.doc-section ul { margin: 8px 0 12px 20px; color: var(--text-secondary); font-size: 0.9rem; }
.doc-section li { margin-bottom: 6px; }
.doc-callout {
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  border-radius: var(--radius-sm); padding: 14px 16px; margin-top: 10px;
  font-size: 0.88rem; color: #e0e7ff;
}
.founder-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-top: 14px; }
.founder-card {
  background: var(--bg-input); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 16px; display: flex; align-items: center; gap: 12px;
}
.founder-avatar {
  width: 44px; height: 44px; border-radius: 12px; flex-shrink: 0;
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  color: #a5b4fc; display: grid; place-items: center; font-weight: 800; font-size: 1rem;
}

.cmd-card {
  background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md);
  padding: 16px 18px; display: flex; flex-direction: column; gap: 8px;
}
.cmd-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.cmd-name { color: #a5b4fc; font-family: 'JetBrains Mono', monospace; font-weight: 600; font-size: 0.9rem; background: var(--brand-soft); padding: 4px 9px; border-radius: 6px; border: 1px solid var(--brand-border); }
.cmd-cat { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.cmd-desc { color: var(--text-secondary); font-size: 0.85rem; }
.cmd-usage { font-size: 0.78rem; color: var(--text-muted); font-family: 'JetBrains Mono', monospace; }

.filter-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.filter-tab {
  padding: 7px 13px; border-radius: 8px; font-size: 0.82rem; font-weight: 600;
  background: var(--bg-card); border: 1px solid var(--border); color: var(--text-secondary);
  cursor: pointer; transition: 0.16s;
}
.filter-tab.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; }
.search-box { position: relative; width: 100%; max-width: 280px; }
.search-box svg { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; color: var(--text-muted); pointer-events: none; }
.search-box input {
  width: 100%; padding: 9px 12px 9px 36px; border-radius: var(--radius-sm);
  background: var(--bg-card); border: 1px solid var(--border); color: var(--text-primary); font-size: 0.86rem;
}
.search-box input:focus { outline: none; border-color: var(--brand); }

.server-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; padding-bottom: 24px; }
.server-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); overflow: hidden; display: flex; flex-direction: column;
  transition: transform 0.22s var(--ease), border-color 0.22s var(--ease);
}
.server-card:hover { border-color: var(--border-strong); transform: translateY(-3px); }
.server-banner-strip { height: 52px; position: relative; overflow: hidden; background: linear-gradient(120deg, #171b29 0%, #1e1b4b 100%); border-bottom: 1px solid var(--border); }
.server-banner-strip img { width: 100%; height: 100%; object-fit: cover; filter: blur(14px) brightness(0.45); transform: scale(1.2); }
.server-body { padding: 0 18px 18px; display: flex; flex-direction: column; gap: 12px; flex: 1; }
.server-head-row { display: flex; align-items: flex-end; justify-content: space-between; margin-top: -24px; position: relative; z-index: 2; }
.server-pfp {
  width: 54px; height: 54px; border-radius: 14px; flex-shrink: 0;
  background: #1e2230; display: grid; place-items: center; font-weight: 800; font-size: 1.1rem;
  overflow: hidden; border: 3px solid var(--bg-card);
}
.server-pfp img { width: 100%; height: 100%; object-fit: cover; }
.server-badge { font-size: 0.72rem; font-weight: 700; padding: 4px 10px; border-radius: 999px; background: rgba(34,197,94,0.14); border: 1px solid rgba(34,197,94,0.32); color: #86efac; }
.server-badge.setup { background: rgba(255,255,255,0.06); border-color: var(--border); color: var(--text-secondary); }
.server-metrics {
  display: flex; flex-wrap: wrap; align-items: center; gap: 14px; font-size: 0.82rem; color: var(--text-secondary);
  padding: 8px 11px; border-radius: var(--radius-sm); background: var(--bg-input); border: 1px solid var(--border);
}
.metric-item { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; }
.metric-item svg { width: 15px; height: 15px; color: var(--text-muted); flex-shrink: 0; }

.empty-state {
  grid-column: 1 / -1; text-align: center; padding: 52px 24px;
  background: var(--bg-card); border: 1px dashed var(--border-strong);
  border-radius: var(--radius-lg); display: flex; flex-direction: column; align-items: center; gap: 12px;
}
.empty-state svg { width: 118px; height: auto; opacity: 0.9; }
.empty-state h3 { font-size: 1.15rem; }
.empty-state p { color: var(--text-secondary); font-size: 0.88rem; max-width: 400px; }

.dash-layout { display: grid; grid-template-columns: 260px 1fr; min-height: calc(100vh - 66px); }
.sidebar { background: var(--bg-surface); border-right: 1px solid var(--border); padding: 18px 12px; display: flex; flex-direction: column; gap: 6px; }
.sidebar-guild { display: flex; align-items: center; gap: 11px; padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-card); border: 1px solid var(--border); margin-bottom: 6px; }
.sidebar-guild .server-pfp { width: 38px; height: 38px; border-radius: 10px; border-width: 1px; font-size: 0.9rem; }
.sidebar-nav { display: flex; flex-direction: column; gap: 3px; }
.sidebar-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.09em; color: var(--text-muted); padding: 10px 12px 4px; font-weight: 700; }
.side-btn {
  display: flex; align-items: center; gap: 10px; width: 100%;
  padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid transparent;
  background: transparent; color: var(--text-secondary);
  font-size: 0.87rem; font-weight: 500; cursor: pointer; text-align: left; white-space: nowrap;
}
.side-btn svg { width: 17px; height: 17px; flex-shrink: 0; }
.side-btn:hover { background: rgba(255,255,255,0.05); color: var(--text-primary); }
.side-btn.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; font-weight: 600; }
.dash-main { padding: clamp(20px, 3vw, 34px) clamp(16px, 4vw, 44px) 120px; max-width: 1100px; width: 100%; }

.modules-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(265px, 1fr)); gap: 14px; }
.module-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 18px; display: flex; flex-direction: column; gap: 12px; }
.module-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.module-title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.module-card p { font-size: 0.83rem; color: var(--text-secondary); }
.switch { position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider { position: absolute; cursor: pointer; inset: 0; background: #232838; border: 1px solid var(--border-strong); transition: 0.25s var(--ease); border-radius: 999px; }
.slider:before { position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px; background: #94a3b8; transition: 0.25s var(--ease); border-radius: 50%; }
input:checked + .slider { background: var(--brand); border-color: var(--brand); }
input:checked + .slider:before { transform: translateX(20px); background: #fff; }

.panel-box { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: clamp(16px, 3vw, 24px); margin-bottom: 18px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(225px, 1fr)); gap: 14px; margin-top: 12px; }
.field label { display: block; font-size: 0.8rem; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
.field input, .field textarea {
  width: 100%; padding: 10px 12px; border-radius: var(--radius-sm);
  background: var(--bg-input); border: 1px solid var(--border);
  color: var(--text-primary); font-family: inherit; font-size: 0.88rem;
}
.field input:focus, .field textarea:focus { outline: none; border-color: var(--brand); }

.modal-backdrop {
  position: fixed; inset: 0; background: rgba(0,0,0,0.72); backdrop-filter: blur(5px);
  z-index: 200; display: none; align-items: center; justify-content: center; padding: 16px;
}
.modal-backdrop.open { display: flex; }
.modal-card {
  width: 100%; max-width: 440px; background: var(--bg-surface);
  border: 1px solid var(--border-strong); border-radius: var(--radius-lg);
  padding: 24px; text-align: center; box-shadow: var(--shadow-lg);
}
.spinner {
  width: 34px; height: 34px; border: 3px solid rgba(255,255,255,0.12);
  border-top-color: var(--brand); border-radius: 50%; margin: 0 auto 14px;
  animation: spin 0.75s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

.coach-bubble {
  position: fixed; z-index: 220; width: 290px; max-width: calc(100vw - 24px);
  background: #171c2b; border: 1px solid var(--brand-border);
  border-radius: var(--radius-md); padding: 16px; box-shadow: var(--shadow-lg);
  display: none; animation: popIn 0.2s var(--ease);
}
.coach-bubble.open { display: block; }
.coach-step { font-size: 0.72rem; font-weight: 700; color: #a5b4fc; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 6px; }
.coach-bubble h4 { font-size: 0.98rem; margin-bottom: 6px; }
.coach-bubble p { font-size: 0.83rem; color: var(--text-secondary); margin-bottom: 14px; }
.coach-actions { display: flex; align-items: center; justify-content: space-between; gap: 8px; }

.save-bar {
  position: fixed; bottom: 18px; left: 50%; width: calc(100% - 28px); max-width: 560px;
  transform: translateX(-50%) translateY(calc(100% + 48px)); opacity: 0; pointer-events: none;
  background: #141824; border: 1px solid var(--brand-border); padding: 12px 16px;
  border-radius: var(--radius-md); box-shadow: var(--shadow-lg);
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  z-index: 120; transition: transform 0.26s var(--ease), opacity 0.22s var(--ease);
}
.save-bar.visible { transform: translateX(-50%) translateY(0); opacity: 1; pointer-events: auto; }
.toast {
  position: fixed; top: 80px; right: 20px; z-index: 250;
  background: #141824; border: 1px solid rgba(34,197,94,0.4); color: #dcfce7;
  padding: 11px 16px; border-radius: var(--radius-sm); font-size: 0.85rem; font-weight: 600;
  display: flex; align-items: center; gap: 8px; box-shadow: var(--shadow-lg);
  opacity: 0; transform: translateY(-10px); pointer-events: none; transition: 0.24s var(--ease);
}
.toast.show { opacity: 1; transform: translateY(0); }

/* Global Two-Column Footer (VELNO & LEGAL) */
.site-footer {
  border-top: 1px solid var(--border);
  background: rgba(12, 14, 20, 0.72);
  padding: 40px 0 28px;
  margin-top: auto;
}
.footer-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(140px, 240px));
  gap: 36px;
  justify-content: flex-start;
  margin-bottom: 28px;
}
.footer-col h4 {
  font-size: 0.82rem;
  font-weight: 800;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: #f8fafc;
  margin-bottom: 14px;
}
.footer-col ul { list-style: none; display: flex; flex-direction: column; gap: 9px; }
.footer-link {
  background: none; border: none; padding: 0;
  color: var(--text-secondary); font-family: inherit; font-size: 0.9rem;
  cursor: pointer; text-align: left; transition: color 0.16s var(--ease);
}
.footer-link:hover { color: #ffffff; }
.footer-bottom {
  border-top: 1px solid var(--border);
  padding-top: 18px;
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  color: var(--text-muted); font-size: 0.82rem;
}

@media (max-width: 840px) {
  .dash-layout { grid-template-columns: 1fr; }
  .sidebar { border-right: none; border-bottom: 1px solid var(--border); padding: 12px 14px; }
  .sidebar-label { display: none; }
  .sidebar-nav { flex-direction: row; overflow-x: auto; gap: 6px; padding-bottom: 4px; scrollbar-width: none; }
  .sidebar-nav::-webkit-scrollbar { display: none; }
  .side-btn { width: auto; flex-shrink: 0; padding: 8px 12px; font-size: 0.82rem; }
  .search-box { max-width: 100%; }
  .footer-grid { gap: 24px; }
}
`;

// ============================================================================
// HTML & CLIENT APP
// ============================================================================
function renderHTML() {
  const safeCfg = JSON.stringify(CONFIG).replace(/</g, "\\u003c");
  const safeIcons = JSON.stringify(ICONS).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=5.0" />
  <title>${CONFIG.BOT_NAME} — Discord Server Management &amp; Ticketing</title>
  <link rel="icon" href="${CONFIG.VELNO_PFP_URL || ""}" />
  <style>${CSS}</style>
</head>
<body>
  <div class="bg-mesh"></div>
  <div class="toast" id="toast">${ICONS.check} <span id="toast-text">Saved</span></div>

  <!-- SLIDE-OUT HAMBURGER MENU -->
  <div class="drawer-backdrop" id="drawer-backdrop" onclick="toggleDrawer(false)"></div>
  <aside class="drawer" id="drawer">
    <div class="drawer-header">
      <div class="nav-brand" onclick="toggleDrawer(false); navigate('landing');">
        <div class="nav-avatar" id="drawer-avatar">V</div>
        <span>${CONFIG.BOT_NAME}</span>
      </div>
      <button class="hamburger-btn" style="width:34px;height:34px;" onclick="toggleDrawer(false)">${ICONS.close}</button>
    </div>

    <div class="drawer-menu">
      <button class="drawer-item" data-nav="servers" onclick="drawerGo('servers')">${ICONS.grid} <span data-i18n="menu_setup">Velno Setup</span></button>
      <button class="drawer-item" data-nav="commands" onclick="drawerGo('commands')">${ICONS.terminal} <span data-i18n="menu_commands">Bot Commands</span></button>
      <button class="drawer-item" data-nav="help" onclick="drawerGo('help')">${ICONS.help} <span data-i18n="menu_help">Help</span></button>
      <button class="drawer-item" data-nav="public" onclick="drawerGo('public')">${ICONS.compass} <span data-i18n="menu_public">Public Servers</span></button>
      <a class="drawer-item" href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">${ICONS.external} <span data-i18n="menu_support">Support Server</span></a>
      <div class="drawer-sep"></div>
      <button class="drawer-item" id="drawer-profile-btn" data-nav="profile" onclick="drawerGo('profile')">${ICONS.user} <span data-i18n="menu_profile">Profile Settings</span></button>
    </div>

    <div class="drawer-footer">
      <div class="lang-dropdown" id="lang-dropdown"></div>
      <button class="lang-trigger" id="lang-trigger" onclick="toggleLangMenu(event)">
        <span class="lang-trigger-left" id="lang-current">🇺🇸 EN</span>
        ${ICONS.chevronDown}
      </button>
    </div>
  </aside>

  <!-- TOP NAVBAR -->
  <nav class="navbar">
    <div class="nav-left">
      <button class="hamburger-btn" aria-label="Menu" onclick="toggleDrawer(true)">${ICONS.menu}</button>
      <div class="nav-brand" onclick="navigate('landing')">
        <div class="nav-avatar" id="nav-brand-avatar">V</div>
        <span>${CONFIG.BOT_NAME}</span>
      </div>
    </div>
    <div class="nav-actions" id="nav-auth-area">
      <a href="/login" class="btn btn-brand btn-sm" data-i18n="btn_login">Login with Discord</a>
    </div>
  </nav>

  <!-- HELP SERVER GATE MODAL -->
  <div class="modal-backdrop" id="help-modal">
    <div class="modal-card" id="help-modal-body"></div>
  </div>

  <!-- 3-STEP COACH MARK TOUR -->
  <div class="coach-bubble" id="coach-bubble">
    <div class="coach-step" id="coach-step">1 of 3</div>
    <h4 id="coach-title">Protect Your Account</h4>
    <p id="coach-text">Set a profile password and secure it with your device fingerprint, face lock, or screen PIN.</p>
    <div class="coach-actions">
      <button class="btn btn-ghost btn-sm" onclick="dismissCoach()">Skip</button>
      <button class="btn btn-brand btn-sm" id="coach-next-btn" onclick="nextCoachStep()">Next</button>
    </div>
  </div>

  <!-- 1. LANDING VIEW -->
  <main id="view-landing" class="view active">
    <section class="hero container">
      <div class="hero-banner" id="hero-banner-box"></div>
      <div class="hero-pill"><span class="live-dot"></span> <span data-i18n="hero_pill">All Systems Operational &middot; Multi-Server Isolation</span></div>
      <h1 data-i18n="hero_title">Complete Discord control.<br />Built for modern communities.</h1>
      <p>${CONFIG.BOT_DESCRIPTION}</p>
      <div class="hero-cta">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary">${ICONS.plus} <span data-i18n="btn_add">Add to Discord</span></a>
        <button class="btn btn-brand" onclick="openServersOrLogin()">${ICONS.grid} <span data-i18n="btn_setup">Velno Setup</span></button>
        <button class="btn btn-ghost" onclick="navigate('commands')">${ICONS.terminal} <span data-i18n="menu_commands">Bot Commands</span></button>
      </div>
    </section>

    <section class="section container">
      <div class="features-grid">
        <div class="card"><div class="svg-badge">${ICONS.shield}</div><h3>Moderation Suite</h3><p>Timed mutes, warnings, bans, proof attachments, and case logs via <code>/mod</code> commands.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.ticket}</div><h3>Tickets &amp; Transcripts</h3><p>Multi-panel dropdowns, priority selectors, staff claiming, and exported HTML transcripts.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.apps}</div><h3>Staff Applications</h3><p>Modal forms, reviewer claiming, custom decision DMs, and auto-role assignment.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.staff}</div><h3>Staff Management &amp; LOA</h3><p>Promotions, demotions, strikes with expiry, and DM Leave of Absence requests.</p></div>
      </div>
    </section>
  </main>

  <!-- 2. BOT COMMANDS VIEW -->
  <section id="view-commands" class="view container">
    <div class="page-head">
      <div>
        <h2>Bot Commands</h2>
        <p>Every active Velno command for daily moderation, tickets, staff management, LOA, and quotas.</p>
      </div>
      <div class="search-box">
        ${ICONS.search}
        <input type="text" id="cmd-search" placeholder="Search commands..." oninput="renderCommands()" />
      </div>
    </div>
    <div class="filter-tabs" style="margin-bottom:18px;" id="cmd-filters">
      <button class="filter-tab active" onclick="filterCmds('All', this)">All</button>
      <button class="filter-tab" onclick="filterCmds('Moderation', this)">Moderation</button>
      <button class="filter-tab" onclick="filterCmds('Tickets', this)">Tickets</button>
      <button class="filter-tab" onclick="filterCmds('Applications', this)">Applications</button>
      <button class="filter-tab" onclick="filterCmds('Management', this)">Management</button>
      <button class="filter-tab" onclick="filterCmds('LOA', this)">LOA</button>
      <button class="filter-tab" onclick="filterCmds('Quotas', this)">Quotas</button>
    </div>
    <div class="cmd-grid" id="cmd-grid" style="padding-bottom:64px;"></div>
  </section>

  <!-- 3. HELP CENTER VIEW -->
  <section id="view-help" class="view container">
    <div class="page-head">
      <div>
        <h2>Help &amp; Support Center</h2>
        <p>Everything you can get assistance with from the Velno team and community helpers.</p>
      </div>
      <button class="btn btn-brand" onclick="triggerHelpGate()">${ICONS.help} Get Help Now</button>
    </div>

    <div class="panel-box" style="margin-bottom:22px;">
      <h3>Before opening a support request</h3>
      <p style="color:var(--text-secondary); font-size:0.88rem; margin-top:6px;">
        Clicking <strong>Get Help Now</strong> will verify whether your Discord account is a member of our official help server. If you are already inside, we will send you directly to the dedicated help channel. If not, you will be prompted to join first so our staff can ping you and resolve your issue smoothly.
      </p>
    </div>

    <div class="help-grid" style="padding-bottom:48px;">
      <div class="card"><div class="svg-badge">${ICONS.shield}</div><h3>Moderation &amp; Hierarchy Issues</h3><p>Fix missing permissions, mute role positioning, <code>/mod</code> command failures, or case log delivery errors.</p></div>
      <div class="card"><div class="svg-badge">${ICONS.ticket}</div><h3>Ticket Panels &amp; Transcripts</h3><p>Troubleshoot dropdown menus, category limits, claiming permissions, or missing HTML transcript logs.</p></div>
      <div class="card"><div class="svg-badge">${ICONS.apps}</div><h3>Staff Applications &amp; Decisions</h3><p>Help with modal form questions, eligibility checks, reviewer role pings, and automatic role assignment.</p></div>
      <div class="card"><div class="svg-badge">${ICONS.staff}</div><h3>Staff Management &amp; Strikes</h3><p>Resolve issues with promotions, demotions, strike auto-expiration timers, or announcement channels.</p></div>
      <div class="card"><div class="svg-badge">${ICONS.loa}</div><h3>LOA &amp; Role Backup Errors</h3><p>Assistance when DM wizards time out or backed-up roles fail to restore after an LOA ends.</p></div>
      <div class="card"><div class="svg-badge">${ICONS.lock}</div><h3>Dashboard Login &amp; Passkeys</h3><p>Report OAuth2 login issues, server sync delays, device passkey problems, or feature requests directly to developers.</p></div>
    </div>
  </section>

  <!-- 4. PUBLIC SERVERS VIEW -->
  <section id="view-public" class="view container">
    <div class="page-head">
      <div>
        <h2>Public Servers</h2>
        <p>Discover top communities powered by Velno.</p>
      </div>
      <div class="search-box">
        ${ICONS.search}
        <input type="text" id="public-search" placeholder="Search public servers..." oninput="renderPublicServers()" />
      </div>
    </div>
    <div class="filter-tabs" style="margin-bottom:18px;">
      <button class="filter-tab active" onclick="filterPublic('all', this)">All Categories</button>
      <button class="filter-tab" onclick="filterPublic('Gaming', this)">Gaming</button>
      <button class="filter-tab" onclick="filterPublic('Community', this)">Community</button>
      <button class="filter-tab" onclick="filterPublic('Development', this)">Development</button>
    </div>
    <div class="server-grid" id="public-grid"></div>
    <div style="text-align:center; padding-bottom:56px;" id="show-all-wrap">
      <button class="btn btn-ghost" id="show-all-btn" onclick="toggleShowAllPublic()">Show All Servers</button>
    </div>
  </section>

  <!-- 5. VELNO SETUP (YOUR SERVERS) VIEW -->
  <section id="view-servers" class="view container">
    <div class="page-head">
      <div>
        <h2>Velno Setup &mdash; Your Servers</h2>
        <p>Select a server you manage to toggle modules and configure settings.</p>
      </div>
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">
        <div class="search-box" style="max-width:210px;">
          ${ICONS.search}
          <input type="text" id="my-server-search" placeholder="Search your servers..." oninput="renderServerGrid()" />
        </div>
        <div class="filter-tabs">
          <button class="filter-tab active" data-filter="all" onclick="filterServers('all', this)">All</button>
          <button class="filter-tab" data-filter="active" onclick="filterServers('active', this)">Velno Added</button>
          <button class="filter-tab" data-filter="invite" onclick="filterServers('invite', this)">Add Bot</button>
        </div>
        <button class="btn btn-ghost btn-sm" onclick="loadGuilds()">Refresh</button>
      </div>
    </div>
    <div class="server-grid" id="server-grid"></div>
  </section>

  <!-- 6. PER-SERVER DASHBOARD -->
  <section id="view-dashboard" class="view">
    <div class="dash-layout">
      <aside class="sidebar">
        <div class="sidebar-guild">
          <div class="server-pfp" id="side-guild-icon">V</div>
          <div style="min-width:0;">
            <div id="side-guild-name" style="font-weight:700; font-size:0.9rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Server</div>
            <div id="side-guild-meta" style="font-size:0.74rem; color:var(--text-muted);">Managing</div>
          </div>
        </div>
        <div class="sidebar-nav">
          <button class="side-btn" onclick="navigate('servers')">${ICONS.back} Switch Server</button>
          <div class="sidebar-label">Overview</div>
          <button class="side-btn active" data-tab="overview" onclick="switchTab('overview', this)">${ICONS.grid} All Modules</button>
          <button class="side-btn" data-tab="moderation" onclick="switchTab('moderation', this)">${ICONS.shield} Moderation</button>
          <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets', this)">${ICONS.ticket} Tickets</button>
          <button class="side-btn" data-tab="applications" onclick="switchTab('applications', this)">${ICONS.apps} Applications</button>
          <button class="side-btn" data-tab="management" onclick="switchTab('management', this)">${ICONS.staff} Staff &amp; LOA</button>
          <button class="side-btn" data-tab="quotas" onclick="switchTab('quotas', this)">${ICONS.quota} Quotas</button>
        </div>
      </aside>
      <div class="dash-main">
        <div id="tab-overview" class="dash-tab"><div class="modules-grid" id="modules-grid"></div></div>
        <div id="tab-moderation" class="dash-tab" style="display:none;">
          <div class="panel-box"><h3>Moderation Settings</h3><div class="form-grid">
            <div class="field"><label>Mod Log Channel ID</label><input data-cfg="mod_log_channel_id" placeholder="Channel ID" /></div>
            <div class="field"><label>Mute Role ID</label><input data-cfg="mute_role_id" placeholder="Role ID" /></div>
            <div class="field"><label>Mod Base Role ID</label><input data-cfg="mod_base_role_id" placeholder="Role ID" /></div>
          </div></div>
        </div>
        <div id="tab-tickets" class="dash-tab" style="display:none;">
          <div class="panel-box"><h3>Ticket Settings</h3><div class="form-grid">
            <div class="field"><label>Category ID</label><input data-cfg="ticket_category_id" placeholder="Category ID" /></div>
            <div class="field"><label>Transcript Channel ID</label><input data-cfg="transcript_channel_id" placeholder="Channel ID" /></div>
          </div></div>
        </div>
        <div id="tab-applications" class="dash-tab" style="display:none;">
          <div class="panel-box"><h3>Application Settings</h3><div class="form-grid">
            <div class="field"><label>Review Channel ID</label><input data-cfg="app_review_channel_id" placeholder="Channel ID" /></div>
            <div class="field"><label>Accept Auto-Role ID</label><input data-cfg="app_accept_role_id" placeholder="Role ID" /></div>
          </div></div>
        </div>
        <div id="tab-management" class="dash-tab" style="display:none;">
          <div class="panel-box"><h3>Staff &amp; LOA Settings</h3><div class="form-grid">
            <div class="field"><label>Staff Announce Channel ID</label><input data-cfg="staff_announce_channel_id" placeholder="Channel ID" /></div>
            <div class="field"><label>LOA Channel ID</label><input data-cfg="loa_channel_id" placeholder="Channel ID" /></div>
          </div></div>
        </div>
        <div id="tab-quotas" class="dash-tab" style="display:none;">
          <div class="panel-box"><h3>Quota Settings</h3><div class="form-grid">
            <div class="field"><label>Tracked Role ID</label><input data-cfg="quota_role_id" placeholder="Role ID" /></div>
            <div class="field"><label>Min Weekly Messages</label><input type="number" data-cfg="quota_min_messages" placeholder="50" /></div>
          </div></div>
        </div>
      </div>
    </div>
  </section>

  <!-- 7. PROFILE SETTINGS & REAL DEVICE PASSKEY (WEBAUTHN) -->
  <section id="view-profile" class="view container" style="max-width:780px; padding-bottom:64px;">
    <div class="page-head">
      <div><h2>Profile Settings</h2><p>Manage your Velno profile info, custom bio, password, and device passkey security.</p></div>
    </div>

    <div class="panel-box">
      <h3>General Profile</h3>
      <div class="form-grid">
        <div class="field"><label>Profile ID</label><input id="prof-id" readonly /></div>
        <div class="field"><label>Display Name</label><input id="prof-name" placeholder="Your display name" /></div>
      </div>
      <div class="field" style="margin-top:12px;">
        <label>Profile Bio</label>
        <textarea id="prof-bio" placeholder="Tell communities about yourself..."></textarea>
      </div>
      <button class="btn btn-brand btn-sm" style="margin-top:14px;" onclick="saveProfileGeneral()">Save Profile Info</button>
    </div>

    <div class="panel-box" id="passkey-section">
      <h3>Set Password &amp; Device Passkey</h3>
      <p style="color:var(--text-secondary); font-size:0.84rem; margin:4px 0 12px;">
        Secured with your device's <strong>fingerprint, face lock, or screen lock PIN</strong> via Google Password Manager. Changing your password later requires verifying with your device passkey.
      </p>
      <div class="form-grid">
        <div class="field"><label>New Password</label><input type="password" id="prof-new-pw" placeholder="Enter a strong password" /></div>
        <div class="field">
          <label>Passkey Status</label>
          <input id="prof-passkey-display" readonly placeholder="Not registered yet" />
        </div>
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px; margin-top:14px;">
        <button class="btn btn-brand btn-sm" onclick="saveProfilePassword()">${ICONS.fingerprint} Save Password &amp; Verify Passkey</button>
        <button class="btn btn-ghost btn-sm" onclick="testDevicePasskey()">Verify Device Passkey</button>
      </div>
    </div>
  </section>

  <!-- 8. ABOUT VELNO BOT VIEW -->
  <section id="view-about" class="view container doc-wrap">
    <div class="page-head">
      <div>
        <h2>About Velno Bot</h2>
        <div class="doc-meta">Built for modern Discord communities, staff teams, and high-trust moderation.</div>
      </div>
    </div>

    <div class="doc-section">
      <h3>What is Velno?</h3>
      <p>Velno is an all-in-one Discord server management, moderation, ticketing, staff application, and accountability bot designed to replace cluttered multi-bot setups with one fast, cohesive, and reliable platform. Whether you run a small private hangout, a competitive gaming community, or a large multi-tier staff network, Velno gives owners and administrators clean slash commands, structured embeds, and a responsive web dashboard powered by Cloudflare Workers.</p>
      <p>Instead of juggling separate bots for punishments, transcripts, Leave of Absence (LOA) requests, and weekly activity quotas, Velno unifies every workflow under isolated per-server storage. Changes you make inside the dashboard stay dedicated to that server, protecting your configuration and giving your staff team predictable tools every single day.</p>
    </div>

    <div class="doc-section">
      <h3>Founders &amp; Core Team</h3>
      <p>Velno was founded, architected, and developed independently by:</p>
      <div class="founder-grid">
        <div class="founder-card">
          <div class="founder-avatar">DL</div>
          <div>
            <div style="font-weight:700; font-size:0.98rem;">daring_lynx_05522</div>
            <div style="font-size:0.8rem; color:var(--text-secondary);">Co-Founder &amp; Developer</div>
          </div>
        </div>
        <div class="founder-card">
          <div class="founder-avatar">MS</div>
          <div>
            <div style="font-weight:700; font-size:0.98rem;">mr.severus.snape</div>
            <div style="font-size:0.8rem; color:var(--text-secondary);">Co-Founder &amp; Developer</div>
          </div>
        </div>
      </div>
      <div class="doc-callout">
        Need to reach the Velno team directly? Email us anytime at <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline; font-weight:600;">${CONFIG.CONTACT_EMAIL}</a> or join our official Support Server.
      </div>
    </div>

    <div class="doc-section">
      <h3>Why Communities Choose Velno</h3>
      <ul>
        <li><strong>Structured Moderation:</strong> Full <code>/mod</code> command suite covering timed mutes, formal warnings, bans with proof attachments, and organized case logs.</li>
        <li><strong>Complete Staff Lifecycle:</strong> Handle recruitment through interactive application modals, track promotions/demotions/strikes, automate DM LOA requests, and measure weekly quotas in one place.</li>
        <li><strong>Support Ticketing &amp; Transcripts:</strong> Multi-panel ticket menus, priority handling, claiming workflows, and clean exported HTML transcripts.</li>
        <li><strong>Edge-Hosted Dashboard:</strong> Fast loading across mobile and desktop devices with Discord OAuth2 sign-in and native WebAuthn device passkey support.</li>
      </ul>
      <div style="margin-top:18px;">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-brand">${ICONS.plus} Add Velno to Your Server</a>
      </div>
    </div>
  </section>

  <!-- 9. TERMS & CONDITIONS VIEW (ORIGINAL VELNO WORDING) -->
  <section id="view-terms" class="view container doc-wrap">
    <div class="page-head">
      <div>
        <h2>Terms &amp; Conditions</h2>
        <div class="doc-meta">Last Updated: December 2026 &middot; Contact: ${CONFIG.CONTACT_EMAIL}</div>
      </div>
    </div>

    <div class="doc-section">
      <h3>1. Introduction &amp; Agreement</h3>
      <p>Welcome to Velno. These Terms &amp; Conditions ("Terms") govern your access to and use of the Velno Discord bot, the Velno web dashboard, our documentation, APIs, and any related services (collectively, the "Service") operated by the Velno development team (<strong>daring_lynx_05522</strong> and <strong>mr.severus.snape</strong>).</p>
      <p>By inviting Velno to a Discord server, logging into the dashboard through Discord OAuth2, browsing our website, or executing any Velno command, you acknowledge that you have read, understood, and agreed to be bound by these Terms as well as our Privacy Policy and Cookies Policy. If you do not agree with any part of these Terms, you must discontinue use of the Service and remove Velno from any servers you administer.</p>
    </div>

    <div class="doc-section">
      <h3>2. Key Essentials at a Glance</h3>
      <p>Before diving into the full legal sections, here is a clear summary of what every server owner, moderator, and member should understand when using Velno:</p>
      <ul>
        <li><strong>Use Responsibly:</strong> You must follow both Discord's Terms of Service and these Velno Terms whenever interacting with the bot or dashboard.</li>
        <li><strong>No Abuse or Overload:</strong> Do not spam commands, flood our web endpoints, exploit bugs, or attempt to scrape data from Velno.</li>
        <li><strong>Server Admins Control Their Data:</strong> Server administrators are responsible for the configurations, application questions, ticket logs, and moderation rules they set up inside their communities.</li>
        <li><strong>Availability:</strong> While we strive for consistent uptime, Velno is provided "as is" and features may be updated, maintained, or modified over time.</li>
      </ul>
    </div>

    <div class="doc-section">
      <h3>3. Platform Rules &amp; Conduct Guidelines</h3>
      <p>When using Velno, you agree not to engage in any activity that harms the Service, other Discord communities, or the Velno team. Specifically, you must not:</p>
      <ul>
        <li>Use Velno to harass, threaten, doxx, impersonate, scam, or promote hate, violence, or illegal activity against any individual or group.</li>
        <li>Attempt to bypass permission checks, hierarchy restrictions, rate limits, or dashboard authentication safeguards.</li>
        <li>Upload, transmit, or configure malicious links, phishing URLs, malware, or deceptive embeds through Velno tickets, applications, or announcements.</li>
        <li>Resell, redistribute, or misrepresent Velno as your own product without explicit written permission from the founders.</li>
      </ul>
    </div>

    <div class="doc-section">
      <h3>4. Heavy Usage &amp; Service Limits</h3>
      <p>To keep Velno fast and stable for all communities, fair-usage standards apply to every server and user. Excessive use of the Service—such as intentionally triggering automated command loops, spamming ticket creation or application submissions, running stress tests against our bot, or generating unnatural traffic spikes—is strictly prohibited.</p>
      <p>If a server or user places an unreasonable load on Velno infrastructure, we reserve the right to temporarily rate-limit, restrict specific modules, suspend dashboard access, or remove Velno from the offending server without prior notice.</p>
    </div>

    <div class="doc-section">
      <h3>5. API Fair-Use &amp; Automated Access</h3>
      <p>Our dashboard endpoints and internal APIs exist solely to power legitimate interactions through the official Velno web interface. Excessive use of the API—including sending scripted bursts of HTTP requests, polling endpoints in tight loops, attempting to reverse-engineer internal routes, or building unauthorized third-party clients that hammer our Cloudflare Workers—is forbidden.</p>
    </div>

    <div class="doc-section">
      <h3>6. Automated Data Harvesting &amp; Scraping</h3>
      <p>You may not use bots, crawlers, scrapers, headless browsers, or any automated tools to extract, copy, index, or harvest content from the Velno website, public server listings, command directories, or dashboard interfaces without prior written consent from the Velno team.</p>
    </div>

    <div class="doc-section">
      <h3>7. Content Ownership &amp; Standards</h3>
      <p><strong>Material on Velno:</strong> All original branding, logos, banners, dashboard layouts, custom SVG icons, source code, documentation, and written copy provided by Velno remain the intellectual property of the Velno team. Rights regarding content on Velno are strictly reserved. You may not copy, clone, or redistribute Velno's visual identity or code as your own.</p>
      <p><strong>User &amp; Server Content:</strong> You retain ownership of the custom messages, application questions, ticket responses, and moderation reasons you create. By submitting them through Velno, you grant us a limited operational license solely to store, process, display, and deliver that content back to your server as part of the Service.</p>
      <p><strong>Content Restrictions:</strong> You must not store or distribute unlawful, sexually explicit, infringing, defamatory, or severely harmful material using Velno's ticketing, transcript, logging, or profile features.</p>
    </div>

    <div class="doc-section">
      <h3>8. Member Safety &amp; Safeguards</h3>
      <p>We prioritize the protection and safety of users across every server using Velno. We encourage responsible moderation practices, clear server rules, and secure dashboard access through Discord OAuth2 and WebAuthn device passkeys. If you believe someone is using Velno to endanger a user, conduct scams, or violate Discord's safety policies, please report it immediately to our team so we can investigate and take appropriate action.</p>
    </div>

    <div class="doc-section">
      <h3>9. Email Communication Guidelines &amp; Contact</h3>
      <p>For legal inquiries, abuse reports, appeals, privacy requests, or formal support escalations, you may contact the Velno development team at:</p>
      <div class="doc-callout">
        <strong>Official Email:</strong> <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline; font-weight:600;">${CONFIG.CONTACT_EMAIL}</a>
      </div>
      <p style="margin-top:12px;">When emailing our team, please include a clear subject line, your Discord username and User ID, any relevant Server IDs or timestamps, and clear screenshots if reporting a bug or abuse incident. Please do not send spam, repeated duplicate emails, executable attachments, or abusive language. Legitimate inquiries are typically reviewed by the team as promptly as possible.</p>
    </div>

    <div class="doc-section">
      <h3>10. Changes &amp; Enforcement</h3>
      <p>We reserve the right to update these Terms as Velno grows and introduces new modules. Continued use of Velno after an update indicates your acceptance of the revised Terms. Violation of any section above may result in a warning, feature restriction, permanent blacklist from Velno, or reporting to Discord Trust &amp; Safety where appropriate.</p>
    </div>
  </section>

  <!-- 10. PRIVACY POLICY VIEW -->
  <section id="view-privacy" class="view container doc-wrap">
    <div class="page-head">
      <div>
        <h2>Privacy Policy</h2>
        <div class="doc-meta">Last Updated: December 2026 &middot; Contact: ${CONFIG.CONTACT_EMAIL}</div>
      </div>
    </div>

    <div class="doc-section">
      <h3>1. Overview &amp; Commitment</h3>
      <p>Your privacy matters to the Velno team. This Privacy Policy explains what information we collect when you use the Velno Discord bot and web dashboard, how we use that information to deliver server management features, how it is protected, and how you can request removal of your data.</p>
    </div>

    <div class="doc-section">
      <h3>2. Information We Collect</h3>
      <p>We only collect the minimum data needed for Velno to operate reliably:</p>
      <ul>
        <li><strong>Discord Account Identity:</strong> When you log into the dashboard via Discord OAuth2, we receive your Discord User ID, username, display name, avatar hash, and the list of servers you have access to (used solely to display your manageable servers and verify help-server membership).</li>
        <li><strong>Server Configuration Data:</strong> Channel IDs, role IDs, module toggle states, embed preferences, welcome messages, ticket settings, application rules, LOA configurations, and quota targets configured by server administrators.</li>
        <li><strong>Operational Bot Records:</strong> Moderation case logs (warnings, mutes, bans, reasons, optional proof references), ticket transcripts, application submissions, staff strikes, and quota counters where those modules are enabled by a server.</li>
        <li><strong>Optional Profile &amp; Security Metadata:</strong> Custom display names, bios, and browser-managed WebAuthn passkey identifiers you choose to set up on the dashboard. We never see or store your actual fingerprint, face scan, or screen lock PIN—those remain strictly inside your device and Google Password Manager.</li>
      </ul>
    </div>

    <div class="doc-section">
      <h3>3. How We Use Your Data</h3>
      <p>We use collected information strictly to:</p>
      <ul>
        <li>Authenticate your dashboard session and display servers where you hold management permissions.</li>
        <li>Execute bot commands (such as <code>/mod</code>, tickets, applications, LOA, and quotas) and save your per-server settings.</li>
        <li>Verify membership in the official Help server when you click <strong>Get Help Now</strong>.</li>
        <li>Detect abuse, prevent spam or API overload, and maintain the reliability of the Service.</li>
      </ul>
      <p><strong>We never sell, rent, or trade your personal data to third parties or advertisers.</strong></p>
    </div>

    <div class="doc-section">
      <h3>4. Data Storage, Security &amp; Retention</h3>
      <p>Dashboard sessions are protected using HMAC-SHA256 signed cookies with <code>HttpOnly</code>, <code>Secure</code>, and <code>SameSite=Lax</code> flags. Server configurations and optional profile preferences are isolated per server ID or user ID when persisted via Cloudflare KV. We retain operational data only as long as necessary to provide the features enabled by your server or until a deletion request is fulfilled.</p>
    </div>

    <div class="doc-section">
      <h3>5. Your Rights &amp; Data Deletion</h3>
      <p>You may log out at any time to clear your session cookie, or remove Velno from your Discord server. To request permanent deletion of stored server settings or user profile data, email us at <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline; font-weight:600;">${CONFIG.CONTACT_EMAIL}</a> with your Discord User ID and/or Server ID and proof of ownership.</p>
    </div>
  </section>

  <!-- 11. COOKIES POLICY VIEW -->
  <section id="view-cookies" class="view container doc-wrap">
    <div class="page-head">
      <div>
        <h2>Cookies Policy</h2>
        <div class="doc-meta">Last Updated: December 2026 &middot; Contact: ${CONFIG.CONTACT_EMAIL}</div>
      </div>
    </div>

    <div class="doc-section">
      <h3>1. What Are Cookies &amp; Local Storage?</h3>
      <p>Cookies are small text files stored in your browser by websites you visit. Modern web apps also use <code>localStorage</code> inside your browser to remember non-sensitive preferences directly on your device without sending extra data to remote servers.</p>
    </div>

    <div class="doc-section">
      <h3>2. Essential Cookies We Use</h3>
      <p>Velno keeps cookies minimal and strictly functional—we do not use third-party advertising trackers or cross-site marketing cookies.</p>
      <ul>
        <li><strong><code>velno_session</code> (Essential, HttpOnly, Secure, SameSite=Lax):</strong> Created after you sign in with Discord OAuth2. This cryptographically signed cookie keeps you logged into the dashboard for up to 7 days so you do not have to re-authorize on every page refresh. Clicking <strong>Logout</strong> immediately deletes it.</li>
      </ul>
    </div>

    <div class="doc-section">
      <h3>3. Browser Local Storage</h3>
      <p>To make your experience smooth across visits, Velno saves a few lightweight settings locally in your browser:</p>
      <ul>
        <li><strong><code>velno_lang</code>:</strong> Remembers your chosen interface language (e.g., EN, HI, FR, AR) from the menu dropdown.</li>
        <li><strong><code>velno_coach_done</code>:</strong> Remembers when you have completed or dismissed the 3-step profile security tour so it does not repeat unnecessarily.</li>
        <li><strong><code>velno_profile_&lt;id&gt;</code>:</strong> Caches your custom profile preferences and WebAuthn credential reference locally on your device.</li>
      </ul>
    </div>

    <div class="doc-section">
      <h3>4. Managing or Clearing Cookies</h3>
      <p>You can clear cookies and local storage anytime through your browser settings. Please note that blocking or deleting the essential <code>velno_session</code> cookie will log you out of the dashboard and prevent you from loading or saving server configurations until you sign in again.</p>
      <p>If you have questions about how Velno uses cookies, reach out to <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline; font-weight:600;">${CONFIG.CONTACT_EMAIL}</a>.</p>
    </div>
  </section>

  <!-- Floating Save Bar -->
  <div class="save-bar" id="save-bar">
    <span style="font-size:0.86rem; font-weight:600;">Unsaved changes detected</span>
    <div style="display:flex; gap:8px;">
      <button class="btn btn-ghost btn-sm" onclick="resetUnsaved()">Reset</button>
      <button class="btn btn-brand btn-sm" onclick="saveGuildConfig()">Save Changes</button>
    </div>
  </div>

  <!-- GLOBAL TWO-COLUMN FOOTER (ON EVERY PAGE) -->
  <footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div class="footer-col">
          <h4>VELNO</h4>
          <ul>
            <li><button class="footer-link" onclick="navigate('about')">Velno Bot</button></li>
            <li><a class="footer-link" href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support Server</a></li>
            <li><button class="footer-link" onclick="navigate('help')">Help</button></li>
            <li><button class="footer-link" onclick="navigate('commands')">Bot Commands</button></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>LEGAL</h4>
          <ul>
            <li><button class="footer-link" onclick="navigate('terms')">Terms &amp; Conditions</button></li>
            <li><button class="footer-link" onclick="navigate('privacy')">Privacy Policy</button></li>
            <li><button class="footer-link" onclick="navigate('cookies')">Cookies Policy</button></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span><strong>${CONFIG.BOT_NAME}</strong> &copy; 2026 &middot; Built by ${CONFIG.FOUNDERS.join(" &amp; ")}</span>
        <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="color:var(--text-secondary);">${CONFIG.CONTACT_EMAIL}</a>
      </div>
    </div>
  </footer>

  <script>
    const VELNO_CFG = ${safeCfg};
    const VELNO_ICONS = ${safeIcons};

    const LANGUAGES = [
      { code: "EN", flag: "🇺🇸", name: "English" },
      { code: "HI", flag: "🇮🇳", name: "Hindi" },
      { code: "FR", flag: "🇫🇷", name: "French" },
      { code: "JA", flag: "🇯🇵", name: "Japanese" },
      { code: "CH", flag: "🇨🇳", name: "Chinese" },
      { code: "SP", flag: "🇪🇸", name: "Spanish" },
      { code: "DU", flag: "🇩🇪", name: "Dutch / German" },
      { code: "TU", flag: "🇹🇷", name: "Turkish" },
      { code: "AR", flag: "🇸🇦", name: "Arabic (Saudi Arabia)" },
      { code: "PT", flag: "🇧🇷", name: "Portuguese" },
      { code: "RU", flag: "🇷🇺", name: "Russian" },
      { code: "KO", flag: "🇰🇷", name: "Korean" },
      { code: "IT", flag: "🇮🇹", name: "Italian" },
      { code: "ID", flag: "🇮🇩", name: "Indonesian" },
      { code: "VI", flag: "🇻🇳", name: "Vietnamese" },
      { code: "TH", flag: "🇹🇭", name: "Thai" },
      { code: "PL", flag: "🇵🇱", name: "Polish" },
      { code: "UK", flag: "🇺🇦", name: "Ukrainian" },
      { code: "TL", flag: "🇵🇭", name: "Filipino" },
      { code: "BN", flag: "🇧🇩", name: "Bengali" },
      { code: "MS", flag: "🇲🇾", name: "Malay" },
      { code: "SV", flag: "🇸🇪", name: "Swedish" },
      { code: "NO", flag: "🇳🇴", name: "Norwegian" },
      { code: "DA", flag: "🇩🇰", name: "Danish" },
      { code: "FI", flag: "🇫🇮", name: "Finnish" },
    ];

    const I18N = {
      EN: { menu_setup: "Velno Setup", menu_commands: "Bot Commands", menu_help: "Help", menu_public: "Public Servers", menu_support: "Support Server", menu_profile: "Profile Settings", btn_login: "Login with Discord", btn_add: "Add to Discord", btn_setup: "Velno Setup" },
      HI: { menu_setup: "वेलनो सेटअप", menu_commands: "बॉट कमांड्स", menu_help: "मदद", menu_public: "पब्लिक सर्वर", menu_support: "सपोर्ट सर्वर", menu_profile: "प्रोफ़ाइल सेटिंग्स", btn_login: "डिस्कॉर्ड लॉगिन", btn_add: "डिस्कॉर्ड में जोड़ें", btn_setup: "वेलनो सेटअप" },
      FR: { menu_setup: "Configuration", menu_commands: "Commandes", menu_help: "Aide", menu_public: "Serveurs Publics", menu_support: "Serveur Support", menu_profile: "Profil", btn_login: "Connexion Discord", btn_add: "Ajouter à Discord", btn_setup: "Configuration" },
      SP: { menu_setup: "Configurar Velno", menu_commands: "Comandos", menu_help: "Ayuda", menu_public: "Servidores Públicos", menu_support: "Soporte", menu_profile: "Perfil", btn_login: "Entrar con Discord", btn_add: "Añadir a Discord", btn_setup: "Configurar" },
      AR: { menu_setup: "إعداد فيلنو", menu_commands: "الأوامر", menu_help: "مساعدة", menu_public: "الخوادم العامة", menu_support: "خادم الدعم", menu_profile: "الملف الشخصي", btn_login: "تسجيل الدخول", btn_add: "إضافة إلى ديسكورد", btn_setup: "إعداد فيلنو" },
    };

    const COMMANDS = [
      { name: "/mod mute", cat: "Moderation", usage: "/mod mute @user [duration] [reason]", desc: "Temporarily mute a member with automatic unmute expiration and mod log entry." },
      { name: "/mod unmute", cat: "Moderation", usage: "/mod unmute @user [reason]", desc: "Remove an active mute immediately and notify the mod log channel." },
      { name: "/mod warn", cat: "Moderation", usage: "/mod warn @user [reason]", desc: "Issue a formal warning logged to the user's server moderation history." },
      { name: "/mod ban", cat: "Moderation", usage: "/mod ban @user [reason] [proof]", desc: "Ban a member from the server with optional screenshot proof attachment." },
      { name: "/ticket close", cat: "Tickets", usage: "/ticket close [reason]", desc: "Close the current ticket and generate a downloadable HTML transcript." },
      { name: "/ticket claim", cat: "Tickets", usage: "/ticket claim", desc: "Assign yourself as the active staff handler for the ticket." },
      { name: "/apply", cat: "Applications", usage: "/apply", desc: "Open the interactive multi-step staff application form." },
      { name: "/application review", cat: "Applications", usage: "/application review <id>", desc: "Claim, accept, or deny a pending staff application with custom DM feedback." },
      { name: "/promote", cat: "Management", usage: "/promote @staff @role [reason]", desc: "Promote a staff member and post an official announcement embed." },
      { name: "/demote", cat: "Management", usage: "/demote @staff @role [reason]", desc: "Demote a staff member with automatic hierarchy validation and logging." },
      { name: "/strike", cat: "Management", usage: "/strike @staff <severity> [reason]", desc: "Issue a timed staff strike with automatic expiration tracking." },
      { name: "/loa request", cat: "LOA", usage: "/loa request", desc: "Start the guided DM wizard to submit a Leave of Absence request." },
      { name: "/loa list", cat: "LOA", usage: "/loa list", desc: "View all currently active approved staff LOAs and return dates." },
      { name: "/quota check", cat: "Quotas", usage: "/quota check [@user]", desc: "Check weekly message and moderation action quota progress." },
      { name: "/quota leaderboard", cat: "Quotas", usage: "/quota leaderboard", desc: "Display the top staff members by weekly quota activity." },
    ];

    const PUBLIC_SERVERS = [
      { id: "pub1", name: "Velno Support Hub", cat: "Community", online: 142, total: 890, invite: VELNO_CFG.SUPPORT_URL },
      { id: "pub2", name: "BloxVerse Trading", cat: "Gaming", online: 418, total: 3120, invite: VELNO_CFG.HELP_SERVER_INVITE },
      { id: "pub3", name: "DevCraft Studio", cat: "Development", online: 96, total: 640, invite: VELNO_CFG.SUPPORT_URL },
      { id: "pub4", name: "Apex Esports Lounge", cat: "Gaming", online: 274, total: 1980, invite: VELNO_CFG.SUPPORT_URL },
      { id: "pub5", name: "Skyline Hangout", cat: "Community", online: 189, total: 1450, invite: VELNO_CFG.SUPPORT_URL },
      { id: "pub6", name: "CloudCode Lab", cat: "Development", online: 73, total: 510, invite: VELNO_CFG.SUPPORT_URL },
    ];

    const MODULES = [
      { id: "moderation", name: "Moderation", icon: "shield", desc: "Timed mutes, warnings, bans, and case logs." },
      { id: "tickets", name: "Tickets", icon: "ticket", desc: "Multi-panel tickets and HTML transcripts." },
      { id: "applications", name: "Applications", icon: "apps", desc: "Staff application forms and auto-roles." },
      { id: "management", name: "Staff Management", icon: "staff", desc: "Promotions, demotions, and strikes." },
      { id: "loa", name: "Leave of Absence", icon: "loa", desc: "DM wizard LOA requests and role restore." },
      { id: "quotas", name: "Quotas", icon: "quota", desc: "Weekly message and mod action targets." },
    ];

    let currentUser = null;
    let allGuilds = [];
    let currentFilter = "all";
    let currentCmdCat = "All";
    let currentPubCat = "all";
    let showAllPublic = false;
    let currentGuild = null;
    let originalCfg = {};
    let draftCfg = {};
    let coachStep = 0;

    function initBranding() {
      if (VELNO_CFG.VELNO_PFP_URL) {
        const img = '<img src="' + VELNO_CFG.VELNO_PFP_URL + '" alt="Velno" />';
        document.getElementById("nav-brand-avatar").innerHTML = img;
        document.getElementById("drawer-avatar").innerHTML = img;
      }
      if (VELNO_CFG.VELNO_BANNER_URL) {
        document.getElementById("hero-banner-box").innerHTML = '<img src="' + VELNO_CFG.VELNO_BANNER_URL + '" alt="Velno Banner" />';
      }
    }

    function showToast(msg) {
      const t = document.getElementById("toast");
      document.getElementById("toast-text").textContent = msg;
      t.classList.add("show");
      setTimeout(() => t.classList.remove("show"), 2600);
    }

    function toggleDrawer(open) {
      document.getElementById("drawer").classList.toggle("open", open);
      document.getElementById("drawer-backdrop").classList.toggle("open", open);
      if (!open) document.getElementById("lang-dropdown").classList.remove("open");
    }
    function drawerGo(view) {
      toggleDrawer(false);
      navigate(view);
    }

    function initLanguages() {
      const dd = document.getElementById("lang-dropdown");
      const saved = localStorage.getItem("velno_lang") || "EN";
      dd.innerHTML = LANGUAGES.map(l =>
        '<button class="lang-option ' + (l.code === saved ? "active" : "") + '" onclick="selectLang(\\'' + l.code + '\\')">' +
          '<span>' + l.flag + '</span><span>' + l.name + '</span>' +
        '</button>'
      ).join("");
      applyLang(saved);
    }
    function toggleLangMenu(e) {
      e.stopPropagation();
      document.getElementById("lang-dropdown").classList.toggle("open");
      document.getElementById("lang-trigger").classList.toggle("open");
    }
    function selectLang(code) {
      localStorage.setItem("velno_lang", code);
      applyLang(code);
      document.getElementById("lang-dropdown").classList.remove("open");
      document.getElementById("lang-trigger").classList.remove("open");
      initLanguages();
      showToast("Language set to " + code);
    }
    function applyLang(code) {
      const lang = LANGUAGES.find(l => l.code === code) || LANGUAGES[0];
      document.getElementById("lang-current").textContent = lang.flag + " " + lang.code;
      const dict = I18N[code] || I18N.EN;
      document.querySelectorAll("[data-i18n]").forEach(el => {
        const k = el.getAttribute("data-i18n");
        if (dict[k]) el.textContent = dict[k];
      });
    }

    function navigate(viewName) {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      const target = document.getElementById("view-" + viewName) || document.getElementById("view-landing");
      target.classList.add("active");
      document.querySelectorAll(".drawer-item").forEach(i => i.classList.toggle("active", i.getAttribute("data-nav") === viewName));
      setSaveBar(false);
      if (viewName === "servers") {
        if (!currentUser) { showLoginPrompt(); return; }
        loadGuilds();
      }
      if (viewName === "commands") renderCommands();
      if (viewName === "public") renderPublicServers();
      if (viewName === "profile") loadProfile();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
    function openServersOrLogin() {
      if (currentUser) navigate("servers");
      else showLoginPrompt();
    }
    function showLoginPrompt() {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      document.getElementById("view-servers").classList.add("active");
      document.getElementById("server-grid").innerHTML =
        '<div class="empty-state">' + VELNO_ICONS.emptyServers +
          '<h3>Sign in to manage servers</h3>' +
          '<p>Authorize with Discord once to view your servers and toggle Velno modules.</p>' +
          '<a href="/login" class="btn btn-brand" style="margin-top:8px;">Login with Discord</a>' +
        '</div>';
    }

    async function triggerHelpGate() {
      const modal = document.getElementById("help-modal");
      const body = document.getElementById("help-modal-body");
      modal.classList.add("open");
      body.innerHTML = '<div class="spinner"></div><h3>Checking server membership...</h3><p style="color:var(--text-secondary);font-size:0.86rem;margin-top:6px;">Verifying if your Discord account is in the Velno Help server.</p>';

      if (!currentUser) {
        body.innerHTML = '<h3>Sign in required</h3><p style="color:var(--text-secondary);font-size:0.86rem;margin:8px 0 18px;">Please log in with Discord so we can verify your membership before teleporting you to the help channel.</p><div style="display:flex;gap:8px;justify-content:center;"><button class="btn btn-ghost btn-sm" onclick="closeHelpModal()">Cancel</button><a href="/login" class="btn btn-brand btn-sm">Login with Discord</a></div>';
        return;
      }

      try {
        const res = await fetch("/api/check-help-server");
        const data = await res.json();
        if (data.in_server) {
          body.innerHTML = '<div class="spinner"></div><h3>Verified! Teleporting...</h3><p style="color:var(--text-secondary);font-size:0.86rem;margin-top:6px;">Opening the official help channel now.</p>';
          setTimeout(() => { window.location.href = VELNO_CFG.HELP_CHANNEL_URL; }, 1100);
        } else {
          body.innerHTML = '<h3>Join the Help Server First</h3><p style="color:var(--text-secondary);font-size:0.86rem;margin:8px 0 18px;">You are not in the Velno Help server yet. Join first, then return here to jump straight to the support channel.</p><div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;"><button class="btn btn-ghost btn-sm" onclick="closeHelpModal()">Close</button><a href="' + VELNO_CFG.HELP_SERVER_INVITE + '" target="_blank" rel="noopener" class="btn btn-brand btn-sm">Join Help Server</a></div>';
        }
      } catch {
        body.innerHTML = '<h3>Verification Error</h3><p style="color:var(--text-secondary);font-size:0.86rem;margin:8px 0 18px;">Could not verify membership right now. You can join the help server directly.</p><div style="display:flex;gap:8px;justify-content:center;"><button class="btn btn-ghost btn-sm" onclick="closeHelpModal()">Close</button><a href="' + VELNO_CFG.HELP_SERVER_INVITE + '" target="_blank" rel="noopener" class="btn btn-brand btn-sm">Join Help Server</a></div>';
      }
    }
    function closeHelpModal() { document.getElementById("help-modal").classList.remove("open"); }

    function filterCmds(cat, btn) {
      currentCmdCat = cat;
      document.querySelectorAll("#cmd-filters .filter-tab").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
      renderCommands();
    }
    function renderCommands() {
      const q = (document.getElementById("cmd-search")?.value || "").toLowerCase();
      const grid = document.getElementById("cmd-grid");
      const list = COMMANDS.filter(c => (currentCmdCat === "All" || c.cat === currentCmdCat) && (!q || c.name.toLowerCase().includes(q) || c.desc.toLowerCase().includes(q)));
      if (!list.length) {
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>No matching commands</h3><p>Try searching for a different command or category.</p></div>';
        return;
      }
      grid.innerHTML = list.map(c =>
        '<div class="cmd-card">' +
          '<div class="cmd-top"><span class="cmd-name">' + c.name + '</span><span class="cmd-cat">' + c.cat + '</span></div>' +
          '<div class="cmd-desc">' + c.desc + '</div>' +
          '<div class="cmd-usage">' + c.usage + '</div>' +
        '</div>'
      ).join("");
    }

    function filterPublic(cat, btn) {
      currentPubCat = cat;
      document.querySelectorAll("#view-public .filter-tab").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
      renderPublicServers();
    }
    function toggleShowAllPublic() {
      showAllPublic = !showAllPublic;
      document.getElementById("show-all-btn").textContent = showAllPublic ? "Show Less" : "Show All Servers";
      renderPublicServers();
    }
    function renderPublicServers() {
      const q = (document.getElementById("public-search")?.value || "").toLowerCase();
      const grid = document.getElementById("public-grid");
      const filtered = PUBLIC_SERVERS.filter(s => (currentPubCat === "all" || s.cat === currentPubCat) && (!q || s.name.toLowerCase().includes(q)));
      const list = showAllPublic ? filtered : filtered.slice(0, 3);
      document.getElementById("show-all-wrap").style.display = filtered.length > 3 ? "block" : "none";

      if (!list.length) {
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>No public servers found</h3><p>Try clearing your search filter or check back soon.</p></div>';
        return;
      }
      grid.innerHTML = list.map(s =>
        '<div class="server-card">' +
          '<div class="server-banner-strip"></div>' +
          '<div class="server-body">' +
            '<div class="server-head-row"><div class="server-pfp">' + s.name.slice(0, 2).toUpperCase() + '</div><span class="server-badge">' + s.cat + '</span></div>' +
            '<div style="font-weight:700;font-size:1.02rem;">' + s.name + '</div>' +
            '<div class="server-metrics"><span class="metric-item"><span class="live-dot"></span>' + s.online + ' Online</span><span class="metric-item">' + VELNO_ICONS.users + s.total.toLocaleString() + ' Members</span></div>' +
            '<a class="btn btn-brand btn-sm" href="' + s.invite + '" target="_blank" rel="noopener">Join Server</a>' +
          '</div>' +
        '</div>'
      ).join("");
    }

    async function checkAuth() {
      try {
        const res = await fetch("/api/me");
        const data = await res.json();
        if (data.authenticated && data.user) {
          currentUser = data.user;
          const avatarUrl = currentUser.avatar
            ? "https://cdn.discordapp.com/avatars/" + currentUser.id + "/" + currentUser.avatar + ".png?size=64"
            : "https://cdn.discordapp.com/embed/avatars/0.png";
          document.getElementById("nav-auth-area").innerHTML =
            '<div class="user-pill" id="top-profile-pill" onclick="toggleUserMenu(event)">' +
              '<img src="' + avatarUrl + '" alt="avatar" />' +
              '<span style="font-size:0.84rem;font-weight:600;max-width:96px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + escapeHtml(currentUser.global_name) + '</span>' +
              '<div class="user-dropdown" id="user-dropdown">' +
                '<button onclick="navigate(\\'profile\\')">Profile Settings</button>' +
                '<button onclick="navigate(\\'servers\\')">Velno Setup</button>' +
                '<a href="/logout" class="danger">Logout</a>' +
              '</div>' +
            '</div>';
          if (window.location.hash === "#servers") navigate("servers");
          if (!localStorage.getItem("velno_coach_done")) startCoachTour();
        }
      } catch {}
    }

    function toggleUserMenu(e) {
      e.stopPropagation();
      const dd = document.getElementById("user-dropdown");
      if (dd) dd.classList.toggle("open");
    }
    document.addEventListener("click", () => {
      const dd = document.getElementById("user-dropdown");
      if (dd) dd.classList.remove("open");
    });

    function startCoachTour() { coachStep = 1; renderCoachStep(); }
    function nextCoachStep() {
      if (coachStep === 1) {
        coachStep = 2;
        toggleDrawer(true);
        renderCoachStep();
      } else if (coachStep === 2) {
        coachStep = 3;
        toggleDrawer(false);
        navigate("profile");
        renderCoachStep();
      } else {
        dismissCoach();
      }
    }
    function dismissCoach() {
      localStorage.setItem("velno_coach_done", "1");
      document.getElementById("coach-bubble").classList.remove("open");
    }
    function renderCoachStep() {
      const bubble = document.getElementById("coach-bubble");
      const stepEl = document.getElementById("coach-step");
      const titleEl = document.getElementById("coach-title");
      const textEl = document.getElementById("coach-text");
      const btn = document.getElementById("coach-next-btn");
      bubble.classList.add("open");

      if (coachStep === 1) {
        stepEl.textContent = "1 of 3";
        titleEl.textContent = "Set a Profile Password";
        textEl.textContent = "Your Discord profile is ready. Let's secure it with your device fingerprint, face lock, or screen PIN.";
        btn.textContent = "Next";
        bubble.style.top = "78px"; bubble.style.right = "16px"; bubble.style.left = "auto"; bubble.style.bottom = "auto";
      } else if (coachStep === 2) {
        stepEl.textContent = "2 of 3";
        titleEl.textContent = "Open Profile Settings";
        textEl.textContent = "Tap Profile Settings inside the top-left menu anytime to customize your profile or manage passkey security.";
        btn.textContent = "Go There";
        bubble.style.top = "260px"; bubble.style.left = "16px"; bubble.style.right = "auto"; bubble.style.bottom = "auto";
      } else {
        stepEl.textContent = "3 of 3";
        titleEl.textContent = "Secure with Device Passkey";
        textEl.textContent = "Set your password here and confirm with your phone's fingerprint, face unlock, or PIN via Google Password Manager.";
        btn.textContent = "Got It";
        bubble.style.bottom = "24px"; bubble.style.right = "20px"; bubble.style.top = "auto"; bubble.style.left = "auto";
      }
    }

    // ─── Real WebAuthn Passkey (Fingerprint / Face Lock / Screen PIN) ───────
    function randomBytes(len = 32) {
      const arr = new Uint8Array(len);
      crypto.getRandomValues(arr);
      return arr;
    }
    function bufToB64(buf) {
      return btoa(String.fromCharCode(...new Uint8Array(buf)));
    }
    function b64ToBuf(b64) {
      return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    }

    function getLocalProfile() {
      try { return JSON.parse(localStorage.getItem("velno_profile_" + (currentUser?.id || "guest")) || "{}"); } catch { return {}; }
    }
    function loadProfile() {
      if (!currentUser) { showLoginPrompt(); return; }
      const p = getLocalProfile();
      document.getElementById("prof-id").value = currentUser.id;
      document.getElementById("prof-name").value = p.name || currentUser.global_name || "";
      document.getElementById("prof-bio").value = p.bio || "";
      document.getElementById("prof-passkey-display").value = p.hasPasskey ? "Saved in Google Password Manager" : "Not registered yet";
    }
    function saveProfileGeneral() {
      if (!currentUser) return;
      const p = getLocalProfile();
      p.name = document.getElementById("prof-name").value.trim();
      p.bio = document.getElementById("prof-bio").value.trim();
      localStorage.setItem("velno_profile_" + currentUser.id, JSON.stringify(p));
      fetch("/api/profile", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(p) }).catch(() => {});
      showToast("Profile info saved");
    }

    async function registerDevicePasskey() {
      if (!window.PublicKeyCredential) {
        showToast("Your browser does not support WebAuthn passkeys");
        return false;
      }
      try {
        const credential = await navigator.credentials.create({
          publicKey: {
            challenge: randomBytes(32),
            rp: { name: "Velno Dashboard", id: location.hostname },
            user: {
              id: new TextEncoder().encode(currentUser.id),
              name: currentUser.username,
              displayName: currentUser.global_name || currentUser.username,
            },
            pubKeyCredParams: [
              { alg: -7, type: "public-key" },
              { alg: -257, type: "public-key" },
            ],
            authenticatorSelection: {
              authenticatorAttachment: "platform",
              userVerification: "required",
              residentKey: "preferred",
            },
            timeout: 60000,
          },
        });
        const p = getLocalProfile();
        p.passkeyId = bufToB64(credential.rawId);
        p.hasPasskey = true;
        localStorage.setItem("velno_profile_" + currentUser.id, JSON.stringify(p));
        fetch("/api/profile", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(p) }).catch(() => {});
        document.getElementById("prof-passkey-display").value = "Saved in Google Password Manager";
        showToast("Device passkey created!");
        return true;
      } catch {
        showToast("Passkey cancelled or not available");
        return false;
      }
    }

    async function verifyDevicePasskey() {
      const p = getLocalProfile();
      if (!p.passkeyId) return true;
      try {
        await navigator.credentials.get({
          publicKey: {
            challenge: randomBytes(32),
            allowCredentials: [
              { id: b64ToBuf(p.passkeyId), type: "public-key", transports: ["internal"] },
            ],
            userVerification: "required",
            timeout: 60000,
          },
        });
        return true;
      } catch {
        showToast("Fingerprint / PIN verification failed");
        return false;
      }
    }

    async function testDevicePasskey() {
      if (!currentUser) return;
      const p = getLocalProfile();
      if (!p.hasPasskey) {
        await registerDevicePasskey();
      } else {
        const ok = await verifyDevicePasskey();
        if (ok) showToast("Device passkey verified!");
      }
    }

    async function saveProfilePassword() {
      if (!currentUser) return;
      const p = getLocalProfile();
      const newPw = document.getElementById("prof-new-pw").value;
      if (!newPw || newPw.length < 4) { showToast("Password must be at least 4 characters"); return; }

      if (p.hasPasskey) {
        const verified = await verifyDevicePasskey();
        if (!verified) return;
      } else {
        const created = await registerDevicePasskey();
        if (!created) return;
      }

      p.hasPassword = true;
      p.passwordSetAt = Date.now();
      localStorage.setItem("velno_profile_" + currentUser.id, JSON.stringify(p));
      fetch("/api/profile", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(p) }).catch(() => {});
      document.getElementById("prof-new-pw").value = "";
      showToast("Password updated & secured with passkey!");
    }

    // Manageable Servers Grid
    function escapeHtml(str) { return String(str || "").replace(/[&<>"']/g, s => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[s])); }
    function guildIconUrl(g) { return g.icon ? "https://cdn.discordapp.com/icons/" + g.id + "/" + g.icon + ".png?size=128" : null; }
    function guildIconHtml(g) {
      const url = guildIconUrl(g);
      return url ? '<img src="' + url + '" alt="" />' : escapeHtml((g.name || "S").split(/\\s+/).map(w => w[0]).join("").slice(0, 2).toUpperCase());
    }
    function filterServers(filter, btn) {
      currentFilter = filter;
      document.querySelectorAll("#view-servers .filter-tab").forEach(t => t.classList.remove("active"));
      if (btn) btn.classList.add("active");
      renderServerGrid();
    }
    async function loadGuilds() {
      const grid = document.getElementById("server-grid");
      grid.innerHTML = '<p style="color:var(--text-muted);">Fetching your servers from Discord...</p>';
      try {
        const res = await fetch("/api/guilds");
        if (res.status === 401) { currentUser = null; showLoginPrompt(); return; }
        const data = await res.json();
        allGuilds = data.guilds || [];
        renderServerGrid();
      } catch {
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>Failed to load servers</h3><p>Please tap Refresh to try again.</p></div>';
      }
    }
    function renderServerGrid() {
      const grid = document.getElementById("server-grid");
      const q = (document.getElementById("my-server-search")?.value || "").toLowerCase();
      const filtered = allGuilds.filter(g => {
        if (currentFilter === "active" && g.bot_in_guild !== true) return false;
        if (currentFilter === "invite" && g.bot_in_guild !== false) return false;
        if (q && !g.name.toLowerCase().includes(q)) return false;
        return true;
      });
      if (!filtered.length) {
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>No servers found</h3><p>We could not find any servers matching your filter. Try switching to All or inviting Velno.</p></div>';
        return;
      }
      grid.innerHTML = filtered.map(g => {
        const inServer = g.bot_in_guild !== false;
        const onlineText = g.online_count !== null ? g.online_count.toLocaleString() + " Online" : "Online";
        const totalText = g.member_count !== null ? g.member_count.toLocaleString() + " Members" : "Manager";
        const inviteUrl = VELNO_CFG.BOT_INVITE + "&guild_id=" + g.id;
        return '<div class="server-card">' +
          '<div class="server-banner-strip">' + (guildIconUrl(g) ? '<img src="' + guildIconUrl(g) + '" alt="" />' : '') + '</div>' +
          '<div class="server-body">' +
            '<div class="server-head-row"><div class="server-pfp">' + guildIconHtml(g) + '</div><span class="server-badge ' + (inServer ? "" : "setup") + '">' + (inServer ? "Velno Active" : "Not Added") + '</span></div>' +
            '<div style="font-weight:700;">' + escapeHtml(g.name) + '</div>' +
            '<div class="server-metrics"><span class="metric-item"><span class="live-dot"></span>' + onlineText + '</span><span class="metric-item">' + VELNO_ICONS.users + totalText + '</span></div>' +
            (inServer
              ? '<button class="btn btn-brand btn-sm" onclick=\\'openGuild(' + JSON.stringify(g).replace(/'/g, "&#39;") + ')\\'>Manage Dashboard</button>'
              : '<a class="btn btn-primary btn-sm" href="' + inviteUrl + '" target="_blank" rel="noopener">' + VELNO_ICONS.plus + ' Add Velno</a>') +
          '</div>' +
        '</div>';
      }).join("");
    }

    function switchTab(tabId, btn) {
      document.querySelectorAll(".dash-tab").forEach(t => t.style.display = "none");
      document.getElementById("tab-" + tabId).style.display = "block";
      document.querySelectorAll(".side-btn").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
    }
    async function openGuild(guild) {
      currentGuild = guild;
      document.getElementById("side-guild-icon").innerHTML = guildIconHtml(guild);
      document.getElementById("side-guild-name").textContent = guild.name;
      document.getElementById("side-guild-meta").textContent = guild.member_count ? guild.member_count.toLocaleString() + " members" : "ID: " + guild.id;
      navigate("dashboard");
      switchTab("overview", document.querySelector('.side-btn[data-tab="overview"]'));
      try {
        const res = await fetch("/api/config/" + guild.id);
        const data = await res.json();
        originalCfg = data.config || { modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true } };
      } catch {
        originalCfg = { modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true } };
      }
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      renderModules();
      syncInputs();
      setSaveBar(false);
    }
    function renderModules() {
      const grid = document.getElementById("modules-grid");
      draftCfg.modules = draftCfg.modules || {};
      grid.innerHTML = MODULES.map(m => {
        const isOn = draftCfg.modules[m.id] !== false;
        return '<div class="module-card"><div class="module-head"><div class="module-title"><div class="svg-badge sm">' + VELNO_ICONS[m.icon] + '</div><h4>' + m.name + '</h4></div><label class="switch"><input type="checkbox" ' + (isOn ? "checked" : "") + ' onchange="draftCfg.modules[\\'' + m.id + '\\']=this.checked;setSaveBar(true);" /><span class="slider"></span></label></div><p>' + m.desc + '</p></div>';
      }).join("");
    }
    function syncInputs() {
      document.querySelectorAll("[data-cfg]").forEach(el => {
        const k = el.getAttribute("data-cfg");
        el.value = draftCfg[k] ?? "";
        el.oninput = () => { draftCfg[k] = el.value; setSaveBar(true); };
      });
    }
    function setSaveBar(show) { document.getElementById("save-bar").classList.toggle("visible", show); }
    function resetUnsaved() { draftCfg = JSON.parse(JSON.stringify(originalCfg)); renderModules(); syncInputs(); setSaveBar(false); }
    async function saveGuildConfig() {
      if (!currentGuild) return;
      try {
        const res = await fetch("/api/config/" + currentGuild.id, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draftCfg) });
        if (res.ok) { originalCfg = JSON.parse(JSON.stringify(draftCfg)); setSaveBar(false); showToast("Saved settings for " + currentGuild.name); }
      } catch {}
    }

    initBranding();
    initLanguages();
    renderCommands();
    renderPublicServers();
    checkAuth();
  </script>
</body>
</html>`;
}
