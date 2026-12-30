// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (FULL EDITION)
// ============================================================================
// Required Cloudflare Worker Environment Variables (Settings -> Variables):
//   DISCORD_CLIENT_SECRET = your_oauth2_client_secret  (encrypt as Secret)
//   DISCORD_BOT_TOKEN     = your_bot_token             (encrypt as Secret)
//   SESSION_SECRET        = any_random_32_char_string  (encrypt as Secret)
// Optional KV Binding:
//   VELNO_KV              = KV Namespace for persisting configs, panels & profiles
// ============================================================================

const CONFIG = {
  CLIENT_ID: "1561333166529060964",
  BOT_INVITE: "https://discord.com/oauth2/authorize?client_id=1561333166529060964&permissions=8&integration_type=0&scope=bot%20applications.commands",
  SUPPORT_URL: "https://discord.gg/fRZ29FStN",
  HELP_SERVER_ID: "1586416193110020098",
  HELP_SERVER_INVITE: "https://discord.gg/FxS6t8cqB",
  HELP_CHANNEL_URL: "https://discord.com/channels/1586416193110020098/1586606733244104794",
  CONTACT_EMAIL: "official.velno.devs@gmail.com",
  FOUNDERS: ["daring_lynx_05522", "really.vixi"],
  BOT_NAME: "Velno",
  BOT_TAGLINE: "The complete server management, moderation, ticketing & staff suite.",
  BOT_DESCRIPTION: "Velno brings enterprise-grade moderation, multi-panel ticketing, staff applications, LOA workflows, quota tracking, and automated security into one unified dashboard.",
  VELNO_PFP_URL: "https://i.ibb.co/Xkz2vM9Z/Screenshot-2026-10-18-15-47-10-62-dba69a5e82e939c3ddef13f99a115ca3.jpg",
  VELNO_BANNER_URL: "https://i.ibb.co/9kpyk626/Screenshot-2026-10-18-15-43-25-33-dba69a5e82e939c3ddef13f99a115ca3.jpg",
};

const DISCORD_API = "https://discord.com/api/v10";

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
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      ...headers,
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const redirectUri = `${origin}/callback`;
    const secret = env.SESSION_SECRET || env.DISCORD_CLIENT_SECRET || "velno-fallback-key";

    async function fetchGuildBanner(guildId) {
      if (!env.DISCORD_BOT_TOKEN) return null;
      try {
        const res = await fetch(`${DISCORD_API}/guilds/${guildId}?with_counts=true`, {
          headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
          cf: { cacheTtl: 300 },
        });
        if (!res.ok) return null;
        const data = await res.json();
        return {
          banner: data.banner || null,
          member_count: data.approximate_member_count ?? null,
          online_count: data.approximate_presence_count ?? null,
          vanity_url_code: data.vanity_url_code || null,
        };
      } catch {
        return null;
      }
    }

    if (url.pathname === "/login") {
      const authUrl = new URL("https://discord.com/oauth2/authorize");
      authUrl.searchParams.set("client_id", CONFIG.CLIENT_ID);
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("scope", "identify guilds");
      return Response.redirect(authUrl.toString(), 302);
    }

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
      return new Response(null, { status: 302, headers: { Location: `${origin}/#servers`, "Set-Cookie": cookie } });
    }

    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 302,
        headers: { Location: origin, "Set-Cookie": "velno_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" },
      });
    }

    if (url.pathname === "/api/me") {
      const session = await readSession(request, secret);
      return jsonResponse({ authenticated: !!session, user: session ? session.user : null });
    }

    if (url.pathname === "/api/check-help-server") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ authenticated: false, in_server: false }, 200);
      try {
        const res = await fetch(`${DISCORD_API}/users/@me/guilds`, { headers: { Authorization: `Bearer ${session.token}` }, cf: { cacheTtl: 0 } });
        if (!res.ok) return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
        const guilds = await res.json();
        return jsonResponse({ authenticated: true, in_server: Array.isArray(guilds) && guilds.some((g) => g.id === CONFIG.HELP_SERVER_ID) });
      } catch {
        return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
      }
    }

    if (url.pathname === "/api/public-servers") {
      if (!env.DISCORD_BOT_TOKEN) return jsonResponse({ servers: [] });
      try {
        const botRes = await fetch(`${DISCORD_API}/users/@me/guilds?with_counts=true&limit=200`, {
          headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
          cf: { cacheTtl: 120 },
        });
        if (!botRes.ok) return jsonResponse({ servers: [] });
        const botGuilds = await botRes.json();
        const sorted = (Array.isArray(botGuilds) ? botGuilds : [])
          .sort((a, b) => (b.approximate_member_count || 0) - (a.approximate_member_count || 0))
          .slice(0, 24);
        const servers = await Promise.all(sorted.map(async (g) => {
          const extra = await fetchGuildBanner(g.id);
          return {
            id: String(g.id),
            name: g.name,
            icon: g.icon || null,
            banner: extra?.banner || null,
            online: extra?.online_count ?? g.approximate_presence_count ?? 0,
            total: extra?.member_count ?? g.approximate_member_count ?? 0,
            invite: extra?.vanity_url_code ? `https://discord.gg/${extra.vanity_url_code}` : CONFIG.SUPPORT_URL,
          };
        }));
        return jsonResponse({ servers });
      } catch {
        return jsonResponse({ servers: [] });
      }
    }

    if (url.pathname === "/api/guilds") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
      const userGuildsRes = await fetch(`${DISCORD_API}/users/@me/guilds?with_counts=true`, { headers: { Authorization: `Bearer ${session.token}` }, cf: { cacheTtl: 0 } });
      if (!userGuildsRes.ok) return jsonResponse({ error: "Failed to fetch Discord servers" }, 502);
      const userGuilds = await userGuildsRes.json();
      const botGuildIds = new Set();
      let botCheckOk = false;
      if (env.DISCORD_BOT_TOKEN) {
        try {
          const botRes = await fetch(`${DISCORD_API}/users/@me/guilds?limit=200`, { headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` }, cf: { cacheTtl: 0 } });
          if (botRes.ok) {
            const botGuilds = await botRes.json();
            if (Array.isArray(botGuilds)) {
              for (const g of botGuilds) botGuildIds.add(String(g.id));
              botCheckOk = true;
            }
          }
        } catch {}
      }
      const rawManageable = userGuilds.filter((g) => {
        const perms = BigInt(g.permissions || 0);
        return g.owner || (perms & 0x8n) === 0x8n || (perms & 0x20n) === 0x20n;
      });
      const manageable = await Promise.all(rawManageable.map(async (g) => {
        const inBot = botCheckOk ? botGuildIds.has(String(g.id)) : true;
        const extra = inBot ? await fetchGuildBanner(g.id) : null;
        return {
          id: String(g.id), name: g.name, icon: g.icon, banner: extra?.banner || null, owner: !!g.owner,
          online_count: extra?.online_count ?? (typeof g.approximate_presence_count === "number" ? g.approximate_presence_count : null),
          member_count: extra?.member_count ?? (typeof g.approximate_member_count === "number" ? g.approximate_member_count : null),
          bot_in_guild: inBot,
        };
      }));
      manageable.sort((a, b) => Number(b.bot_in_guild) - Number(a.bot_in_guild) || (b.member_count || 0) - (a.member_count || 0));
      return jsonResponse({ guilds: manageable, has_bot_token: !!env.DISCORD_BOT_TOKEN, bot_check_ok: botCheckOk });
    }

    const resourcesMatch = url.pathname.match(/^\/api\/guild\/(\d+)\/resources$/);
    if (resourcesMatch) {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
      const guildId = resourcesMatch[1];
      if (!env.DISCORD_BOT_TOKEN) return jsonResponse({ channels: [], roles: [], error: "missing_bot_token" }, 200);
      try {
        const [chRes, roleRes] = await Promise.all([
          fetch(`${DISCORD_API}/guilds/${guildId}/channels`, { headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` }, cf: { cacheTtl: 0 } }),
          fetch(`${DISCORD_API}/guilds/${guildId}/roles`, { headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` }, cf: { cacheTtl: 0 } }),
        ]);
        const rawChannels = chRes.ok ? await chRes.json() : [];
        const rawRoles = roleRes.ok ? await roleRes.json() : [];
        const channels = Array.isArray(rawChannels)
          ? rawChannels.filter((c) => [0, 4, 5, 15].includes(c.type)).sort((a, b) => a.type - b.type || (a.position || 0) - (b.position || 0)).map((c) => ({ id: String(c.id), name: c.name, type: c.type }))
          : [];
        const roles = Array.isArray(rawRoles)
          ? rawRoles.filter((r) => r.name !== "@everyone").sort((a, b) => (b.position || 0) - (a.position || 0)).map((r) => ({ id: String(r.id), name: r.name, color: r.color ? "#" + r.color.toString(16).padStart(6, "0") : "#94a3b8" }))
          : [];
        return jsonResponse({ channels, roles });
      } catch {
        return jsonResponse({ channels: [], roles: [], error: "fetch_failed" }, 200);
      }
    }

    if (url.pathname.startsWith("/api/config/")) {
      const authHeader = request.headers.get("Authorization") || "";
      const isBot = env.DISCORD_BOT_TOKEN && authHeader === `Bearer ${env.DISCORD_BOT_TOKEN}`;
      const session = await readSession(request, secret);
      if (!session && !isBot) return jsonResponse({ error: "Unauthorized" }, 401);
      const guildId = url.pathname.split("/api/config/")[1];
      if (!/^\d+$/.test(guildId)) return jsonResponse({ error: "Invalid guild ID" }, 400);
      if (request.method === "GET") {
        const stored = env.VELNO_KV ? await env.VELNO_KV.get(`guild:${guildId}`, "json") : null;
        return jsonResponse({ config: stored || null, persisted: !!env.VELNO_KV });
      }
      if (request.method === "POST") {
        if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
        const body = await request.json();
        if (env.VELNO_KV) await env.VELNO_KV.put(`guild:${guildId}`, JSON.stringify(body));
        return jsonResponse({ ok: true, persisted: !!env.VELNO_KV });
      }
    }

    const panelsMatch = url.pathname.match(/^\/api\/guild\/(\d+)\/panels$/);
    if (panelsMatch) {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);
      const guildId = panelsMatch[1];
      const key = `panels:${guildId}`;
      if (request.method === "GET") {
        const stored = env.VELNO_KV ? await env.VELNO_KV.get(key, "json") : null;
        return jsonResponse({ panels: stored || { tickets: [], applications: [] } });
      }
      if (request.method === "POST") {
        const body = await request.json();
        const payload = {
          tickets: Array.isArray(body?.tickets) ? body.tickets : [],
          applications: Array.isArray(body?.applications) ? body.applications : [],
        };
        if (env.VELNO_KV) await env.VELNO_KV.put(key, JSON.stringify(payload));
        return jsonResponse({ ok: true, panels: payload });
      }
    }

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
        if (env.VELNO_KV) await env.VELNO_KV.put(key, JSON.stringify(body));
        return jsonResponse({ ok: true, persisted: !!env.VELNO_KV });
      }
    }

    return new Response(renderHTML(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
  },
};

const ICONS = {
  menu: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>`,
  close: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  chevronDown: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  ticket: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M13 5v2"/><path d="M13 17v2"/><path d="M13 11v2"/></svg>`,
  apps: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8"/><path d="M8 11h8"/><path d="M8 15h5"/></svg>`,
  staff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>`,
  loa: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>`,
  quota: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 16v-5"/><path d="M12 16V8"/><path d="M17 16v-3"/></svg>`,
  grid: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>`,
  search: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  back: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  help: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  user: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`,
  compass: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>`,
  external: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
  emptyServers: `<svg viewBox="0 0 120 90" fill="none"><rect x="14" y="16" width="92" height="58" rx="14" fill="#11141d" stroke="rgba(255,255,255,0.12)" stroke-width="2"/><circle cx="42" cy="45" r="12" fill="rgba(88,101,242,0.18)" stroke="#5865F2" stroke-width="2"/></svg>`,
};

const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');
:root {
  --bg-base:#06070a;--bg-surface:#0c0e14;--bg-card:#11141d;--bg-input:#090b10;
  --border:rgba(255,255,255,0.075);--border-strong:rgba(255,255,255,0.16);
  --text-primary:#f8fafc;--text-secondary:#94a3b8;--text-muted:#64748b;
  --brand:#5865F2;--brand-soft:rgba(88,101,242,0.14);--brand-border:rgba(88,101,242,0.34);
  --online:#22c55e;--radius-sm:9px;--radius-md:14px;--radius-lg:20px;
}
*{box-sizing:border-box;margin:0;padding:0;}
body{font-family:'Inter',sans-serif;background:var(--bg-base);color:var(--text-primary);min-height:100vh;display:flex;flex-direction:column;}
.navbar{position:sticky;top:0;z-index:70;height:66px;background:rgba(6,7,10,0.88);backdrop-filter:blur(16px);border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;padding:0 24px;}
.nav-left,.nav-brand{display:flex;align-items:center;gap:10px;font-weight:800;cursor:pointer;}
.nav-avatar{width:34px;height:34px;border-radius:10px;background:var(--brand);display:grid;place-items:center;overflow:hidden;}
.nav-avatar img{width:100%;height:100%;object-fit:cover;}
.hamburger-btn{width:38px;height:38px;border-radius:10px;background:rgba(255,255,255,0.04);border:1px solid var(--border);color:#fff;display:grid;place-items:center;cursor:pointer;}
.hamburger-btn svg{width:18px;height:18px;}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;padding:10px 16px;border-radius:9px;font-size:0.86rem;font-weight:600;border:1px solid transparent;cursor:pointer;text-decoration:none;}
.btn svg{width:15px;height:15px;}
.btn-brand{background:var(--brand);color:#fff;}
.btn-primary{background:#fff;color:#09090b;}
.btn-ghost{background:rgba(255,255,255,0.05);color:#fff;border-color:var(--border);}
.btn-sm{padding:7px 12px;font-size:0.8rem;}
.view{display:none;flex:1;}
.view.active{display:block;}
.container{max-width:1180px;margin:0 auto;padding:0 24px;}
.hero{padding:52px 0 32px;text-align:center;}
.hero h1{font-size:clamp(2rem,5vw,3.3rem);margin-bottom:12px;}
.hero p{max-width:620px;margin:0 auto 22px;color:var(--text-secondary);}
.hero-cta{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;}
.page-head{margin:24px 0 18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;}
.server-grid,.modules-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:14px;}
.server-card,.panel-box,.module-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius-md);padding:18px;margin-bottom:14px;}
.dash-layout{display:grid;grid-template-columns:255px minmax(0,1fr);min-height:calc(100vh - 66px);}
.sidebar{background:var(--bg-surface);border-right:1px solid var(--border);padding:16px 12px;display:flex;flex-direction:column;gap:5px;}
.side-btn{display:flex;align-items:center;gap:10px;width:100%;padding:10px 12px;border-radius:9px;border:1px solid transparent;background:transparent;color:var(--text-secondary);cursor:pointer;text-align:left;font-size:0.86rem;}
.side-btn svg{width:17px;height:17px;}
.side-btn.active{background:var(--brand-soft);border-color:var(--brand-border);color:#fff;font-weight:600;}
.dash-main{padding:26px 32px 120px;max-width:1120px;width:100%;}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-top:10px;}
.field label{display:block;font-size:0.78rem;color:var(--text-secondary);margin-bottom:5px;font-weight:600;}
.field input,.field textarea,.field select{width:100%;padding:9px 12px;border-radius:9px;background:var(--bg-input);border:1px solid var(--border);color:#fff;font-size:0.86rem;}

.picker-wrap{position:relative;}
.picker-btn{width:100%;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 12px;border-radius:9px;background:var(--bg-input);border:1px solid var(--border);color:#fff;font-size:0.85rem;cursor:pointer;text-align:left;}
.picker-btn svg{width:16px;height:16px;color:var(--text-muted);flex-shrink:0;}
.picker-menu{position:absolute;top:calc(100% + 5px);left:0;right:0;max-height:220px;overflow-y:auto;background:var(--bg-surface);border:1px solid var(--border-strong);border-radius:9px;padding:4px;display:none;z-index:160;flex-direction:column;gap:2px;}
.picker-menu.open{display:flex;}
.picker-opt{padding:8px 10px;border:none;background:transparent;color:var(--text-secondary);border-radius:7px;text-align:left;cursor:pointer;font-size:0.84rem;display:flex;align-items:center;gap:8px;}
.picker-opt:hover,.picker-opt.selected{background:var(--brand-soft);color:#fff;}

.panel-list{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px;margin-top:12px;}
.panel-item{background:var(--bg-input);border:1px solid var(--border);border-radius:12px;padding:14px;cursor:pointer;display:flex;flex-direction:column;gap:6px;}
.panel-item.active{border-color:var(--brand);box-shadow:0 0 0 2px rgba(88,101,242,0.25);}
.q-row{background:var(--bg-input);border:1px solid var(--border);border-radius:11px;padding:12px;margin-top:10px;display:grid;gap:10px;}
.q-row-head{display:flex;justify-content:space-between;align-items:center;gap:8px;}

.tpl-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin-top:12px;}
.tpl-card{border-radius:14px;padding:14px;cursor:pointer;border:2px solid var(--border);display:flex;flex-direction:column;gap:9px;transition:transform 0.2s,border-color 0.2s;}
.tpl-card:hover{transform:translateY(-2px);}
.tpl-card.selected{border-color:var(--brand);box-shadow:0 0 0 3px rgba(88,101,242,0.25);}
.tpl-classic_dark{background:#1e1f22;color:#f2f3f5;}
.tpl-minimal_light{background:#f4f6f9;color:#1f2937;}
.tpl-midnight_glass{background:radial-gradient(circle at top right,#1d2b53,#090d16 70%);color:#f8fafc;animation:tplPulse 4s ease-in-out infinite;}
.tpl-velno_neon{background:radial-gradient(circle at 15% 0%,#2a1046,#07080d 65%);color:#f8fafc;border-color:rgba(34,211,238,0.35);animation:tplGlow 3s ease-in-out infinite alternate;}
@keyframes tplPulse{0%,100%{filter:brightness(1);}50%{filter:brightness(1.08);}}
@keyframes tplGlow{from{box-shadow:0 0 12px rgba(34,211,238,0.14);}to{box-shadow:0 0 24px rgba(34,211,238,0.32);}}
.tpl-preview-box{border-radius:10px;padding:10px;font-size:0.75rem;display:flex;flex-direction:column;gap:7px;background:rgba(0,0,0,0.24);border:1px solid rgba(148,163,184,0.2);}
.tpl-minimal_light .tpl-preview-box{background:#fff;border-color:#d6dce5;}
.tpl-msg-head{display:flex;justify-content:space-between;font-weight:700;}
.tpl-embed{border-left:3px solid #38bdf8;padding:6px 8px;border-radius:6px;background:rgba(255,255,255,0.06);}
.tpl-minimal_light .tpl-embed{background:#eef1f5;}
.tpl-btns{display:flex;gap:6px;margin-top:4px;}
.tpl-btn-pill{font-size:0.65rem;padding:2px 7px;border-radius:5px;border:1px solid rgba(148,163,184,0.35);}

.save-bar{position:fixed;bottom:18px;left:50%;transform:translateX(-50%) translateY(140%);opacity:0;pointer-events:none;background:#141824;border:1px solid var(--brand-border);padding:12px 18px;border-radius:12px;display:flex;gap:14px;align-items:center;z-index:180;transition:0.25s;}
.save-bar.visible{transform:translateX(-50%) translateY(0);opacity:1;pointer-events:auto;}
.toast{position:fixed;top:78px;right:20px;z-index:250;background:#141824;border:1px solid rgba(34,197,94,0.45);color:#dcfce7;padding:10px 16px;border-radius:9px;opacity:0;transform:translateY(-8px);transition:0.22s;pointer-events:none;}
.toast.show{opacity:1;transform:translateY(0);}
.drawer-backdrop{position:fixed;inset:0;background:rgba(0,0,0,0.65);z-index:150;opacity:0;pointer-events:none;}
.drawer-backdrop.open{opacity:1;pointer-events:auto;}
.drawer{position:fixed;top:0;left:0;bottom:0;width:270px;background:var(--bg-surface);border-right:1px solid var(--border-strong);z-index:160;transform:translateX(-100%);transition:0.25s;padding:16px;display:flex;flex-direction:column;gap:6px;}
.drawer.open{transform:translateX(0);}
.drawer-item{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:9px;border:none;background:transparent;color:var(--text-secondary);cursor:pointer;text-align:left;}
.drawer-item svg{width:17px;height:17px;}
@media(max-width:840px){.dash-layout{grid-template-columns:1fr;}.sidebar{flex-direction:row;overflow-x:auto;}}
`;

function renderHTML() {
  const safeCfg = JSON.stringify(CONFIG).replace(/</g, "\\u003c");
  const safeIcons = JSON.stringify(ICONS).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${CONFIG.BOT_NAME} Dashboard</title>
  <style>${CSS}</style>
</head>
<body>
  <div class="toast" id="toast"><span id="toast-text">Saved</span></div>
  <div class="drawer-backdrop" id="drawer-backdrop" onclick="toggleDrawer(false)"></div>
  <aside class="drawer" id="drawer">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <strong>${CONFIG.BOT_NAME}</strong>
      <button class="hamburger-btn" onclick="toggleDrawer(false)">${ICONS.close}</button>
    </div>
    <button class="drawer-item" onclick="toggleDrawer(false);navigate('servers')">${ICONS.grid} Velno Setup</button>
    <button class="drawer-item" onclick="toggleDrawer(false);navigate('landing')">${ICONS.compass} Home</button>
    <a class="drawer-item" href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">${ICONS.external} Support Server</a>
  </aside>

  <nav class="navbar">
    <div class="nav-left">
      <button class="hamburger-btn" onclick="toggleDrawer(true)">${ICONS.menu}</button>
      <div class="nav-brand" onclick="navigate('landing')">
        <div class="nav-avatar" id="nav-brand-avatar">V</div>
        <span>${CONFIG.BOT_NAME}</span>
      </div>
    </div>
    <div id="nav-auth-area"><a href="/login" class="btn btn-brand btn-sm">Login with Discord</a></div>
  </nav>

  <main id="view-landing" class="view active container">
    <section class="hero">
      <h1>Complete Discord control.</h1>
      <p>${CONFIG.BOT_DESCRIPTION}</p>
      <div class="hero-cta">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary">${ICONS.plus} Add to Discord</a>
        <button class="btn btn-brand" onclick="openServersOrLogin()">${ICONS.grid} Velno Setup</button>
      </div>
    </section>
  </main>

  <section id="view-servers" class="view container">
    <div class="page-head">
      <div><h2>Velno Setup — Your Servers</h2><p style="color:var(--text-secondary);">Pick a server to manage panels, questions, and transcript templates.</p></div>
      <button class="btn btn-ghost btn-sm" onclick="loadGuilds()">Refresh</button>
    </div>
    <div class="server-grid" id="server-grid"></div>
  </section>

  <section id="view-dashboard" class="view">
    <div class="dash-layout">
      <aside class="sidebar">
        <button class="side-btn" onclick="navigate('servers')">${ICONS.back} Switch Server</button>
        <div id="side-guild-name" style="font-weight:700;padding:8px 12px;">Server</div>
        <button class="side-btn active" data-tab="overview" onclick="switchTab('overview',this)">${ICONS.grid} Modules</button>
        <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets',this)">${ICONS.ticket} Tickety Panels</button>
        <button class="side-btn" data-tab="applications" onclick="switchTab('applications',this)">${ICONS.apps} Appy Panels</button>
        <button class="side-btn" data-tab="moderation" onclick="switchTab('moderation',this)">${ICONS.shield} Moderation</button>
      </aside>

      <div class="dash-main">
        <div id="tab-overview" class="dash-tab">
          <div class="modules-grid" id="modules-grid"></div>
        </div>

        <!-- TICKETY / TICKET KING STYLE PANELS -->
        <div id="tab-tickets" class="dash-tab" style="display:none;">
          <div class="panel-box">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div><h3>Ticket Panels (Tickety Style)</h3><p style="font-size:0.82rem;color:var(--text-secondary);">Separate list of ticket panels. Click one to edit its embed, buttons, category, and transcript channel.</p></div>
              <button class="btn btn-brand btn-sm" onclick="addTicketPanel()">${ICONS.plus} New Ticket Panel</button>
            </div>
            <div class="panel-list" id="ticket-panel-list"></div>
          </div>

          <div class="panel-box" id="ticket-panel-editor">
            <h3>Edit Ticket Panel</h3>
            <div class="form-grid">
              <div class="field"><label>Panel Title</label><input id="tp-title" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Button / Dropdown Label</label><input id="tp-btn-label" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Button Emoji</label><input id="tp-btn-emoji" placeholder="🎫 or <:Ticket:123>" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Channel Naming Format</label><input id="tp-naming" placeholder="ticket-{num}-{user}" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Open Style</label><select id="tp-dropdown" onchange="updateActiveTicketPanel()"><option value="0">Button</option><option value="1">Dropdown Menu</option></select></div>
              <div class="field"><label>Ticket Category (Dropdown)</label><div id="tp-category-picker"></div></div>
              <div class="field"><label>Transcript Channel (Dropdown)</label><div id="tp-transcript-picker"></div></div>
              <div class="field"><label>Staff Ping Roles (Dropdown)</label><div id="tp-role-picker"></div></div>
            </div>
            <div class="field" style="margin-top:12px;"><label>Embed Description</label><textarea id="tp-desc" rows="3" oninput="updateActiveTicketPanel()"></textarea></div>
          </div>

          <div class="panel-box">
            <h3>Transcript Templates (4 Styles)</h3>
            <p style="font-size:0.82rem;color:var(--text-secondary);">2 normal CSS templates and 2 animated templates. Click any card to select it.</p>
            <div class="tpl-grid" id="transcript-templates-grid"></div>
          </div>
        </div>

        <!-- APPY STYLE APPLICATION PANELS & QUESTIONS -->
        <div id="tab-applications" class="dash-tab" style="display:none;">
          <div class="panel-box">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div><h3>Application Panels (Appy Style)</h3><p style="font-size:0.82rem;color:var(--text-secondary);">Separate list of application panels with custom questions, embed copy, and role pickers.</p></div>
              <button class="btn btn-brand btn-sm" onclick="addAppPanel()">${ICONS.plus} New Application Panel</button>
            </div>
            <div class="panel-list" id="app-panel-list"></div>
          </div>

          <div class="panel-box" id="app-panel-editor">
            <h3>Edit Application Panel</h3>
            <div class="form-grid">
              <div class="field"><label>Panel Title</label><input id="ap-title" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Apply Button Label</label><input id="ap-btn-label" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Apply Button Emoji</label><input id="ap-btn-emoji" placeholder="📝 or <:add:123>" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Review Channel (Dropdown)</label><div id="ap-review-picker"></div></div>
              <div class="field"><label>Accept Auto-Role (Dropdown)</label><div id="ap-role-picker"></div></div>
            </div>
            <div class="field" style="margin-top:12px;"><label>Embed Description</label><textarea id="ap-desc" rows="3" oninput="updateActiveAppPanel()"></textarea></div>

            <div style="display:flex;justify-content:space-between;align-items:center;margin-top:18px;">
              <h4>Questions</h4>
              <button class="btn btn-ghost btn-sm" onclick="addAppQuestion()">${ICONS.plus} Add Question</button>
            </div>
            <div id="app-questions-list"></div>
          </div>
        </div>

        <div id="tab-moderation" class="dash-tab" style="display:none;">
          <div class="panel-box">
            <h3>Moderation Channels &amp; Roles</h3>
            <div class="form-grid">
              <div class="field"><label>Mod Log Channel</label><div class="picker-slot" data-cfg="mod_log_channel_id" data-kind="channel"></div></div>
              <div class="field"><label>Mute Role</label><div class="picker-slot" data-cfg="mute_role_id" data-kind="role"></div></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <div class="save-bar" id="save-bar">
    <span style="font-size:0.86rem;font-weight:600;">Unsaved changes</span>
    <button class="btn btn-brand btn-sm" onclick="saveAll()">Save Changes</button>
  </div>

  <script>
    const VELNO_CFG = ${safeCfg};
    const VELNO_ICONS = ${safeIcons};

    const QUESTION_TYPES = [
      { value: "short_answer", label: "Short Answer" },
      { value: "long_paragraph", label: "Long Paragraph" },
      { value: "multiple_choice", label: "Multiple Choice" },
      { value: "checkbox", label: "Checkbox" },
      { value: "number", label: "Number" },
    ];

    const TRANSCRIPT_TEMPLATES = [
      { id: "classic_dark", name: "Classic Dark", mode: "Normal CSS" },
      { id: "minimal_light", name: "Minimal Light", mode: "Normal CSS" },
      { id: "midnight_glass", name: "Midnight Glass", mode: "Animated" },
      { id: "velno_neon", name: "Velno Neon", mode: "Animated" },
    ];

    const MODULES = [
      { id: "tickets", name: "Tickets", desc: "Tickety-style multi-panel tickets & HTML transcripts." },
      { id: "applications", name: "Applications", desc: "Appy-style application panels & custom questions." },
      { id: "moderation", name: "Moderation", desc: "Mutes, warns, bans, and logs." },
    ];

    let currentUser = null;
    let allGuilds = [];
    let currentGuild = null;
    let guildResources = { channels: [], roles: [] };
    let draftCfg = { transcript_template: "classic_dark", modules: {} };
    let draftPanels = { tickets: [], applications: [] };
    let activeTicketIdx = 0;
    let activeAppIdx = 0;

    if (VELNO_CFG.VELNO_PFP_URL) {
      document.getElementById("nav-brand-avatar").innerHTML = '<img src="' + VELNO_CFG.VELNO_PFP_URL + '" />';
    }

    function showToast(msg) {
      const t = document.getElementById("toast");
      document.getElementById("toast-text").textContent = msg;
      t.classList.add("show");
      setTimeout(() => t.classList.remove("show"), 2400);
    }
    function toggleDrawer(open) {
      document.getElementById("drawer").classList.toggle("open", open);
      document.getElementById("drawer-backdrop").classList.toggle("open", open);
    }
    function navigate(view) {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      (document.getElementById("view-" + view) || document.getElementById("view-landing")).classList.add("active");
      if (view === "servers") loadGuilds();
    }
    function openServersOrLogin() { currentUser ? navigate("servers") : (location.href = "/login"); }
    function escapeHtml(s) { return String(s || "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m])); }
    function setSaveBar(show) { document.getElementById("save-bar").classList.toggle("visible", show); }

    async function checkAuth() {
      try {
        const res = await fetch("/api/me?_t=" + Date.now());
        const data = await res.json();
        if (data.authenticated && data.user) {
          currentUser = data.user;
          document.getElementById("nav-auth-area").innerHTML = '<button class="btn btn-ghost btn-sm" onclick="navigate(\\'servers\\')">' + escapeHtml(currentUser.global_name) + '</button> <a href="/logout" class="btn btn-brand btn-sm">Logout</a>';
          if (location.hash === "#servers") navigate("servers");
        }
      } catch {}
    }

    async function loadGuilds() {
      const grid = document.getElementById("server-grid");
      grid.innerHTML = '<p style="color:var(--text-muted);">Loading servers...</p>';
      const res = await fetch("/api/guilds?_t=" + Date.now());
      if (res.status === 401) { location.href = "/login"; return; }
      const data = await res.json();
      allGuilds = data.guilds || [];
      grid.innerHTML = allGuilds.map(g =>
        '<div class="server-card"><div style="font-weight:700;margin-bottom:6px;">' + escapeHtml(g.name) + '</div>' +
        (g.bot_in_guild ? '<button class="btn btn-brand btn-sm" onclick=\\'openGuild(' + JSON.stringify(g).replace(/'/g, "&#39;") + ')\\'>Manage Dashboard</button>'
        : '<a class="btn btn-primary btn-sm" href="' + VELNO_CFG.BOT_INVITE + '&guild_id=' + g.id + '" target="_blank">Add Velno</a>') + '</div>'
      ).join("");
    }

    function switchTab(tab, btn) {
      document.querySelectorAll(".dash-tab").forEach(el => el.style.display = "none");
      document.getElementById("tab-" + tab).style.display = "block";
      document.querySelectorAll(".side-btn").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
    }

    function buildDropdownPicker(containerId, items, currentValue, onSelect, placeholder) {
      const el = document.getElementById(containerId);
      if (!el) return;
      const selected = items.find(i => String(i.id) === String(currentValue));
      const label = selected ? selected.label : (placeholder || "Select...");
      const idBase = containerId.replace(/[^a-zA-Z0-9_]/g, "_");
      window["_pick_" + idBase] = onSelect;
      el.innerHTML =
        '<div class="picker-wrap">' +
          '<button type="button" class="picker-btn" onclick="togglePicker(event,this)"><span>' + escapeHtml(label) + '</span>' + VELNO_ICONS.chevronDown + '</button>' +
          '<div class="picker-menu">' +
            '<button type="button" class="picker-opt" onclick="window._pick_' + idBase + '(\\'\\');closeAllPickers();">None</button>' +
            items.map(it => '<button type="button" class="picker-opt ' + (String(it.id) === String(currentValue) ? "selected" : "") + '" onclick="window._pick_' + idBase + '(\\'' + it.id + '\\');closeAllPickers();">' + escapeHtml(it.label) + '</button>').join("") +
          '</div>' +
        '</div>';
    }

    function togglePicker(e, btn) {
      e.stopPropagation();
      const menu = btn.nextElementSibling;
      const open = menu.classList.contains("open");
      closeAllPickers();
      if (!open) menu.classList.add("open");
    }
    function closeAllPickers() { document.querySelectorAll(".picker-menu.open").forEach(m => m.classList.remove("open")); }
    document.addEventListener("click", closeAllPickers);

    async function openGuild(guild) {
      currentGuild = guild;
      document.getElementById("side-guild-name").textContent = guild.name;
      navigate("dashboard");
      const [cfgRes, resRes, panRes] = await Promise.all([
        fetch("/api/config/" + guild.id + "?_t=" + Date.now()),
        fetch("/api/guild/" + guild.id + "/resources?_t=" + Date.now()),
        fetch("/api/guild/" + guild.id + "/panels?_t=" + Date.now()),
      ]);
      const cfgData = await cfgRes.json();
      guildResources = await resRes.json();
      const panData = await panRes.json();
      draftCfg = Object.assign({ transcript_template: "classic_dark", modules: {} }, cfgData.config || {});
      draftPanels = {
        tickets: (panData.panels?.tickets || []).length ? panData.panels.tickets : [{ id: "TPNL-1", title: "Support Tickets", description: "Click below to open a ticket.", button_label: "Create Ticket", button_emoji: "🎫", naming_format: "ticket-{num}-{user}", use_dropdown: 0, category_id: "", transcript_channel_id: "", staff_role_id: "" }],
        applications: (panData.panels?.applications || []).length ? panData.panels.applications : [{ id: "APNL-1", title: "Staff Applications", description: "Apply to join our team.", button_label: "Apply", button_emoji: "📝", notification_channel_id: "", accept_role_id: "", questions: [{ id: "Q-1", title: "Share your previous moderation experience.", type: "long_paragraph", required: true, max_length: 1000, options: "" }] }],
      };
      activeTicketIdx = 0;
      activeAppIdx = 0;
      renderModules();
      renderTicketPanels();
      renderAppPanels();
      renderTranscriptTemplates();
      renderModerationPickers();
      setSaveBar(false);
    }

    function renderModules() {
      document.getElementById("modules-grid").innerHTML = MODULES.map(m => {
        const checked = draftCfg.modules?.[m.id] !== false;
        return '<div class="module-card"><div style="display:flex;justify-content:space-between;align-items:center;"><strong>' + m.name + '</strong><input type="checkbox" ' + (checked ? "checked" : "") + ' onchange="draftCfg.modules[\\'' + m.id + '\\']=this.checked;setSaveBar(true);" /></div><p style="font-size:0.82rem;color:var(--text-secondary);margin-top:6px;">' + m.desc + '</p></div>';
      }).join("");
    }

    function channelItems(onlyCategories = false) {
      return (guildResources.channels || [])
        .filter(c => onlyCategories ? c.type === 4 : c.type !== 4)
        .map(c => ({ id: c.id, label: (onlyCategories ? "📁 " : "#") + c.name }));
    }
    function roleItems() { return (guildResources.roles || []).map(r => ({ id: r.id, label: "@" + r.name })); }

    function renderTicketPanels() {
      const list = document.getElementById("ticket-panel-list");
      list.innerHTML = draftPanels.tickets.map((p, idx) =>
        '<div class="panel-item ' + (idx === activeTicketIdx ? "active" : "") + '" onclick="activeTicketIdx=' + idx + ';renderTicketPanels();"><strong>' + escapeHtml(p.title || "Untitled Panel") + '</strong><span style="font-size:0.76rem;color:var(--text-muted);">' + (p.use_dropdown ? "Dropdown" : "Button") + ' · ' + escapeHtml(p.button_label || "Create Ticket") + '</span></div>'
      ).join("");
      const p = draftPanels.tickets[activeTicketIdx] || {};
      document.getElementById("tp-title").value = p.title || "";
      document.getElementById("tp-btn-label").value = p.button_label || "";
      document.getElementById("tp-btn-emoji").value = p.button_emoji || "";
      document.getElementById("tp-naming").value = p.naming_format || "ticket-{num}-{user}";
      document.getElementById("tp-dropdown").value = String(p.use_dropdown ? 1 : 0);
      document.getElementById("tp-desc").value = p.description || "";
      buildDropdownPicker("tp-category-picker", channelItems(true), p.category_id, v => { p.category_id = v; setSaveBar(true); renderTicketPanels(); }, "Pick category...");
      buildDropdownPicker("tp-transcript-picker", channelItems(false), p.transcript_channel_id, v => { p.transcript_channel_id = v; setSaveBar(true); renderTicketPanels(); }, "Pick transcript channel...");
      buildDropdownPicker("tp-role-picker", roleItems(), p.staff_role_id, v => { p.staff_role_id = v; setSaveBar(true); renderTicketPanels(); }, "Pick staff ping role...");
    }

    function addTicketPanel() {
      draftPanels.tickets.push({ id: "TPNL-" + (draftPanels.tickets.length + 1), title: "New Ticket Panel", description: "Open a ticket below.", button_label: "Create Ticket", button_emoji: "🎫", naming_format: "ticket-{num}-{user}", use_dropdown: 0, category_id: "", transcript_channel_id: "", staff_role_id: "" });
      activeTicketIdx = draftPanels.tickets.length - 1;
      setSaveBar(true);
      renderTicketPanels();
    }

    function updateActiveTicketPanel() {
      const p = draftPanels.tickets[activeTicketIdx];
      if (!p) return;
      p.title = document.getElementById("tp-title").value;
      p.button_label = document.getElementById("tp-btn-label").value;
      p.button_emoji = document.getElementById("tp-btn-emoji").value;
      p.naming_format = document.getElementById("tp-naming").value;
      p.use_dropdown = Number(document.getElementById("tp-dropdown").value);
      p.description = document.getElementById("tp-desc").value;
      setSaveBar(true);
    }

    function renderAppPanels() {
      const list = document.getElementById("app-panel-list");
      list.innerHTML = draftPanels.applications.map((p, idx) =>
        '<div class="panel-item ' + (idx === activeAppIdx ? "active" : "") + '" onclick="activeAppIdx=' + idx + ';renderAppPanels();"><strong>' + escapeHtml(p.title || "Untitled Application") + '</strong><span style="font-size:0.76rem;color:var(--text-muted);">' + (p.questions?.length || 0) + ' questions</span></div>'
      ).join("");
      const p = draftPanels.applications[activeAppIdx] || { questions: [] };
      document.getElementById("ap-title").value = p.title || "";
      document.getElementById("ap-btn-label").value = p.button_label || "";
      document.getElementById("ap-btn-emoji").value = p.button_emoji || "";
      document.getElementById("ap-desc").value = p.description || "";
      buildDropdownPicker("ap-review-picker", channelItems(false), p.notification_channel_id, v => { p.notification_channel_id = v; setSaveBar(true); renderAppPanels(); }, "Pick review channel...");
      buildDropdownPicker("ap-role-picker", roleItems(), p.accept_role_id, v => { p.accept_role_id = v; setSaveBar(true); renderAppPanels(); }, "Pick accept role...");

      const qWrap = document.getElementById("app-questions-list");
      qWrap.innerHTML = (p.questions || []).map((q, qi) =>
        '<div class="q-row">' +
          '<div class="q-row-head"><strong>Question ' + (qi + 1) + '</strong><button class="btn btn-ghost btn-sm" onclick="removeAppQuestion(' + qi + ')">Remove</button></div>' +
          '<div class="form-grid">' +
            '<div class="field"><label>Question Text</label><input value="' + escapeHtml(q.title || "") + '" oninput="draftPanels.applications[activeAppIdx].questions[' + qi + '].title=this.value;setSaveBar(true);" /></div>' +
            '<div class="field"><label>Type</label><select onchange="draftPanels.applications[activeAppIdx].questions[' + qi + '].type=this.value;setSaveBar(true);">' +
              QUESTION_TYPES.map(qt => '<option value="' + qt.value + '" ' + (q.type === qt.value ? "selected" : "") + '>' + qt.label + '</option>').join("") +
            '</select></div>' +
            '<div class="field"><label>Choices (comma separated)</label><input value="' + escapeHtml(q.options || "") + '" placeholder="Option A, Option B" oninput="draftPanels.applications[activeAppIdx].questions[' + qi + '].options=this.value;setSaveBar(true);" /></div>' +
          '</div>' +
        '</div>'
      ).join("");
    }

    function addAppPanel() {
      draftPanels.applications.push({ id: "APNL-" + (draftPanels.applications.length + 1), title: "New Application Panel", description: "Apply below.", button_label: "Apply", button_emoji: "📝", notification_channel_id: "", accept_role_id: "", questions: [] });
      activeAppIdx = draftPanels.applications.length - 1;
      setSaveBar(true);
      renderAppPanels();
    }
    function updateActiveAppPanel() {
      const p = draftPanels.applications[activeAppIdx];
      if (!p) return;
      p.title = document.getElementById("ap-title").value;
      p.button_label = document.getElementById("ap-btn-label").value;
      p.button_emoji = document.getElementById("ap-btn-emoji").value;
      p.description = document.getElementById("ap-desc").value;
      setSaveBar(true);
    }
    function addAppQuestion() {
      const p = draftPanels.applications[activeAppIdx];
      if (!p) return;
      p.questions = p.questions || [];
      p.questions.push({ id: "Q-" + (p.questions.length + 1), title: "", type: "short_answer", required: true, max_length: 1000, options: "" });
      setSaveBar(true);
      renderAppPanels();
    }
    function removeAppQuestion(qi) {
      const p = draftPanels.applications[activeAppIdx];
      if (!p) return;
      p.questions.splice(qi, 1);
      setSaveBar(true);
      renderAppPanels();
    }

    function renderTranscriptTemplates() {
      const selected = draftCfg.transcript_template || "classic_dark";
      document.getElementById("transcript-templates-grid").innerHTML = TRANSCRIPT_TEMPLATES.map(tpl =>
        '<div class="tpl-card tpl-' + tpl.id + (tpl.id === selected ? " selected" : "") + '" onclick="draftCfg.transcript_template=\\'' + tpl.id + '\\';renderTranscriptTemplates();setSaveBar(true);">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;"><strong>' + tpl.name + '</strong><span style="font-size:0.7rem;">' + (tpl.id === selected ? "Selected" : tpl.mode) + '</span></div>' +
          '<div class="tpl-preview-box">' +
            '<div><div class="tpl-msg-head"><span>John</span><span>8:45 PM</span></div><div>Hello! This is a preview of this transcript. Click to select it and enjoy!</div></div>' +
            '<div class="tpl-embed"><div class="tpl-msg-head"><span>Velno · BOT</span><span>8:45 PM</span></div><div>Embeds, emojis, and buttons render here.</div><div class="tpl-btns"><span class="tpl-btn-pill">Claim Ticket</span><span class="tpl-btn-pill">Close Ticket</span></div></div>' +
          '</div>' +
        '</div>'
      ).join("");
    }

    function renderModerationPickers() {
      document.querySelectorAll(".picker-slot").forEach(slot => {
        const key = slot.getAttribute("data-cfg");
        const kind = slot.getAttribute("data-kind");
        const items = kind === "role" ? roleItems() : channelItems(false);
        const id = "mod_" + key;
        slot.id = id;
        buildDropdownPicker(id, items, draftCfg[key] || "", v => { draftCfg[key] = v; setSaveBar(true); renderModerationPickers(); }, "Pick " + kind + "...");
      });
    }

    async function saveAll() {
      if (!currentGuild) return;
      const firstApp = draftPanels.applications[0] || {};
      const firstTicket = draftPanels.tickets[0] || {};
      draftCfg.transcript_channel_id = firstTicket.transcript_channel_id || draftCfg.transcript_channel_id || "";
      draftCfg.ticket_category_id = firstTicket.category_id || draftCfg.ticket_category_id || "";
      draftCfg.app_review_channel_id = firstApp.notification_channel_id || draftCfg.app_review_channel_id || "";
      draftCfg.app_accept_role_id = firstApp.accept_role_id || draftCfg.app_accept_role_id || "";
      await Promise.all([
        fetch("/api/config/" + currentGuild.id, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draftCfg) }),
        fetch("/api/guild/" + currentGuild.id + "/panels", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draftPanels) }),
      ]);
      setSaveBar(false);
      showToast("Saved panels, questions & settings for " + currentGuild.name);
    }

    checkAuth();
  </script>
</body>
</html>`;
}
