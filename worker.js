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

// ─── Cookie & Session Helpers ───────────────────────────────────────────────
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

// ─── Main Worker Router ─────────────────────────────────────────────────────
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
          cf: { cacheTtl: 0 },
        });
        if (!res.ok) return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
        const guilds = await res.json();
        const inServer = Array.isArray(guilds) && guilds.some((g) => g.id === CONFIG.HELP_SERVER_ID);
        return jsonResponse({ authenticated: true, in_server: inServer });
      } catch {
        return jsonResponse({ authenticated: true, in_server: false, check_failed: true }, 200);
      }
    }

    // 5b. Real Public Servers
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

    // 6. Manageable Guilds
    if (url.pathname === "/api/guilds") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);

      const userGuildsRes = await fetch(`${DISCORD_API}/users/@me/guilds?with_counts=true`, {
        headers: { Authorization: `Bearer ${session.token}` },
        cf: { cacheTtl: 0 },
      });
      if (!userGuildsRes.ok) return jsonResponse({ error: "Failed to fetch Discord servers" }, 502);
      const userGuilds = await userGuildsRes.json();

      const botGuildIds = new Set();
      let botCheckOk = false;
      if (env.DISCORD_BOT_TOKEN) {
        try {
          const botRes = await fetch(`${DISCORD_API}/users/@me/guilds?limit=200`, {
            headers: { Authorization: `Bot ${env.DISCORD_BOT_TOKEN}` },
            cf: { cacheTtl: 0 },
          });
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
          id: String(g.id),
          name: g.name,
          icon: g.icon,
          banner: extra?.banner || null,
          owner: !!g.owner,
          online_count: extra?.online_count ?? (typeof g.approximate_presence_count === "number" ? g.approximate_presence_count : null),
          member_count: extra?.member_count ?? (typeof g.approximate_member_count === "number" ? g.approximate_member_count : null),
          bot_in_guild: inBot,
        };
      }));

      manageable.sort((a, b) => Number(b.bot_in_guild) - Number(a.bot_in_guild) || (b.member_count || 0) - (a.member_count || 0));
      return jsonResponse({ guilds: manageable, has_bot_token: !!env.DISCORD_BOT_TOKEN, bot_check_ok: botCheckOk });
    }

    // 7. Real Channels & Roles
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

    // 8. Per-Server Config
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

    // 8b. Per-Server Panels (Ticket Panels & Application Panels)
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

    // 9. User Profile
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

// ============================================================================
// CUSTOM VECTOR SVG ICON LIBRARY
// ============================================================================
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
  fingerprint: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12C2 6.5 6.5 2 12 2a10 10 0 0 1 8 4"/><path d="M5 19.5C5.5 18 6 15 6 12c0-.7.12-1.37.34-2"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M9 6.8a6 6 0 0 1 9 5.2c0 .47 0 1.17-.02 2"/></svg>`,
  user: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`,
  compass: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>`,
  external: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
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
  --danger: #ef4444;
  --radius-sm: 9px;
  --radius-md: 14px;
  --radius-lg: 20px;
  --shadow-lg: 0 22px 55px -15px rgba(0, 0, 0, 0.8);
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}

* { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; }
html, body { width: 100%; max-width: 100%; overflow-x: hidden; scroll-behavior: smooth; }
body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background-color: var(--bg-base);
  color: var(--text-primary);
  line-height: 1.6;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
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
  position: sticky; top: 0; z-index: 70; height: 66px; width: 100%;
  background: rgba(6, 7, 10, 0.85); backdrop-filter: blur(18px);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 clamp(12px, 3vw, 32px); gap: 12px;
}
.nav-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
.hamburger-btn {
  width: 40px; height: 40px; border-radius: 10px;
  background: rgba(255,255,255,0.04); border: 1px solid var(--border);
  color: var(--text-primary); display: grid; place-items: center; cursor: pointer;
}
.hamburger-btn svg { width: 20px; height: 20px; }
.nav-brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.12rem; cursor: pointer; }
.nav-avatar {
  width: 34px; height: 34px; border-radius: 10px;
  background: linear-gradient(135deg, #5865F2, #818cf8);
  color: #fff; display: grid; place-items: center; font-weight: 800;
  overflow: hidden; border: 1px solid var(--border-strong);
}
.nav-avatar img { width: 100%; height: 100%; object-fit: cover; }

.drawer-backdrop {
  position: fixed; inset: 0; background: rgba(0,0,0,0.65); backdrop-filter: blur(4px);
  z-index: 150; opacity: 0; pointer-events: none; transition: opacity 0.25s var(--ease);
}
.drawer-backdrop.open { opacity: 1; pointer-events: auto; }
.drawer {
  position: fixed; top: 0; left: 0; bottom: 0; width: 290px; max-width: 86vw;
  background: var(--bg-surface); border-right: 1px solid var(--border-strong);
  z-index: 160; transform: translateX(-100%); transition: transform 0.28s var(--ease);
  display: flex; flex-direction: column; box-shadow: var(--shadow-lg);
}
.drawer.open { transform: translateX(0); }
.drawer-header { display: flex; align-items: center; justify-content: space-between; padding: 16px 18px; border-bottom: 1px solid var(--border); }
.drawer-menu { padding: 12px; display: flex; flex-direction: column; gap: 4px; flex: 1; overflow-y: auto; }
.drawer-item {
  display: flex; align-items: center; gap: 12px; width: 100%; padding: 11px 13px; border-radius: var(--radius-sm);
  background: transparent; border: 1px solid transparent; color: var(--text-secondary);
  font-size: 0.92rem; font-weight: 500; cursor: pointer; text-align: left;
}
.drawer-item svg { width: 18px; height: 18px; flex-shrink: 0; }
.drawer-item:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.drawer-item.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; font-weight: 600; }
.drawer-sep { height: 1px; background: var(--border); margin: 8px 4px; }

.drawer-footer { padding: 14px 14px 16px; border-top: 1px solid var(--border); position: relative; background: var(--bg-card); }
.lang-trigger {
  width: 100%; display: flex; align-items: center; justify-content: space-between;
  padding: 10px 13px; border-radius: var(--radius-sm); background: var(--bg-input);
  border: 1px solid var(--border-strong); color: var(--text-primary); font-size: 0.9rem; font-weight: 600; cursor: pointer;
}
.lang-trigger svg { width: 16px; height: 16px; transition: transform 0.2s; }
.lang-trigger.open svg { transform: rotate(180deg); }
.lang-dropdown {
  position: absolute; bottom: calc(100% - 4px); left: 14px; right: 14px; max-height: 290px; overflow-y: auto;
  background: var(--bg-surface); border: 1px solid var(--border-strong); border-radius: var(--radius-md);
  padding: 6px; box-shadow: var(--shadow-lg); display: none; flex-direction: column; gap: 2px; z-index: 180;
}
.lang-dropdown.open { display: flex; }
.lang-option {
  display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 11px; border-radius: 8px;
  border: none; background: transparent; color: var(--text-secondary); font-size: 0.87rem; cursor: pointer; text-align: left;
}
.lang-option:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.lang-option.active { background: var(--brand-soft); color: #fff; font-weight: 600; }

.picker-wrap { position: relative; width: 100%; }
.picker-btn {
  width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 10px 12px; border-radius: var(--radius-sm); background: var(--bg-input);
  border: 1px solid var(--border); color: var(--text-primary); font-size: 0.88rem; cursor: pointer; text-align: left;
}
.picker-btn:hover { border-color: var(--border-strong); }
.picker-btn.open { border-color: var(--brand); }
.picker-btn svg { width: 16px; height: 16px; color: var(--text-muted); flex-shrink: 0; transition: transform 0.2s; }
.picker-btn.open svg { transform: rotate(180deg); }
.picker-btn-label { display: inline-flex; align-items: center; gap: 8px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.picker-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }
.picker-menu {
  position: absolute; top: calc(100% + 6px); left: 0; right: 0; max-height: 220px; overflow-y: auto;
  background: var(--bg-surface); border: 1px solid var(--border-strong); border-radius: var(--radius-sm);
  padding: 5px; box-shadow: var(--shadow-lg); display: none; flex-direction: column; gap: 2px; z-index: 160;
}
.picker-menu.open { display: flex; }
.picker-opt {
  display: flex; align-items: center; gap: 8px; width: 100%; padding: 8px 10px; border-radius: 7px;
  border: none; background: transparent; color: var(--text-secondary); font-size: 0.85rem; cursor: pointer; text-align: left;
}
.picker-opt:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.picker-opt.selected { background: var(--brand-soft); color: #fff; font-weight: 600; }

.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 11px 20px;
  border-radius: var(--radius-sm); font-size: 0.9rem; font-weight: 600; cursor: pointer;
  border: 1px solid transparent; transition: all 0.2s var(--ease); white-space: nowrap;
}
.btn svg { width: 16px; height: 16px; flex-shrink: 0; }
.btn-primary { background: #ffffff; color: #09090b; }
.btn-brand { background: var(--brand); color: #ffffff; }
.btn-ghost { background: rgba(255,255,255,0.04); color: var(--text-primary); border-color: var(--border); }
.btn-sm { padding: 8px 13px; font-size: 0.82rem; border-radius: 8px; }

.user-pill {
  position: relative; display: flex; align-items: center; gap: 8px; padding: 4px 12px 4px 5px;
  border-radius: 999px; background: var(--bg-card); border: 1px solid var(--border); cursor: pointer;
}
.user-pill img { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; }
.user-dropdown {
  position: absolute; top: calc(100% + 10px); right: 0; width: 210px; background: var(--bg-surface);
  border: 1px solid var(--border-strong); border-radius: var(--radius-md); padding: 6px;
  box-shadow: var(--shadow-lg); display: none; flex-direction: column; gap: 2px; z-index: 95;
}
.user-dropdown.open { display: flex; }
.user-dropdown a, .user-dropdown button {
  text-align: left; padding: 9px 12px; border-radius: 8px; background: transparent;
  border: none; color: var(--text-secondary); font-size: 0.86rem; cursor: pointer;
}
.user-dropdown a:hover, .user-dropdown button:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }

.view { display: none; flex: 1; width: 100%; min-width: 0; }
.view.active { display: block; }
.container { width: 100%; max-width: 1180px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 32px); }
.hero { padding: clamp(32px, 6vw, 60px) 0 36px; text-align: center; }
.hero-banner {
  width: 100%; max-width: 860px; height: clamp(135px, 26vw, 215px); margin: 0 auto 24px;
  border-radius: var(--radius-lg); border: 1px solid var(--border-strong); overflow: hidden; box-shadow: var(--shadow-lg);
}
.hero-banner img { width: 100%; height: 100%; object-fit: cover; }
.hero-pill {
  display: inline-flex; align-items: center; gap: 8px; padding: 6px 14px; border-radius: 999px;
  font-size: 0.78rem; font-weight: 600; background: var(--brand-soft); border: 1px solid var(--brand-border); color: #c7d2fe; margin-bottom: 16px;
}
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--online); box-shadow: 0 0 10px var(--online); display: inline-block; }
.hero h1 { font-size: clamp(2rem, 5.5vw, 3.65rem); font-weight: 800; line-height: 1.08; margin-bottom: 14px; }
.hero p { max-width: 620px; margin: 0 auto 26px; color: var(--text-secondary); }
.hero-cta { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; }

.stats-strip {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px; margin: 38px auto 0; max-width: 920px;
}
.stat-box { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 18px 14px; text-align: center; }
.stat-box strong { display: block; font-size: 1.3rem; color: #fff; font-family: 'Plus Jakarta Sans', sans-serif; }
.stat-box span { font-size: 0.8rem; color: var(--text-secondary); }

.section { padding: clamp(32px, 5vw, 56px) 0; }
.section-head { text-align: center; margin-bottom: 32px; }
.section-head h2 { font-size: clamp(1.5rem, 4vw, 2.05rem); margin-bottom: 8px; }
.section-head p { color: var(--text-secondary); font-size: 0.94rem; max-width: 560px; margin: 0 auto; }

.page-head { margin: 28px 0 22px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; }
.features-grid, .help-grid, .cmd-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(265px, 1fr)); gap: 15px; }
.card, .panel-box, .doc-section { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 20px; margin-bottom: 16px; }
.features-grid .card { margin-bottom: 0; }
.svg-badge { width: 42px; height: 42px; border-radius: 11px; background: var(--brand-soft); border: 1px solid var(--brand-border); color: #a5b4fc; display: grid; place-items: center; margin-bottom: 14px; }
.svg-badge svg { width: 20px; height: 20px; }
.svg-badge.sm { width: 34px; height: 34px; border-radius: 9px; margin-bottom: 0; }
.doc-wrap { max-width: 920px; padding-bottom: 64px; }
.doc-section h3 { margin-bottom: 8px; color: #fff; }
.doc-section p, .doc-section li { color: var(--text-secondary); font-size: 0.92rem; margin-bottom: 10px; }
.doc-section ul { margin-left: 20px; }
.doc-callout { background: var(--brand-soft); border: 1px solid var(--brand-border); border-radius: var(--radius-sm); padding: 14px 16px; margin-top: 10px; font-size: 0.88rem; }
.doc-table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 0.86rem; }
.doc-table th, .doc-table td { border: 1px solid var(--border); padding: 10px 12px; text-align: left; }
.doc-table th { background: var(--bg-input); color: #fff; }
.doc-table td { color: var(--text-secondary); }
.founder-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-top: 14px; }
.founder-card { background: var(--bg-input); border: 1px solid var(--border-strong); border-radius: var(--radius-md); padding: 16px; display: flex; align-items: center; gap: 12px; }
.founder-avatar { width: 44px; height: 44px; border-radius: 12px; background: var(--brand-soft); border: 1px solid var(--brand-border); color: #a5b4fc; display: grid; place-items: center; font-weight: 800; }

.cmd-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 16px 18px; display: flex; flex-direction: column; gap: 8px; }
.cmd-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.cmd-name { color: #a5b4fc; font-family: 'JetBrains Mono', monospace; font-weight: 600; font-size: 0.9rem; background: var(--brand-soft); padding: 4px 9px; border-radius: 6px; border: 1px solid var(--brand-border); }
.cmd-cat { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; color: var(--text-muted); }
.cmd-desc { color: var(--text-secondary); font-size: 0.85rem; }
.cmd-usage { font-size: 0.78rem; color: var(--text-muted); font-family: 'JetBrains Mono', monospace; }

.filter-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.filter-tab { padding: 7px 13px; border-radius: 8px; font-size: 0.82rem; font-weight: 600; background: var(--bg-card); border: 1px solid var(--border); color: var(--text-secondary); cursor: pointer; }
.filter-tab.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; }
.search-box { position: relative; width: 100%; max-width: 280px; }
.search-box svg { position: absolute; left: 12px; top: 50%; transform: translateY(-50%); width: 16px; height: 16px; color: var(--text-muted); }
.search-box input { width: 100%; padding: 9px 12px 9px 36px; border-radius: var(--radius-sm); background: var(--bg-card); border: 1px solid var(--border); color: var(--text-primary); font-size: 0.86rem; }

.server-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; padding-bottom: 24px; }
.server-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); overflow: hidden; display: flex; flex-direction: column; }
.server-banner-strip { position: relative; z-index: 0; height: 76px; background: #0b0d13; border-bottom: 1px solid var(--border); overflow: hidden; }
.server-banner-strip img { width: 100%; height: 100%; object-fit: cover; display: block; }
.server-banner-strip img.fallback-blur { filter: blur(16px) brightness(0.42); transform: scale(1.25); }
.server-body { position: relative; z-index: 1; padding: 0 18px 18px; display: flex; flex-direction: column; gap: 12px; flex: 1; }
.server-head-row { position: relative; z-index: 2; display: flex; align-items: flex-end; justify-content: space-between; margin-top: -28px; }
.server-pfp { position: relative; z-index: 3; width: 58px; height: 58px; border-radius: 14px; background: #141722; display: grid; place-items: center; font-weight: 800; overflow: hidden; border: 3px solid var(--bg-card); }
.server-pfp img { width: 100%; height: 100%; object-fit: cover; display: block; }
.server-badge { font-size: 0.72rem; font-weight: 700; padding: 4px 10px; border-radius: 999px; background: rgba(34,197,94,0.14); border: 1px solid rgba(34,197,94,0.32); color: #86efac; }
.server-badge.setup { background: rgba(255,255,255,0.06); border-color: var(--border); color: var(--text-secondary); }
.server-metrics { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.82rem; color: var(--text-secondary); padding: 8px 11px; border-radius: var(--radius-sm); background: var(--bg-input); border: 1px solid var(--border); }
.metric-item { display: inline-flex; align-items: center; gap: 7px; }
.metric-item svg { width: 15px; height: 15px; color: var(--text-muted); }

.empty-state { grid-column: 1 / -1; text-align: center; padding: 52px 24px; background: var(--bg-card); border: 1px dashed var(--border-strong); border-radius: var(--radius-lg); display: flex; flex-direction: column; align-items: center; gap: 12px; }
.empty-state svg { width: 118px; }

.dash-layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); min-height: calc(100vh - 66px); width: 100%; max-width: 100%; }
.sidebar { background: var(--bg-surface); border-right: 1px solid var(--border); padding: 18px 12px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.sidebar-guild { display: flex; align-items: center; gap: 11px; padding: 10px 12px; border-radius: var(--radius-md); background: var(--bg-card); border: 1px solid var(--border); margin-bottom: 6px; }
.sidebar-guild .server-pfp { width: 38px; height: 38px; border-radius: 10px; border-width: 1px; font-size: 0.9rem; }
.sidebar-nav { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.sidebar-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.09em; color: var(--text-muted); padding: 10px 12px 4px; font-weight: 700; }
.side-btn { display: flex; align-items: center; gap: 10px; width: 100%; padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid transparent; background: transparent; color: var(--text-secondary); font-size: 0.87rem; cursor: pointer; text-align: left; }
.side-btn svg { width: 17px; height: 17px; }
.side-btn.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; font-weight: 600; }
.dash-main { padding: clamp(20px, 3vw, 34px) clamp(16px, 4vw, 44px) 120px; max-width: 1100px; width: 100%; min-width: 0; }

.modules-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(265px, 1fr)); gap: 14px; }
.module-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 18px; display: flex; flex-direction: column; gap: 12px; }
.module-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.module-title { display: flex; align-items: center; gap: 10px; }
.switch { position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider { position: absolute; cursor: pointer; inset: 0; background: #232838; border: 1px solid var(--border-strong); transition: 0.25s; border-radius: 999px; }
.slider:before { position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px; background: #94a3b8; transition: 0.25s; border-radius: 50%; }
input:checked + .slider { background: var(--brand); border-color: var(--brand); }
input:checked + .slider:before { transform: translateX(20px); background: #fff; }

.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(235px, 1fr)); gap: 16px; margin-top: 12px; }
.field label { display: block; font-size: 0.8rem; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
.field input, .field textarea, .field select { width: 100%; padding: 10px 12px; border-radius: var(--radius-sm); background: var(--bg-input); border: 1px solid var(--border); color: var(--text-primary); font-family: inherit; font-size: 0.88rem; }

.panel-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(245px, 1fr)); gap: 12px; margin-top: 12px; }
.panel-item { background: var(--bg-input); border: 1px solid var(--border); border-radius: 12px; padding: 14px; cursor: pointer; display: flex; flex-direction: column; gap: 4px; }
.panel-item.active { border-color: var(--brand); box-shadow: 0 0 0 2px rgba(88,101,242,0.25); }
.q-row { background: var(--bg-input); border: 1px solid var(--border); border-radius: 11px; padding: 12px; margin-top: 10px; display: grid; gap: 10px; }
.q-row-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }

.tpl-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(245px, 1fr)); gap: 14px; margin-top: 14px; }
.tpl-card { border-radius: 14px; padding: 14px; cursor: pointer; position: relative; border: 2px solid var(--border); transition: transform 0.22s var(--ease), border-color 0.2s, box-shadow 0.25s; display: flex; flex-direction: column; gap: 10px; }
.tpl-card:hover { transform: translateY(-2px); }
.tpl-card.selected { border-color: var(--brand); box-shadow: 0 0 0 3px rgba(88, 101, 242, 0.25); }
.tpl-classic_dark { background: #1e1f22; color: #f2f3f5; }
.tpl-minimal_light { background: #f4f6f9; color: #1f2937; }
.tpl-midnight_glass { background: radial-gradient(circle at top right, #1d2b53, #090d16 65%); color: #f8fafc; animation: tplPulse 4s ease-in-out infinite; }
.tpl-velno_neon { background: radial-gradient(circle at 20% 0%, #2a1046, #07080d 62%); color: #f8fafc; border-color: rgba(56, 189, 248, 0.35); animation: tplGlow 3s ease-in-out infinite alternate; }
@keyframes tplPulse { 0%,100% { filter: brightness(1); } 50% { filter: brightness(1.08); } }
@keyframes tplGlow { from { box-shadow: 0 0 12px rgba(34, 211, 238, 0.14); } to { box-shadow: 0 0 24px rgba(34, 211, 238, 0.32); } }
.tpl-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.tpl-title { font-weight: 700; font-size: 0.92rem; }
.tpl-badge { font-size: 0.68rem; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: rgba(88,101,242,0.22); border: 1px solid rgba(88,101,242,0.45); }
.tpl-minimal_light .tpl-badge { background: rgba(37,99,235,0.12); border-color: rgba(37,99,235,0.3); color: #1d4ed8; }
.tpl-preview-box { border-radius: 10px; padding: 10px; font-size: 0.76rem; display: flex; flex-direction: column; gap: 8px; border: 1px solid rgba(148,163,184,0.2); background: rgba(0,0,0,0.22); }
.tpl-minimal_light .tpl-preview-box { background: #ffffff; border-color: #d6dce5; }
.tpl-msg-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-weight: 700; }
.tpl-ts { font-size: 0.68rem; opacity: 0.72; font-weight: 400; white-space: nowrap; }
.tpl-embed { border-left: 3px solid #38bdf8; padding: 6px 8px; border-radius: 6px; background: rgba(255,255,255,0.05); }
.tpl-minimal_light .tpl-embed { background: #eef1f5; }
.tpl-btns { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 4px; }
.tpl-btn-pill { font-size: 0.66rem; font-weight: 600; padding: 2px 7px; border-radius: 5px; border: 1px solid rgba(148,163,184,0.35); }

.modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.72); z-index: 200; display: none; align-items: center; justify-content: center; padding: 16px; }
.modal-backdrop.open { display: flex; }
.modal-card { width: 100%; max-width: 440px; background: var(--bg-surface); border: 1px solid var(--border-strong); border-radius: var(--radius-lg); padding: 24px; text-align: center; }
.spinner { width: 34px; height: 34px; border: 3px solid rgba(255,255,255,0.12); border-top-color: var(--brand); border-radius: 50%; margin: 0 auto 14px; animation: spin 0.75s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }

.coach-bubble { position: fixed; z-index: 220; width: 290px; background: #171c2b; border: 1px solid var(--brand-border); border-radius: var(--radius-md); padding: 16px; display: none; }
.coach-bubble.open { display: block; }
.coach-step { font-size: 0.72rem; font-weight: 700; color: #a5b4fc; text-transform: uppercase; margin-bottom: 6px; }
.coach-actions { display: flex; justify-content: space-between; margin-top: 12px; }

.save-bar { position: fixed; bottom: 18px; left: 50%; width: calc(100% - 28px); max-width: 560px; transform: translateX(-50%) translateY(calc(100% + 48px)); opacity: 0; pointer-events: none; background: #141824; border: 1px solid var(--brand-border); padding: 12px 16px; border-radius: var(--radius-md); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; z-index: 180; transition: transform 0.26s, opacity 0.22s; }
.save-bar.visible { transform: translateX(-50%) translateY(0); opacity: 1; pointer-events: auto; }
.toast { position: fixed; top: 80px; right: 20px; z-index: 250; background: #141824; border: 1px solid rgba(34,197,94,0.4); color: #dcfce7; padding: 11px 16px; border-radius: var(--radius-sm); font-size: 0.85rem; font-weight: 600; display: flex; align-items: center; gap: 8px; opacity: 0; transform: translateY(-10px); pointer-events: none; transition: 0.24s; }
.toast.show { opacity: 1; transform: translateY(0); }

.site-footer { display: block; width: 100%; min-width: 100%; flex-shrink: 0; border-top: 1px solid var(--border); background: rgba(12, 14, 20, 0.92); padding: 36px 0 26px; margin-top: auto; }
.footer-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 28px; width: 100%; max-width: 520px; margin-bottom: 26px; }
.footer-col h4 { font-size: 0.82rem; font-weight: 800; letter-spacing: 0.09em; text-transform: uppercase; margin-bottom: 14px; }
.footer-col ul { list-style: none; display: flex; flex-direction: column; gap: 9px; }
.footer-link { background: none; border: none; padding: 0; color: var(--text-secondary); font-family: inherit; font-size: 0.9rem; cursor: pointer; text-align: left; }
.footer-link:hover { color: #fff; }
.footer-bottom { width: 100%; border-top: 1px solid var(--border); padding-top: 18px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; color: var(--text-muted); font-size: 0.82rem; }

@media (max-width: 840px) {
  .dash-layout { grid-template-columns: minmax(0, 1fr); }
  .sidebar { width: 100%; min-width: 0; border-right: none; border-bottom: 1px solid var(--border); padding: 12px 14px; }
  .sidebar-label { display: none; }
  .sidebar-nav { display: flex; flex-direction: row; width: 100%; max-width: 100%; overflow-x: auto; gap: 6px; scrollbar-width: none; }
  .side-btn { width: auto; flex-shrink: 0; padding: 8px 12px; font-size: 0.82rem; }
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
  <meta name="google-site-verification" content="-d2Tv9ThSe6gQNJmgibMGHa_Kk7xWWfSMkEYqDWX1E4" />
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
      <button class="drawer-item" data-nav="profile" onclick="drawerGo('profile')">${ICONS.user} <span data-i18n="menu_profile">Profile Settings</span></button>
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

  <!-- HELP MODAL -->
  <div class="modal-backdrop" id="help-modal" onclick="if(event.target===this)this.classList.remove('open')"><div class="modal-card" id="help-modal-body"></div></div>

  <!-- 3-STEP COACH MARK -->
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
      <div class="hero-pill"><span class="live-dot"></span> <span data-i18n="hero_pill">All Systems Operational · Multi-Server Isolation</span></div>
      <h1 data-i18n="hero_title">Complete Discord control. Built for modern communities.</h1>
      <p data-i18n="hero_desc">${CONFIG.BOT_DESCRIPTION}</p>
      <div class="hero-cta">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary">${ICONS.plus} <span data-i18n="btn_add">Add to Discord</span></a>
        <button class="btn btn-brand" onclick="openServersOrLogin()">${ICONS.grid} <span data-i18n="btn_setup">Velno Setup</span></button>
        <button class="btn btn-ghost" onclick="navigate('commands')">${ICONS.terminal} <span data-i18n="menu_commands">Bot Commands</span></button>
      </div>

      <div class="stats-strip">
        <div class="stat-box"><strong>6+ Core Suites</strong><span>Modular per-server toggles</span></div>
        <div class="stat-box"><strong>Edge Fast</strong><span>Cloudflare Workers dashboard</span></div>
        <div class="stat-box"><strong>Zero Manual IDs</strong><span>Live role &amp; channel pickers</span></div>
        <div class="stat-box"><strong>Passkey Ready</strong><span>WebAuthn device security</span></div>
      </div>
    </section>

    <section class="section container" id="features">
      <div class="section-head">
        <h2>Everything your server needs</h2>
        <p>Built with custom vector icons, structured embeds, fast slash commands, and per-server isolation.</p>
      </div>
      <div class="features-grid">
        <div class="card"><div class="svg-badge">${ICONS.shield}</div><h3>Moderation Suite</h3><p>Timed mutes, warnings, bans, unmutes, attachment proofs, and automatic expiration logs powered by <code>/mod</code> commands.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.ticket}</div><h3>Tickets &amp; Transcripts</h3><p>Multi-panel dropdowns, priority selectors, staff claiming, ticket transfers, and clean HTML transcripts saved per server.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.apps}</div><h3>Staff Applications</h3><p>Interactive modal forms, eligibility requirements, reviewer claiming, custom decision DMs, and auto-roles on approval.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.staff}</div><h3>Staff Management</h3><p>Promote, demote, warn, and issue severity-based staff strikes with automatic expiration tracking and announcement embeds.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.loa}</div><h3>Leave of Absence (LOA)</h3><p>Guided DM wizard requests, one-click approve/deny buttons, automatic role backup &amp; restore, and active LOA rosters.</p></div>
        <div class="card"><div class="svg-badge">${ICONS.quota}</div><h3>Quota Tracking</h3><p>Automated weekly message and moderation action quotas per staff role with live leaderboards and progress checks.</p></div>
      </div>
    </section>
  </main>

  <!-- 2. BOT COMMANDS VIEW -->
  <section id="view-commands" class="view container">
    <div class="page-head">
      <div><h2 data-i18n="menu_commands">Bot Commands</h2><p>Every active Velno command for daily moderation, tickets, staff management, LOA, and quotas.</p></div>
      <div class="search-box">${ICONS.search}<input type="text" id="cmd-search" placeholder="Search commands..." oninput="renderCommands()" /></div>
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
      <div><h2 data-i18n="help_title">Help &amp; Support Center</h2><p>Everything you can get assistance with from the Velno team.</p></div>
      <button class="btn btn-brand" onclick="triggerHelpGate()">${ICONS.help} Get Help Now</button>
    </div>
    <div class="panel-box"><p style="color:var(--text-secondary);font-size:0.88rem;">Clicking <strong>Get Help Now</strong> verifies whether your Discord account is in our official help server and redirects you straight to the help channel.</p></div>
  </section>

  <!-- 4. PUBLIC SERVERS VIEW -->
  <section id="view-public" class="view container">
    <div class="page-head">
      <div><h2 data-i18n="menu_public">Public Servers</h2><p>Real communities using Velno, ranked by member count.</p></div>
      <div class="search-box">${ICONS.search}<input type="text" id="public-search" placeholder="Search public servers..." oninput="renderPublicServers()" /></div>
    </div>
    <div class="server-grid" id="public-grid"></div>
    <div style="text-align:center; padding-bottom:56px;" id="show-all-wrap"><button class="btn btn-ghost" id="show-all-btn" onclick="toggleShowAllPublic()">Show All Servers</button></div>
  </section>

  <!-- 5. VELNO SETUP (YOUR SERVERS) VIEW -->
  <section id="view-servers" class="view container">
    <div class="page-head">
      <div><h2 data-i18n="servers_title">Velno Setup — Your Servers</h2><p data-i18n="servers_sub">Select a server you manage to toggle modules and configure settings.</p></div>
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">
        <div class="search-box" style="max-width:210px;">${ICONS.search}<input type="text" id="my-server-search" placeholder="Search your servers..." oninput="renderServerGrid()" /></div>
        <div class="filter-tabs">
          <button class="filter-tab active" onclick="filterServers('all', this)">All</button>
          <button class="filter-tab" onclick="filterServers('active', this)">Velno Added</button>
          <button class="filter-tab" onclick="filterServers('invite', this)">Add Bot</button>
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
          <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets', this)">${ICONS.ticket} Ticket Panels</button>
          <button class="side-btn" data-tab="applications" onclick="switchTab('applications', this)">${ICONS.apps} Application Panels</button>
          <button class="side-btn" data-tab="management" onclick="switchTab('management', this)">${ICONS.staff} Staff &amp; LOA</button>
          <button class="side-btn" data-tab="quotas" onclick="switchTab('quotas', this)">${ICONS.quota} Quotas</button>
        </div>
      </aside>
      <div class="dash-main">
        <div id="tab-overview" class="dash-tab"><div class="modules-grid" id="modules-grid"></div></div>
        <div id="tab-moderation" class="dash-tab" style="display:none;"><div class="panel-box"><h3>Moderation Settings</h3><p style="font-size:0.83rem;color:var(--text-secondary);">Pick channels and roles directly from your server.</p><div class="form-grid"><div class="field"><label>Mod Log Channel</label><div class="picker-slot" data-cfg="mod_log_channel_id" data-kind="channel"></div></div><div class="field"><label>Mute Role</label><div class="picker-slot" data-cfg="mute_role_id" data-kind="role"></div></div><div class="field"><label>Mod Base Role</label><div class="picker-slot" data-cfg="mod_base_role_id" data-kind="role"></div></div></div></div></div>
        <div id="tab-tickets" class="dash-tab" style="display:none;">
          <div class="panel-box">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div><h3>Ticket Panels</h3><p style="font-size:0.82rem;color:var(--text-secondary);">Multi-panel ticket builder with dropdown pickers, buttons, and HTML transcripts.</p></div>
              <button class="btn btn-brand btn-sm" onclick="addTicketPanel()">${ICONS.plus} New Ticket Panel</button>
            </div>
            <div class="panel-list" id="ticket-panel-list"></div>
          </div>
          <div class="panel-box">
            <h3>Edit Ticket Panel</h3>
            <div class="form-grid">
              <div class="field"><label>Panel Title</label><input id="tp-title" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Button / Dropdown Label</label><input id="tp-btn-label" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Button Emoji</label><input id="tp-btn-emoji" placeholder="🎫 or <:Ticket:123>" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Channel Naming Format</label><input id="tp-naming" placeholder="ticket-{num}-{user}" oninput="updateActiveTicketPanel()" /></div>
              <div class="field"><label>Open Style</label><select id="tp-dropdown" onchange="updateActiveTicketPanel()"><option value="0">Button</option><option value="1">Dropdown Menu</option></select></div>
              <div class="field"><label>Ticket Category</label><div id="tp-category-picker"></div></div>
              <div class="field"><label>Transcript Channel</label><div id="tp-transcript-picker"></div></div>
              <div class="field"><label>Staff Ping Role</label><div id="tp-role-picker"></div></div>
            </div>
            <div class="field" style="margin-top:12px;"><label>Embed Description</label><textarea id="tp-desc" rows="3" oninput="updateActiveTicketPanel()"></textarea></div>
          </div>
          <div class="panel-box">
            <h3>Transcript Templates</h3>
            <p style="font-size:0.83rem;color:var(--text-secondary);">Choose from 2 clean CSS layouts and 2 animated layouts. Click any card to preview with John and select it.</p>
            <div class="tpl-grid" id="transcript-templates-grid"></div>
          </div>
        </div>
        <div id="tab-applications" class="dash-tab" style="display:none;">
          <div class="panel-box">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div><h3>Application Panels</h3><p style="font-size:0.82rem;color:var(--text-secondary);">Application panel builder with custom questions, embed copy, and role pickers.</p></div>
              <button class="btn btn-brand btn-sm" onclick="addAppPanel()">${ICONS.plus} New Application Panel</button>
            </div>
            <div class="panel-list" id="app-panel-list"></div>
          </div>
          <div class="panel-box">
            <h3>Edit Application Panel</h3>
            <div class="form-grid">
              <div class="field"><label>Panel Title</label><input id="ap-title" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Apply Button Label</label><input id="ap-btn-label" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Apply Button Emoji</label><input id="ap-btn-emoji" placeholder="📝 or <:add:123>" oninput="updateActiveAppPanel()" /></div>
              <div class="field"><label>Review Channel</label><div id="ap-review-picker"></div></div>
              <div class="field"><label>Accept Auto-Role</label><div id="ap-role-picker"></div></div>
            </div>
            <div class="field" style="margin-top:12px;"><label>Embed Description</label><textarea id="ap-desc" rows="3" oninput="updateActiveAppPanel()"></textarea></div>
            <div style="display:flex;justify-content:space-between;align-items:center;margin-top:18px;">
              <h4>Questions</h4>
              <button class="btn btn-ghost btn-sm" onclick="addAppQuestion()">${ICONS.plus} Add Question</button>
            </div>
            <div id="app-questions-list"></div>
          </div>
        </div>
        <div id="tab-management" class="dash-tab" style="display:none;"><div class="panel-box"><h3>Staff &amp; LOA Settings</h3><div class="form-grid"><div class="field"><label>Staff Announce Channel</label><div class="picker-slot" data-cfg="staff_announce_channel_id" data-kind="channel"></div></div><div class="field"><label>LOA Channel</label><div class="picker-slot" data-cfg="loa_channel_id" data-kind="channel"></div></div></div></div></div>
        <div id="tab-quotas" class="dash-tab" style="display:none;"><div class="panel-box"><h3>Quota Settings</h3><div class="form-grid"><div class="field"><label>Tracked Staff Role</label><div class="picker-slot" data-cfg="quota_role_id" data-kind="role"></div></div><div class="field"><label>Min Weekly Messages</label><input type="number" data-cfg="quota_min_messages" placeholder="50" /></div></div></div></div>
      </div>
    </div>
  </section>

  <!-- 7. PROFILE SETTINGS -->
  <section id="view-profile" class="view container" style="max-width:780px; padding-bottom:64px;">
    <div class="page-head"><div><h2 data-i18n="menu_profile">Profile Settings</h2><p>Manage your Velno profile info and device passkey security.</p></div></div>
    <div class="panel-box">
      <h3>General Profile</h3>
      <div class="form-grid">
        <div class="field"><label>Profile ID</label><input id="prof-id" readonly /></div>
        <div class="field"><label>Display Name</label><input id="prof-name" placeholder="Your display name" /></div>
      </div>
      <div class="field" style="margin-top:12px;"><label>Profile Bio</label><textarea id="prof-bio" placeholder="Tell communities about yourself..."></textarea></div>
      <button class="btn btn-brand btn-sm" style="margin-top:14px;" onclick="saveProfileGeneral()">Save Profile Info</button>
    </div>
    <div class="panel-box">
      <h3>Set Password &amp; Device Passkey</h3>
      <p style="color:var(--text-secondary);font-size:0.84rem;margin:4px 0 12px;">Secured with your device's fingerprint, face lock, or screen lock PIN via Google Password Manager.</p>
      <div class="form-grid">
        <div class="field"><label>New Password</label><input type="password" id="prof-new-pw" placeholder="Enter a strong password" /></div>
        <div class="field"><label>Passkey Status</label><input id="prof-passkey-display" readonly placeholder="Not registered yet" /></div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:14px;">
        <button class="btn btn-brand btn-sm" onclick="saveProfilePassword()">${ICONS.fingerprint} Save Password &amp; Verify Passkey</button>
        <button class="btn btn-ghost btn-sm" onclick="testDevicePasskey()">Verify Device Passkey</button>
      </div>
    </div>
  </section>

  <!-- 8. ABOUT VELNO BOT -->
  <section id="view-about" class="view container doc-wrap">
    <div class="page-head"><div><h2>About Velno Bot</h2></div></div>
    <div class="doc-section"><h3>What is Velno?</h3><p>Velno is an all-in-one Discord server management, moderation, ticketing, staff application, and accountability bot built on Cloudflare Workers and Python.</p></div>
    <div class="doc-section">
      <h3>Founders &amp; Core Team</h3>
      <div class="founder-grid">
        <div class="founder-card"><div class="founder-avatar">DL</div><div><strong>daring_lynx_05522</strong><div style="font-size:0.8rem;color:var(--text-secondary);">Co-Founder &amp; Developer</div></div></div>
        <div class="founder-card"><div class="founder-avatar">RV</div><div><strong>really.vixi</strong><div style="font-size:0.8rem;color:var(--text-secondary);">Co-Founder &amp; Developer</div></div></div>
      </div>
      <div class="doc-callout">Email: <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline;">${CONFIG.CONTACT_EMAIL}</a></div>
      <div style="margin-top:18px;"><a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-brand">${ICONS.plus} Add Velno to Your Server</a></div>
    </div>
  </section>

  <!-- 9. FULL TERMS & CONDITIONS -->
  <section id="view-terms" class="view container doc-wrap">
    <div class="page-head"><div><h2>Terms &amp; Conditions</h2><p>Effective Date: December 2026 · Last Updated: December 30, 2026 · ${CONFIG.CONTACT_EMAIL}</p></div></div>
    <div class="doc-section"><h3>1. Acceptance &amp; Scope</h3><p>By inviting Velno to a Discord guild, logging into the Velno web dashboard, or executing slash/prefix commands, you and any server administrators acting on behalf of a guild agree to these Terms &amp; Conditions and Discord's Terms of Service.</p></div>
    <div class="doc-section"><h3>2. Multi-Server Responsibility &amp; Authority</h3><ul><li>Only users with Administrator or Manage Guild permissions may modify server-wide settings or bind Velno configurations.</li><li>Server administrators are solely responsible for ensuring their moderation rules, staff applications, LOA policies, and quota targets comply with Discord guidelines and applicable laws.</li><li>Velno operates with per-guild isolation; configuration changes in one guild do not alter another guild's settings.</li></ul></div>
    <div class="doc-section"><h3>3. Acceptable Use, Rate Limits &amp; Anti-Abuse</h3><ul><li>Automated command loops, webhook/API flooding, token sharing, credential harvesting, or attempts to bypass permission checks are strictly prohibited.</li><li>We may throttle, suspend, or revoke dashboard/bot access for guilds or accounts engaged in spam, raids, malware distribution, or abusive scraping.</li><li>Public Server listings reflect guilds where Velno is active and may be filtered, ordered, or hidden if a guild lacks valid permissions or triggers safety flags.</li></ul></div>
    <div class="doc-section"><h3>4. Data, Transcripts &amp; Third-Party Services</h3><p>Ticket transcripts, staff notes, and KV-stored configurations may contain user-submitted text or attachments. Administrators should configure restricted log and transcript channels and avoid collecting sensitive personal or government IDs inside tickets or forms.</p></div>
    <div class="doc-section"><h3>5. Availability, Warranties &amp; Liability</h3><p>Velno is provided on an "as-is" and "as-available" basis. Edge caching, Discord API outages, or hosting restarts can temporarily delay configuration sync or command responses.</p></div>
    <div class="doc-section"><h3>6. Changes &amp; Contact</h3><p>For legal notices or takedowns, contact <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline;">${CONFIG.CONTACT_EMAIL}</a> with your User ID and relevant Server IDs.</p></div>
  </section>

  <!-- 10. FULL PRIVACY POLICY -->
  <section id="view-privacy" class="view container doc-wrap">
    <div class="page-head"><div><h2>Privacy Policy</h2><p>Effective Date: December 2026 · Last Updated: December 30, 2026 · ${CONFIG.CONTACT_EMAIL}</p></div></div>
    <div class="doc-section"><h3>1. Categories of Data Processed</h3>
      <table class="doc-table">
        <thead><tr><th>Category</th><th>Examples</th><th>Purpose &amp; Storage</th></tr></thead>
        <tbody>
          <tr><td>OAuth2 Account Data</td><td>Discord User ID, username, global display name, avatar hash, manageable guild list</td><td>Session authentication and showing servers you can configure.</td></tr>
          <tr><td>Guild Configuration Data</td><td>Channel IDs, role IDs, module toggles, transcript template, quota targets</td><td>Persisted in Cloudflare KV (<code>VELNO_KV</code>) and synced to the bot.</td></tr>
          <tr><td>Operational &amp; Ticket Data</td><td>Ticket metadata, activity logs, HTML transcripts, application records</td><td>Stored in guild-configured channels and bot SQLite storage for moderation/audit workflows.</td></tr>
          <tr><td>Passkey / Profile Metadata</td><td>Display name, bio, WebAuthn credential ID flag</td><td>Biometrics/PINs never leave your device; local preferences stay in browser storage.</td></tr>
        </tbody>
      </table>
    </div>
    <div class="doc-section"><h3>2. Lawful Basis &amp; Retention</h3><p>We process data to deliver requested bot functionality, maintain security, and prevent abuse. Guild configs remain until updated or deleted; transcripts and logs follow guild retention or manual removal.</p></div>
    <div class="doc-section"><h3>3. Sharing &amp; Subprocessors</h3><p>We do not sell personal data. Infrastructure relies on Discord APIs, Cloudflare Workers / KV, and your configured bot hosting environment.</p></div>
    <div class="doc-section"><h3>4. Your Rights &amp; Deletion Requests</h3><p>You may log out at any time, remove the bot from your server, clear browser storage, or request data deletion via <a href="mailto:${CONFIG.CONTACT_EMAIL}" style="text-decoration:underline;">${CONFIG.CONTACT_EMAIL}</a>.</p></div>
  </section>

  <!-- 11. FULL COOKIES & STORAGE POLICY -->
  <section id="view-cookies" class="view container doc-wrap">
    <div class="page-head"><div><h2>Cookies &amp; Storage Policy</h2><p>Effective Date: December 2026 · Last Updated: December 30, 2026 · ${CONFIG.CONTACT_EMAIL}</p></div></div>
    <div class="doc-section"><h3>1. Essential Cookies &amp; Client Storage</h3>
      <table class="doc-table">
        <thead><tr><th>Key / Name</th><th>Type</th><th>Duration</th><th>Purpose</th></tr></thead>
        <tbody>
          <tr><td><code>velno_session</code></td><td>HttpOnly, Secure, SameSite=Lax Cookie</td><td>7 days</td><td>HMAC-signed Discord OAuth2 session identifier.</td></tr>
          <tr><td><code>velno_lang</code></td><td><code>localStorage</code></td><td>Persistent</td><td>Remembers your selected dashboard language.</td></tr>
          <tr><td><code>velno_profile_&lt;id&gt;</code></td><td><code>localStorage</code></td><td>Persistent</td><td>Caches profile preferences and passkey status on your device.</td></tr>
        </tbody>
      </table>
    </div>
    <div class="doc-section"><h3>2. No Advertising Trackers</h3><p>Velno does not use third-party advertising networks or cross-site ad pixels. All cookies and storage keys above are strictly necessary for authentication, localization, and security UX.</p></div>
    <div class="doc-section"><h3>3. Managing &amp; Clearing Cookies</h3><p>You can sign out via <code>/logout</code> or clear cookies and site data in your browser settings at any time.</p></div>
  </section>

  <!-- Floating Save Bar -->
  <div class="save-bar" id="save-bar">
    <span style="font-size:0.86rem; font-weight:600;">Unsaved changes detected</span>
    <div style="display:flex; gap:8px;">
      <button class="btn btn-ghost btn-sm" onclick="resetUnsaved()">Reset</button>
      <button class="btn btn-brand btn-sm" onclick="saveAll()">Save Changes</button>
    </div>
  </div>

  <!-- GLOBAL FULL-WIDTH TWO-COLUMN FOOTER -->
  <footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div class="footer-col">
          <h4>VELNO</h4>
          <ul>
            <li><button class="footer-link" onclick="navigate('about')">Velno Bot</button></li>
            <li><a class="footer-link" href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support Server</a></li>
            <li><button class="footer-link" onclick="navigate('help')" data-i18n="menu_help">Help</button></li>
            <li><button class="footer-link" onclick="navigate('commands')" data-i18n="menu_commands">Bot Commands</button></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>LEGAL</h4>
          <ul>
            <li><button class="footer-link" onclick="navigate('terms')">Terms &amp; Conditions</button></li>
            <li><button class="footer-link" onclick="navigate('privacy')">Privacy Policy</button></li>
            <li><button class="footer-link" onclick="navigate('cookies')">Cookies &amp; Storage Policy</button></li>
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

    const LANGUAGES = [
      { code: "EN", flag: "🇺🇸", name: "English" }, { code: "HI", flag: "🇮🇳", name: "Hindi" },
      { code: "FR", flag: "🇫🇷", name: "French" }, { code: "JA", flag: "🇯🇵", name: "Japanese" },
      { code: "CH", flag: "🇨🇳", name: "Chinese" }, { code: "SP", flag: "🇪🇸", name: "Spanish" },
      { code: "DU", flag: "🇩🇪", name: "German / Dutch" }, { code: "TU", flag: "🇹🇷", name: "Turkish" },
      { code: "AR", flag: "🇸🇦", name: "Arabic (Saudi Arabia)" }, { code: "PT", flag: "🇧🇷", name: "Portuguese" },
      { code: "RU", flag: "🇷🇺", name: "Russian" }, { code: "KO", flag: "🇰🇷", name: "Korean" },
      { code: "IT", flag: "🇮🇹", name: "Italian" }, { code: "ID", flag: "🇮🇩", name: "Indonesian" },
      { code: "VI", flag: "🇻🇳", name: "Vietnamese" }, { code: "TH", flag: "🇹🇭", name: "Thai" },
      { code: "BN", flag: "🇧🇩", name: "Bengali" },
    ];

    const I18N = {
      EN: { menu_setup: "Velno Setup", menu_commands: "Bot Commands", menu_help: "Help", menu_public: "Public Servers", menu_support: "Support Server", menu_profile: "Profile Settings", btn_login: "Login with Discord", btn_add: "Add to Discord", btn_setup: "Velno Setup", hero_pill: "All Systems Operational · Multi-Server Isolation", hero_title: "Complete Discord control. Built for modern communities.", servers_title: "Velno Setup — Your Servers", servers_sub: "Select a server you manage to toggle modules and configure settings.", help_title: "Help & Support Center" },
      HI: { menu_setup: "वेलनो सेटअप", menu_commands: "बॉट कमांड्स", menu_help: "मदद", menu_public: "पब्लिक सर्वर", menu_support: "सपोर्ट सर्वर", menu_profile: "प्रोफ़ाइल सेटिंग्स", btn_login: "डिस्कॉर्ड लॉगिन", btn_add: "डिस्कॉर्ड में जोड़ें", btn_setup: "वेलनो सेटअप", hero_pill: "सभी सिस्टम चालू · मल्टी-सर्वर सुरक्षा", hero_title: "डिस्कॉर्ड का पूरा नियंत्रण। आधुनिक समुदायों के लिए।", servers_title: "वेलनो सेटअप — आपके सर्वर", servers_sub: "मॉड्यूल चालू/बंद करने के लिए अपना सर्वर चुनें।", help_title: "मदद और सहायता केंद्र" },
    };

    const COMMANDS = [
      { name: "/mod mute", cat: "Moderation", usage: "/mod mute @user [duration] [reason]", desc: "Temporarily mute a member with automatic unmute expiration." },
      { name: "/mod unmute", cat: "Moderation", usage: "/mod unmute @user [reason]", desc: "Remove an active mute immediately." },
      { name: "/mod warn", cat: "Moderation", usage: "/mod warn @user [reason]", desc: "Issue a formal warning logged to moderation history." },
      { name: "/mod ban", cat: "Moderation", usage: "/mod ban @user [reason] [proof]", desc: "Ban a member with optional screenshot proof." },
      { name: "/ticket close", cat: "Tickets", usage: "/ticket close [reason]", desc: "Close the current ticket and save HTML transcript." },
      { name: "/ticket claim", cat: "Tickets", usage: "/ticket claim", desc: "Claim ownership of the active ticket." },
      { name: "/apply", cat: "Applications", usage: "/apply", desc: "Open the interactive staff application form." },
      { name: "/promote", cat: "Management", usage: "/promote @staff @role [reason]", desc: "Promote a staff member with announcement embed." },
      { name: "/demote", cat: "Management", usage: "/demote @staff @role [reason]", desc: "Demote a staff member with logging." },
      { name: "/strike", cat: "Management", usage: "/strike @staff <severity> [reason]", desc: "Issue a timed staff strike." },
      { name: "/loa request", cat: "LOA", usage: "/loa request", desc: "Start the guided DM wizard for a Leave of Absence." },
      { name: "/quota check", cat: "Quotas", usage: "/quota check [@user]", desc: "Check weekly message and moderation quotas." },
    ];

    let PUBLIC_SERVERS = [];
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
    let showAllPublic = false;
    let currentGuild = null;
    let guildResources = { channels: [], roles: [] };
    let originalCfg = {};
    let draftCfg = {};
    let originalPanels = { tickets: [], applications: [] };
    let draftPanels = { tickets: [], applications: [] };
    let activeTicketIdx = 0;
    let activeAppIdx = 0;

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
    function drawerGo(view) { toggleDrawer(false); navigate(view); }

    function initLanguages() {
      const dd = document.getElementById("lang-dropdown");
      const saved = localStorage.getItem("velno_lang") || "EN";
      dd.innerHTML = LANGUAGES.map(l =>
        '<button class="lang-option ' + (l.code === saved ? "active" : "") + '" onclick="selectLang(\\'' + l.code + '\\')"><span>' + l.flag + '</span><span>' + l.name + '</span></button>'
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
      const dict = { ...I18N.EN, ...(I18N[code] || {}) };
      document.querySelectorAll("[data-i18n]").forEach(el => {
        const k = el.getAttribute("data-i18n");
        if (dict[k]) el.textContent = dict[k];
      });
    }

    function navigate(viewName) {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      (document.getElementById("view-" + viewName) || document.getElementById("view-landing")).classList.add("active");
      document.querySelectorAll(".drawer-item").forEach(i => i.classList.toggle("active", i.getAttribute("data-nav") === viewName));
      setSaveBar(false);
      if (viewName === "servers") { if (!currentUser) { showLoginPrompt(); return; } loadGuilds(); }
      if (viewName === "commands") renderCommands();
      if (viewName === "public") loadPublicServers();
      if (viewName === "profile") loadProfile();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
    function openServersOrLogin() { currentUser ? navigate("servers") : showLoginPrompt(); }
    function showLoginPrompt() {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      document.getElementById("view-servers").classList.add("active");
      document.getElementById("server-grid").innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>Sign in to manage servers</h3><p>Authorize with Discord once to view your servers.</p><a href="/login" class="btn btn-brand">Login with Discord</a></div>';
    }

    async function triggerHelpGate() {
      const modal = document.getElementById("help-modal");
      const body = document.getElementById("help-modal-body");
      modal.classList.add("open");
      body.innerHTML = '<div class="spinner"></div><h3>Checking server membership...</h3>';
      if (!currentUser) {
        body.innerHTML = '<h3>Sign in required</h3><p style="margin:10px 0 18px;color:var(--text-secondary);">Log in with Discord first.</p><a href="/login" class="btn btn-brand btn-sm">Login with Discord</a>';
        return;
      }
      try {
        const res = await fetch("/api/check-help-server?_t=" + Date.now());
        const data = await res.json();
        if (data.in_server) {
          body.innerHTML = '<div class="spinner"></div><h3>Verified! Teleporting...</h3>';
          setTimeout(() => { window.location.href = VELNO_CFG.HELP_CHANNEL_URL; }, 1000);
        } else {
          body.innerHTML = '<h3>Join the Help Server First</h3><p style="margin:10px 0 18px;color:var(--text-secondary);">Join first, then try again.</p><a href="' + VELNO_CFG.HELP_SERVER_INVITE + '" target="_blank" class="btn btn-brand btn-sm">Join Help Server</a>';
        }
      } catch {
        body.innerHTML = '<h3>Verification Error</h3><a href="' + VELNO_CFG.HELP_SERVER_INVITE + '" target="_blank" class="btn btn-brand btn-sm">Join Help Server</a>';
      }
    }

    function filterCmds(cat, btn) {
      currentCmdCat = cat;
      document.querySelectorAll("#cmd-filters .filter-tab").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
      renderCommands();
    }
    function renderCommands() {
      const q = (document.getElementById("cmd-search")?.value || "").toLowerCase();
      const list = COMMANDS.filter(c => (currentCmdCat === "All" || c.cat === currentCmdCat) && (!q || c.name.toLowerCase().includes(q) || c.desc.toLowerCase().includes(q)));
      document.getElementById("cmd-grid").innerHTML = list.map(c =>
        '<div class="cmd-card"><div class="cmd-top"><span class="cmd-name">' + c.name + '</span><span class="cmd-cat">' + c.cat + '</span></div><div class="cmd-desc">' + c.desc + '</div><div class="cmd-usage">' + c.usage + '</div></div>'
      ).join("");
    }

    async function loadPublicServers() {
      const grid = document.getElementById("public-grid");
      grid.innerHTML = '<p style="color:var(--text-muted);">Loading public servers...</p>';
      try {
        const res = await fetch("/api/public-servers?_t=" + Date.now());
        const data = await res.json();
        PUBLIC_SERVERS = data.servers || [];
      } catch {
        PUBLIC_SERVERS = [];
      }
      renderPublicServers();
    }
    function toggleShowAllPublic() { showAllPublic = !showAllPublic; renderPublicServers(); }
    function renderPublicServers() {
      const q = (document.getElementById("public-search")?.value || "").toLowerCase();
      const filtered = PUBLIC_SERVERS.filter(s => !q || s.name.toLowerCase().includes(q));
      const list = showAllPublic ? filtered : filtered.slice(0, 6);
      if (!list.length) {
        document.getElementById("public-grid").innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>No public servers found</h3></div>';
        return;
      }
      document.getElementById("public-grid").innerHTML = list.map(s =>
        '<div class="server-card"><div class="server-banner-strip">' + serverStripHtml(s) + '</div><div class="server-body"><div class="server-head-row"><div class="server-pfp">' + guildIconHtml(s) + '</div><span class="server-badge">Velno</span></div><div style="font-weight:700;">' + escapeHtml(s.name) + '</div><div class="server-metrics"><span class="metric-item"><span class="live-dot"></span>' + (s.online || 0) + ' Online</span><span class="metric-item">' + VELNO_ICONS.users + (s.total || 0).toLocaleString() + ' Members</span></div><a class="btn btn-brand btn-sm" href="' + s.invite + '" target="_blank" rel="noopener">Join Server</a></div></div>'
      ).join("");
      const wrap = document.getElementById("show-all-wrap");
      if (wrap) wrap.style.display = filtered.length > 6 ? "block" : "none";
      const btn = document.getElementById("show-all-btn");
      if (btn) btn.textContent = showAllPublic ? "Show Less" : "Show All Servers";
    }

    async function checkAuth() {
      try {
        const res = await fetch("/api/me?_t=" + Date.now());
        const data = await res.json();
        if (data.authenticated && data.user) {
          currentUser = data.user;
          const avatarUrl = currentUser.avatar ? "https://cdn.discordapp.com/avatars/" + currentUser.id + "/" + currentUser.avatar + ".png?size=64" : "https://cdn.discordapp.com/embed/avatars/0.png";
          document.getElementById("nav-auth-area").innerHTML =
            '<div class="user-pill" onclick="toggleUserMenu(event)"><img src="' + avatarUrl + '" /><span style="font-size:0.84rem;font-weight:600;max-width:96px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + escapeHtml(currentUser.global_name) + '</span><div class="user-dropdown" id="user-dropdown"><button onclick="navigate(\\'profile\\')">Profile Settings</button><button onclick="navigate(\\'servers\\')">Velno Setup</button><a href="/logout">Logout</a></div></div>';
          if (window.location.hash === "#servers") navigate("servers");
        }
      } catch {}
    }
    function toggleUserMenu(e) { e.stopPropagation(); document.getElementById("user-dropdown")?.classList.toggle("open"); }
    document.addEventListener("click", () => {
      document.getElementById("user-dropdown")?.classList.remove("open");
      document.querySelectorAll(".picker-menu.open").forEach(m => m.classList.remove("open"));
      document.querySelectorAll(".picker-btn.open").forEach(b => b.classList.remove("open"));
    });

    function escapeHtml(str) { return String(str || "").replace(/[&<>"']/g, s => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[s])); }
    function guildIconUrl(g) { return g.icon ? "https://cdn.discordapp.com/icons/" + g.id + "/" + g.icon + ".png?size=128" : null; }
    function guildBannerUrl(g) { return g.banner ? "https://cdn.discordapp.com/banners/" + g.id + "/" + g.banner + ".png?size=512" : null; }
    function serverStripHtml(g) {
      const b = guildBannerUrl(g);
      if (b) return '<img src="' + b + '" alt="banner" />';
      const ic = guildIconUrl(g);
      if (ic) return '<img class="fallback-blur" src="' + ic + '" alt="" />';
      return "";
    }
    function guildIconHtml(g) { const u = guildIconUrl(g); return u ? '<img src="' + u + '" />' : escapeHtml((g.name || "S").slice(0,2).toUpperCase()); }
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
        const res = await fetch("/api/guilds?_t=" + Date.now(), { cache: "no-store" });
        if (res.status === 401) { currentUser = null; showLoginPrompt(); return; }
        const data = await res.json();
        allGuilds = data.guilds || [];
        renderServerGrid();
      } catch {
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>Failed to load servers</h3></div>';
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
        grid.innerHTML = '<div class="empty-state">' + VELNO_ICONS.emptyServers + '<h3>No servers found</h3></div>';
        return;
      }
      grid.innerHTML = filtered.map(g => {
        const inServer = g.bot_in_guild !== false;
        const inviteUrl = VELNO_CFG.BOT_INVITE + "&guild_id=" + g.id;
        return '<div class="server-card"><div class="server-banner-strip">' + serverStripHtml(g) + '</div><div class="server-body"><div class="server-head-row"><div class="server-pfp">' + guildIconHtml(g) + '</div><span class="server-badge ' + (inServer ? "" : "setup") + '">' + (inServer ? "Velno Active" : "Not Added") + '</span></div><div style="font-weight:700;">' + escapeHtml(g.name) + '</div><div class="server-metrics"><span class="metric-item"><span class="live-dot"></span>' + (g.online_count ?? "—") + ' Online</span><span class="metric-item">' + VELNO_ICONS.users + (g.member_count ?? "—") + ' Members</span></div>' +
          (inServer
            ? '<button class="btn btn-brand btn-sm" onclick=\\'openGuild(' + JSON.stringify(g).replace(/'/g, "&#39;") + ')\\'>Manage Dashboard</button>'
            : '<a class="btn btn-primary btn-sm" href="' + inviteUrl + '" target="_blank" rel="noopener">' + VELNO_ICONS.plus + ' Add Velno</a>') +
        '</div></div>';
      }).join("");
    }

    function switchTab(tabId, btn) {
      document.querySelectorAll(".dash-tab").forEach(t => t.style.display = "none");
      document.getElementById("tab-" + tabId).style.display = "block";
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
          '<button type="button" class="picker-btn" onclick="togglePicker(event,this)"><span class="picker-btn-label">' + (selected?.color ? '<span class="picker-dot" style="background:' + selected.color + ';"></span>' : '') + escapeHtml(label) + '</span>' + VELNO_ICONS.chevronDown + '</button>' +
          '<div class="picker-menu">' +
            '<button type="button" class="picker-opt" onclick="window._pick_' + idBase + '(\\'\\');">None</button>' +
            items.map(it => '<button type="button" class="picker-opt ' + (String(it.id) === String(currentValue) ? "selected" : "") + '" onclick="window._pick_' + idBase + '(\\'' + it.id + '\\');">' + (it.color ? '<span class="picker-dot" style="background:' + it.color + ';"></span>' : '') + escapeHtml(it.label) + '</button>').join("") +
          '</div>' +
        '</div>';
    }

    function togglePicker(e, btn) {
      e.stopPropagation();
      const menu = btn.nextElementSibling;
      const wasOpen = menu.classList.contains("open");
      document.querySelectorAll(".picker-menu.open").forEach(m => m.classList.remove("open"));
      document.querySelectorAll(".picker-btn.open").forEach(b => b.classList.remove("open"));
      if (!wasOpen) { menu.classList.add("open"); btn.classList.add("open"); }
    }

    async function openGuild(guild) {
      currentGuild = guild;
      document.getElementById("side-guild-icon").innerHTML = guildIconHtml(guild);
      document.getElementById("side-guild-name").textContent = guild.name;
      document.getElementById("side-guild-meta").textContent = guild.member_count ? guild.member_count.toLocaleString() + " members" : "ID: " + guild.id;
      navigate("dashboard");
      switchTab("overview", document.querySelector('.side-btn[data-tab="overview"]'));

      try {
        const [cfgRes, resRes, panRes] = await Promise.all([
          fetch("/api/config/" + guild.id + "?_t=" + Date.now()),
          fetch("/api/guild/" + guild.id + "/resources?_t=" + Date.now()),
          fetch("/api/guild/" + guild.id + "/panels?_t=" + Date.now()),
        ]);
        const cfgData = await cfgRes.json();
        guildResources = await resRes.json();
        const panData = await panRes.json();
        originalCfg = cfgData.config || { transcript_template: "classic_dark", modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true } };
        originalPanels = {
          tickets: (panData.panels?.tickets || []).length ? panData.panels.tickets : [{ id: "TPNL-1", title: "Support Tickets", description: "Click below to open a ticket.", button_label: "Create Ticket", button_emoji: "🎫", naming_format: "ticket-{num}-{user}", use_dropdown: 0, category_id: "", transcript_channel_id: "", staff_role_id: "" }],
          applications: (panData.panels?.applications || []).length ? panData.panels.applications : [{ id: "APNL-1", title: "Staff Applications", description: "Apply to join our team.", button_label: "Apply", button_emoji: "📝", notification_channel_id: "", accept_role_id: "", questions: [{ id: "Q-1", title: "Share your previous moderation experience.", type: "long_paragraph", required: true, max_length: 1000, options: "" }] }],
        };
      } catch {
        originalCfg = { transcript_template: "classic_dark", modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true } };
        guildResources = { channels: [], roles: [] };
        originalPanels = { tickets: [], applications: [] };
      }
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      if (!draftCfg.transcript_template) draftCfg.transcript_template = "classic_dark";
      draftPanels = JSON.parse(JSON.stringify(originalPanels));
      activeTicketIdx = 0;
      activeAppIdx = 0;
      renderModules();
      renderPickers();
      renderTicketPanels();
      renderAppPanels();
      renderTranscriptTemplates();
      syncInputs();
      setSaveBar(false);
    }

    function renderModules() {
      draftCfg.modules = draftCfg.modules || {};
      document.getElementById("modules-grid").innerHTML = MODULES.map(m => {
        const isOn = draftCfg.modules[m.id] !== false;
        return '<div class="module-card"><div class="module-head"><div class="module-title"><div class="svg-badge sm">' + VELNO_ICONS[m.icon] + '</div><h4>' + m.name + '</h4></div><label class="switch"><input type="checkbox" ' + (isOn ? "checked" : "") + ' onchange="draftCfg.modules[\\'' + m.id + '\\']=this.checked;setSaveBar(true);" /><span class="slider"></span></label></div><p>' + m.desc + '</p></div>';
      }).join("");
    }

    function channelItems(onlyCategories = false) {
      return (guildResources.channels || [])
        .filter(c => onlyCategories ? c.type === 4 : c.type !== 4)
        .map(c => ({ id: c.id, label: (onlyCategories ? "📁 " : "#") + c.name }));
    }
    function roleItems() { return (guildResources.roles || []).map(r => ({ id: r.id, label: "@" + r.name, color: r.color })); }

    function renderTicketPanels() {
      const list = document.getElementById("ticket-panel-list");
      if (!list) return;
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
      if (!list) return;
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
      const selectedId = draftCfg.transcript_template || "classic_dark";
      const grid = document.getElementById("transcript-templates-grid");
      if (!grid) return;
      grid.innerHTML = TRANSCRIPT_TEMPLATES.map(tpl => {
        const isSel = tpl.id === selectedId;
        return (
          '<div class="tpl-card tpl-' + tpl.id + (isSel ? " selected" : "") + '" onclick="selectTranscriptTemplate(\\'' + tpl.id + '\\')">' +
            '<div class="tpl-top"><span class="tpl-title">' + tpl.name + '</span><span class="tpl-badge">' + (isSel ? "Selected" : tpl.mode) + '</span></div>' +
            '<div class="tpl-preview-box">' +
              '<div><div class="tpl-msg-head"><span>John</span><span class="tpl-ts">8:45 PM</span></div><div>Hello! This is a preview of this transcript. Click to select it and enjoy!</div></div>' +
              '<div class="tpl-embed">' +
                '<div class="tpl-msg-head"><span>Velno · BOT</span><span class="tpl-ts">8:45 PM</span></div>' +
                '<div><strong>Transcript Preview</strong> — Embeds, emojis, and buttons render here.</div>' +
                '<div class="tpl-btns"><span class="tpl-btn-pill">Claim Ticket</span><span class="tpl-btn-pill">Close Ticket</span></div>' +
              '</div>' +
            '</div>' +
          '</div>'
        );
      }).join("");
    }

    function selectTranscriptTemplate(tplId) {
      draftCfg.transcript_template = tplId;
      renderTranscriptTemplates();
      setSaveBar(true);
      showToast("Selected transcript preview: " + tplId.replace("_", " "));
    }

    function renderPickers() {
      document.querySelectorAll(".picker-slot").forEach(slot => {
        const cfgKey = slot.getAttribute("data-cfg");
        const kind = slot.getAttribute("data-kind");
        const currentVal = String(draftCfg[cfgKey] || "");
        let items = [];
        if (kind === "role") items = roleItems();
        else if (kind === "category") items = channelItems(true);
        else items = channelItems(false);
        const id = "slot_" + cfgKey;
        slot.id = id;
        buildDropdownPicker(id, items, currentVal, v => { draftCfg[cfgKey] = v; setSaveBar(true); renderPickers(); }, "Select " + kind + "...");
      });
    }

    function syncInputs() {
      document.querySelectorAll("input[data-cfg]").forEach(el => {
        const k = el.getAttribute("data-cfg");
        el.value = draftCfg[k] ?? "";
        el.oninput = () => { draftCfg[k] = el.value; setSaveBar(true); };
      });
    }
    function setSaveBar(show) { document.getElementById("save-bar").classList.toggle("visible", show); }
    function resetUnsaved() {
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      draftPanels = JSON.parse(JSON.stringify(originalPanels));
      renderModules(); renderPickers(); renderTicketPanels(); renderAppPanels(); renderTranscriptTemplates(); syncInputs(); setSaveBar(false);
    }

    async function saveAll() {
      if (!currentGuild) return;
      const firstApp = draftPanels.applications[0] || {};
      const firstTicket = draftPanels.tickets[0] || {};
      draftCfg.transcript_channel_id = firstTicket.transcript_channel_id || draftCfg.transcript_channel_id || "";
      draftCfg.ticket_category_id = firstTicket.category_id || draftCfg.ticket_category_id || "";
      draftCfg.app_review_channel_id = firstApp.notification_channel_id || draftCfg.app_review_channel_id || "";
      draftCfg.app_accept_role_id = firstApp.accept_role_id || draftCfg.app_accept_role_id || "";
      try {
        const [cfgRes, panRes] = await Promise.all([
          fetch("/api/config/" + currentGuild.id, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draftCfg) }),
          fetch("/api/guild/" + currentGuild.id + "/panels", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draftPanels) }),
        ]);
        if (cfgRes.ok && panRes.ok) {
          originalCfg = JSON.parse(JSON.stringify(draftCfg));
          originalPanels = JSON.parse(JSON.stringify(draftPanels));
          setSaveBar(false);
          showToast("Saved settings & panels for " + currentGuild.name);
        }
      } catch {}
    }

    function randomBytes(len = 32) { const arr = new Uint8Array(len); crypto.getRandomValues(arr); return arr; }
    function bufToB64(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))); }
    function b64ToBuf(b64) { return Uint8Array.from(atob(b64), c => c.charCodeAt(0)); }
    function getLocalProfile() { try { return JSON.parse(localStorage.getItem("velno_profile_" + (currentUser?.id || "guest")) || "{}"); } catch { return {}; } }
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
      if (!window.PublicKeyCredential) { showToast("WebAuthn not supported"); return false; }
      try {
        const credential = await navigator.credentials.create({
          publicKey: {
            challenge: randomBytes(32),
            rp: { name: "Velno Dashboard", id: location.hostname },
            user: { id: new TextEncoder().encode(currentUser.id), name: currentUser.username, displayName: currentUser.global_name || currentUser.username },
            pubKeyCredParams: [{ alg: -7, type: "public-key" }, { alg: -257, type: "public-key" }],
            authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" },
            timeout: 60000,
          },
        });
        const p = getLocalProfile(); p.passkeyId = bufToB64(credential.rawId); p.hasPasskey = true;
        localStorage.setItem("velno_profile_" + currentUser.id, JSON.stringify(p));
        document.getElementById("prof-passkey-display").value = "Saved in Google Password Manager";
        showToast("Device passkey created!"); return true;
      } catch { showToast("Passkey cancelled"); return false; }
    }
    async function verifyDevicePasskey() {
      const p = getLocalProfile(); if (!p.passkeyId) return true;
      try {
        await navigator.credentials.get({ publicKey: { challenge: randomBytes(32), allowCredentials: [{ id: b64ToBuf(p.passkeyId), type: "public-key", transports: ["internal"] }], userVerification: "required", timeout: 60000 } });
        return true;
      } catch { showToast("Verification failed"); return false; }
    }
    async function testDevicePasskey() {
      if (!currentUser) return;
      const p = getLocalProfile();
      if (!p.hasPasskey) await registerDevicePasskey();
      else if (await verifyDevicePasskey()) showToast("Device passkey verified!");
    }
    async function saveProfilePassword() {
      if (!currentUser) return;
      const p = getLocalProfile();
      const newPw = document.getElementById("prof-new-pw").value;
      if (!newPw || newPw.length < 4) { showToast("Password must be at least 4 characters"); return; }
      if (p.hasPasskey) { if (!(await verifyDevicePasskey())) return; }
      else { if (!(await registerDevicePasskey())) return; }
      p.hasPassword = true; localStorage.setItem("velno_profile_" + currentUser.id, JSON.stringify(p));
      document.getElementById("prof-new-pw").value = "";
      showToast("Password updated & secured with passkey!");
    }

    initBranding();
    initLanguages();
    renderCommands();
    loadPublicServers();
    checkAuth();
  </script>
</body>
</html>`;
}
