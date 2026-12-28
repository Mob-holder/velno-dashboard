// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (ENTERPRISE EDITION)
// ============================================================================
// Required Cloudflare Worker Environment Variables (Settings -> Variables):
//   DISCORD_CLIENT_SECRET = your_oauth2_client_secret  (encrypt as Secret)
//   DISCORD_BOT_TOKEN     = your_bot_token             (encrypt as Secret - detects which servers Velno is in)
//   SESSION_SECRET        = any_random_32_char_string  (encrypt as Secret)
// Optional KV Binding:
//   VELNO_KV              = KV Namespace for persisting per-server dashboard settings
// ============================================================================

const CONFIG = {
  CLIENT_ID: "1561333166529060964",
  BOT_INVITE: "https://discord.com/oauth2/authorize?client_id=1561333166529060964&permissions=8&integration_type=0&scope=bot%20applications.commands",
  SUPPORT_URL: "https://discord.gg/7urhgkS79",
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
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

async function signData(data, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret || "velno-default-secret"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function createSessionCookie(payload, secret) {
  const b64 = btoa(unescape(encodeURIComponent(JSON.stringify(payload))));
  const sig = await signData(b64, secret);
  return `velno_session=${encodeURIComponent(b64 + "." + sig)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`;
}

async function readSession(request, secret) {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const raw = cookies.velno_session;
  if (!raw || !raw.includes(".")) return null;
  const [b64, sig] = raw.split(".");
  const expected = await signData(b64, secret);
  if (sig !== expected) return null;
  try {
    return JSON.parse(decodeURIComponent(escape(atob(b64))));
  } catch {
    return null;
  }
}

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });
}

// ─── Main Worker Router ─────────────────────────────────────────────────────
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const redirectUri = `${origin}/callback`;
    const secret = env.SESSION_SECRET || env.DISCORD_CLIENT_SECRET || "velno-fallback-key";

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

      return new Response(null, {
        status: 302,
        headers: { Location: `${origin}/#servers`, "Set-Cookie": cookie },
      });
    }

    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: origin,
          "Set-Cookie": "velno_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        },
      });
    }

    if (url.pathname === "/api/me") {
      const session = await readSession(request, secret);
      return jsonResponse({ authenticated: !!session, user: session ? session.user : null });
    }

    // Fetch Manageable Guilds + Online Presence & Total Member Counts + Bot Presence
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

    return new Response(renderHTML(), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  },
};

// ============================================================================
// CUSTOM VECTOR SVG ICON LIBRARY (Zero Unicode Emojis Anywhere)
// ============================================================================
const ICONS = {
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
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  back: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
};

// ============================================================================
// STYLESHEET (Professional SaaS Dashboard Theme — Dyno / Appy / Tickety Style)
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
  --border-strong: rgba(255, 255, 255, 0.15);
  --text-primary: #f8fafc;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --brand: #5865F2;
  --brand-hover: #4752C4;
  --brand-soft: rgba(88, 101, 242, 0.14);
  --brand-border: rgba(88, 101, 242, 0.32);
  --online: #22c55e;
  --warning: #f59e0b;
  --danger: #ef4444;
  --radius-sm: 9px;
  --radius-md: 14px;
  --radius-lg: 20px;
  --shadow-lg: 0 20px 50px -15px rgba(0, 0, 0, 0.75);
  --ease: cubic-bezier(0.22, 1, 0.36, 1);
}

* { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; }
html { scroll-behavior: smooth; }
body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background-color: var(--bg-base);
  color: var(--text-primary);
  line-height: 1.55;
  min-height: 100vh;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4 { font-family: 'Plus Jakarta Sans', sans-serif; letter-spacing: -0.025em; }
code, .mono { font-family: 'JetBrains Mono', monospace; }
a { color: inherit; text-decoration: none; }

/* Subtle Grid & Radial Glow Background */
.bg-mesh {
  position: fixed; inset: 0; z-index: -1; pointer-events: none;
  background-image:
    radial-gradient(650px circle at 18% 8%, rgba(88, 101, 242, 0.12), transparent 55%),
    radial-gradient(550px circle at 85% 18%, rgba(56, 189, 248, 0.06), transparent 55%),
    linear-gradient(rgba(255,255,255,0.018) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255,255,255,0.018) 1px, transparent 1px);
  background-size: 100% 100%, 100% 100%, 42px 42px, 42px 42px;
}

/* Navbar */
.navbar {
  position: sticky; top: 0; z-index: 60; height: 66px;
  background: rgba(6, 7, 10, 0.82);
  backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 clamp(14px, 4vw, 44px); gap: 12px;
}
.nav-brand { display: flex; align-items: center; gap: 11px; font-weight: 800; font-size: 1.12rem; cursor: pointer; flex-shrink: 0; }
.nav-avatar {
  width: 36px; height: 36px; border-radius: 10px;
  background: linear-gradient(135deg, #5865F2, #818cf8);
  color: #fff; display: grid; place-items: center; font-weight: 800;
  overflow: hidden; border: 1px solid var(--border-strong);
}
.nav-avatar img { width: 100%; height: 100%; object-fit: cover; }
.nav-links { display: flex; align-items: center; gap: 26px; color: var(--text-secondary); font-size: 0.9rem; font-weight: 500; }
.nav-links a, .nav-links button { background: none; border: none; color: inherit; font: inherit; cursor: pointer; transition: color 0.18s; }
.nav-links a:hover, .nav-links button:hover { color: var(--text-primary); }
.nav-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }

/* Buttons */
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
.btn-primary:hover { background: #e2e8f0; transform: translateY(-1px); box-shadow: 0 8px 24px rgba(255,255,255,0.12); }
.btn-brand { background: var(--brand); color: #ffffff; }
.btn-brand:hover { background: var(--brand-hover); transform: translateY(-1px); box-shadow: 0 8px 24px rgba(88,101,242,0.35); }
.btn-ghost { background: rgba(255,255,255,0.04); color: var(--text-primary); border-color: var(--border); }
.btn-ghost:hover { background: rgba(255,255,255,0.08); border-color: var(--border-strong); }
.btn-sm { padding: 8px 13px; font-size: 0.82rem; border-radius: 8px; }

/* User Profile Pill */
.user-pill {
  position: relative; display: flex; align-items: center; gap: 9px;
  padding: 4px 12px 4px 5px; border-radius: 999px;
  background: var(--bg-card); border: 1px solid var(--border);
  cursor: pointer; transition: 0.2s var(--ease);
}
.user-pill:hover { border-color: var(--border-strong); background: var(--bg-card-hover); }
.user-pill img { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; }
.user-dropdown {
  position: absolute; top: calc(100% + 10px); right: 0; width: 205px;
  background: var(--bg-surface); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 6px; box-shadow: var(--shadow-lg);
  display: none; flex-direction: column; gap: 2px; z-index: 90;
}
.user-dropdown.open { display: flex; animation: popIn 0.16s var(--ease); }
.user-dropdown a, .user-dropdown button {
  text-align: left; padding: 9px 12px; border-radius: 8px;
  background: transparent; border: none; color: var(--text-secondary);
  font-size: 0.86rem; font-weight: 500; cursor: pointer; transition: 0.15s;
}
.user-dropdown a:hover, .user-dropdown button:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.user-dropdown .danger:hover { color: var(--danger); background: rgba(239,68,68,0.1); }

/* Views */
.view { display: none; }
.view.active { display: block; animation: viewFade 0.32s var(--ease); }
@keyframes viewFade { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
@keyframes popIn { from { opacity: 0; transform: translateY(-4px) scale(0.97); } to { opacity: 1; transform: translateY(0) scale(1); } }

/* Container & Hero */
.container { width: 100%; max-width: 1180px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 32px); }
.hero { padding: clamp(32px, 6vw, 64px) 0 44px; text-align: center; }
.hero-banner {
  width: 100%; max-width: 860px; height: clamp(135px, 26vw, 215px); margin: 0 auto 26px;
  border-radius: var(--radius-lg); border: 1px solid var(--border-strong);
  background: linear-gradient(135deg, #11141d 0%, #090b10 60%, #1e1b4b 100%);
  overflow: hidden; position: relative; box-shadow: var(--shadow-lg);
}
.hero-banner img { width: 100%; height: 100%; object-fit: cover; }
.hero-pill {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 14px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  color: #c7d2fe; margin-bottom: 18px;
}
.live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--online); box-shadow: 0 0 10px var(--online); display: inline-block; flex-shrink: 0; }
.hero h1 { font-size: clamp(2.1rem, 5.5vw, 3.75rem); font-weight: 800; line-height: 1.08; margin-bottom: 16px; }
.hero p { max-width: 630px; margin: 0 auto 28px; color: var(--text-secondary); font-size: clamp(0.95rem, 2.3vw, 1.08rem); }
.hero-cta { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; }

/* Stats Strip (Appy / Dyno Style) */
.stats-strip {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px;
  margin: 40px auto 12px; max-width: 920px;
}
.stat-box {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 18px 16px; text-align: center;
}
.stat-box strong { display: block; font-size: 1.45rem; font-weight: 800; color: #fff; font-family: 'Plus Jakarta Sans', sans-serif; }
.stat-box span { font-size: 0.8rem; color: var(--text-secondary); }

/* Features & Commands Sections */
.section { padding: clamp(38px, 6vw, 68px) 0; }
.section-head { text-align: center; margin-bottom: 36px; }
.section-head h2 { font-size: clamp(1.6rem, 4vw, 2.15rem); margin-bottom: 8px; }
.section-head p { color: var(--text-secondary); font-size: 0.95rem; max-width: 580px; margin: 0 auto; }

.features-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(270px, 1fr)); gap: 16px; }
.feature-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 22px; transition: all 0.25s var(--ease);
}
.feature-card:hover { border-color: var(--brand-border); transform: translateY(-4px); background: var(--bg-card-hover); }
.svg-badge {
  width: 44px; height: 44px; border-radius: 11px;
  background: var(--brand-soft); border: 1px solid var(--brand-border);
  color: #a5b4fc; display: grid; place-items: center; margin-bottom: 16px;
}
.svg-badge svg { width: 21px; height: 21px; }
.svg-badge.sm { width: 36px; height: 36px; border-radius: 9px; margin-bottom: 0; flex-shrink: 0; }
.svg-badge.sm svg { width: 17px; height: 17px; }
.feature-card h3 { font-size: 1.08rem; margin-bottom: 6px; }
.feature-card p { color: var(--text-secondary); font-size: 0.88rem; }

/* Commands Reference Grid */
.cmd-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
.cmd-item {
  background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-sm);
  padding: 14px 16px; display: flex; flex-direction: column; gap: 4px;
}
.cmd-item code { color: #a5b4fc; font-weight: 600; font-size: 0.86rem; }
.cmd-item span { color: var(--text-secondary); font-size: 0.82rem; }

/* ============================================================================
   SERVER SELECTOR (PFP + Green Online Dot + Player SVG Total Members + Filter)
   ============================================================================ */
.servers-topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 14px; margin: 28px 0 20px;
}
.filter-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.filter-tab {
  padding: 7px 13px; border-radius: 8px; font-size: 0.82rem; font-weight: 600;
  background: var(--bg-card); border: 1px solid var(--border); color: var(--text-secondary);
  cursor: pointer; transition: 0.18s;
}
.filter-tab.active { background: var(--brand-soft); border-color: var(--brand-border); color: #fff; }

.server-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 16px; padding-bottom: 72px; }
.server-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); overflow: hidden; display: flex; flex-direction: column;
  transition: transform 0.22s var(--ease), border-color 0.22s var(--ease), box-shadow 0.22s var(--ease);
}
.server-card:hover { border-color: var(--border-strong); transform: translateY(-3px); box-shadow: var(--shadow-lg); }
.server-banner-strip {
  height: 54px; position: relative; overflow: hidden;
  background: linear-gradient(120deg, #171b29 0%, #1e1b4b 100%);
  border-bottom: 1px solid var(--border);
}
.server-banner-strip img { width: 100%; height: 100%; object-fit: cover; filter: blur(14px) brightness(0.45); transform: scale(1.2); }
.server-body { padding: 0 18px 18px; display: flex; flex-direction: column; gap: 14px; flex: 1; }
.server-head-row { display: flex; align-items: flex-end; justify-content: space-between; margin-top: -26px; position: relative; z-index: 2; }
.server-pfp {
  width: 56px; height: 56px; border-radius: 15px; flex-shrink: 0;
  background: #1e2230; display: grid; place-items: center; font-weight: 800; font-size: 1.15rem;
  overflow: hidden; border: 3px solid var(--bg-card); box-shadow: 0 6px 16px rgba(0,0,0,0.5);
}
.server-pfp img { width: 100%; height: 100%; object-fit: cover; }
.server-badge {
  font-size: 0.72rem; font-weight: 700; padding: 4px 10px; border-radius: 999px;
  background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.32); color: #86efac;
}
.server-badge.setup {
  background: rgba(255, 255, 255, 0.06); border-color: var(--border); color: var(--text-secondary);
}
.server-title { font-size: 1.04rem; font-weight: 700; word-break: break-word; }

/* Exact Requested Online Green Ball + Player SVG Total Members Row */
.server-metrics {
  display: flex; flex-wrap: wrap; align-items: center; gap: 14px;
  font-size: 0.82rem; color: var(--text-secondary);
  padding: 9px 12px; border-radius: var(--radius-sm);
  background: var(--bg-input); border: 1px solid var(--border);
}
.metric-item { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; }
.metric-item svg { width: 15px; height: 15px; color: var(--text-muted); flex-shrink: 0; }
.server-actions { margin-top: auto; display: flex; gap: 8px; }
.server-actions .btn { flex: 1; }

/* ============================================================================
   DYNO / APPY / TICKETY SERVER CONTROL DASHBOARD
   ============================================================================ */
.dash-layout { display: grid; grid-template-columns: 270px 1fr; min-height: calc(100vh - 66px); }
.sidebar {
  background: var(--bg-surface); border-right: 1px solid var(--border);
  padding: 18px 12px; display: flex; flex-direction: column; gap: 6px;
}
.sidebar-guild {
  display: flex; align-items: center; gap: 11px; padding: 10px 12px;
  border-radius: var(--radius-md); background: var(--bg-card); border: 1px solid var(--border);
  margin-bottom: 6px;
}
.sidebar-guild .server-pfp { width: 40px; height: 40px; border-radius: 10px; border-width: 1px; font-size: 0.92rem; }
.sidebar-nav { display: flex; flex-direction: column; gap: 3px; }
.sidebar-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.09em; color: var(--text-muted); padding: 10px 12px 4px; font-weight: 700; }
.side-btn {
  display: flex; align-items: center; gap: 10px; width: 100%;
  padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid transparent;
  background: transparent; color: var(--text-secondary);
  font-size: 0.87rem; font-weight: 500; cursor: pointer; text-align: left;
  transition: 0.16s var(--ease); white-space: nowrap;
}
.side-btn svg { width: 17px; height: 17px; flex-shrink: 0; opacity: 0.8; }
.side-btn:hover { background: rgba(255,255,255,0.05); color: var(--text-primary); }
.side-btn.active { background: var(--brand-soft); border-color: var(--brand-border); color: #ffffff; font-weight: 600; }
.side-btn.active svg { color: #a5b4fc; opacity: 1; }

.dash-main { padding: clamp(20px, 3vw, 34px) clamp(16px, 4vw, 44px) 130px; max-width: 1120px; width: 100%; }
.dash-header-bar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 14px; margin-bottom: 22px;
}
.dash-header-bar h2 { font-size: clamp(1.35rem, 3vw, 1.72rem); margin-bottom: 3px; }
.dash-header-bar p { color: var(--text-secondary); font-size: 0.89rem; }

.search-box {
  position: relative; width: 100%; max-width: 280px;
}
.search-box svg {
  position: absolute; left: 12px; top: 50%; transform: translateY(-50%);
  width: 16px; height: 16px; color: var(--text-muted); pointer-events: none;
}
.search-box input {
  width: 100%; padding: 9px 12px 9px 36px; border-radius: var(--radius-sm);
  background: var(--bg-card); border: 1px solid var(--border); color: var(--text-primary);
  font-size: 0.86rem;
}
.search-box input:focus { outline: none; border-color: var(--brand); }

/* Module Cards Grid */
.modules-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(275px, 1fr)); gap: 14px; }
.module-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 18px; display: flex; flex-direction: column; gap: 12px;
  transition: all 0.2s var(--ease);
}
.module-card:hover { border-color: var(--border-strong); background: var(--bg-card-hover); transform: translateY(-2px); }
.module-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.module-title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.module-title h4 { font-size: 0.97rem; }
.module-card p { font-size: 0.83rem; color: var(--text-secondary); }
.module-footer {
  display: flex; align-items: center; justify-content: space-between;
  margin-top: auto; padding-top: 10px; border-top: 1px solid rgba(255,255,255,0.05);
}
.status-pill { font-size: 0.74rem; font-weight: 600; color: var(--text-muted); display: inline-flex; align-items: center; gap: 6px; }
.status-pill.on { color: #86efac; }
.config-link { font-size: 0.78rem; font-weight: 600; color: #a5b4fc; background: none; border: none; cursor: pointer; }
.config-link:hover { text-decoration: underline; }

/* Toggle Switch */
.switch { position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider {
  position: absolute; cursor: pointer; inset: 0; background: #232838;
  border: 1px solid var(--border-strong); transition: 0.25s var(--ease); border-radius: 999px;
}
.slider:before {
  position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px;
  background: #94a3b8; transition: 0.25s var(--ease); border-radius: 50%;
}
input:checked + .slider { background: var(--brand); border-color: var(--brand); box-shadow: 0 0 12px rgba(88,101,242,0.45); }
input:checked + .slider:before { transform: translateX(20px); background: #ffffff; }

/* Panels & Forms */
.panel-box {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: clamp(16px, 3vw, 24px); margin-bottom: 18px;
}
.panel-box h3 { font-size: 1.05rem; margin-bottom: 4px; }
.panel-sub { font-size: 0.83rem; color: var(--text-secondary); margin-bottom: 16px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(225px, 1fr)); gap: 14px; }
.field label { display: block; font-size: 0.8rem; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
.field input, .field select, .field textarea {
  width: 100%; padding: 10px 12px; border-radius: var(--radius-sm);
  background: var(--bg-input); border: 1px solid var(--border);
  color: var(--text-primary); font-family: inherit; font-size: 0.88rem; transition: border-color 0.2s;
}
.field textarea { min-height: 84px; resize: vertical; }
.field input:focus, .field select:focus, .field textarea:focus { outline: none; border-color: var(--brand); }

.toggle-row {
  display: flex; align-items: center; justify-content: space-between; gap: 14px;
  padding: 12px 0; border-bottom: 1px solid rgba(255,255,255,0.05);
}
.toggle-row:last-child { border-bottom: none; padding-bottom: 0; }
.toggle-row strong { display: block; font-size: 0.9rem; }
.toggle-row span { font-size: 0.8rem; color: var(--text-secondary); }

/* Floating Unsaved Changes Bar (Completely hidden until dirty) */
.save-bar {
  position: fixed; bottom: 18px; left: 50%;
  width: calc(100% - 28px); max-width: 560px;
  transform: translateX(-50%) translateY(calc(100% + 48px));
  opacity: 0; pointer-events: none;
  background: #141824; border: 1px solid var(--brand-border);
  padding: 12px 16px; border-radius: var(--radius-md);
  box-shadow: 0 24px 55px rgba(0,0,0,0.85);
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  z-index: 120;
  transition: transform 0.28s var(--ease), opacity 0.24s var(--ease);
}
.save-bar.visible { transform: translateX(-50%) translateY(0); opacity: 1; pointer-events: auto; }

/* Toast Notification */
.toast {
  position: fixed; top: 80px; right: 20px; z-index: 140;
  background: #141824; border: 1px solid rgba(34, 197, 94, 0.4); color: #dcfce7;
  padding: 11px 16px; border-radius: var(--radius-sm); font-size: 0.85rem; font-weight: 600;
  display: flex; align-items: center; gap: 8px; box-shadow: var(--shadow-lg);
  opacity: 0; transform: translateY(-10px); pointer-events: none; transition: 0.25s var(--ease);
}
.toast.show { opacity: 1; transform: translateY(0); }

footer {
  border-top: 1px solid var(--border); padding: 28px 0; text-align: center;
  color: var(--text-muted); font-size: 0.84rem; margin-top: 24px;
}

@media (max-width: 840px) {
  .nav-links { display: none; }
  .dash-layout { grid-template-columns: 1fr; }
  .sidebar { border-right: none; border-bottom: 1px solid var(--border); padding: 12px 14px; gap: 8px; }
  .sidebar-guild { margin-bottom: 0; }
  .sidebar-label { display: none; }
  .sidebar-nav { flex-direction: row; overflow-x: auto; gap: 6px; padding-bottom: 4px; scrollbar-width: none; }
  .sidebar-nav::-webkit-scrollbar { display: none; }
  .side-btn { width: auto; flex-shrink: 0; padding: 8px 12px; font-size: 0.82rem; }
  .hero-cta .btn { flex: 1 1 auto; min-width: 145px; }
  .search-box { max-width: 100%; }
}
`;

// ============================================================================
// HTML & FULL CLIENT APPLICATION
// ============================================================================
function renderHTML() {
  const safeCfg = JSON.stringify(CONFIG).replace(/</g, "\\u003c");
  const safeIcons = JSON.stringify(ICONS).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=5.0" />
  <title>${CONFIG.BOT_NAME} — Discord Server Management, Moderation &amp; Ticketing</title>
  <link rel="icon" href="${CONFIG.VELNO_PFP_URL || ""}" />
  <style>${CSS}</style>
</head>
<body>
  <div class="bg-mesh"></div>

  <!-- Toast -->
  <div class="toast" id="toast">${ICONS.check} <span id="toast-text">Settings saved</span></div>

  <!-- Top Navbar -->
  <nav class="navbar">
    <div class="nav-brand" onclick="navigate('landing')">
      <div class="nav-avatar" id="nav-brand-avatar">V</div>
      <span>${CONFIG.BOT_NAME}</span>
    </div>
    <div class="nav-links">
      <a href="#features" onclick="navigate('landing')">Features</a>
      <a href="#commands" onclick="navigate('landing')">Commands</a>
      <button onclick="openServersOrLogin()">My Servers</button>
      <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support</a>
    </div>
    <div class="nav-actions" id="nav-auth-area">
      <a href="/login" class="btn btn-brand btn-sm">Login with Discord</a>
    </div>
  </nav>

  <!-- ======================================================================
       1. LANDING PAGE VIEW
       ====================================================================== -->
  <main id="view-landing" class="view active">
    <section class="hero container">
      <div class="hero-banner" id="hero-banner-box"></div>
      <div class="hero-pill"><span class="live-dot"></span> All Systems Operational &middot; Multi-Server Isolation</div>
      <h1>Complete Discord control.<br />Built for modern communities.</h1>
      <p>${CONFIG.BOT_DESCRIPTION}</p>
      <div class="hero-cta">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary">${ICONS.plus} Add to Discord</a>
        <button class="btn btn-brand" id="hero-dash-btn" onclick="openServersOrLogin()">Manage Servers</button>
        <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener" class="btn btn-ghost">Support Server</a>
      </div>

      <div class="stats-strip">
        <div class="stat-box"><strong>12 Modules</strong><span>Modular per-server toggles</span></div>
        <div class="stat-box"><strong>Zero Latency</strong><span>Cloudflare Edge + Slash UI</span></div>
        <div class="stat-box"><strong>99.99% Uptime</strong><span>Isolated server storage</span></div>
        <div class="stat-box"><strong>Full Audit Logs</strong><span>Every action &amp; transcript saved</span></div>
      </div>
    </section>

    <section class="section container" id="features">
      <div class="section-head">
        <h2>Everything a flagship Discord bot needs</h2>
        <p>Configure every module per server with instant toggles, channel pickers, role hierarchies, and automated workflows.</p>
      </div>
      <div class="features-grid">
        <div class="feature-card">
          <div class="svg-badge">${ICONS.shield}</div>
          <h3>Moderation &amp; Case Logs</h3>
          <p>Timed mutes, warnings, kicks, bans, proof attachments, mod hierarchy protection, and full case history.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.automod}</div>
          <h3>Auto-Moderation &amp; Anti-Spam</h3>
          <p>Automated anti-invite, mass-mention protection, link filters, bad-word rules, and raid lockdown triggers.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.ticket}</div>
          <h3>Multi-Panel Tickets</h3>
          <p>Dropdown categories, priority levels, staff claiming, ticket transfers, inactivity auto-close, and HTML transcripts.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.apps}</div>
          <h3>Staff Applications</h3>
          <p>Interactive modal forms, account age &amp; tenure checks, reviewer claiming, custom decision DMs, and auto-roles.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.staff}</div>
          <h3>Staff Management &amp; Strikes</h3>
          <p>Promotions, demotions, severity-based staff strikes with auto-expiry, and official staff announcement embeds.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.loa}</div>
          <h3>Leave of Absence (LOA)</h3>
          <p>Guided DM LOA requests, one-click approve/deny buttons, automatic role backup &amp; restore, and active LOA rosters.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.quota}</div>
          <h3>Staff Quotas &amp; Leaderboards</h3>
          <p>Track weekly message and moderation action quotas per staff role with automated weekly resets and leaderboards.</p>
        </div>
        <div class="feature-card">
          <div class="svg-badge">${ICONS.roles}</div>
          <h3>Reaction Roles &amp; Verification</h3>
          <p>Button role menus, member join auto-roles, booster rewards, and anti-bot verification gates.</p>
        </div>
      </div>
    </section>

    <section class="section container" id="commands">
      <div class="section-head">
        <h2>Core Slash Commands</h2>
        <p>Clean, fast slash commands synced directly with your web dashboard configuration.</p>
      </div>
      <div class="cmd-list">
        <div class="cmd-item"><code>/warn &middot; /mute &middot; /ban &middot; /unmute</code><span>Full moderation suite with reason, duration, and attachment proof logging.</span></div>
        <div class="cmd-item"><code>/ticket panel &middot; /ticket close</code><span>Deploy multi-category ticket panels and export clean HTML transcripts.</span></div>
        <div class="cmd-item"><code>/apply &middot; /application review</code><span>Launch staff application modals and manage accept/deny decisions.</span></div>
        <div class="cmd-item"><code>/promote &middot; /demote &middot; /strike</code><span>Manage staff ranks, issue timed strikes, and post roster updates.</span></div>
        <div class="cmd-item"><code>/loa request &middot; /loa list</code><span>Submit DM leave requests with automatic role backup and restoration.</span></div>
        <div class="cmd-item"><code>/quota check &middot; /quota leaderboard</code><span>Inspect weekly staff message and moderation quota progress.</span></div>
      </div>
    </section>

    <footer>
      <div class="container">
        <strong>${CONFIG.BOT_NAME}</strong> &copy; 2026 &middot; <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support Server</a> &middot; <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener">Invite Bot</a>
      </div>
    </footer>
  </main>

  <!-- ======================================================================
       2. SERVER SELECTOR VIEW (PFP + Green Online Dot + User Icon Total Members)
       ====================================================================== -->
  <section id="view-servers" class="view container">
    <div class="servers-topbar">
      <div>
        <h2>Select a Server</h2>
        <p style="color: var(--text-secondary); font-size: 0.9rem;">Servers where you hold Administrator or Manage Server permissions.</p>
      </div>
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">
        <div class="filter-tabs">
          <button class="filter-tab active" data-filter="all" onclick="filterServers('all', this)">All Servers</button>
          <button class="filter-tab" data-filter="active" onclick="filterServers('active', this)">Velno Added</button>
          <button class="filter-tab" data-filter="invite" onclick="filterServers('invite', this)">Add Bot</button>
        </div>
        <button class="btn btn-ghost btn-sm" onclick="loadGuilds()">Refresh</button>
      </div>
    </div>

    <div class="server-grid" id="server-grid">
      <p style="color: var(--text-muted);">Loading your Discord servers...</p>
    </div>
  </section>

  <!-- ======================================================================
       3. PER-SERVER CONTROL DASHBOARD (Dyno / Appy / Tickety Style)
       ====================================================================== -->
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
          <button class="side-btn" data-tab="general" onclick="switchTab('general', this)">${ICONS.sliders} General &amp; Embeds</button>

          <div class="sidebar-label">Security &amp; Mod</div>
          <button class="side-btn" data-tab="moderation" onclick="switchTab('moderation', this)">${ICONS.shield} Moderation</button>
          <button class="side-btn" data-tab="automod" onclick="switchTab('automod', this)">${ICONS.automod} Auto-Mod</button>
          <button class="side-btn" data-tab="logs" onclick="switchTab('logs', this)">${ICONS.logs} Audit Logs</button>

          <div class="sidebar-label">Staff &amp; Operations</div>
          <button class="side-btn" data-tab="management" onclick="switchTab('management', this)">${ICONS.staff} Staff &amp; LOA</button>
          <button class="side-btn" data-tab="quotas" onclick="switchTab('quotas', this)">${ICONS.quota} Quotas</button>

          <div class="sidebar-label">Support &amp; Community</div>
          <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets', this)">${ICONS.ticket} Tickets</button>
          <button class="side-btn" data-tab="applications" onclick="switchTab('applications', this)">${ICONS.apps} Applications</button>
          <button class="side-btn" data-tab="welcome" onclick="switchTab('welcome', this)">${ICONS.welcome} Welcome &amp; Roles</button>
          <button class="side-btn" data-tab="community" onclick="switchTab('community', this)">${ICONS.star} Starboard &amp; Sticky</button>
        </div>
      </aside>

      <div class="dash-main">
        <!-- TAB: ALL MODULES OVERVIEW -->
        <div id="tab-overview" class="dash-tab">
          <div class="dash-header-bar">
            <div>
              <h2>Server Modules</h2>
              <p>Enable, disable, and configure individual features for this server.</p>
            </div>
            <div class="search-box">
              ${ICONS.search}
              <input type="text" id="module-search" placeholder="Search modules..." oninput="renderModules()" />
            </div>
          </div>
          <div class="modules-grid" id="modules-grid"></div>
        </div>

        <!-- TAB: GENERAL & EMBED THEME -->
        <div id="tab-general" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>General &amp; Bot Appearance</h2><p>Customize Velno's embed accent color, timezone, and command behavior.</p></div>
          </div>
          <div class="panel-box">
            <h3>Core Server Settings</h3>
            <p class="panel-sub">Applied globally to all embeds and logs generated in this server.</p>
            <div class="form-grid">
              <div class="field"><label>Bot Nickname in Server</label><input data-cfg="bot_nickname" placeholder="Velno" /></div>
              <div class="field"><label>Primary Embed Color (Hex)</label><input data-cfg="embed_color" placeholder="#5865F2" /></div>
              <div class="field"><label>Server Timezone</label><input data-cfg="timezone" placeholder="UTC" /></div>
              <div class="field"><label>Bot Updates / Status Channel ID</label><input data-cfg="bot_status_channel_id" placeholder="Channel ID" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: MODERATION -->
        <div id="tab-moderation" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Moderation &amp; Hierarchy</h2><p>Configure mod logs, mute roles, DM notifications, and staff permission tiers.</p></div>
          </div>
          <div class="panel-box">
            <h3>Channels &amp; Role Hierarchy</h3>
            <p class="panel-sub">Members with Management or Admin roles bypass lower-tier mod restrictions.</p>
            <div class="form-grid">
              <div class="field"><label>Mod Log Channel ID</label><input data-cfg="mod_log_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Mute Role ID</label><input data-cfg="mute_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Moderator Base Role ID</label><input data-cfg="mod_base_role_id" placeholder="Lowest mod role ID" /></div>
              <div class="field"><label>Management Role IDs (comma-separated)</label><input data-cfg="management_role_ids" placeholder="role_id_1, role_id_2" /></div>
              <div class="field"><label>Admin Role IDs (comma-separated)</label><input data-cfg="admin_role_ids" placeholder="role_id_1, role_id_2" /></div>
              <div class="field"><label>Max Warnings Before Auto-Mute</label><input type="number" data-cfg="warn_threshold" placeholder="3" /></div>
            </div>
          </div>
          <div class="panel-box">
            <h3>Moderation Behavior</h3>
            <div class="toggle-row">
              <div><strong>DM User on Punishment</strong><span>Send a clean embed DM with reason and duration when warned, muted, or banned.</span></div>
              <label class="switch"><input type="checkbox" data-bool="mod_dm_user" /><span class="slider"></span></label>
            </div>
            <div class="toggle-row">
              <div><strong>Require Proof Attachment on Bans</strong><span>Prompt moderators to attach screenshot/message proof when issuing bans.</span></div>
              <label class="switch"><input type="checkbox" data-bool="mod_require_proof" /><span class="slider"></span></label>
            </div>
          </div>
        </div>

        <!-- TAB: AUTO-MOD -->
        <div id="tab-automod" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Auto-Moderation &amp; Anti-Spam</h2><p>Automatically block Discord invites, mass mentions, and spam floods.</p></div>
          </div>
          <div class="panel-box">
            <h3>Automated Filters</h3>
            <div class="toggle-row">
              <div><strong>Anti-Discord Invites</strong><span>Delete external discord.gg invite links posted by non-staff members.</span></div>
              <label class="switch"><input type="checkbox" data-bool="automod_invites" /><span class="slider"></span></label>
            </div>
            <div class="toggle-row">
              <div><strong>Mass Mention Protection</strong><span>Block messages pinging more than 5 users or roles at once.</span></div>
              <label class="switch"><input type="checkbox" data-bool="automod_mentions" /><span class="slider"></span></label>
            </div>
            <div class="toggle-row">
              <div><strong>Anti-Spam Flood Guard</strong><span>Automatically timeout users sending more than 6 messages in 5 seconds.</span></div>
              <label class="switch"><input type="checkbox" data-bool="automod_spam" /><span class="slider"></span></label>
            </div>
            <div class="form-grid" style="margin-top:16px;">
              <div class="field"><label>Auto-Mod Alert Channel ID</label><input data-cfg="automod_log_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Ignored Channel IDs</label><input data-cfg="automod_ignored_channels" placeholder="channel_id_1, channel_id_2" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: AUDIT LOGS -->
        <div id="tab-logs" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Server &amp; Dashboard Audit Logs</h2><p>Route message edits, deletions, voice activity, and member updates to log channels.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Message Edit/Delete Log Channel ID</label><input data-cfg="log_messages_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Member Join/Leave Log Channel ID</label><input data-cfg="log_members_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Role &amp; Channel Update Log ID</label><input data-cfg="log_server_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Voice Activity Log Channel ID</label><input data-cfg="log_voice_channel_id" placeholder="Channel ID" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: STAFF MANAGEMENT & LOA -->
        <div id="tab-management" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Staff Management &amp; LOA</h2><p>Manage staff promotions, strike expiration, and Leave of Absence workflows.</p></div>
          </div>
          <div class="panel-box">
            <h3>Staff Roster &amp; Announcements</h3>
            <div class="form-grid">
              <div class="field"><label>Staff Base Role ID</label><input data-cfg="staff_base_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Staff Announcements Channel ID</label><input data-cfg="staff_announce_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Strike Auto-Expire (Days)</label><input type="number" data-cfg="strike_expiry_days" placeholder="30" /></div>
            </div>
          </div>
          <div class="panel-box">
            <h3>Leave of Absence (LOA) Settings</h3>
            <div class="form-grid">
              <div class="field"><label>LOA Approval Channel ID</label><input data-cfg="loa_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>On-LOA Role ID</label><input data-cfg="loa_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Min LOA Duration (Days)</label><input type="number" data-cfg="loa_min_days" placeholder="2" /></div>
              <div class="field"><label>Max LOA Duration (Days)</label><input type="number" data-cfg="loa_max_days" placeholder="30" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: QUOTAS -->
        <div id="tab-quotas" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Staff Quotas</h2><p>Set weekly activity targets and automated leaderboard reporting.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Primary Tracked Staff Role ID</label><input data-cfg="quota_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Min Weekly Messages</label><input type="number" data-cfg="quota_min_messages" placeholder="50" /></div>
              <div class="field"><label>Min Weekly Mod Actions</label><input type="number" data-cfg="quota_min_mods" placeholder="5" /></div>
              <div class="field"><label>Quota Report Channel ID</label><input data-cfg="quota_report_channel_id" placeholder="Channel ID" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: TICKETS -->
        <div id="tab-tickets" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Tickets &amp; HTML Transcripts</h2><p>Configure ticket categories, staff claiming, auto-close timers, and transcript logs.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Ticket Category Channel ID</label><input data-cfg="ticket_category_id" placeholder="Category ID" /></div>
              <div class="field"><label>Transcript Log Channel ID</label><input data-cfg="transcript_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Support Team Role ID</label><input data-cfg="ticket_support_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Max Open Tickets Per User</label><input type="number" data-cfg="ticket_max_open" placeholder="3" /></div>
              <div class="field"><label>Inactivity Reminder (Hours)</label><input type="number" data-cfg="ticket_reminder_hours" placeholder="24" /></div>
              <div class="field"><label>Auto-Close After (Hours)</label><input type="number" data-cfg="ticket_autoclose_hours" placeholder="48" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: APPLICATIONS -->
        <div id="tab-applications" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Staff Applications</h2><p>Control applicant requirements, review channels, and automated acceptance roles.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Submissions Review Channel ID</label><input data-cfg="app_review_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Accepted Auto-Role ID</label><input data-cfg="app_accept_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Min Discord Account Age (Days)</label><input type="number" data-cfg="app_min_account_days" placeholder="14" /></div>
              <div class="field"><label>Min Server Membership (Days)</label><input type="number" data-cfg="app_min_server_days" placeholder="7" /></div>
              <div class="field"><label>Re-apply Cooldown (Hours)</label><input type="number" data-cfg="app_cooldown_hours" placeholder="72" /></div>
            </div>
          </div>
        </div>

        <!-- TAB: WELCOME & ROLES -->
        <div id="tab-welcome" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Welcome, Goodbye &amp; Auto-Roles</h2><p>Greet new members, reward server boosters, and configure verification gates.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Welcome Channel ID</label><input data-cfg="welcome_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Goodbye Channel ID</label><input data-cfg="goodbye_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Boosts Announcement Channel ID</label><input data-cfg="boosts_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Join Auto-Role ID</label><input data-cfg="members_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Server Booster Role ID</label><input data-cfg="booster_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Verification Gate Channel ID</label><input data-cfg="verify_channel_id" placeholder="Channel ID" /></div>
            </div>
            <div class="field" style="margin-top:14px;">
              <label>Welcome Message Template (supports {user}, {server}, {memberCount})</label>
              <textarea data-cfg="welcome_message" placeholder="Welcome {user} to {server}! You are member #{memberCount}."></textarea>
            </div>
          </div>
        </div>

        <!-- TAB: STARBOARD & STICKY -->
        <div id="tab-community" class="dash-tab" style="display:none;">
          <div class="dash-header-bar">
            <div><h2>Starboard &amp; Sticky Messages</h2><p>Highlight top community posts and keep pinned info at the bottom of active channels.</p></div>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Starboard Channel ID</label><input data-cfg="starboard_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Required Star Reactions</label><input type="number" data-cfg="starboard_threshold" placeholder="5" /></div>
              <div class="field"><label>Sticky Message Channel ID</label><input data-cfg="sticky_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Sticky Repost Interval (Messages)</label><input type="number" data-cfg="sticky_interval" placeholder="5" /></div>
            </div>
          </div>
        </div>
      </div>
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

  <script>
    const VELNO_CFG = ${safeCfg};
    const VELNO_ICONS = ${safeIcons};

    const MODULES = [
      { id: "moderation", name: "Moderation", icon: "shield", tab: "moderation", desc: "Timed mutes, warnings, bans, proof attachments, and mod case history." },
      { id: "automod", name: "Auto-Moderation", icon: "automod", tab: "automod", desc: "Anti-invite, mass-mention guard, and automated spam flood timeouts." },
      { id: "tickets", name: "Tickets & Transcripts", icon: "ticket", tab: "tickets", desc: "Multi-panel tickets, claiming, priority selectors, and HTML transcripts." },
      { id: "applications", name: "Staff Applications", icon: "apps", tab: "applications", desc: "Modal forms, eligibility filters, reviewer claiming, and auto-roles." },
      { id: "management", name: "Staff Management", icon: "staff", tab: "management", desc: "Promotions, demotions, timed strikes, and staff roster updates." },
      { id: "loa", name: "Leave of Absence", icon: "loa", tab: "management", desc: "DM wizard LOA requests with automatic role backup & restoration." },
      { id: "quotas", name: "Staff Quotas", icon: "quota", tab: "quotas", desc: "Weekly message & moderation action targets with live leaderboards." },
      { id: "welcome", name: "Welcome & Boosts", icon: "welcome", tab: "welcome", desc: "Custom greeting embeds, leave alerts, and server booster rewards." },
      { id: "roles", name: "Auto-Roles & Verify", icon: "roles", tab: "welcome", desc: "Instant member join roles, button role menus, and verification gates." },
      { id: "logs", name: "Audit Logs", icon: "logs", tab: "logs", desc: "Track deleted/edited messages, joins, leaves, and role changes." },
      { id: "starboard", name: "Starboard", icon: "star", tab: "community", desc: "Showcase top-reacted community messages in a dedicated hall of fame." },
      { id: "sticky", name: "Sticky Messages", icon: "sliders", tab: "community", desc: "Keep important notices pinned at the bottom of active channels." },
    ];

    let currentUser = null;
    let allGuilds = [];
    let currentFilter = "all";
    let currentGuild = null;
    let originalCfg = {};
    let draftCfg = {};

    function initBranding() {
      if (VELNO_CFG.VELNO_PFP_URL) {
        document.getElementById("nav-brand-avatar").innerHTML = '<img src="' + VELNO_CFG.VELNO_PFP_URL + '" alt="Velno" />';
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

    function navigate(viewName) {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      document.getElementById("view-" + viewName).classList.add("active");
      setSaveBar(false);
      if (viewName === "servers") {
        if (!currentUser) { window.location.href = "/login"; return; }
        loadGuilds();
      }
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function openServersOrLogin() {
      if (currentUser) navigate("servers");
      else window.location.href = "/login";
    }

    function switchTab(tabId, btn) {
      document.querySelectorAll(".dash-tab").forEach(t => t.style.display = "none");
      document.getElementById("tab-" + tabId).style.display = "block";
      document.querySelectorAll(".side-btn").forEach(b => b.classList.remove("active"));
      const targetBtn = btn || document.querySelector('.side-btn[data-tab="' + tabId + '"]');
      if (targetBtn) targetBtn.classList.add("active");
      window.scrollTo({ top: 0, behavior: "smooth" });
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
            '<div class="user-pill" onclick="toggleUserMenu(event)">' +
              '<img src="' + avatarUrl + '" alt="avatar" />' +
              '<span style="font-size:0.84rem; font-weight:600; max-width:100px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">' + escapeHtml(currentUser.global_name) + '</span>' +
              '<div class="user-dropdown" id="user-dropdown">' +
                '<a href="#servers" onclick="navigate(\\'servers\\')">My Servers</a>' +
                '<a href="' + VELNO_CFG.SUPPORT_URL + '" target="_blank">Support Server</a>' +
                '<a href="/logout" class="danger">Logout</a>' +
              '</div>' +
            '</div>';
          if (window.location.hash === "#servers") navigate("servers");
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

    function escapeHtml(str) {
      return String(str || "").replace(/[&<>"']/g, s => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[s]));
    }

    function guildIconUrl(g) {
      return g.icon ? "https://cdn.discordapp.com/icons/" + g.id + "/" + g.icon + ".png?size=128" : null;
    }

    function guildIconHtml(g) {
      const url = guildIconUrl(g);
      if (url) return '<img src="' + url + '" alt="" />';
      const initials = (g.name || "S").split(/\\s+/).map(w => w[0]).join("").slice(0, 2).toUpperCase();
      return escapeHtml(initials);
    }

    function filterServers(filter, btn) {
      currentFilter = filter;
      document.querySelectorAll(".filter-tab").forEach(t => t.classList.remove("active"));
      if (btn) btn.classList.add("active");
      renderServerGrid();
    }

    async function loadGuilds() {
      const grid = document.getElementById("server-grid");
      grid.innerHTML = '<p style="color:var(--text-muted);">Fetching your servers from Discord...</p>';
      try {
        const res = await fetch("/api/guilds");
        if (res.status === 401) { window.location.href = "/login"; return; }
        const data = await res.json();
        allGuilds = data.guilds || [];
        renderServerGrid();
      } catch {
        grid.innerHTML = '<p style="color:var(--danger);">Failed to load servers. Please tap Refresh.</p>';
      }
    }

    function renderServerGrid() {
      const grid = document.getElementById("server-grid");
      const filtered = allGuilds.filter(g => {
        if (currentFilter === "active") return g.bot_in_guild === true;
        if (currentFilter === "invite") return g.bot_in_guild === false;
        return true;
      });

      if (!filtered.length) {
        grid.innerHTML = '<p style="color:var(--text-secondary);">No servers found in this filter.</p>';
        return;
      }

      grid.innerHTML = filtered.map(g => {
        const iconUrl = guildIconUrl(g);
        const bannerBg = iconUrl ? '<img src="' + iconUrl + '" alt="" />' : '';
        const inServer = g.bot_in_guild !== false;
        const badgeHtml = inServer
          ? '<span class="server-badge">Velno Active</span>'
          : '<span class="server-badge setup">Not Added</span>';

        const onlineText = g.online_count !== null ? g.online_count.toLocaleString() + " Online" : "Online";
        const totalText = g.member_count !== null ? g.member_count.toLocaleString() + " Members" : (g.owner ? "Server Owner" : "Manager");

        const inviteUrl = VELNO_CFG.BOT_INVITE + "&guild_id=" + g.id;
        const actionBtn = inServer
          ? '<button class="btn btn-brand btn-sm" onclick=\\'openGuild(' + JSON.stringify(g).replace(/'/g, "&#39;") + ')\\'>Manage Dashboard</button>'
          : '<a class="btn btn-primary btn-sm" href="' + inviteUrl + '" target="_blank" rel="noopener">' + VELNO_ICONS.plus + ' Add Velno</a>';

        return '<div class="server-card">' +
          '<div class="server-banner-strip">' + bannerBg + '</div>' +
          '<div class="server-body">' +
            '<div class="server-head-row">' +
              '<div class="server-pfp">' + guildIconHtml(g) + '</div>' +
              badgeHtml +
            '</div>' +
            '<div class="server-title">' + escapeHtml(g.name) + '</div>' +
            '<div class="server-metrics">' +
              '<span class="metric-item"><span class="live-dot"></span>' + onlineText + '</span>' +
              '<span class="metric-item">' + VELNO_ICONS.users + totalText + '</span>' +
            '</div>' +
            '<div class="server-actions">' + actionBtn + '</div>' +
          '</div>' +
        '</div>';
      }).join("");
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
        originalCfg = data.config || { modules: { moderation: true, automod: true, tickets: true, applications: true, management: true, loa: true, quotas: true, welcome: true, roles: true, logs: true, starboard: false, sticky: false } };
      } catch {
        originalCfg = { modules: { moderation: true, automod: true, tickets: true, applications: true, management: true, loa: true, quotas: true, welcome: true, roles: true, logs: true, starboard: false, sticky: false } };
      }
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      renderModules();
      syncInputsFromDraft();
      setSaveBar(false);
    }

    function renderModules() {
      const grid = document.getElementById("modules-grid");
      const query = (document.getElementById("module-search")?.value || "").trim().toLowerCase();
      draftCfg.modules = draftCfg.modules || {};

      const list = MODULES.filter(m => !query || m.name.toLowerCase().includes(query) || m.desc.toLowerCase().includes(query));
      grid.innerHTML = list.map(m => {
        const isOn = draftCfg.modules[m.id] !== false;
        return '<div class="module-card">' +
          '<div class="module-head">' +
            '<div class="module-title"><div class="svg-badge sm">' + VELNO_ICONS[m.icon] + '</div><h4>' + m.name + '</h4></div>' +
            '<label class="switch"><input type="checkbox" ' + (isOn ? "checked" : "") + ' onchange="toggleModule(\\'' + m.id + '\\', this.checked)" /><span class="slider"></span></label>' +
          '</div>' +
          '<p>' + m.desc + '</p>' +
          '<div class="module-footer">' +
            '<span class="status-pill ' + (isOn ? "on" : "") + '" id="status-' + m.id + '">' + (isOn ? "Enabled" : "Disabled") + '</span>' +
            '<button class="config-link" onclick="switchTab(\\'' + m.tab + '\\')">Configure &rarr;</button>' +
          '</div>' +
        '</div>';
      }).join("");
    }

    function toggleModule(id, enabled) {
      draftCfg.modules = draftCfg.modules || {};
      draftCfg.modules[id] = enabled;
      const tag = document.getElementById("status-" + id);
      if (tag) {
        tag.textContent = enabled ? "Enabled" : "Disabled";
        tag.classList.toggle("on", enabled);
      }
      setSaveBar(true);
    }

    function syncInputsFromDraft() {
      document.querySelectorAll("[data-cfg]").forEach(el => {
        const key = el.getAttribute("data-cfg");
        el.value = draftCfg[key] ?? "";
        el.oninput = () => {
          draftCfg[key] = el.value;
          setSaveBar(true);
        };
      });
      document.querySelectorAll("[data-bool]").forEach(el => {
        const key = el.getAttribute("data-bool");
        el.checked = !!draftCfg[key];
        el.onchange = () => {
          draftCfg[key] = el.checked;
          setSaveBar(true);
        };
      });
    }

    function setSaveBar(show) {
      document.getElementById("save-bar").classList.toggle("visible", show);
    }

    function resetUnsaved() {
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      renderModules();
      syncInputsFromDraft();
      setSaveBar(false);
    }

    async function saveGuildConfig() {
      if (!currentGuild) return;
      try {
        const res = await fetch("/api/config/" + currentGuild.id, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(draftCfg),
        });
        if (res.ok) {
          originalCfg = JSON.parse(JSON.stringify(draftCfg));
          setSaveBar(false);
          showToast("Saved settings for " + currentGuild.name);
        }
      } catch {}
    }

    initBranding();
    checkAuth();
  </script>
</body>
</html>`;
}
