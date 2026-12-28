// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (UPGRADED EDITION)
// ============================================================================
// Required Cloudflare Worker Environment Variables (Settings -> Variables):
//   DISCORD_CLIENT_SECRET = your_oauth2_client_secret  (encrypt as Secret)
//   DISCORD_BOT_TOKEN     = your_bot_token             (optional, checks which servers Velno is in)
//   SESSION_SECRET        = any_random_32_char_string  (encrypt as Secret)
// Optional KV Binding:
//   VELNO_KV              = KV Namespace for saving dashboard settings
// ============================================================================

const CONFIG = {
  CLIENT_ID: "1561333166529060964",
  BOT_INVITE: "https://discord.com/oauth2/authorize?client_id=1561333166529060964&permissions=8&integration_type=0&scope=bot%20applications.commands",
  SUPPORT_URL: "https://discord.gg/7urhgkS79",
  BOT_NAME: "Velno",
  BOT_TAGLINE: "Clean, effortless server management & moderation.",
  BOT_DESCRIPTION: "Velno is a clean, intuitive Discord bot built to streamline server management and moderation. Invite Velno to unlock powerful tools for moderation, staff management, ticketing, applications, and much more.",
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
          member_count: g.approximate_member_count || null,
          bot_in_guild: env.DISCORD_BOT_TOKEN ? botGuildIds.has(g.id) : null,
        }))
        .sort((a, b) => Number(b.bot_in_guild) - Number(a.bot_in_guild) || a.name.localeCompare(b.name));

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
// CUSTOM SVG ICONS (No Standard Emojis)
// ============================================================================
const ICONS = {
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  ticket: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M13 5v2"/><path d="M13 17v2"/><path d="M13 11v2"/></svg>`,
  apps: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8"/><path d="M8 11h8"/><path d="M8 15h5"/></svg>`,
  staff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  loa: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>`,
  quota: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 16v-5"/><path d="M12 16V8"/><path d="M17 16v-3"/></svg>`,
  welcome: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.8a2 2 0 0 0 1.3 1.3L21 12l-5.8 1.9a2 2 0 0 0-1.3 1.3L12 21l-1.9-5.8a2 2 0 0 0-1.3-1.3L3 12l5.8-1.9a2 2 0 0 0 1.3-1.3L12 3z"/></svg>`,
  grid: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>`,
  back: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>`,
};

// ============================================================================
// STYLESHEET (Refined Dark Dyno-Style Theme, Fixed Mobile Frames & Animations)
// ============================================================================
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');

:root {
  --bg-base: #070709;
  --bg-elevated: #0e0e12;
  --bg-card: #131318;
  --bg-card-hover: #1a1a22;
  --border: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.16);
  --text-primary: #fafafa;
  --text-secondary: #a1a1aa;
  --text-muted: #71717a;
  --accent: #ffffff;
  --accent-text: #09090b;
  --discord: #5865F2;
  --discord-hover: #4752C4;
  --indigo-glow: rgba(88, 101, 242, 0.18);
  --success: #22c55e;
  --danger: #ef4444;
  --radius-sm: 10px;
  --radius-md: 14px;
  --radius-lg: 20px;
  --shadow-card: 0 12px 36px -12px rgba(0, 0, 0, 0.65);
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

/* Animated subtle ambient glow */
.ambient-bg {
  position: fixed; inset: 0; z-index: -1; pointer-events: none;
  background:
    radial-gradient(600px circle at 15% 10%, rgba(255, 255, 255, 0.04), transparent 55%),
    radial-gradient(650px circle at 85% 15%, rgba(88, 101, 242, 0.085), transparent 60%),
    radial-gradient(500px circle at 50% 95%, rgba(88, 101, 242, 0.04), transparent 55%);
  animation: ambientShift 14s ease-in-out infinite alternate;
}
@keyframes ambientShift {
  from { opacity: 0.85; transform: scale(1); }
  to { opacity: 1; transform: scale(1.03); }
}

/* Top Navbar */
.navbar {
  position: sticky; top: 0; z-index: 60;
  height: 64px;
  background: rgba(7, 7, 9, 0.82);
  backdrop-filter: blur(18px);
  -webkit-backdrop-filter: blur(18px);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 clamp(14px, 4vw, 40px);
  gap: 12px;
}
.nav-brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.08rem; cursor: pointer; flex-shrink: 0; }
.nav-avatar {
  width: 34px; height: 34px; border-radius: 10px;
  background: linear-gradient(135deg, #ffffff 0%, #a1a1aa 100%);
  color: #09090b; display: grid; place-items: center; font-weight: 800;
  overflow: hidden; border: 1px solid var(--border-strong);
}
.nav-avatar img { width: 100%; height: 100%; object-fit: cover; }
.nav-links { display: flex; align-items: center; gap: 26px; color: var(--text-secondary); font-size: 0.9rem; font-weight: 500; }
.nav-links a { transition: color 0.2s var(--ease); }
.nav-links a:hover { color: var(--text-primary); }
.nav-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }

/* Buttons */
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 11px 20px; border-radius: var(--radius-sm);
  font-size: 0.9rem; font-weight: 600; cursor: pointer;
  border: 1px solid transparent; transition: transform 0.18s var(--ease), background 0.18s var(--ease), border-color 0.18s var(--ease), box-shadow 0.18s var(--ease);
  white-space: nowrap;
}
.btn:active { transform: scale(0.97); }
.btn-primary { background: var(--accent); color: var(--accent-text); }
.btn-primary:hover { background: #e4e4e7; transform: translateY(-1px); box-shadow: 0 8px 20px rgba(255,255,255,0.12); }
.btn-discord { background: var(--discord); color: #ffffff; }
.btn-discord:hover { background: var(--discord-hover); transform: translateY(-1px); box-shadow: 0 8px 22px rgba(88,101,242,0.35); }
.btn-ghost { background: rgba(255,255,255,0.04); color: var(--text-primary); border-color: var(--border); }
.btn-ghost:hover { background: rgba(255,255,255,0.09); border-color: var(--border-strong); }
.btn-sm { padding: 8px 13px; font-size: 0.82rem; border-radius: 9px; }

/* User Profile Pill */
.user-pill {
  position: relative; display: flex; align-items: center; gap: 8px;
  padding: 4px 12px 4px 5px; border-radius: 999px;
  background: var(--bg-card); border: 1px solid var(--border);
  cursor: pointer; transition: 0.2s var(--ease);
}
.user-pill:hover { border-color: var(--border-strong); background: var(--bg-card-hover); }
.user-pill img { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; }
.user-dropdown {
  position: absolute; top: calc(100% + 10px); right: 0; width: 196px;
  background: var(--bg-elevated); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 6px; box-shadow: var(--shadow-card);
  display: none; flex-direction: column; gap: 2px; z-index: 80;
}
.user-dropdown.open { display: flex; animation: popIn 0.18s var(--ease); }
.user-dropdown a, .user-dropdown button {
  text-align: left; padding: 9px 12px; border-radius: 8px;
  background: transparent; border: none; color: var(--text-secondary);
  font-size: 0.88rem; font-weight: 500; cursor: pointer; transition: 0.15s;
}
.user-dropdown a:hover, .user-dropdown button:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.user-dropdown .danger:hover { color: var(--danger); background: rgba(239,68,68,0.1); }

/* Views & Smooth Entrance Animations */
.view { display: none; }
.view.active { display: block; animation: viewEnter 0.35s var(--ease); }
@keyframes viewEnter { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
@keyframes popIn { from { opacity: 0; transform: translateY(-4px) scale(0.97); } to { opacity: 1; transform: translateY(0) scale(1); } }

/* Hero Section */
.container { width: 100%; max-width: 1160px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 32px); }
.hero { padding: clamp(32px, 6vw, 68px) 0 clamp(36px, 5vw, 56px); text-align: center; }
.hero-banner {
  width: 100%; max-width: 820px; height: clamp(130px, 28vw, 210px); margin: 0 auto 24px;
  border-radius: var(--radius-lg); border: 1px solid var(--border);
  background: linear-gradient(135deg, #16161c 0%, #09090d 60%, #1d1b46 100%);
  overflow: hidden; position: relative; box-shadow: var(--shadow-card);
  display: flex; align-items: center; justify-content: center;
}
.hero-banner img { width: 100%; height: 100%; object-fit: cover; }
.hero-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 14px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
  background: rgba(255,255,255,0.05); border: 1px solid var(--border);
  color: var(--text-secondary); margin-bottom: 18px;
}
.hero-badge .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--success); box-shadow: 0 0 10px var(--success); animation: pulse 2s infinite; }
@keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.45; } }
.hero h1 { font-size: clamp(2rem, 6vw, 3.6rem); font-weight: 800; line-height: 1.08; margin-bottom: 16px; }
.hero p { max-width: 600px; margin: 0 auto 28px; color: var(--text-secondary); font-size: clamp(0.95rem, 2.5vw, 1.06rem); }
.hero-cta { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; }

/* Features Grid */
.section { padding: clamp(36px, 6vw, 64px) 0; }
.section-header { text-align: center; margin-bottom: 34px; }
.section-header h2 { font-size: clamp(1.55rem, 4vw, 2.1rem); margin-bottom: 8px; }
.section-header p { color: var(--text-secondary); font-size: 0.95rem; max-width: 560px; margin: 0 auto; }
.features-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
.feature-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 22px; transition: transform 0.25s var(--ease), border-color 0.25s var(--ease), background 0.25s var(--ease);
}
.feature-card:hover { border-color: rgba(88, 101, 242, 0.45); transform: translateY(-4px); background: var(--bg-card-hover); }
.icon-box {
  width: 44px; height: 44px; border-radius: 12px;
  background: linear-gradient(145deg, rgba(88, 101, 242, 0.16), rgba(255, 255, 255, 0.04));
  border: 1px solid rgba(88, 101, 242, 0.28);
  color: #a5b4fc;
  display: grid; place-items: center; margin-bottom: 16px;
}
.icon-box svg { width: 22px; height: 22px; }
.icon-box.sm { width: 36px; height: 36px; border-radius: 10px; margin-bottom: 0; flex-shrink: 0; }
.icon-box.sm svg { width: 18px; height: 18px; }
.feature-card h3 { font-size: 1.08rem; margin-bottom: 6px; }
.feature-card p { color: var(--text-secondary); font-size: 0.89rem; }

/* Server Selector Grid */
.servers-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; margin: 28px 0 22px; }
.server-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 14px; padding-bottom: 64px; }
.server-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 18px; display: flex; flex-direction: column; gap: 14px;
  transition: transform 0.22s var(--ease), border-color 0.22s var(--ease);
}
.server-card:hover { border-color: var(--border-strong); transform: translateY(-2px); }
.server-top { display: flex; align-items: center; gap: 12px; }
.server-icon {
  width: 48px; height: 48px; border-radius: 13px; flex-shrink: 0;
  background: #22222a; display: grid; place-items: center; font-weight: 700; font-size: 1.05rem;
  overflow: hidden; border: 1px solid var(--border);
}
.server-icon img { width: 100%; height: 100%; object-fit: cover; }
.server-meta h4 { font-size: 0.98rem; margin-bottom: 2px; word-break: break-word; }
.server-meta span { font-size: 0.8rem; color: var(--text-muted); }
.server-actions { display: flex; gap: 8px; margin-top: auto; }
.server-actions .btn { flex: 1; }

/* Dyno-Style Dashboard Layout */
.dash-layout { display: grid; grid-template-columns: 260px 1fr; min-height: calc(100vh - 64px); }
.sidebar {
  background: var(--bg-elevated); border-right: 1px solid var(--border);
  padding: 18px 12px; display: flex; flex-direction: column; gap: 4px;
}
.sidebar-guild {
  display: flex; align-items: center; gap: 11px; padding: 10px 12px;
  border-radius: var(--radius-md); background: var(--bg-card); border: 1px solid var(--border);
  margin-bottom: 10px;
}
.sidebar-guild .server-icon { width: 38px; height: 38px; border-radius: 10px; font-size: 0.9rem; }
.sidebar-nav { display: flex; flex-direction: column; gap: 3px; }
.sidebar-label { font-size: 0.69rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); padding: 10px 12px 4px; font-weight: 700; }
.side-btn {
  display: flex; align-items: center; gap: 10px; width: 100%;
  padding: 10px 12px; border-radius: var(--radius-sm); border: 1px solid transparent;
  background: transparent; color: var(--text-secondary);
  font-size: 0.88rem; font-weight: 500; cursor: pointer; text-align: left;
  transition: 0.18s var(--ease); white-space: nowrap;
}
.side-btn svg { width: 17px; height: 17px; flex-shrink: 0; opacity: 0.8; }
.side-btn:hover { background: rgba(255,255,255,0.05); color: var(--text-primary); }
.side-btn.active { background: rgba(88, 101, 242, 0.14); border-color: rgba(88, 101, 242, 0.3); color: #ffffff; font-weight: 600; }
.side-btn.active svg { color: #a5b4fc; opacity: 1; }

.demo-banner {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 16px; border-radius: var(--radius-md); margin-bottom: 20px;
  background: rgba(88, 101, 242, 0.12); border: 1px solid rgba(88, 101, 242, 0.3);
  font-size: 0.86rem; color: #e0e7ff;
}

.dash-main { padding: clamp(20px, 3vw, 34px) clamp(16px, 4vw, 44px) 120px; max-width: 1080px; width: 100%; }
.dash-title { margin-bottom: 20px; }
.dash-title h2 { font-size: clamp(1.35rem, 3vw, 1.7rem); margin-bottom: 4px; }
.dash-title p { color: var(--text-secondary); font-size: 0.9rem; }

/* Module Toggle Cards */
.modules-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(265px, 1fr)); gap: 14px; }
.module-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 18px; display: flex; flex-direction: column; gap: 12px;
  transition: transform 0.2s var(--ease), border-color 0.2s var(--ease), background 0.2s var(--ease);
}
.module-card:hover { border-color: var(--border-strong); background: var(--bg-card-hover); transform: translateY(-2px); }
.module-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.module-title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.module-title h4 { font-size: 0.98rem; }
.module-card p { font-size: 0.84rem; color: var(--text-secondary); }
.module-footer { display: flex; align-items: center; justify-content: space-between; margin-top: auto; padding-top: 6px; border-top: 1px solid rgba(255,255,255,0.05); }
.status-tag { font-size: 0.74rem; font-weight: 600; color: var(--text-muted); }
.status-tag.on { color: var(--success); }

/* Smooth Toggle Switch */
.switch { position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider {
  position: absolute; cursor: pointer; inset: 0; background: #272730;
  border: 1px solid var(--border-strong); transition: 0.25s var(--ease); border-radius: 999px;
}
.slider:before {
  position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px;
  background: #a1a1aa; transition: 0.25s var(--ease); border-radius: 50%;
}
input:checked + .slider { background: var(--discord); border-color: var(--discord); box-shadow: 0 0 12px rgba(88,101,242,0.45); }
input:checked + .slider:before { transform: translateX(20px); background: #ffffff; }

/* Form Panels */
.panel-box {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: clamp(16px, 3vw, 24px); margin-bottom: 18px;
}
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-top: 10px; }
.field label { display: block; font-size: 0.8rem; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
.field input, .field select, .field textarea {
  width: 100%; padding: 10px 12px; border-radius: var(--radius-sm);
  background: var(--bg-base); border: 1px solid var(--border);
  color: var(--text-primary); font-family: inherit; font-size: 0.88rem; transition: border-color 0.2s;
}
.field input:focus, .field select:focus, .field textarea:focus { outline: none; border-color: var(--discord); }

/* FIXED Floating Unsaved Changes Bar (Completely Hidden When Inactive) */
.save-bar {
  position: fixed; bottom: 18px; left: 50%;
  width: calc(100% - 28px); max-width: 560px;
  transform: translateX(-50%) translateY(calc(100% + 40px));
  opacity: 0; pointer-events: none;
  background: #16161d; border: 1px solid var(--border-strong);
  padding: 12px 16px; border-radius: var(--radius-md);
  box-shadow: 0 20px 50px rgba(0,0,0,0.85);
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  z-index: 120;
  transition: transform 0.28s var(--ease), opacity 0.25s var(--ease);
}
.save-bar.visible {
  transform: translateX(-50%) translateY(0);
  opacity: 1; pointer-events: auto;
}

footer {
  border-top: 1px solid var(--border); padding: 28px 0; text-align: center;
  color: var(--text-muted); font-size: 0.84rem; margin-top: 24px;
}

/* Mobile Responsive Adjustments */
@media (max-width: 820px) {
  .nav-links { display: none; }
  .dash-layout { grid-template-columns: 1fr; }
  .sidebar {
    border-right: none; border-bottom: 1px solid var(--border);
    padding: 12px 14px; gap: 10px;
  }
  .sidebar-guild { margin-bottom: 0; }
  .sidebar-label { display: none; }
  .sidebar-nav {
    flex-direction: row; overflow-x: auto; gap: 6px; padding-bottom: 4px;
    scrollbar-width: none;
  }
  .sidebar-nav::-webkit-scrollbar { display: none; }
  .side-btn { width: auto; flex-shrink: 0; padding: 8px 12px; font-size: 0.82rem; }
  .hero-cta .btn { flex: 1 1 auto; min-width: 140px; }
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
  <title>${CONFIG.BOT_NAME} — Discord Server Management &amp; Moderation</title>
  <link rel="icon" href="${CONFIG.VELNO_PFP_URL || ""}" />
  <style>${CSS}</style>
</head>
<body>
  <div class="ambient-bg"></div>

  <!-- Top Navbar -->
  <nav class="navbar">
    <div class="nav-brand" onclick="navigate('landing')">
      <div class="nav-avatar" id="nav-brand-avatar">V</div>
      <span>${CONFIG.BOT_NAME}</span>
    </div>
    <div class="nav-links">
      <a href="#features" onclick="navigate('landing')">Features</a>
      <a href="#dashboard" onclick="openPreviewDashboard()">Dashboard</a>
      <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support</a>
      <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener">Invite</a>
    </div>
    <div class="nav-actions" id="nav-auth-area">
      <a href="/login" class="btn btn-discord btn-sm">Login with Discord</a>
    </div>
  </nav>

  <!-- 1. LANDING VIEW -->
  <main id="view-landing" class="view active">
    <section class="hero container">
      <div class="hero-banner" id="hero-banner-box">
        <span class="mono" style="color: var(--text-muted); font-size: 0.9rem; letter-spacing: 0.14em;">VELNO SYSTEM</span>
      </div>
      <div class="hero-badge"><span class="dot"></span> Online &amp; Ready for Multi-Server Management</div>
      <h1>Moderate smarter.<br />Manage effortlessly.</h1>
      <p>${CONFIG.BOT_DESCRIPTION}</p>
      <div class="hero-cta">
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary">Add to Server</a>
        <button class="btn btn-discord" id="hero-dash-btn" onclick="handleDashboardClick()">Open Dashboard</button>
        <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener" class="btn btn-ghost">Join Support</a>
      </div>
    </section>

    <section class="section container" id="features">
      <div class="section-header">
        <h2>Everything your server needs</h2>
        <p>Built with custom controls, clean embeds, fast slash commands, and per-server isolation.</p>
      </div>
      <div class="features-grid">
        <div class="feature-card">
          <div class="icon-box">${ICONS.shield}</div>
          <h3>Moderation Suite</h3>
          <p>Mute, warn, ban, unmute, case logs, attachment proofs, and automatic expiration timers stored per server.</p>
        </div>
        <div class="feature-card">
          <div class="icon-box">${ICONS.ticket}</div>
          <h3>Tickets &amp; Transcripts</h3>
          <p>Multi-panel dropdowns, priority selectors, claim/transfer/notify controls, staff notes, and HTML transcripts.</p>
        </div>
        <div class="feature-card">
          <div class="icon-box">${ICONS.apps}</div>
          <h3>Staff Applications</h3>
          <p>Multi-step modal forms, reviewer claiming, custom decision DMs, eligibility checks, and auto-role on approval.</p>
        </div>
        <div class="feature-card">
          <div class="icon-box">${ICONS.staff}</div>
          <h3>Staff Management</h3>
          <p>Promote, demote, remove, warn, and issue severity-based strikes with automatic expiration tracking.</p>
        </div>
        <div class="feature-card">
          <div class="icon-box">${ICONS.loa}</div>
          <h3>LOA System</h3>
          <p>DM wizard requests, approve/deny buttons, role backup &amp; restore, and live active LOA listings.</p>
        </div>
        <div class="feature-card">
          <div class="icon-box">${ICONS.quota}</div>
          <h3>Quota Tracking</h3>
          <p>Automated message and moderation action quotas per role with live leaderboards and weekly resets.</p>
        </div>
      </div>
    </section>

    <footer>
      <div class="container">
        <strong>${CONFIG.BOT_NAME}</strong> &copy; 2026 &middot; <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener">Support Server</a> &middot; <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener">Invite Bot</a>
      </div>
    </footer>
  </main>

  <!-- 2. SERVER SELECTOR VIEW -->
  <section id="view-servers" class="view container">
    <div class="servers-header">
      <div>
        <h2>Select a Server</h2>
        <p style="color: var(--text-secondary); font-size: 0.9rem;">Choose a server you manage to configure Velno modules.</p>
      </div>
      <div style="display:flex; gap:8px;">
        <button class="btn btn-ghost btn-sm" onclick="loadGuilds()">Refresh</button>
        <a href="${CONFIG.BOT_INVITE}" target="_blank" rel="noopener" class="btn btn-primary btn-sm">+ Add to Server</a>
      </div>
    </div>
    <div class="server-grid" id="server-grid">
      <p style="color: var(--text-muted);">Loading your servers...</p>
    </div>
  </section>

  <!-- 3. DYNO-STYLE SERVER DASHBOARD VIEW -->
  <section id="view-dashboard" class="view">
    <div class="dash-layout">
      <aside class="sidebar">
        <div class="sidebar-guild">
          <div class="server-icon" id="side-guild-icon">V</div>
          <div style="min-width:0;">
            <div id="side-guild-name" style="font-weight:700; font-size:0.9rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Velno Preview</div>
            <div id="side-guild-meta" style="font-size:0.74rem; color:var(--text-muted);">Interactive Demo</div>
          </div>
        </div>
        <div class="sidebar-nav">
          <button class="side-btn" id="switch-server-btn" onclick="handleSwitchServer()">${ICONS.back} Switch</button>
          <div class="sidebar-label">Core</div>
          <button class="side-btn active" data-tab="overview" onclick="switchTab('overview', this)">${ICONS.grid} Modules</button>
          <button class="side-btn" data-tab="welcome" onclick="switchTab('welcome', this)">${ICONS.welcome} Welcome</button>
          <div class="sidebar-label">Protection</div>
          <button class="side-btn" data-tab="moderation" onclick="switchTab('moderation', this)">${ICONS.shield} Moderation</button>
          <button class="side-btn" data-tab="management" onclick="switchTab('management', this)">${ICONS.staff} Management</button>
          <div class="sidebar-label">Support</div>
          <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets', this)">${ICONS.ticket} Tickets</button>
          <button class="side-btn" data-tab="applications" onclick="switchTab('applications', this)">${ICONS.apps} Applications</button>
          <button class="side-btn" data-tab="quotas" onclick="switchTab('quotas', this)">${ICONS.quota} Quotas</button>
        </div>
      </aside>

      <div class="dash-main">
        <div class="demo-banner" id="demo-banner" style="display:none;">
          <span><strong>Preview Mode:</strong> Explore all Velno toggles and settings. Login with Discord to load and save your real server.</span>
          <a href="/login" class="btn btn-discord btn-sm">Login with Discord</a>
        </div>

        <div id="tab-overview" class="dash-tab">
          <div class="dash-title">
            <h2>Modules Overview</h2>
            <p>Toggle Velno modules on or off for this server.</p>
          </div>
          <div class="modules-grid" id="modules-grid"></div>
        </div>

        <div id="tab-welcome" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Welcome, Goodbye &amp; Boosts</h2>
            <p>Configure automatic greeting channels and join/boost roles.</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Welcome Channel ID</label><input data-cfg="welcome_channel_id" placeholder="e.g. 123456789012345678" /></div>
              <div class="field"><label>Goodbye Channel ID</label><input data-cfg="goodbye_channel_id" placeholder="e.g. 123456789012345678" /></div>
              <div class="field"><label>Boosts Channel ID</label><input data-cfg="boosts_channel_id" placeholder="e.g. 123456789012345678" /></div>
              <div class="field"><label>Members Auto-Role ID</label><input data-cfg="members_role_id" placeholder="e.g. 123456789012345678" /></div>
              <div class="field"><label>Booster Role ID</label><input data-cfg="booster_role_id" placeholder="e.g. 123456789012345678" /></div>
            </div>
          </div>
        </div>

        <div id="tab-moderation" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Moderation Settings</h2>
            <p>Set your mod log channel, mute role, and staff permission hierarchy.</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Mod Log Channel ID</label><input data-cfg="mod_log_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>Mute Role ID</label><input data-cfg="mute_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Mod Base Role ID</label><input data-cfg="mod_base_role_id" placeholder="Lowest mod role ID" /></div>
              <div class="field"><label>Management Role IDs (comma-separated)</label><input data-cfg="management_role_ids" placeholder="role_id_1, role_id_2" /></div>
              <div class="field"><label>Admin Role IDs (comma-separated)</label><input data-cfg="admin_role_ids" placeholder="role_id_1, role_id_2" /></div>
            </div>
          </div>
        </div>

        <div id="tab-management" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Staff Management &amp; LOA</h2>
            <p>Configure staff announcement channels, base role, and LOA handling.</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Staff Base Role ID</label><input data-cfg="staff_base_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Staff Announce Channel ID</label><input data-cfg="staff_announce_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>LOA Review Channel ID</label><input data-cfg="loa_channel_id" placeholder="Channel ID" /></div>
              <div class="field"><label>LOA Role ID</label><input data-cfg="loa_role_id" placeholder="Role ID" /></div>
            </div>
          </div>
        </div>

        <div id="tab-tickets" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Ticket System</h2>
            <p>Adjust automation timers and default ticket limits for this server.</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Inactivity Reminder (hours)</label><input type="number" data-cfg="ticket_reminder_hours" placeholder="24" /></div>
              <div class="field"><label>Auto-Close After (hours)</label><input type="number" data-cfg="ticket_autoclose_hours" placeholder="48" /></div>
              <div class="field"><label>Max Open Tickets Per User</label><input type="number" data-cfg="ticket_max_open" placeholder="3" /></div>
              <div class="field"><label>Transcript Log Channel ID</label><input data-cfg="transcript_channel_id" placeholder="Channel ID" /></div>
            </div>
          </div>
        </div>

        <div id="tab-applications" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Staff Applications</h2>
            <p>Manage defaults for applicant eligibility and reviewer notifications.</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Default Accept Role ID</label><input data-cfg="app_accept_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Min Account Age (days)</label><input type="number" data-cfg="app_min_account_days" placeholder="0" /></div>
              <div class="field"><label>Min Server Tenure (days)</label><input type="number" data-cfg="app_min_server_days" placeholder="0" /></div>
              <div class="field"><label>Re-apply Cooldown (hours)</label><input type="number" data-cfg="app_cooldown_hours" placeholder="72" /></div>
            </div>
          </div>
        </div>

        <div id="tab-quotas" class="dash-tab" style="display:none;">
          <div class="dash-title">
            <h2>Staff Quotas</h2>
            <p>Define your default weekly quota requirements (manage extra roles via <code>/setup quota_add</code>).</p>
          </div>
          <div class="panel-box">
            <div class="form-grid">
              <div class="field"><label>Tracked Role ID</label><input data-cfg="quota_role_id" placeholder="Role ID" /></div>
              <div class="field"><label>Min Weekly Messages</label><input type="number" data-cfg="quota_min_messages" placeholder="50" /></div>
              <div class="field"><label>Min Weekly Mod Actions</label><input type="number" data-cfg="quota_min_mods" placeholder="5" /></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- Floating Save Bar (Completely hidden until a change is made) -->
  <div class="save-bar" id="save-bar">
    <span style="font-size:0.86rem; font-weight:500;">Careful &mdash; you have unsaved changes!</span>
    <div style="display:flex; gap:8px;">
      <button class="btn btn-ghost btn-sm" onclick="resetUnsaved()">Reset</button>
      <button class="btn btn-primary btn-sm" onclick="saveGuildConfig()">Save Changes</button>
    </div>
  </div>

  <script>
    const VELNO_CFG = ${safeCfg};
    const VELNO_ICONS = ${safeIcons};
    const MODULES = [
      { id: "moderation", name: "Moderation", icon: "shield", desc: "Mute, warn, ban, unmute, case logs, and proof uploads." },
      { id: "tickets", name: "Tickets", icon: "ticket", desc: "Multi-panel tickets, claiming, priority, and HTML transcripts." },
      { id: "applications", name: "Applications", icon: "apps", desc: "Multi-step forms, reviewer claiming, and auto-role on approval." },
      { id: "management", name: "Staff Management", icon: "staff", desc: "Promotions, demotions, strikes, and official staff warnings." },
      { id: "loa", name: "Leave of Absence", icon: "loa", desc: "DM wizard LOA requests with role backup & restore." },
      { id: "quotas", name: "Quotas", icon: "quota", desc: "Message & moderation action tracking with leaderboards." },
      { id: "welcome", name: "Welcome & Boosts", icon: "welcome", desc: "Auto-roles and welcome, goodbye, and server boost messages." },
    ];

    let currentUser = null;
    let currentGuild = null;
    let isDemoMode = false;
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

    function handleDashboardClick() {
      if (currentUser) {
        navigate("servers");
      } else {
        openPreviewDashboard();
      }
    }

    function handleSwitchServer() {
      if (currentUser) navigate("servers");
      else navigate("landing");
    }

    function openPreviewDashboard() {
      isDemoMode = !currentUser;
      if (currentUser) { navigate("servers"); return; }
      currentGuild = null;
      document.getElementById("side-guild-icon").textContent = "V";
      document.getElementById("side-guild-name").textContent = "Velno Preview";
      document.getElementById("side-guild-meta").textContent = "Interactive Demo";
      document.getElementById("demo-banner").style.display = "flex";
      originalCfg = { modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true, welcome: true } };
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      renderModules();
      syncInputsFromDraft();
      navigate("dashboard");
      switchTab("overview", document.querySelector('.side-btn[data-tab="overview"]'));
    }

    function switchTab(tabId, btn) {
      document.querySelectorAll(".dash-tab").forEach(t => t.style.display = "none");
      document.getElementById("tab-" + tabId).style.display = "block";
      document.querySelectorAll(".side-btn").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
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
              '<span style="font-size:0.84rem; font-weight:600; max-width:96px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">' + escapeHtml(currentUser.global_name) + '</span>' +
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

    function guildIconHtml(g) {
      if (g.icon) {
        return '<img src="https://cdn.discordapp.com/icons/' + g.id + '/' + g.icon + '.png?size=128" alt="" />';
      }
      const initials = (g.name || "S").split(/\\s+/).map(w => w[0]).join("").slice(0, 2).toUpperCase();
      return escapeHtml(initials);
    }

    async function loadGuilds() {
      const grid = document.getElementById("server-grid");
      grid.innerHTML = '<p style="color:var(--text-muted);">Loading your Discord servers...</p>';
      try {
        const res = await fetch("/api/guilds");
        if (res.status === 401) { window.location.href = "/login"; return; }
        const data = await res.json();
        const guilds = data.guilds || [];
        if (!guilds.length) {
          grid.innerHTML = '<p style="color:var(--text-secondary);">No manageable servers found.</p>';
          return;
        }
        grid.innerHTML = guilds.map(g => {
          const inviteUrl = VELNO_CFG.BOT_INVITE + "&guild_id=" + g.id;
          const meta = (g.member_count ? g.member_count.toLocaleString() + " members" : (g.owner ? "Owner" : "Manager"));
          const actionBtn = g.bot_in_guild === false
            ? '<a class="btn btn-primary btn-sm" href="' + inviteUrl + '" target="_blank" rel="noopener">Add Velno</a>'
            : '<button class="btn btn-discord btn-sm" onclick=\\'openGuild(' + JSON.stringify(g).replace(/'/g, "&#39;") + ')\\'>Manage</button>';
          return '<div class="server-card">' +
            '<div class="server-top">' +
              '<div class="server-icon">' + guildIconHtml(g) + '</div>' +
              '<div class="server-meta"><h4>' + escapeHtml(g.name) + '</h4><span>' + meta + '</span></div>' +
            '</div>' +
            '<div class="server-actions">' + actionBtn + '</div>' +
          '</div>';
        }).join("");
      } catch {
        grid.innerHTML = '<p style="color:var(--danger);">Failed to load servers. Please refresh.</p>';
      }
    }

    async function openGuild(guild) {
      isDemoMode = false;
      currentGuild = guild;
      document.getElementById("demo-banner").style.display = "none";
      document.getElementById("side-guild-icon").innerHTML = guildIconHtml(guild);
      document.getElementById("side-guild-name").textContent = guild.name;
      document.getElementById("side-guild-meta").textContent = guild.member_count ? guild.member_count.toLocaleString() + " members" : "Server ID: " + guild.id;
      navigate("dashboard");
      switchTab("overview", document.querySelector('.side-btn[data-tab="overview"]'));

      try {
        const res = await fetch("/api/config/" + guild.id);
        const data = await res.json();
        originalCfg = data.config || { modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true, welcome: true } };
      } catch {
        originalCfg = { modules: { moderation: true, tickets: true, applications: true, management: true, loa: true, quotas: true, welcome: true } };
      }
      draftCfg = JSON.parse(JSON.stringify(originalCfg));
      renderModules();
      syncInputsFromDraft();
      setSaveBar(false);
    }

    function renderModules() {
      const grid = document.getElementById("modules-grid");
      draftCfg.modules = draftCfg.modules || {};
      grid.innerHTML = MODULES.map(m => {
        const isOn = draftCfg.modules[m.id] !== false;
        return '<div class="module-card">' +
          '<div class="module-head">' +
            '<div class="module-title"><div class="icon-box sm">' + VELNO_ICONS[m.icon] + '</div><h4>' + m.name + '</h4></div>' +
            '<label class="switch"><input type="checkbox" ' + (isOn ? "checked" : "") + ' onchange="toggleModule(\\'' + m.id + '\\', this.checked)" /><span class="slider"></span></label>' +
          '</div>' +
          '<p>' + m.desc + '</p>' +
          '<div class="module-footer"><span class="status-tag ' + (isOn ? "on" : "") + '" id="status-' + m.id + '">' + (isOn ? "Enabled" : "Disabled") + '</span></div>' +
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
      if (isDemoMode || !currentGuild) {
        originalCfg = JSON.parse(JSON.stringify(draftCfg));
        setSaveBar(false);
        return;
      }
      try {
        const res = await fetch("/api/config/" + currentGuild.id, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(draftCfg),
        });
        if (res.ok) {
          originalCfg = JSON.parse(JSON.stringify(draftCfg));
          setSaveBar(false);
        }
      } catch {}
    }

    initBranding();
    checkAuth();
  </script>
</body>
</html>`;
}
