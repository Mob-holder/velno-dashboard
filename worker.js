// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (PART 1 OF 2)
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
  // Paste your direct image URLs below (Discord CDN, Imgur, etc.)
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

    // 1. OAuth2 Login Redirect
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

    // 4. API: Current User
    if (url.pathname === "/api/me") {
      const session = await readSession(request, secret);
      return jsonResponse({ authenticated: !!session, user: session ? session.user : null });
    }

    // 5. API: User's Manageable Guilds + Bot Presence Check
    if (url.pathname === "/api/guilds") {
      const session = await readSession(request, secret);
      if (!session) return jsonResponse({ error: "Unauthorized" }, 401);

      const userGuildsRes = await fetch(`${DISCORD_API}/users/@me/guilds?with_counts=true`, {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (!userGuildsRes.ok) return jsonResponse({ error: "Failed to fetch Discord servers" }, 502);
      const userGuilds = await userGuildsRes.json();

      // Optional: check which servers Velno is currently in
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

      // Filter to servers where user has Manage Guild (0x20) or Administrator (0x8)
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

    // 6. API: Load / Save Guild Dashboard Config (Cloudflare KV if bound)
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

    // 7. Serve Frontend SPA
    return new Response(renderHTML(), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  },
};

// ============================================================================
// STYLESHEET (Professional Dark Dyno-Inspired Theme)
// ============================================================================
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');

:root {
  --bg-base: #09090b;
  --bg-elevated: #111114;
  --bg-card: #16161a;
  --bg-card-hover: #1c1c22;
  --border: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.16);
  --text-primary: #fafafa;
  --text-secondary: #a1a1aa;
  --text-muted: #71717a;
  --accent: #ffffff;
  --accent-text: #09090b;
  --discord: #5865F2;
  --discord-hover: #4752C4;
  --success: #22c55e;
  --warning: #eab308;
  --danger: #ef4444;
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 18px;
  --shadow-card: 0 10px 30px -10px rgba(0, 0, 0, 0.6);
  --transition: 0.2s cubic-bezier(0.2, 0.8, 0.2, 1);
}

* { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }
body {
  font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  background-color: var(--bg-base);
  color: var(--text-primary);
  line-height: 1.6;
  min-height: 100vh;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4 { font-family: 'Plus Jakarta Sans', sans-serif; letter-spacing: -0.02em; }
code, .mono { font-family: 'JetBrains Mono', monospace; }
a { color: inherit; text-decoration: none; }

/* Subtle ambient background glow */
.ambient-bg {
  position: fixed; inset: 0; z-index: -1; pointer-events: none;
  background:
    radial-gradient(circle at 15% 10%, rgba(255, 255, 255, 0.045), transparent 40%),
    radial-gradient(circle at 85% 20%, rgba(88, 101, 242, 0.06), transparent 45%);
}

/* Top Navbar */
.navbar {
  position: sticky; top: 0; z-index: 50;
  height: 68px;
  background: rgba(9, 9, 11, 0.78);
  backdrop-filter: blur(16px);
  border-bottom: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 clamp(16px, 4vw, 48px);
}
.nav-brand { display: flex; align-items: center; gap: 12px; font-weight: 800; font-size: 1.15rem; cursor: pointer; }
.nav-avatar {
  width: 36px; height: 36px; border-radius: 10px;
  background: linear-gradient(135deg, #ffffff 0%, #a1a1aa 100%);
  color: #09090b; display: grid; place-items: center; font-weight: 800;
  overflow: hidden; border: 1px solid var(--border-strong);
}
.nav-avatar img { width: 100%; height: 100%; object-fit: cover; }
.nav-links { display: flex; align-items: center; gap: 28px; color: var(--text-secondary); font-size: 0.92rem; font-weight: 500; }
.nav-links a:hover { color: var(--text-primary); }
.nav-actions { display: flex; align-items: center; gap: 12px; }

/* Buttons */
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  padding: 10px 18px; border-radius: var(--radius-sm);
  font-size: 0.9rem; font-weight: 600; cursor: pointer;
  border: 1px solid transparent; transition: var(--transition);
  white-space: nowrap;
}
.btn-primary { background: var(--accent); color: var(--accent-text); }
.btn-primary:hover { background: #e4e4e7; transform: translateY(-1px); }
.btn-discord { background: var(--discord); color: #ffffff; }
.btn-discord:hover { background: var(--discord-hover); transform: translateY(-1px); }
.btn-ghost { background: rgba(255,255,255,0.04); color: var(--text-primary); border-color: var(--border); }
.btn-ghost:hover { background: rgba(255,255,255,0.09); border-color: var(--border-strong); }
.btn-sm { padding: 7px 13px; font-size: 0.83rem; }

/* User Profile Pill */
.user-pill {
  position: relative; display: flex; align-items: center; gap: 10px;
  padding: 5px 12px 5px 6px; border-radius: 999px;
  background: var(--bg-card); border: 1px solid var(--border);
  cursor: pointer; transition: var(--transition);
}
.user-pill:hover { border-color: var(--border-strong); background: var(--bg-card-hover); }
.user-pill img { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; }
.user-dropdown {
  position: absolute; top: calc(100% + 10px); right: 0; width: 190px;
  background: var(--bg-elevated); border: 1px solid var(--border-strong);
  border-radius: var(--radius-md); padding: 6px; box-shadow: var(--shadow-card);
  display: none; flex-direction: column; gap: 2px;
}
.user-dropdown.open { display: flex; animation: fadeIn 0.15s ease; }
.user-dropdown a, .user-dropdown button {
  text-align: left; padding: 9px 12px; border-radius: 8px;
  background: transparent; border: none; color: var(--text-secondary);
  font-size: 0.88rem; font-weight: 500; cursor: pointer; transition: var(--transition);
}
.user-dropdown a:hover, .user-dropdown button:hover { background: rgba(255,255,255,0.06); color: var(--text-primary); }
.user-dropdown .danger:hover { color: var(--danger); background: rgba(239,68,68,0.1); }

/* Views */
.view { display: none; animation: fadeIn 0.25s ease; }
.view.active { display: block; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

/* Hero Section */
.container { max-width: 1180px; margin: 0 auto; padding: 0 clamp(16px, 4vw, 32px); }
.hero { padding: 72px 0 56px; text-align: center; }
.hero-banner {
  width: 100%; max-width: 820px; height: 190px; margin: 0 auto 28px;
  border-radius: var(--radius-lg); border: 1px solid var(--border);
  background: linear-gradient(135deg, #18181b 0%, #09090b 60%, #1e1b4b 100%);
  overflow: hidden; position: relative; box-shadow: var(--shadow-card);
  display: flex; align-items: center; justify-content: center;
}
.hero-banner img { width: 100%; height: 100%; object-fit: cover; }
.hero-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 14px; border-radius: 999px; font-size: 0.8rem; font-weight: 600;
  background: rgba(255,255,255,0.06); border: 1px solid var(--border);
  color: var(--text-secondary); margin-bottom: 20px;
}
.hero-badge .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--success); box-shadow: 0 0 10px var(--success); }
.hero h1 { font-size: clamp(2.3rem, 5vw, 3.8rem); font-weight: 800; line-height: 1.1; margin-bottom: 18px; }
.hero p { max-width: 640px; margin: 0 auto 30px; color: var(--text-secondary); font-size: 1.08rem; }
.hero-cta { display: flex; flex-wrap: wrap; justify-content: center; gap: 12px; }

/* Features Grid */
.section { padding: 64px 0; }
.section-header { text-align: center; margin-bottom: 42px; }
.section-header h2 { font-size: 2rem; margin-bottom: 10px; }
.section-header p { color: var(--text-secondary); }
.features-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 18px; }
.feature-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 24px; transition: var(--transition);
}
.feature-card:hover { border-color: var(--border-strong); transform: translateY(-3px); background: var(--bg-card-hover); }
.feature-icon {
  width: 42px; height: 42px; border-radius: 10px;
  background: rgba(255,255,255,0.06); border: 1px solid var(--border);
  display: grid; place-items: center; font-size: 1.25rem; margin-bottom: 16px;
}
.feature-card h3 { font-size: 1.12rem; margin-bottom: 8px; }
.feature-card p { color: var(--text-secondary); font-size: 0.92rem; }

/* Server Selector Grid (Disboard / Dyno Style) */
.servers-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; margin: 40px 0 28px; }
.server-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 18px; padding-bottom: 64px; }
.server-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 20px; display: flex; flex-direction: column; gap: 16px;
  transition: var(--transition);
}
.server-card:hover { border-color: var(--border-strong); transform: translateY(-2px); }
.server-top { display: flex; align-items: center; gap: 14px; }
.server-icon {
  width: 52px; height: 52px; border-radius: 14px; flex-shrink: 0;
  background: #27272a; display: grid; place-items: center; font-weight: 700; font-size: 1.1rem;
  overflow: hidden; border: 1px solid var(--border);
}
.server-icon img { width: 100%; height: 100%; object-fit: cover; }
.server-meta h4 { font-size: 1rem; margin-bottom: 3px; word-break: break-word; }
.server-meta span { font-size: 0.82rem; color: var(--text-muted); }
.server-actions { display: flex; gap: 10px; margin-top: auto; }
.server-actions .btn { flex: 1; }

/* Dyno-Like Dashboard Layout */
.dash-layout { display: grid; grid-template-columns: 260px 1fr; min-height: calc(100vh - 68px); }
.sidebar {
  background: var(--bg-elevated); border-right: 1px solid var(--border);
  padding: 20px 14px; display: flex; flex-direction: column; gap: 6px;
}
.sidebar-guild {
  display: flex; align-items: center; gap: 12px; padding: 10px 12px;
  border-radius: var(--radius-md); background: var(--bg-card); border: 1px solid var(--border);
  margin-bottom: 14px;
}
.sidebar-guild .server-icon { width: 38px; height: 38px; border-radius: 10px; font-size: 0.9rem; }
.sidebar-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); padding: 10px 12px 4px; font-weight: 700; }
.side-btn {
  display: flex; align-items: center; gap: 10px; width: 100%;
  padding: 10px 12px; border-radius: var(--radius-sm); border: none;
  background: transparent; color: var(--text-secondary);
  font-size: 0.9rem; font-weight: 500; cursor: pointer; text-align: left; transition: var(--transition);
}
.side-btn:hover { background: rgba(255,255,255,0.05); color: var(--text-primary); }
.side-btn.active { background: rgba(255,255,255,0.1); color: var(--text-primary); font-weight: 600; }

.dash-main { padding: 32px clamp(20px, 4vw, 48px) 100px; max-width: 1050px; }
.dash-title { margin-bottom: 24px; }
.dash-title h2 { font-size: 1.65rem; margin-bottom: 4px; }
.dash-title p { color: var(--text-secondary); font-size: 0.93rem; }

/* Module Toggle Cards */
.modules-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 16px; }
.module-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 20px; display: flex; flex-direction: column; gap: 12px;
}
.module-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.module-card p { font-size: 0.86rem; color: var(--text-secondary); }

/* Pure CSS Toggle Switch */
.switch { position: relative; display: inline-block; width: 44px; height: 24px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider {
  position: absolute; cursor: pointer; inset: 0; background: #27272a;
  border: 1px solid var(--border-strong); transition: 0.2s; border-radius: 999px;
}
.slider:before {
  position: absolute; content: ""; height: 18px; width: 18px; left: 2px; bottom: 2px;
  background: #a1a1aa; transition: 0.2s; border-radius: 50%;
}
input:checked + .slider { background: #ffffff; border-color: #ffffff; }
input:checked + .slider:before { transform: translateX(20px); background: #09090b; }

/* Form Inputs */
.panel-box {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 24px; margin-bottom: 20px;
}
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-top: 14px; }
.field label { display: block; font-size: 0.83rem; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
.field input, .field select, .field textarea {
  width: 100%; padding: 10px 12px; border-radius: var(--radius-sm);
  background: var(--bg-base); border: 1px solid var(--border);
  color: var(--text-primary); font-family: inherit; font-size: 0.9rem;
}
.field input:focus, .field select:focus, .field textarea:focus { outline: none; border-color: var(--accent); }

/* Floating Unsaved Changes Bar (Dyno Style) */
.save-bar {
  position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%) translateY(120px);
  background: #18181b; border: 1px solid var(--border-strong);
  padding: 12px 18px; border-radius: var(--radius-md); box-shadow: 0 20px 50px rgba(0,0,0,0.8);
  display: flex; align-items: center; gap: 18px; z-index: 100; transition: 0.25s cubic-bezier(0.2, 0.8, 0.2, 1);
}
.save-bar.visible { transform: translateX(-50%) translateY(0); }

footer {
  border-top: 1px solid var(--border); padding: 32px 0; text-align: center;
  color: var(--text-muted); font-size: 0.86rem; margin-top: 40px;
}

@media (max-width: 820px) {
  .nav-links { display: none; }
  .dash-layout { grid-template-columns: 1fr; }
  .sidebar { border-right: none; border-bottom: 1px solid var(--border); }
}
`;
// ============================================================================
// VELNO DASHBOARD — CLOUDFLARE WORKER (PART 2 OF 2)
// Append this directly below Part 1 in worker.js
// ============================================================================

function renderHTML() {
  const safeCfg = JSON.stringify(CONFIG).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${CONFIG.BOT_NAME} — Discord Server Management & Moderation</title>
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
        <a href="/login" class="btn btn-discord" id="hero-dash-btn">Open Dashboard</a>
        <a href="${CONFIG.SUPPORT_URL}" target="_blank" rel="noopener" class="btn btn-ghost">Join Support</a>
      </div>
    </section>

    <section class="section container" id="features">
      <div class="section-header">
        <h2>Everything your server needs</h2>
        <p>Built from the ground up with clean embeds, fast slash commands, and per-server isolation.</p>
      </div>
      <div class="features-grid">
        <div class="feature-card">
          <div class="feature-icon">🛡️</div>
          <h3>Moderation Suite</h3>
          <p>Mute, warn, ban, unmute, case logs, attachment proofs, and automatic expiration timers stored per server.</p>
        </div>
        <div class="feature-card">
          <div class="feature-icon">🎫</div>
          <h3>Tickets &amp; Transcripts</h3>
          <p>Multi-panel dropdowns, priority selectors, claim/transfer/notify controls, staff notes, and HTML transcripts.</p>
        </div>
        <div class="feature-card">
          <div class="feature-icon">📋</div>
          <h3>Staff Applications</h3>
          <p>Multi-step modal forms, reviewer claiming, custom decision DMs, eligibility checks, and auto-role on approval.</p>
        </div>
        <div class="feature-card">
          <div class="feature-icon">⚖️</div>
          <h3>Staff Management</h3>
          <p>Promote, demote, remove, warn, and issue severity-based strikes with automatic expiration tracking.</p>
        </div>
        <div class="feature-card">
          <div class="feature-icon">🏖️</div>
          <h3>LOA System</h3>
          <p>DM wizard requests, approve/deny buttons, role backup &amp; restore, and live active LOA listings.</p>
        </div>
        <div class="feature-card">
          <div class="feature-icon">📊</div>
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
        <p style="color: var(--text-secondary); font-size: 0.92rem;">Choose a server you manage to configure Velno modules.</p>
      </div>
      <div style="display:flex; gap:10px;">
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
          <div class="server-icon" id="side-guild-icon">S</div>
          <div style="min-width:0;">
            <div id="side-guild-name" style="font-weight:700; font-size:0.9rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Server</div>
            <div id="side-guild-meta" style="font-size:0.75rem; color:var(--text-muted);">Managing</div>
          </div>
        </div>
        <button class="side-btn" onclick="navigate('servers')">&larr; Switch Server</button>
        <div class="sidebar-label">Core</div>
        <button class="side-btn active" data-tab="overview" onclick="switchTab('overview', this)">Overview &amp; Modules</button>
        <button class="side-btn" data-tab="welcome" onclick="switchTab('welcome', this)">Welcome &amp; Boosts</button>
        <div class="sidebar-label">Protection &amp; Staff</div>
        <button class="side-btn" data-tab="moderation" onclick="switchTab('moderation', this)">Moderation</button>
        <button class="side-btn" data-tab="management" onclick="switchTab('management', this)">Management &amp; LOA</button>
        <div class="sidebar-label">Support</div>
        <button class="side-btn" data-tab="tickets" onclick="switchTab('tickets', this)">Tickets</button>
        <button class="side-btn" data-tab="applications" onclick="switchTab('applications', this)">Applications</button>
        <button class="side-btn" data-tab="quotas" onclick="switchTab('quotas', this)">Quotas</button>
      </aside>

      <div class="dash-main">
        <!-- Overview -->
        <div id="tab-overview" class="dash-tab">
          <div class="dash-title">
            <h2>Modules Overview</h2>
            <p>Toggle Velno modules on or off for this server.</p>
          </div>
          <div class="modules-grid" id="modules-grid"></div>
        </div>

        <!-- Welcome -->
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

        <!-- Moderation -->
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

        <!-- Management & LOA -->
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

        <!-- Tickets -->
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

        <!-- Applications -->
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

        <!-- Quotas -->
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

  <!-- Floating Save Bar -->
  <div class="save-bar" id="save-bar">
    <span style="font-size:0.9rem; font-weight:500;">Careful &mdash; you have unsaved changes!</span>
    <div style="display:flex; gap:8px;">
      <button class="btn btn-ghost btn-sm" onclick="resetUnsaved()">Reset</button>
      <button class="btn btn-primary btn-sm" onclick="saveGuildConfig()">Save Changes</button>
    </div>
  </div>

  <script>
    const VELNO_CFG = ${safeCfg};
    const MODULES = [
      { id: "moderation", name: "Moderation", desc: "Mute, warn, ban, unmute, case logs, and proof uploads." },
      { id: "tickets", name: "Tickets", desc: "Multi-panel tickets, claiming, priority, and HTML transcripts." },
      { id: "applications", name: "Applications", desc: "Multi-step forms, reviewer claiming, and auto-role on approval." },
      { id: "management", name: "Staff Management", desc: "Promotions, demotions, strikes, and official staff warnings." },
      { id: "loa", name: "Leave of Absence", desc: "DM wizard LOA requests with role backup & restore." },
      { id: "quotas", name: "Quotas", desc: "Message & moderation action tracking with leaderboards." },
      { id: "welcome", name: "Welcome & Boosts", desc: "Auto-roles and welcome, goodbye, and server boost messages." },
    ];

    let currentUser = null;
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

    function navigate(viewName) {
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      document.getElementById("view-" + viewName).classList.add("active");
      if (viewName === "servers") {
        if (!currentUser) { window.location.href = "/login"; return; }
        loadGuilds();
      }
      window.scrollTo({ top: 0, behavior: "smooth" });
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
              '<span style="font-size:0.86rem; font-weight:600;">' + escapeHtml(currentUser.global_name) + '</span>' +
              '<div class="user-dropdown" id="user-dropdown">' +
                '<a href="#servers" onclick="navigate(\\'servers\\')">My Servers</a>' +
                '<a href="' + VELNO_CFG.SUPPORT_URL + '" target="_blank">Support Server</a>' +
                '<a href="/logout" class="danger">Logout</a>' +
              '</div>' +
            '</div>';
          const heroBtn = document.getElementById("hero-dash-btn");
          if (heroBtn) {
            heroBtn.href = "#servers";
            heroBtn.onclick = (e) => { e.preventDefault(); navigate("servers"); };
          }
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
      currentGuild = guild;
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
        const checked = draftCfg.modules[m.id] !== false ? "checked" : "";
        return '<div class="module-card">' +
          '<div class="module-head"><h4>' + m.name + '</h4>' +
            '<label class="switch"><input type="checkbox" ' + checked + ' onchange="toggleModule(\\'' + m.id + '\\', this.checked)" /><span class="slider"></span></label>' +
          '</div>' +
          '<p>' + m.desc + '</p>' +
        '</div>';
      }).join("");
    }

    function toggleModule(id, enabled) {
      draftCfg.modules = draftCfg.modules || {};
      draftCfg.modules[id] = enabled;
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
        }
      } catch {}
    }

    initBranding();
    checkAuth();
  </script>
</body>
</html>`;
}
