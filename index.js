import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import makeWASocket, {
  DisconnectReason,
  useMultiFileAuthState,
  fetchLatestBaileysVersion
} from '@whiskeysockets/baileys';
import pino from 'pino';
import QRCode from 'qrcode';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';

dotenv.config();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.KEY || '';
const BASE_URL = (process.env.BASE_URL || 'https://service.luxevent.id').replace(/\/+$/, '');
const IS_PROD = process.env.NODE_ENV === 'production';
const ALLOWED_ORIGINS = (process.env.CORS_ORIGIN || BASE_URL)
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'"
  );
  next();
});

app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (ALLOWED_ORIGINS.includes('*') || ALLOWED_ORIGINS.includes(origin)) {
        return callback(null, true);
      }
      return callback(null, false);
    }
  })
);
app.use(express.json({ limit: '1mb' }));
const SESSIONS_DIR = path.join(process.cwd(), 'sessions');

if (!fs.existsSync(SESSIONS_DIR)) {
  fs.mkdirSync(SESSIONS_DIR, { recursive: true });
}

// Menyimpan koneksi aktif & QR code di memori
const sessions = new Map();
const reconnectTimers = new Map();
let cachedBaileysVersion = null;

function isValidSessionId(id) {
  return typeof id === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(id);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Rate limiter in-memory ringan per IP untuk mencegah spam & brute-force API key
const apiRateStore = new Map();
const authFailStore = new Map();

function checkRateLimit(store, key, limit, windowMs) {
  const now = Date.now();
  let entry = store.get(key);
  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + windowMs };
  }
  entry.count += 1;
  store.set(key, entry);
  if (store.size > 5000) {
    for (const [k, v] of store.entries()) {
      if (now > v.resetAt) store.delete(k);
    }
  }
  return entry.count <= limit;
}

function safeCompareKey(provided, expected) {
  if (typeof provided !== 'string' || !provided) return false;
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

// Middleware autentikasi API Key + rate limiting + no-store untuk endpoint sensitif
function checkApiKey(req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');

  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  if (!checkRateLimit(apiRateStore, ip, 120, 60 * 1000)) {
    return res.status(429).json({ status: false, message: 'Too Many Requests' });
  }

  if (!API_KEY) {
    if (IS_PROD) {
      return res.status(503).json({ status: false, message: 'Service misconfigured: API Key belum diatur' });
    }
    return next();
  }

  const key = req.headers['x-api-key'] || req.query.key || req.body?.key;
  if (!safeCompareKey(key, API_KEY)) {
    if (!checkRateLimit(authFailStore, ip, 15, 5 * 60 * 1000)) {
      return res.status(429).json({ status: false, message: 'Terlalu banyak percobaan autentikasi gagal' });
    }
    return res.status(401).json({ status: false, message: 'Unauthorized: API Key tidak valid' });
  }
  next();
}

function isPrivateOrReservedIp(ip) {
  if (!net.isIP(ip)) return true;
  const normalized = ip.toLowerCase();
  if (normalized.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(normalized.slice(7));
  }
  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (
    normalized === '::' ||
    normalized === '::1' ||
    normalized.startsWith('fe80:') ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized.startsWith('ff')
  ) {
    return true;
  }
  return false;
}

// Validasi URL gambar untuk mencegah SSRF ke jaringan internal / metadata cloud
async function validateSafeImageUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length > 2048) {
    return { ok: false, reason: 'URL gambar tidak valid' };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Format URL gambar tidak valid' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Protokol URL harus http atau https' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'URL tidak boleh mengandung kredensial' };
  }

  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, reason: 'Hostname tujuan tidak diizinkan' };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, reason: 'IP tujuan tidak diizinkan' };
    }
    return { ok: true, url: parsed.toString() };
  }

  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length || records.some((r) => isPrivateOrReservedIp(r.address))) {
      return { ok: false, reason: 'Alamat tujuan mengarah ke jaringan internal' };
    }
  } catch {
    return { ok: false, reason: 'Hostname gambar tidak dapat di-resolve' };
  }

  return { ok: true, url: parsed.toString() };
}

// Format nomor HP ke JID WhatsApp (otomatis ubah 08... menjadi 628...@s.whatsapp.net)
function formatJid(phone) {
  const raw = String(phone).trim();
  if (raw.endsWith('@s.whatsapp.net') || raw.endsWith('@g.us')) {
    return raw;
  }
  let num = raw.replace(/\D/g, '');
  if (num.startsWith('0')) num = '62' + num.slice(1);
  return `${num}@s.whatsapp.net`;
}

// Verifikasi nomor tujuan terdaftar di WhatsApp dan ambil JID kanoniknya
async function resolveRecipientJid(sock, to) {
  const jid = formatJid(to);
  if (jid.endsWith('@g.us')) {
    return jid;
  }
  try {
    const [info] = await sock.onWhatsApp(jid);
    if (!info?.exists) {
      return null;
    }
    return info.jid || jid;
  } catch (err) {
    console.warn(`onWhatsApp gagal untuk ${jid}, fallback ke JID langsung:`, err.message);
    return jid;
  }
}

function clearReconnectTimer(sessionId) {
  const timer = reconnectTimers.get(sessionId);
  if (timer) {
    clearTimeout(timer);
    reconnectTimers.delete(sessionId);
  }
}

async function getBaileysVersion() {
  if (cachedBaileysVersion) return cachedBaileysVersion;
  const { version } = await fetchLatestBaileysVersion();
  cachedBaileysVersion = version;
  return version;
}

// Fungsi inisialisasi sesi Baileys
async function createOrRestoreSession(sessionId) {
  if (!isValidSessionId(sessionId)) {
    throw new Error('ID session hanya boleh huruf, angka, tanda hubung (-), dan garis bawah (_)');
  }

  clearReconnectTimer(sessionId);

  const existing = sessions.get(sessionId);
  if (existing?.sock) {
    try {
      existing.sock.end(undefined);
    } catch {}
  }

  const sessionData = {
    sock: null,
    status: 'CONNECTING',
    qr: null,
    user: null,
    deleted: false
  };
  sessions.set(sessionId, sessionData);

  const sessionPath = path.join(SESSIONS_DIR, sessionId);
  const { state, saveCreds } = await useMultiFileAuthState(sessionPath);
  const version = await getBaileysVersion();

  if (sessionData.deleted) return sessionData;

  const sock = makeWASocket({
    version,
    auth: state,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: false,
    browser: ['WA Gateway Lite', 'Chrome', '1.0.0']
  });

  sessionData.sock = sock;

  sock.ev.on('creds.update', saveCreds);

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect, qr } = update;

    if (sessionData.deleted) return;

    if (qr) {
      sessionData.status = 'QR_READY';
      sessionData.qr = await QRCode.toDataURL(qr);
    }

    if (connection === 'open') {
      sessionData.status = 'CONNECTED';
      sessionData.qr = null;
      sessionData.user = sock.user;
      console.log(`[${sessionId}] Terhubung sebagai ${sock.user?.id}`);
    }

    if (connection === 'close') {
      if (sessionData.deleted) return;

      const statusCode = lastDisconnect?.error?.output?.statusCode;
      const shouldReconnect = statusCode !== DisconnectReason.loggedOut;

      sessionData.status = 'DISCONNECTED';
      sessionData.qr = null;

      if (shouldReconnect) {
        console.log(`[${sessionId}] Koneksi terputus (code: ${statusCode}), mencoba reconnect...`);
        clearReconnectTimer(sessionId);
        const timer = setTimeout(() => {
          reconnectTimers.delete(sessionId);
          const current = sessions.get(sessionId);
          if (current && !current.deleted) {
            createOrRestoreSession(sessionId).catch((err) => {
              console.error(`[${sessionId}] Gagal reconnect:`, err.message);
            });
          }
        }, 3000);
        reconnectTimers.set(sessionId, timer);
      } else {
        console.log(`[${sessionId}] Logout terdeteksi, menghapus data sesi.`);
        sessions.delete(sessionId);
        if (fs.existsSync(sessionPath)) {
          fs.rmSync(sessionPath, { recursive: true, force: true });
        }
      }
    }
  });

  return sessionData;
}

// Auto-restore sesi yang tersimpan saat server restart
async function restoreAllSessions() {
  const dirs = fs.readdirSync(SESSIONS_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory() && isValidSessionId(d.name))
    .map((d) => d.name);

  await Promise.allSettled(
    dirs.map(async (id) => {
      try {
        console.log(`Memulihkan sesi: ${id}`);
        await createOrRestoreSession(id);
      } catch (err) {
        console.error(`Gagal memulihkan sesi ${id}:`, err.message);
      }
    })
  );
}

// Tunggu sesi terhubung (mengatasi cold start / reconnect singkat tanpa perlu scan ulang)
async function ensureSessionConnected(sessionId, timeoutMs = 8000) {
  if (!isValidSessionId(sessionId)) return null;

  let s = sessions.get(sessionId);
  const credsFile = path.join(SESSIONS_DIR, sessionId, 'creds.json');

  if (!s && fs.existsSync(credsFile)) {
    s = await createOrRestoreSession(sessionId);
  } else if (s && s.status === 'DISCONNECTED' && !s.deleted && fs.existsSync(credsFile)) {
    s = await createOrRestoreSession(sessionId);
  }

  if (!s) return null;
  if (s.status === 'CONNECTED') return s;
  if (s.status === 'QR_READY' || s.deleted) return s;

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 250));
    const current = sessions.get(sessionId);
    if (!current || current.deleted || current.status === 'QR_READY') {
      return current || null;
    }
    if (current.status === 'CONNECTED') {
      return current;
    }
  }

  return sessions.get(sessionId) || null;
}

function renderPage({ title, description, canonicalPath, heading, bodyHtml, includeJsonLd = false }) {
  const canonicalUrl = `${BASE_URL}${canonicalPath}`;
  const jsonLdBlock = includeJsonLd
    ? `<script type="application/ld+json">
${JSON.stringify(
  {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'Organization',
        '@id': `${BASE_URL}/#organization`,
        name: 'Luxevent',
        url: `${BASE_URL}/`
      },
      {
        '@type': 'WebSite',
        '@id': `${BASE_URL}/#website`,
        url: `${BASE_URL}/`,
        name: 'Luxevent WhatsApp Gateway',
        publisher: {
          '@id': `${BASE_URL}/#organization`
        }
      },
      {
        '@type': 'WebPage',
        '@id': `${BASE_URL}/#webpage`,
        url: `${BASE_URL}/`,
        name: 'Luxevent WhatsApp Gateway',
        isPartOf: {
          '@id': `${BASE_URL}/#website`
        }
      }
    ]
  },
  null,
  2
)}
</script>`
    : '';

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <meta name="description" content="${escapeHtml(description)}">
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}">
  ${jsonLdBlock}
</head>
<body>
  <main>
    <h1>${escapeHtml(heading)}</h1>
    ${bodyHtml}
    <nav aria-label="Navigasi Utama">
      <a href="/">Beranda</a>
      <a href="/about">Tentang Kami</a>
      <a href="/contact">Kontak</a>
      <a href="/docs">Dokumentasi API</a>
      <a href="/terms">Terms</a>
    </nav>
  </main>
  <script>
  if (
    typeof navigator !== 'undefined' &&
    navigator.modelContext &&
    typeof navigator.modelContext.registerTool === 'function'
  ) {
    navigator.modelContext.registerTool({
      name: 'get_service_information',
      description: 'Returns public information about this service.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false
      },
      execute: async () => ({
        name: 'Luxevent WhatsApp Gateway',
        url: '${BASE_URL}/',
        capabilities: ['public service information']
      })
    });
  }
  </script>
</body>
</html>`;
}

// ==================== ENDPOINTS ====================

app.get('/health', (req, res) => {
  res.json({ ok: true });
});

app.get('/robots.txt', (req, res) => {
  res.type('text/plain').send(
    `User-agent: *\nAllow: /\n\nSitemap: ${BASE_URL}/sitemap.xml\nContent-Signal: search=yes, ai-train=no\n`
  );
});

app.get('/sitemap.xml', (req, res) => {
  const urls = ['/', '/about', '/contact', '/docs', '/terms'];
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
    .map((u) => `  <url><loc>${BASE_URL}${u}</loc></url>`)
    .join('\n')}\n</urlset>\n`;
  res.type('application/xml').send(xml);
});

app.get('/llms.txt', (req, res) => {
  res.type('text/plain').send(
    `# Luxevent WhatsApp Gateway\n\n` +
    `> Platform API dan dashboard untuk integrasi layanan WhatsApp.\n\n` +
    `## Key Pages\n\n` +
    `- [Homepage](${BASE_URL}/)\n` +
    `- [About](${BASE_URL}/about)\n` +
    `- [Contact](${BASE_URL}/contact)\n` +
    `- [API Documentation](${BASE_URL}/docs)\n` +
    `- [Terms](${BASE_URL}/terms)\n`
  );
});

app.get('/.well-known/mcp/server-card.json', (req, res) => {
  res.json({
    serverInfo: {
      name: 'luxevent-whatsapp-gateway',
      version: '1.1.0'
    },
    description: 'Platform API dan dashboard Luxevent untuk integrasi layanan WhatsApp.',
    homepage: `${BASE_URL}/`,
    documentation: `${BASE_URL}/docs`,
    capabilities: {
      tools: [
        {
          name: 'get_service_information',
          description: 'Returns public information about this service.'
        }
      ]
    }
  });
});

app.get('/', (req, res) => {
  res.set(
    'Link',
    `<${BASE_URL}/llms.txt>; rel="alternate"; type="text/plain", ` +
    `<${BASE_URL}/>; rel="alternate"; type="text/markdown"`
  );

  if (req.accepts(['text/html', 'text/markdown']) === 'text/markdown') {
    return res.type('text/markdown').send(
      '# Luxevent WhatsApp Gateway\n\n' +
      'Platform API dan dashboard untuk integrasi layanan WhatsApp.\n'
    );
  }

  return res.type('html').send(
    renderPage({
      title: 'Luxevent WhatsApp Gateway',
      description: 'Platform API dan dashboard Luxevent untuk integrasi layanan WhatsApp.',
      canonicalPath: '/',
      heading: 'Luxevent WhatsApp Gateway',
      bodyHtml: '<p>Platform API dan dashboard untuk mengelola layanan WhatsApp secara terintegrasi.</p>',
      includeJsonLd: true
    })
  );
});

app.get('/about', (req, res) => {
  res.type('html').send(
    renderPage({
      title: 'Tentang Kami - Luxevent WhatsApp Gateway',
      description: 'Informasi mengenai layanan Luxevent WhatsApp Gateway untuk integrasi pesan WhatsApp.',
      canonicalPath: '/about',
      heading: 'Tentang Luxevent WhatsApp Gateway',
      bodyHtml: '<p>Luxevent WhatsApp Gateway menyediakan antarmuka API yang ringan dan terintegrasi untuk pengiriman notifikasi dan manajemen sesi WhatsApp.</p>'
    })
  );
});

app.get('/contact', (req, res) => {
  res.type('html').send(
    renderPage({
      title: 'Kontak - Luxevent WhatsApp Gateway',
      description: 'Informasi kontak dan dukungan teknis untuk layanan Luxevent WhatsApp Gateway.',
      canonicalPath: '/contact',
      heading: 'Kontak Luxevent WhatsApp Gateway',
      bodyHtml: '<p>Untuk dukungan teknis dan pertanyaan integrasi layanan, silakan hubungi tim pengelola Luxevent melalui saluran resmi Anda.</p>'
    })
  );
});

app.get('/docs', (req, res) => {
  res.type('html').send(
    renderPage({
      title: 'Dokumentasi API - Luxevent WhatsApp Gateway',
      description: 'Dokumentasi endpoint API Luxevent WhatsApp Gateway untuk manajemen sesi dan pengiriman pesan.',
      canonicalPath: '/docs',
      heading: 'Dokumentasi API Luxevent WhatsApp Gateway',
      bodyHtml: '<p>Gunakan endpoint terautentikasi seperti POST /sessions/create, GET /sessions/:id/status, POST /messages/send-text, dan POST /messages/send-image dengan header x-api-key.</p>'
    })
  );
});

app.get('/terms', (req, res) => {
  res.type('html').send(
    renderPage({
      title: 'Terms of Service - Luxevent WhatsApp Gateway',
      description: 'Ketentuan penggunaan layanan Luxevent WhatsApp Gateway.',
      canonicalPath: '/terms',
      heading: 'Ketentuan Layanan Luxevent WhatsApp Gateway',
      bodyHtml: '<p>Penggunaan layanan API dan gateway WhatsApp tunduk pada kebijakan penggunaan wajar serta ketentuan platform pesan terkait.</p>'
    })
  );
});

// 1. Create Session & dapatkan QR (JSON)
app.post('/sessions/create', checkApiKey, async (req, res) => {
  try {
    const { id } = req.body;
    if (!id) return res.status(400).json({ status: false, message: 'Parameter id wajib diisi' });
    if (!isValidSessionId(id)) {
      return res.status(400).json({
        status: false,
        message: 'ID session hanya boleh huruf, angka, tanda hubung (-), dan garis bawah (_)'
      });
    }

    const existing = sessions.get(id);
    if (existing && existing.status === 'CONNECTED') {
      return res.json({ status: true, id, state: 'CONNECTED', user: existing.user });
    }

    if (!existing || existing.status === 'DISCONNECTED') {
      await createOrRestoreSession(id);
    }

    // Tunggu maksimal ~4 detik agar QR sempat di-generate
    let tries = 0;
    while (tries < 8) {
      const s = sessions.get(id);
      if (s?.qr || s?.status === 'CONNECTED') break;
      await new Promise((r) => setTimeout(r, 500));
      tries++;
    }

    const current = sessions.get(id);
    res.json({
      status: true,
      id,
      state: current?.status || 'CONNECTING',
      qr: current?.qr || null
    });
  } catch (err) {
    res.status(500).json({ status: false, message: err.message });
  }
});

// 2. Halaman Scan QR langsung di Browser (praktis untuk scan cepat)
app.get('/sessions/:id/scan', checkApiKey, async (req, res) => {
  const { id } = req.params;
  if (!isValidSessionId(id)) {
    return res.status(400).send('<p style="font-family:sans-serif">ID session tidak valid.</p>');
  }

  try {
    const existing = sessions.get(id);
    if (!existing || existing.status === 'DISCONNECTED') {
      await createOrRestoreSession(id);
      await new Promise((r) => setTimeout(r, 2000));
    }
  } catch (err) {
    return res.status(500).send(`<p style="font-family:sans-serif">Gagal memulai sesi: ${escapeHtml(err.message)}</p>`);
  }

  const s = sessions.get(id);
  const safeId = escapeHtml(id);

  if (s?.status === 'CONNECTED') {
    return res.send(`<h3>Session <b>${safeId}</b> sudah terhubung!</h3><p>User: ${escapeHtml(s.user?.id || '')}</p>`);
  }
  if (s?.qr) {
    return res.send(`
      <div style="font-family:sans-serif;text-align:center;margin-top:40px">
        <h3>Scan QR WhatsApp untuk session: <b>${safeId}</b></h3>
        <img src="${s.qr}" style="width:280px;height:280px;border:1px solid #ddd;padding:8px" />
        <p><small>Refresh halaman jika QR kadaluarsa.</small></p>
        <meta http-equiv="refresh" content="15">
      </div>
    `);
  }
  res.send(`<p style="font-family:sans-serif">Menyiapkan QR code untuk <b>${safeId}</b>... halaman akan refresh otomatis.</p><meta http-equiv="refresh" content="3">`);
});

// 3. List semua session & statusnya
app.get('/sessions', checkApiKey, (req, res) => {
  const list = [];
  for (const [id, data] of sessions.entries()) {
    list.push({
      id,
      status: data.status,
      has_qr: !!data.qr,
      user: data.user?.id || null
    });
  }
  res.json({ status: true, data: list });
});

// 4. Cek status 1 session
app.get('/sessions/:id/status', checkApiKey, (req, res) => {
  const { id } = req.params;
  if (!isValidSessionId(id)) {
    return res.status(400).json({ status: false, message: 'ID session tidak valid' });
  }
  const s = sessions.get(id);
  if (!s) return res.status(404).json({ status: false, message: 'Session tidak ditemukan' });
  res.json({ status: true, id, state: s.status, qr: s.qr, user: s.user });
});

// 5. Logout & hapus session
app.delete('/sessions/:id', checkApiKey, async (req, res) => {
  const { id } = req.params;
  if (!isValidSessionId(id)) {
    return res.status(400).json({ status: false, message: 'ID session tidak valid' });
  }

  const s = sessions.get(id);
  const sessionPath = path.join(SESSIONS_DIR, id);

  clearReconnectTimer(id);
  if (s) {
    s.deleted = true;
  }

  try {
    if (s?.sock) {
      await s.sock.logout().catch(() => {});
    }
  } finally {
    sessions.delete(id);
    if (fs.existsSync(sessionPath)) {
      fs.rmSync(sessionPath, { recursive: true, force: true });
    }
    res.json({ status: true, message: `Session ${id} berhasil logout dan dihapus` });
  }
});

// 6. Kirim pesan teks
app.post('/messages/send-text', checkApiKey, async (req, res) => {
  try {
    const { session, to, text } = req.body;
    if (typeof session !== 'string' || typeof to !== 'string' || typeof text !== 'string' || !session || !to || !text) {
      return res.status(400).json({ status: false, message: 'session, to, dan text wajib berupa string non-kosong' });
    }
    if (!isValidSessionId(session)) {
      return res.status(400).json({ status: false, message: 'ID session tidak valid' });
    }
    if (to.length > 64 || text.length > 10000) {
      return res.status(400).json({ status: false, message: 'Panjang to atau text melebihi batas' });
    }

    const s = await ensureSessionConnected(session);
    if (!s || s.status !== 'CONNECTED') {
      return res.status(400).json({ status: false, message: `Session ${session} belum terhubung` });
    }

    const jid = await resolveRecipientJid(s.sock, to);
    if (!jid) {
      return res.status(400).json({ status: false, message: `Nomor ${to} tidak terdaftar di WhatsApp` });
    }
    const result = await s.sock.sendMessage(jid, { text });
    res.json({ status: true, message: 'Pesan terkirim', data: result });
  } catch (err) {
    console.error('[send-text] Error:', err);
    res.status(500).json({
      status: false,
      message: 'Gagal mengirim pesan teks'
    });
  }
});

// 7. Kirim gambar (via URL) + caption
app.post('/messages/send-image', checkApiKey, async (req, res) => {
  try {
    const { session, to, imageUrl, caption } = req.body;
    if (typeof session !== 'string' || typeof to !== 'string' || typeof imageUrl !== 'string' || !session || !to || !imageUrl) {
      return res.status(400).json({ status: false, message: 'session, to, dan imageUrl wajib berupa string non-kosong' });
    }
    if (!isValidSessionId(session)) {
      return res.status(400).json({ status: false, message: 'ID session tidak valid' });
    }
    if (to.length > 64 || (caption && (typeof caption !== 'string' || caption.length > 5000))) {
      return res.status(400).json({ status: false, message: 'Parameter to atau caption tidak valid' });
    }

    const safeUrlCheck = await validateSafeImageUrl(imageUrl);
    if (!safeUrlCheck.ok) {
      return res.status(400).json({ status: false, message: safeUrlCheck.reason });
    }

    const s = await ensureSessionConnected(session);
    if (!s || s.status !== 'CONNECTED') {
      return res.status(400).json({ status: false, message: `Session ${session} belum terhubung` });
    }

    const jid = await resolveRecipientJid(s.sock, to);
    if (!jid) {
      return res.status(400).json({ status: false, message: `Nomor ${to} tidak terdaftar di WhatsApp` });
    }
    const result = await s.sock.sendMessage(jid, {
      image: { url: safeUrlCheck.url },
      caption: caption || ''
    });
    res.json({ status: true, message: 'Gambar terkirim', data: result });
  } catch (err) {
    console.error('[send-image] Error:', err);
    res.status(500).json({
      status: false,
      message: 'Gagal mengirim gambar'
    });
  }
});

app.use((req, res) => {
  res.status(404).send('Not Found');
});

app.use((err, req, res, next) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ status: false, message: 'Format JSON tidak valid' });
  }
  console.error('[express] Unhandled error:', err);
  res.status(500).json({ status: false, message: 'Terjadi kesalahan internal server' });
});

app.listen(PORT, () => {
  if (!API_KEY) {
    console.warn('PERINGATAN KEAMANAN: env KEY belum diisi! Set KEY di .env sebelum deploy.');
  }
  console.log(`WA Gateway Lite berjalan di port ${PORT}`);
  restoreAllSessions();
});
