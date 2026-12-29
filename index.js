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

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' }));

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.KEY || '';
const SESSIONS_DIR = path.join(process.cwd(), 'sessions');

if (!fs.existsSync(SESSIONS_DIR)) {
  fs.mkdirSync(SESSIONS_DIR, { recursive: true });
}

// Menyimpan koneksi aktif & QR code di memori
const sessions = new Map();
const reconnectTimers = new Map();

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

// Middleware autentikasi API Key (hanya aktif jika env KEY diisi)
function checkApiKey(req, res, next) {
  if (!API_KEY) return next();
  const key = req.headers['x-api-key'] || req.query.key || req.body?.key;
  if (key !== API_KEY) {
    return res.status(401).json({ status: false, message: 'Unauthorized: API Key tidak valid' });
  }
  next();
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

// Fungsi inisialisasi sesi Baileys
async function createOrRestoreSession(sessionId) {
  if (!isValidSessionId(sessionId)) {
    throw new Error('ID session hanya boleh huruf, angka, tanda hubung (-), dan garis bawah (_)');
  }

  clearReconnectTimer(sessionId);

  const sessionPath = path.join(SESSIONS_DIR, sessionId);
  const { state, saveCreds } = await useMultiFileAuthState(sessionPath);
  const { version } = await fetchLatestBaileysVersion();

  const sock = makeWASocket({
    version,
    auth: state,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: false,
    browser: ['WA Gateway Lite', 'Chrome', '1.0.0']
  });

  const sessionData = {
    sock,
    status: 'CONNECTING',
    qr: null,
    user: null,
    deleted: false
  };
  sessions.set(sessionId, sessionData);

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

  for (const id of dirs) {
    try {
      console.log(`Memulihkan sesi: ${id}`);
      await createOrRestoreSession(id);
    } catch (err) {
      console.error(`Gagal memulihkan sesi ${id}:`, err.message);
    }
  }
}

// ==================== ENDPOINTS ====================

app.get('/', (req, res) => {
  res.json({
    status: true,
    version: '1.1.0',
    message: 'WA Gateway Lite is running',
    active_sessions: sessions.size
  });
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
    if (!session || !to || !text) {
      return res.status(400).json({ status: false, message: 'session, to, dan text wajib diisi' });
    }

    const s = sessions.get(session);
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
    res.status(500).json({
      status: false,
      message: err.message,
      detail: err.data || err.output?.payload || null
    });
  }
});

// 7. Kirim gambar (via URL) + caption
app.post('/messages/send-image', checkApiKey, async (req, res) => {
  try {
    const { session, to, imageUrl, caption } = req.body;
    if (!session || !to || !imageUrl) {
      return res.status(400).json({ status: false, message: 'session, to, dan imageUrl wajib diisi' });
    }

    const s = sessions.get(session);
    if (!s || s.status !== 'CONNECTED') {
      return res.status(400).json({ status: false, message: `Session ${session} belum terhubung` });
    }

    const jid = await resolveRecipientJid(s.sock, to);
    if (!jid) {
      return res.status(400).json({ status: false, message: `Nomor ${to} tidak terdaftar di WhatsApp` });
    }
    const result = await s.sock.sendMessage(jid, {
      image: { url: imageUrl },
      caption: caption || ''
    });
    res.json({ status: true, message: 'Gambar terkirim', data: result });
  } catch (err) {
    res.status(500).json({
      status: false,
      message: err.message,
      detail: err.data || err.output?.payload || null
    });
  }
});

app.listen(PORT, () => {
  console.log(`WA Gateway Lite berjalan di port ${PORT}`);
  restoreAllSessions();
});
