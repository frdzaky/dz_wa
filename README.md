# WA Gateway Lite (`dz_wa`)

API Gateway WhatsApp ringan berbasis Express + `@whiskeysockets/baileys` (100% pure JavaScript tanpa `better-sqlite3`, `node-gyp`, atau Python).

## Instalasi Lokal

```bash
npm install
cp .env.example .env
npm start
```

## Endpoint API

Jika variabel environment `KEY` diisi, sertakan header `x-api-key: <KEY>` atau query `?key=<KEY>`.

| Fungsi | Method & Endpoint | Body / Parameter |
| --- | --- | --- |
| Health Check | `GET /` | — |
| Create Session (JSON + QR Base64) | `POST /sessions/create` | `{ "id": "wa-1" }` |
| Scan QR di Browser | `GET /sessions/wa-1/scan?key=<KEY>` | Buka langsung di browser |
| List Semua Session | `GET /sessions` | — |
| Cek Status 1 Session | `GET /sessions/wa-1/status` | — |
| Logout & Hapus Session | `DELETE /sessions/wa-1` | — |
| Kirim Pesan Teks | `POST /messages/send-text` | `{ "session": "wa-1", "to": "081234567890", "text": "Halo!" }` |
| Kirim Gambar (URL) | `POST /messages/send-image` | `{ "session": "wa-1", "to": "081234567890", "imageUrl": "https://...", "caption": "Info" }` |

## Pengaturan Deploy di Hostinger

- **Node.js version**: 20.x atau 22.x
- **Package manager**: `npm`
- **Build command**: `npm run build`
- **Entry file**: `index.js`
- **Environment variable**: `KEY` (opsional, untuk proteksi API)
