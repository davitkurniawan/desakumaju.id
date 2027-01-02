#!/usr/bin/env python3
"""Lightweight self-contained backend for desakumaju.id Admin, File Manager, and Survey Builder."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
import uuid
from email.parser import BytesParser
from email.policy import default as email_default
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get('DESAKUMAJU_DATA_DIR', BASE_DIR / 'data'))
UPLOAD_DIR = DATA_DIR / 'uploads'
DB_PATH = DATA_DIR / 'desakumaju.db'
PORT = int(os.environ.get('PORT', '8091'))
HOST = os.environ.get('HOST', '127.0.0.1')

DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

SECRET_FILE = DATA_DIR / '.secret_key'
if os.environ.get('DESAKUMAJU_SECRET'):
    SECRET_KEY = os.environ['DESAKUMAJU_SECRET'].encode('utf-8')
elif SECRET_FILE.exists():
    SECRET_KEY = SECRET_FILE.read_bytes().strip()
else:
    SECRET_KEY = secrets.token_bytes(32)
    SECRET_FILE.write_bytes(SECRET_KEY)
    os.chmod(SECRET_FILE, 0o600)

ALLOWED_EXTS = {'.pdf', '.xls', '.xlsx'}
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB
LOGIN_LOCK = threading.Lock()
LOGIN_FAILS: dict[str, list[float]] = {}
MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECS = 300


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def hash_password(password: str, salt: bytes | None = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 120_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(':', 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                ext TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                category TEXT NOT NULL DEFAULT 'Umum',
                is_public INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS surveys (
                id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                limit_one INTEGER NOT NULL DEFAULT 1,
                questions_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS responses (
                id TEXT PRIMARY KEY,
                survey_id TEXT NOT NULL,
                answers_json TEXT NOT NULL,
                submitted_at INTEGER NOT NULL,
                FOREIGN KEY (survey_id) REFERENCES surveys(id) ON DELETE CASCADE
            );
        """)
        try:
            conn.execute("ALTER TABLE surveys ADD COLUMN limit_one INTEGER NOT NULL DEFAULT 1")
        except sqlite3.OperationalError:
            pass
        row = conn.execute("SELECT id FROM users LIMIT 1").fetchone()
        if not row:
            admin_user = os.environ.get('ADMIN_USER', 'admin')
            admin_pass = os.environ.get('ADMIN_PASS', 'DesakuMaju#2027')
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (admin_user, hash_password(admin_pass), int(time.time()))
            )
        seed_default_survey(conn)


def seed_default_survey(conn):
    existing = conn.execute("SELECT id, questions_json FROM surveys WHERE slug = 'kuesioner-desaku-maju'").fetchone()
    if existing:
        qs = json.loads(existing['questions_json'])
        if not any(q.get('id') == 'b1_email' for q in qs):
            idx = next((i + 1 for i, q in enumerate(qs) if q.get('id') == 'b1_hp'), 5)
            qs.insert(idx, {'id': 'b1_email', 'type': 'email', 'label': '5. Email Mahasiswa / Petugas', 'hint': 'Isikan alamat email aktif (digunakan untuk mencegah pengisian ganda)', 'required': True})
            conn.execute("UPDATE surveys SET questions_json = ? WHERE id = ?", (json.dumps(qs, ensure_ascii=False), existing['id']))
        return
    programs = [
        '1. PHC',
        '2. Bed Dryer',
        '3. RMU',
        '4. Mesin Pencacah Pakan Ternak',
        '5. Mesin Mixer Pakan Ternak',
        '6. Mesin Pembuat Pakan Ternak',
        '7. Mesin Pelet Ikan',
        '8. Hammer Mils',
        '9. Jalan Desa',
        '10. Pelatihan Vokasi',
        '11. Desa Wisata Budaya',
        '12. Desa Ekspor'
    ]
    questions = [
        {'id': 'b1_hdr', 'type': 'section', 'label': 'BLOK I. KETERANGAN IDENTITAS PETUGAS', 'required': False},
        {'id': 'b1_pt', 'type': 'short', 'label': '1. Asal Perguruan Tinggi KKN', 'hint': 'Tuliskan secara lengkap asal perguruan tinggi', 'required': True},
        {'id': 'b1_klp', 'type': 'short', 'label': '2. Nama Kelompok KKN', 'hint': 'Tuliskan kelompok KKN yang melakukan pendataan.', 'required': True},
        {'id': 'b1_mhs', 'type': 'short', 'label': '3. Nama Mahasiswa Petugas Pendataan Lapangan', 'hint': 'Tuliskan 1 nama mahasiswa utama dari kelompok KKN yang melakukan pendataan.', 'required': True},
        {'id': 'b1_hp', 'type': 'short', 'label': '4. Nomor Kontak HP/WA Mahasiswa', 'hint': 'Isikan kontak HP/WA mahasiswa yang dapat dihubungi', 'required': True},
        {'id': 'b1_email', 'type': 'email', 'label': '5. Email Mahasiswa / Petugas', 'hint': 'Isikan alamat email aktif (digunakan untuk mencegah pengisian ganda)', 'required': True},
        {'id': 'b2_hdr', 'type': 'section', 'label': 'BLOK II. KETERANGAN IDENTITAS DESA/KELURAHAN', 'required': False},
        {'id': 'b2_wilayah', 'type': 'wilayah', 'label': '1–3. Lokasi Desa/Kelurahan (Provinsi → Kabupaten/Kota → Kecamatan → Desa/Kelurahan)', 'hint': 'Pilih berurutan mulai dari Provinsi, Kabupaten/Kota, Kecamatan, hingga Desa/Kelurahan sesuai nomenklatur administrasi.', 'required': True},
        {'id': 'b2_kades', 'type': 'short', 'label': '4. Nama Responden Kepala Desa/Lurah', 'hint': 'Responden merupakan pihak yang memberikan informasi mengenai desa.', 'required': True},
        {'id': 'b2_hp', 'type': 'short', 'label': '5. Nomor Kontak HP/WA Responden', 'hint': 'Isikan kontak HP/WA responden yang dapat dihubungi', 'required': True},
        {'id': 'b3_hdr', 'type': 'section', 'label': 'BLOK III. POTENSI KOMODITAS UNGGULAN DESA/KELURAHAN', 'required': False},
        {'id': 'b3_komoditas', 'type': 'paragraph', 'label': '1. Apa saja potensi komoditas unggulan yang dimiliki desa/kelurahan?', 'hint': 'Tuliskan 3–5 komoditas atau produk unggulan secara spesifik. Contoh: padi, jagung, singkong, kopi, kakao, kelapa, sapi, kambing, ikan lele, ikan nila, keripik pisang, tapis, atau wisata alam.', 'required': True},
        {'id': 'b3_saran', 'type': 'paragraph', 'label': '2. Apa saran untuk Pengembangan Usaha Ekonomi di desa/kelurahan?', 'hint': 'Jelaskan tentang saran untuk potensi pengembangan usaha yang meningkatkan ekonomi desa/kelurahan', 'required': True},
        {'id': 'b4_hdr', 'type': 'section', 'label': 'BLOK IV. PROGRAM DESAKU MAJU', 'required': False},
        {'id': 'b4_prog', 'type': 'program_block', 'label': 'Rincian Penerimaan & Pemanfaatan Program Desaku Maju', 'hint': 'Pilih jenis program, tentukan status (Sudah/Belum), lalu lengkapi kondisi, manfaat, serta kendala jika Sudah menerima. Klik "+ Tambah Program Lain" bila desa menerima lebih dari 1 program.', 'required': True, 'options': programs},
        {'id': 'b5_hdr', 'type': 'section', 'label': 'BLOK V. CATATAN', 'required': False},
        {'id': 'b5_catatan', 'type': 'paragraph', 'label': '1. Catatan', 'hint': 'Isikan keterangan dan informasi lain berkaitan dengan pendataan', 'required': False},
    ]
    now = int(time.time())
    conn.execute(
        "INSERT INTO surveys (id, slug, title, description, is_active, questions_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ('srv-kkn-01', 'kuesioner-desaku-maju', 'Kuesioner Pendataan Potensi dan Program Desaku Maju', 'KKN Tematik Program Desaku Maju Gubernur Lampung', 1, json.dumps(questions, ensure_ascii=False), now, now)
    )


def sign_token(username: str) -> str:
    exp = int(time.time()) + 86400
    payload = f"{username}|{exp}".encode('utf-8')
    sig = hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()
    return f"{username}|{exp}|{sig}"


def verify_token(token: str) -> str | None:
    try:
        username, exp_s, sig = token.split('|', 2)
        if int(exp_s) < int(time.time()):
            return None
        payload = f"{username}|{exp_s}".encode('utf-8')
        expected = hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected):
            return username
    except Exception:
        return None
    return None


def slugify(text: str) -> str:
    s = re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')
    return s or f"survey-{secrets.token_hex(3)}"


def parse_multipart(content_type: str, body: bytes):
    raw = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode('utf-8') + body
    msg = BytesParser(policy=email_default).parsebytes(raw)
    fields = {}
    files = {}
    if msg.is_multipart():
        for part in msg.iter_parts():
            name = part.get_param('name', header='content-disposition')
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b''
            if filename:
                files[name] = (filename, payload)
            elif name:
                fields[name] = payload.decode('utf-8', errors='replace')
    return fields, files


class AppHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def _current_user(self) -> str | None:
        raw_cookie = self.headers.get('Cookie', '')
        if not raw_cookie:
            return None
        c = cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
        except Exception:
            return None
        if 'dm_session' not in c:
            return None
        return verify_token(c['dm_session'].value)

    def _send_json(self, status: int, data: dict | list, extra_headers: list[tuple[str, str]] | None = None):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, path: Path):
        if not path.exists():
            self._send_json(404, {'error': 'Not found'})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, limit: int = MAX_UPLOAD_BYTES) -> bytes | None:
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            self._send_json(400, {'error': 'Invalid Content-Length'})
            return None
        if length < 0 or length > limit:
            self._send_json(413, {'error': 'Payload too large (max 20 MB)'})
            return None
        return self.rfile.read(length) if length > 0 else b''

    def _require_auth(self) -> str | None:
        user = self._current_user()
        if not user:
            self._send_json(401, {'error': 'Unauthorized'})
            return None
        return user

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == '/' or path == '/index.html':
            return self._send_html(BASE_DIR / 'index.html')
        if path == '/admin' or path == '/admin/':
            return self._send_html(BASE_DIR / 'admin.html')
        if path.startswith('/s/'):
            return self._send_html(BASE_DIR / 'survey.html')

        if path == '/api/me':
            user = self._current_user()
            if not user:
                return self._send_json(401, {'authenticated': False})
            return self._send_json(200, {'authenticated': True, 'username': user})

        if path == '/api/files':
            if not self._require_auth():
                return
            with get_db() as conn:
                rows = conn.execute(
                    "SELECT id, original_name, ext, size_bytes, category, is_public, created_at FROM files ORDER BY created_at DESC"
                ).fetchall()
            return self._send_json(200, {'files': [dict(r) for r in rows]})

        if path == '/api/public/files':
            with get_db() as conn:
                rows = conn.execute(
                    "SELECT id, original_name, ext, size_bytes, category, created_at FROM files WHERE is_public = 1 ORDER BY created_at DESC"
                ).fetchall()
            return self._send_json(200, {'files': [dict(r) for r in rows]})

        if path == '/api/public/wilayah':
            wp = BASE_DIR / 'wilayah_lampung.json'
            if not wp.exists():
                return self._send_json(404, {'error': 'Data wilayah tidak ditemukan'})
            body = wp.read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'public, max-age=3600')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(body)
            return

        if path.startswith('/files/'):
            file_id = path.split('/files/', 1)[1].strip('/')
            with get_db() as conn:
                row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
            if not row:
                return self._send_json(404, {'error': 'File not found'})
            if not row['is_public'] and not self._current_user():
                return self._send_json(403, {'error': 'Forbidden'})
            fp = UPLOAD_DIR / row['stored_name']
            if not fp.exists():
                return self._send_json(404, {'error': 'File missing on disk'})
            data = fp.read_bytes()
            ctype = 'application/pdf' if row['ext'] == '.pdf' else 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            disp = 'inline' if row['ext'] == '.pdf' else 'attachment'
            safe_name = re.sub(r'[^A-Za-z0-9._ -]', '_', row['original_name'])
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Content-Disposition', f'{disp}; filename="{safe_name}"')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(data)
            return

        if path == '/api/surveys':
            if not self._require_auth():
                return
            with get_db() as conn:
                rows = conn.execute("""
                    SELECT s.*, (SELECT COUNT(*) FROM responses r WHERE r.survey_id = s.id) AS response_count
                    FROM surveys s ORDER BY s.updated_at DESC
                """).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d['questions'] = json.loads(d.pop('questions_json'))
                out.append(d)
            return self._send_json(200, {'surveys': out})

        m_resp = re.match(r'^/api/surveys/([^/]+)/responses$', path)
        if m_resp:
            if not self._require_auth():
                return
            sid = m_resp.group(1)
            with get_db() as conn:
                srow = conn.execute("SELECT * FROM surveys WHERE id = ?", (sid,)).fetchone()
                if not srow:
                    return self._send_json(404, {'error': 'Survey not found'})
                rrows = conn.execute(
                    "SELECT id, answers_json, submitted_at FROM responses WHERE survey_id = ? ORDER BY submitted_at DESC",
                    (sid,)
                ).fetchall()
            questions = json.loads(srow['questions_json'])
            responses = [{'id': r['id'], 'submitted_at': r['submitted_at'], 'answers': json.loads(r['answers_json'])} for r in rrows]
            return self._send_json(200, {'survey': {'id': srow['id'], 'title': srow['title'], 'questions': questions}, 'responses': responses})

        m_exp = re.match(r'^/api/surveys/([^/]+)/export$', path)
        if m_exp:
            if not self._require_auth():
                return
            sid = m_exp.group(1)
            with get_db() as conn:
                srow = conn.execute("SELECT * FROM surveys WHERE id = ?", (sid,)).fetchone()
                if not srow:
                    return self._send_json(404, {'error': 'Survey not found'})
                rrows = conn.execute(
                    "SELECT answers_json, submitted_at FROM responses WHERE survey_id = ? ORDER BY submitted_at ASC",
                    (sid,)
                ).fetchall()
            questions = [q for q in json.loads(srow['questions_json']) if q.get('type') != 'section']
            buf = io.StringIO()
            writer = csv.writer(buf)
            headers = ['Waktu Submit'] + [q.get('label', f"Q{i+1}") for i, q in enumerate(questions)]
            writer.writerow(headers)
            for r in rrows:
                ans = json.loads(r['answers_json'])
                ts_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['submitted_at']))
                row_vals = [ts_str]
                for q in questions:
                    v = ans.get(q['id'], '')
                    if isinstance(v, dict):
                        v = f"{v.get('provinsi', '')} / {v.get('kabupaten', '')} / {v.get('kecamatan', '')} / {v.get('desa', '')}"
                    elif isinstance(v, list):
                        if v and isinstance(v[0], dict):
                            v = ' ; '.join(
                                f"[{p.get('program', '')}] {p.get('status', '')}" +
                                (f" | Kondisi: {p.get('kondisi', '')} | Manfaat: {p.get('manfaat', '')} | Kendala: {p.get('kendala', '')}" if p.get('status') == 'Sudah' else '')
                                for p in v
                            )
                        else:
                            v = ', '.join(str(x) for x in v)
                    row_vals.append(v)
                writer.writerow(row_vals)
            csv_bytes = ('\ufeff' + buf.getvalue()).encode('utf-8')
            safe_slug = re.sub(r'[^a-z0-9_-]', '_', srow['slug'])
            self.send_response(200)
            self.send_header('Content-Type', 'text/csv; charset=utf-8')
            self.send_header('Content-Length', str(len(csv_bytes)))
            self.send_header('Content-Disposition', f'attachment; filename="hasil-{safe_slug}.csv"')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        if path.startswith('/api/public/survey/'):
            slug = path.split('/api/public/survey/', 1)[1].strip('/')
            with get_db() as conn:
                srow = conn.execute("SELECT id, slug, title, description, is_active, limit_one, questions_json FROM surveys WHERE slug = ?", (slug,)).fetchone()
            if not srow:
                return self._send_json(404, {'error': 'Survey tidak ditemukan'})
            return self._send_json(200, {
                'id': srow['id'],
                'slug': srow['slug'],
                'title': srow['title'],
                'description': srow['description'],
                'is_active': bool(srow['is_active']),
                'limit_one': bool(srow['limit_one']),
                'questions': json.loads(srow['questions_json'])
            })

        return self._send_json(404, {'error': 'Endpoint not found'})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == '/api/login':
            client_ip = (self.headers.get('X-Real-IP') or self.client_address[0] or 'unknown').strip()
            now = time.time()
            with LOGIN_LOCK:
                recent = [t for t in LOGIN_FAILS.get(client_ip, []) if now - t < LOGIN_WINDOW_SECS]
                LOGIN_FAILS[client_ip] = recent
                if len(recent) >= MAX_LOGIN_ATTEMPTS:
                    wait_mins = max(1, int((LOGIN_WINDOW_SECS - (now - recent[0]) + 59) // 60))
                    return self._send_json(429, {'error': f'Terlalu banyak percobaan login gagal. Coba lagi dalam {wait_mins} menit.'})

            raw = self._read_body(16384)
            if raw is None:
                return
            try:
                data = json.loads(raw.decode('utf-8'))
            except Exception:
                return self._send_json(400, {'error': 'Invalid JSON'})
            username = str(data.get('username', '')).strip()
            password = str(data.get('password', ''))
            with get_db() as conn:
                user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if not user or not verify_password(password, user['password_hash']):
                with LOGIN_LOCK:
                    LOGIN_FAILS.setdefault(client_ip, []).append(time.time())
                return self._send_json(401, {'error': 'Username atau password salah'})
            with LOGIN_LOCK:
                LOGIN_FAILS.pop(client_ip, None)
            token = sign_token(username)
            is_https = self.headers.get('X-Forwarded-Proto') == 'https'
            cookie_val = f"dm_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400"
            if is_https:
                cookie_val += "; Secure"
            return self._send_json(200, {'ok': True, 'username': username}, [('Set-Cookie', cookie_val)])

        if path == '/api/logout':
            return self._send_json(200, {'ok': True}, [('Set-Cookie', 'dm_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0')])

        if path == '/api/password':
            user = self._require_auth()
            if not user:
                return
            raw = self._read_body(16384)
            if raw is None:
                return
            data = json.loads(raw.decode('utf-8'))
            old_pw = str(data.get('old_password', ''))
            new_pw = str(data.get('new_password', ''))
            if len(new_pw) < 8:
                return self._send_json(400, {'error': 'Password baru minimal 8 karakter'})
            with get_db() as conn:
                row = conn.execute("SELECT * FROM users WHERE username = ?", (user,)).fetchone()
                if not row or not verify_password(old_pw, row['password_hash']):
                    return self._send_json(400, {'error': 'Password lama tidak sesuai'})
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), row['id']))
            return self._send_json(200, {'ok': True})

        if path == '/api/files':
            if not self._require_auth():
                return
            ctype = self.headers.get('Content-Type', '')
            if 'multipart/form-data' not in ctype:
                return self._send_json(400, {'error': 'Harus multipart/form-data'})
            raw = self._read_body(MAX_UPLOAD_BYTES)
            if raw is None:
                return
            fields, files = parse_multipart(ctype, raw)
            if 'file' not in files:
                return self._send_json(400, {'error': 'File tidak ditemukan'})
            orig_name, payload = files['file']
            ext = Path(orig_name).suffix.lower()
            if ext not in ALLOWED_EXTS:
                return self._send_json(400, {'error': 'Format file harus .pdf, .xls, atau .xlsx'})
            file_id = uuid.uuid4().hex[:12]
            stored_name = f"{file_id}{ext}"
            (UPLOAD_DIR / stored_name).write_bytes(payload)
            category = (fields.get('category') or 'Umum').strip()[:60]
            is_public = 0 if fields.get('is_public') == '0' else 1
            now = int(time.time())
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO files (id, original_name, stored_name, ext, size_bytes, category, is_public, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (file_id, Path(orig_name).name, stored_name, ext, len(payload), category, is_public, now)
                )
            return self._send_json(201, {'ok': True, 'id': file_id, 'original_name': Path(orig_name).name, 'ext': ext, 'size_bytes': len(payload)})

        if path == '/api/surveys':
            if not self._require_auth():
                return
            raw = self._read_body(1024 * 1024)
            if raw is None:
                return
            try:
                data = json.loads(raw.decode('utf-8'))
            except Exception:
                return self._send_json(400, {'error': 'Invalid JSON'})
            title = str(data.get('title', '')).strip()
            if not title:
                return self._send_json(400, {'error': 'Judul survey wajib diisi'})
            description = str(data.get('description', '')).strip()
            questions = data.get('questions', [])
            if not isinstance(questions, list) or not questions:
                return self._send_json(400, {'error': 'Minimal 1 pertanyaan'})
            is_active = 1 if data.get('is_active', True) else 0
            limit_one = 1 if data.get('limit_one', True) else 0
            sid = data.get('id') or uuid.uuid4().hex[:10]
            req_slug = str(data.get('slug', '')).strip()
            slug = slugify(req_slug or title)
            now = int(time.time())
            with get_db() as conn:
                existing = conn.execute("SELECT id FROM surveys WHERE id = ?", (sid,)).fetchone()
                if existing:
                    slug_conflict = conn.execute("SELECT id FROM surveys WHERE slug = ? AND id != ?", (slug, sid)).fetchone()
                    if slug_conflict:
                        slug = f"{slug}-{secrets.token_hex(2)}"
                    conn.execute(
                        "UPDATE surveys SET slug=?, title=?, description=?, is_active=?, limit_one=?, questions_json=?, updated_at=? WHERE id=?",
                        (slug, title, description, is_active, limit_one, json.dumps(questions, ensure_ascii=False), now, sid)
                    )
                else:
                    slug_conflict = conn.execute("SELECT id FROM surveys WHERE slug = ?", (slug,)).fetchone()
                    if slug_conflict:
                        slug = f"{slug}-{secrets.token_hex(2)}"
                    conn.execute(
                        "INSERT INTO surveys (id, slug, title, description, is_active, limit_one, questions_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (sid, slug, title, description, is_active, limit_one, json.dumps(questions, ensure_ascii=False), now, now)
                    )
            return self._send_json(200, {'ok': True, 'id': sid, 'slug': slug})

        m_sub = re.match(r'^/api/public/survey/([^/]+)/submit$', path)
        if m_sub:
            slug = m_sub.group(1)
            raw = self._read_body(512 * 1024)
            if raw is None:
                return
            try:
                data = json.loads(raw.decode('utf-8'))
            except Exception:
                return self._send_json(400, {'error': 'Invalid JSON'})
            answers = data.get('answers', {})
            with get_db() as conn:
                srow = conn.execute("SELECT id, is_active, limit_one, questions_json FROM surveys WHERE slug = ?", (slug,)).fetchone()
                if not srow:
                    return self._send_json(404, {'error': 'Survey tidak ditemukan'})
                if not srow['is_active']:
                    return self._send_json(403, {'error': 'Survey sudah ditutup'})
                questions = json.loads(srow['questions_json'])
                for q in questions:
                    if q.get('type') == 'section':
                        continue
                    if q.get('required'):
                        val = answers.get(q['id'])
                        if val is None or val == '' or (isinstance(val, list) and len(val) == 0):
                            return self._send_json(400, {'error': f"Pertanyaan \"{q.get('label')}\" wajib diisi"})
                        if q.get('type') == 'wilayah' and isinstance(val, dict):
                            if not all(val.get(k) for k in ('provinsi', 'kabupaten', 'kecamatan', 'desa')):
                                return self._send_json(400, {'error': 'Lokasi Provinsi, Kabupaten/Kota, Kecamatan, dan Desa/Kelurahan wajib dipilih lengkap'})

                if srow['limit_one']:
                    def norm_phone(s):
                        d = re.sub(r'\D+', '', str(s or ''))
                        if d.startswith('62'):
                            d = '0' + d[2:]
                        return d
                    email_ids = [q['id'] for q in questions if q.get('type') == 'email' or 'email' in q.get('id', '').lower() or 'email' in q.get('label', '').lower()]
                    phone_ids = [q['id'] for q in questions if q.get('id') == 'b1_hp' or 'hp/wa' in q.get('label', '').lower() or 'nomor wa' in q.get('label', '').lower()]
                    new_emails = {str(answers.get(eid, '')).strip().lower() for eid in email_ids if str(answers.get(eid, '')).strip()}
                    new_phones = {norm_phone(answers.get(pid, '')) for pid in phone_ids if len(norm_phone(answers.get(pid, ''))) >= 8}
                    if new_emails or new_phones:
                        prev_rows = conn.execute("SELECT answers_json FROM responses WHERE survey_id = ?", (srow['id'],)).fetchall()
                        for pr in prev_rows:
                            pa = json.loads(pr['answers_json'])
                            prev_emails = {str(pa.get(eid, '')).strip().lower() for eid in email_ids if str(pa.get(eid, '')).strip()}
                            prev_phones = {norm_phone(pa.get(pid, '')) for pid in phone_ids if len(norm_phone(pa.get(pid, ''))) >= 8}
                            if (new_emails & prev_emails) or (new_phones & prev_phones):
                                return self._send_json(409, {'error': 'Email atau Nomor HP/WA ini sudah pernah mengisi survey ini.'})
                rid = uuid.uuid4().hex[:12]
                conn.execute(
                    "INSERT INTO responses (id, survey_id, answers_json, submitted_at) VALUES (?, ?, ?, ?)",
                    (rid, srow['id'], json.dumps(answers, ensure_ascii=False), int(time.time()))
                )
            return self._send_json(201, {'ok': True, 'response_id': rid})

        return self._send_json(404, {'error': 'Endpoint not found'})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._require_auth():
            return

        if path.startswith('/api/files/'):
            fid = path.split('/api/files/', 1)[1].strip('/')
            with get_db() as conn:
                row = conn.execute("SELECT stored_name FROM files WHERE id = ?", (fid,)).fetchone()
                if not row:
                    return self._send_json(404, {'error': 'File not found'})
                conn.execute("DELETE FROM files WHERE id = ?", (fid,))
            fp = UPLOAD_DIR / row['stored_name']
            if fp.exists():
                fp.unlink()
            return self._send_json(200, {'ok': True})

        if path.startswith('/api/surveys/'):
            sid = path.split('/api/surveys/', 1)[1].strip('/')
            with get_db() as conn:
                conn.execute("DELETE FROM surveys WHERE id = ?", (sid,))
            return self._send_json(200, {'ok': True})

        return self._send_json(404, {'error': 'Endpoint not found'})


if __name__ == '__main__':
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), AppHandler)
    print(f"desakumaju.id server listening on http://{HOST}:{PORT}")
    server.serve_forever()
