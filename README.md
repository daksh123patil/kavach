# Kavach — Hybrid Encrypted File Vault (Node.js + MySQL)

MCA Mini Project — **Gurunanak Institute of Management Studies**  
**Student:** Daksh Patil (`26MCA073`) &middot; **Guide:** Mansi Rajapurkar

Full **JavaScript (Node.js + Express 5)** backend with **MySQL 8.0** database, a **privacy-first UI** with **Dark / Light mode**, plain user-friendly language, and a **zero-knowledge Admin Console**.

---

## Features

- **Privacy-First UI & Dark/Light Mode** — dark obsidian default with emerald shield accents, instant Sun/Moon toggle saved in browser, zero external CDNs, zero inline scripts.
- **User-Friendly Language** — plain labels (`Safe & Intact`, `Changed / Blocked`, `Locks in 09:59`) with expandable technical details for viva demos.
- **Hybrid Encryption (Node.js built-in `crypto`)**
  - `scrypt` (RFC 7914) derives a key from your password (passwords are **never** stored)
  - `AES-256-GCM` (NIST SP 800-38D) encrypts file contents, filenames/metadata, and private keys
  - `RSA-3072-OAEP-SHA256` (RFC 8017) wraps each file's unique AES-256 key
  - `Ed25519` (RFC 8032) signs every stored record to block any tampering before download
- **Password Change Without Re-Encrypting Files** — only re-wraps your two private keys with a fresh salt.
- **Privacy-Safe Admin Console (`/admin`)**
  - View total accounts, active sessions, encrypted storage usage, and login lockouts
  - Pause/restore accounts, clear wrong-password lockouts, delete accounts (with blob cleanup)
  - Browse **Storage Health** (encrypted file IDs & disk status — **no filenames or contents**)
  - Filterable **Security Activity Log** stored in MySQL (`audit_logs` table)
- **Built-in Protections** — 10-char min password, 25 MB upload limit, 10-min auto-lock, login lockout after 5 wrong tries, CSRF tokens, strict CSP & security headers.

---

## Setup & Run (Windows PowerShell / CMD)

### 1. Install dependencies
```cmd
npm install
```

### 2. Configure MySQL in `.env`
Copy `.env.example` to `.env` and enter your MySQL `root` password:
```cmd
copy .env.example .env
```
Edit `.env`:
```env
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=YOUR_REAL_MYSQL_PASSWORD
MYSQL_DATABASE=secure_file_vault
```
> The app automatically creates the `secure_file_vault` database and all 4 tables (`users`, `files`, `login_attempts`, `audit_logs`) on startup! You can also inspect [sql/schema.sql](sql/schema.sql).

### 3. Run automated tests
```cmd
npm test
```

### 4. Create your first Admin account
```cmd
npm run create-admin
```
Follow the prompt to pick an admin username and password (10+ characters).

### 5. Start the server
```cmd
npm start
```
Open in your browser:
- **User Vault:** `http://127.0.0.1:3000`
- **Admin Console:** `http://127.0.0.1:3000/admin/login`
