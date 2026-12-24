# Deploy Kavach Online (24/7 Permanent HTTPS URL)

Kavach is ready for cloud hosting with **persistent MySQL encrypted file storage** (`STORAGE_BACKEND=mysql`), automatic TLS/SSL database support, real visitor IP logging (`TRUST_PROXY=true`), and a `/healthz` check.

> Because `STORAGE_BACKEND=mysql` stores encrypted file blobs in the `file_blobs` (`LONGBLOB`) table inside MySQL, uploaded files **never disappear** when your cloud host restarts or sleeps.

---

## Easiest Option A — Railway (Node.js + MySQL together)

1. Push the contents of this folder to a **private GitHub repo** *(never commit `.env` or `data/` — `.gitignore` already excludes them)*.
2. Go to [railway.app](https://railway.app) → **New Project** → **Deploy from GitHub repo** → choose your `kavach` repo.
3. Click **+ New** → **Database** → **Add MySQL**.
4. Open your `kavach` service → **Variables** → add:
   - `MYSQL_URL` = `${{MySQL.MYSQL_URL}}`
   - `STORAGE_BACKEND` = `mysql`
   - `TRUST_PROXY` = `true`
   - `COOKIE_SECURE` = `true`
   - `HOST` = `0.0.0.0`
5. Go to **Settings** → **Networking** → **Generate Domain** (you'll get a permanent `https://kavach-....up.railway.app` URL — or attach your own custom domain here!).
6. Create your admin account once by running locally with your Railway `MYSQL_URL` (or Railway CLI):
   ```cmd
   set MYSQL_URL=your_railway_mysql_public_url
   set MYSQL_SSL=true
   npm run create-admin
   ```

---

## Free Option B — Render (Web App) + Aiven or TiDB Cloud (Free MySQL)

1. **Create a free MySQL database** on [Aiven](https://aiven.io) (free MySQL tier) or [TiDB Cloud Serverless](https://tidbcloud.com). Copy the host, port, user, password, and database name.
2. Push this folder to **GitHub**.
3. Go to [render.com](https://render.com) → **New** → **Blueprint** (auto-detects `render.yaml`) → select your `kavach` repo.
4. Fill in `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DATABASE`.
5. Deploy! You get a permanent `https://kavach.onrender.com` URL.
   *(Note: Render's free web tier sleeps after 15 minutes of inactivity and wakes in ~30 seconds when someone visits it.)*
6. Create your first admin account once from your PC using your cloud MySQL credentials:
   ```cmd
   set MYSQL_HOST=...
   set MYSQL_PORT=...
   set MYSQL_USER=...
   set MYSQL_PASSWORD=...
   set MYSQL_DATABASE=...
   set MYSQL_SSL=true
   npm run create-admin
   ```

---

## Want a Custom Domain (like `kavach.yourdomain.com`)?
On both **Railway** and **Render**, open **Settings → Custom Domains** and add any domain you own (then add the CNAME DNS record they show you).
