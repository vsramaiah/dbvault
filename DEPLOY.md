# Deploy DBVault Cloud to GitHub Pages (Free, 24/7)

Everything inside this `cloud/` folder is already connected to your Supabase project (`https://lgorplcrlxcffrkjnvvg.supabase.co`).

---

## Step 1 — Run the SQL Schema in Supabase (Once)
1. Open your Supabase project → **SQL Editor → New query**.
2. Paste the full contents of [`../supabase/schema.sql`](../supabase/schema.sql) and click **Run**.

---

## Step 2 — Upload `cloud/` to a GitHub Repository
1. Create a new repository on [github.com](https://github.com/new) (e.g., `dbvault`).
   - Private or Public both work because **all passwords are encrypted client-side with AES-256-GCM** and **RLS protects all rows** (still, Private is nice if you prefer).
2. Upload the **contents inside `E:\Nest\AG_DBVault\cloud\`** (not the parent folder, so `index.html` is at the root of the repo):
   - `index.html`
   - `styles.css`
   - `app.js`
   - `config.js`
   - `icons.js`
   - `manifest.json`
   - `fonts/`
   - `icons/`
3. Go to **Repo → Settings → Pages**.
   - **Source:** Deploy from a branch
   - **Branch:** `main` / `/ (root)` → click **Save**.
4. In ~1 minute, your 24/7 live URL will be ready:
   `https://<your-github-username>.github.io/<repo-name>/`

---

## Step 3 — First-Time Sign-Up & Migrate Local Data
1. Open your GitHub Pages URL and click **Create Account** — your **first account automatically becomes Admin**.
2. Choose your **Team Vault Passphrase** (8+ chars, remember it! Every team member uses this same passphrase in their browser to decrypt shared passwords — Supabase never sees it).
3. To move your existing local servers over:
   - In your local `http://localhost:8082` → **Settings → Backup & Restore → Export Backup (`.dbvault`)**.
   - In your GitHub Pages DBVault → **Settings → Backup & Restore → Import Backup (`.dbvault`)**.
4. Share the GitHub Pages URL with your team. Once they sign up, go to **Team → Manage** to set their role (`DBA` or `Viewer`) and assign their servers.
