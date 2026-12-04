# Vercel deployment (Tower Dump Analyzer v2.8)

This project uses the root `index.py` FastAPI entrypoint, which Vercel detects
automatically. `vercel.json` explicitly includes the existing `frontend/` assets,
so the current UI and `/static/` files are served by the same application.

## Deploy

1. Extract this ZIP and push the **contents** of `tower-dump-analyzer-vercel-ready/`
   to the root of a GitHub repository. `index.py`, `vercel.json`, `requirements.txt`,
   `backend/`, and `frontend/` must all be at the repository root level.
2. In Vercel, select **Add New → Project**, import the repository, and keep
   **Root Directory** set to `./`.
3. Add these Environment Variables under **Settings → Environment Variables**:
   - `ADMIN_PASSWORD`: a unique password with at least 12 characters, including
     uppercase, lowercase, a number, and a symbol.
   - `SECRET_KEY`: a private random value of at least 32 characters. Keep it stable
     across redeployments. Generate one locally with
     `python -c "import secrets; print(secrets.token_hex(32))"`.
   - `ALLOW_REGISTRATION`: `false` for a restricted deployment. Create analyst
     accounts through the admin account.
4. Deploy, then check `/api/health` and the homepage.
5. After the first deployment, optionally set `PUBLIC_BASE_URL` to the exact HTTPS
   deployment URL and redeploy. This is used when generating public share links.

## Important limitations

- Vercel Functions use temporary `/tmp` storage. The SQLite database, uploaded
  datasets, evidence, reports, and generated secret file are not durable and may
  disappear or differ between function instances. This Vercel setup is for a demo
  or preview only; do not store real or sensitive investigative records here.
- The Vercel request body limit is approximately 4.5 MB. The app defaults to a
  3 MB per-file upload limit on Vercel, and the complete multipart request must
  also remain below the platform limit.
- For production, use a managed database and durable private object storage, then
  deploy on infrastructure designed for persistent workloads.
- Never commit `.env`, real CDR files, evidence, database files, or reports.

## Existing local run options

The original Windows PowerShell launch scripts and local run instructions are
preserved. This deployment addition does not replace the local workflow.
