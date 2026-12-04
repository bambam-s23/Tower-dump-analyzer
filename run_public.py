"""Start the app AND a public HTTPS tunnel together.

    python run_public.py                  # free quick tunnel (address changes every start)
    python run_public.py --mode ngrok     # FIXED address: ngrok free static domain
    python run_public.py --mode cloudflare  # FIXED address: Cloudflare named tunnel
    python run_public.py --mode none      # no tunnel (you already have a public URL)

Settings can also be put in .env (see .env.example): TUNNEL_MODE, NGROK_DOMAIN,
CLOUDFLARE_TUNNEL_TOKEN, PUBLIC_BASE_URL. Every GPS link then uses the public
address automatically, and the address is saved in public_address.txt.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = int(os.getenv("PORT", "8000"))
QUICK_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def load_env():
    try:
        from dotenv import load_dotenv
        load_dotenv(HERE / ".env")
    except Exception:
        pass


class Tunnel:
    def __init__(self, cmd):
        self.cmd = cmd
        self.tail = []
        self.found = None
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            self.tail.append(line.rstrip())
            del self.tail[:-20]
            if not self.found:
                m = QUICK_RE.search(line)
                if m:
                    self.found = m.group(0)

    def wait_for(self, predicate, seconds):
        end = time.time() + seconds
        while time.time() < end and self.proc.poll() is None:
            if predicate():
                return True
            time.sleep(0.3)
        return predicate()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()


def need(exe, hint):
    path = shutil.which(exe)
    if not path:
        print(f"{exe} not found. {hint}")
        print("Then close and reopen PowerShell and run this again.")
        sys.exit(1)
    return path


def start_quick():
    exe = need("cloudflared", "Install it with:  winget install Cloudflare.cloudflared")
    print("Starting free Cloudflare quick tunnel ...")
    t = Tunnel([exe, "tunnel", "--url", f"http://127.0.0.1:{PORT}", "--no-autoupdate"])
    if not t.wait_for(lambda: bool(t.found), 60):
        print("Could not get a public address from cloudflared. Last output:\n" + "\n".join(t.tail))
        t.stop()
        sys.exit(1)
    return t, t.found


def start_ngrok():
    domain = re.sub(r"^https?://", "", os.getenv("NGROK_DOMAIN", "").strip()).strip("/")
    if not domain:
        print("NGROK_DOMAIN is empty. Claim a free static domain at https://dashboard.ngrok.com/domains")
        print("and put it in .env, for example:  NGROK_DOMAIN=your-name.ngrok-free.app")
        sys.exit(1)
    exe = need("ngrok", "Install it with:  winget install ngrok.ngrok   and run:  ngrok config add-authtoken <your token>")
    print(f"Starting ngrok on fixed address https://{domain} ...")
    for flag in (f"--url={domain}", f"--domain={domain}"):
        t = Tunnel([exe, "http", flag, str(PORT)])
        t.wait_for(lambda: False, 6)          # give it a few seconds to fail fast
        if t.proc.poll() is None:
            return t, f"https://{domain}"
        out = "\n".join(t.tail)
        if "unknown flag" not in out.lower() and "unknown shorthand" not in out.lower():
            print("ngrok stopped. Last output:\n" + out)
            sys.exit(1)
    print("ngrok did not accept --url or --domain. Update ngrok:  winget upgrade ngrok.ngrok")
    sys.exit(1)


def start_cloudflare_named():
    token = os.getenv("CLOUDFLARE_TUNNEL_TOKEN", "").strip()
    base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not token or not base.startswith("https://"):
        print("For --mode cloudflare set both in .env:\n  CLOUDFLARE_TUNNEL_TOKEN=<token from Cloudflare Zero Trust>\n  PUBLIC_BASE_URL=https://app.your-domain.com")
        sys.exit(1)
    exe = need("cloudflared", "Install it with:  winget install Cloudflare.cloudflared")
    print(f"Starting Cloudflare named tunnel for {base} ...")
    t = Tunnel([exe, "tunnel", "--no-autoupdate", "run", "--token", token])
    t.wait_for(lambda: any("Registered tunnel connection" in x for x in t.tail), 40)
    if t.proc.poll() is not None:
        print("cloudflared stopped. Last output:\n" + "\n".join(t.tail))
        sys.exit(1)
    return t, base


def watch_reachable(base):
    def run():
        end = time.time() + 120
        while time.time() < end:
            try:
                req = urllib.request.Request(base + "/api/health", headers={"User-Agent": "tda-start"})
                with urllib.request.urlopen(req, timeout=6) as r:
                    if r.status == 200:
                        print(f"\n[ok] The public address is reachable: {base}\n")
                        return
            except Exception:
                pass
            time.sleep(4)
        print("\n[!] The public address did not answer within 2 minutes. Check the tunnel window output and your internet.\n")
    threading.Thread(target=run, daemon=True).start()


def main():
    load_env()
    ap = argparse.ArgumentParser(description="Start the app with a public HTTPS address")
    ap.add_argument("--mode", choices=["quick", "ngrok", "cloudflare", "none"], default=os.getenv("TUNNEL_MODE", "quick").lower())
    args = ap.parse_args()

    tunnel, base = None, ""
    if args.mode == "quick":
        tunnel, base = start_quick()
    elif args.mode == "ngrok":
        tunnel, base = start_ngrok()
    elif args.mode == "cloudflare":
        tunnel, base = start_cloudflare_named()
    else:
        base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")

    if base:
        os.environ["PUBLIC_BASE_URL"] = base
        try:
            (HERE / "public_address.txt").write_text(base + "\n", encoding="utf-8")
        except OSError:
            pass
        print("\n" + "=" * 66)
        print(" PUBLIC ADDRESS:", base)
        print(" Mode:", args.mode, "(fixed address)" if args.mode in ("ngrok", "cloudflare") else "")
        print(" Open this address in your browser, log in, and generate the link.")
        print(" Health page:", base + "/health")
        print(" Keep this window open. Press Ctrl+C to stop.")
        print("=" * 66 + "\n")
        watch_reachable(base)
    else:
        print("No public address configured: links will only work on this computer.")

    try:
        import uvicorn
        uvicorn.run("backend.app.main:app", host="127.0.0.1", port=PORT, reload=False)
    finally:
        if tunnel:
            tunnel.stop()


if __name__ == "__main__":
    main()
