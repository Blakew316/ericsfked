#!/usr/bin/env python3
"""Build the passcode-locked Case Command dashboard.

The repo only ever holds ciphertext: `index.html` (the page) and `source.enc`
(the editable sources). Plaintext lives in the git-ignored `src/` and `assets/`.
The installable-app files (`manifest.webmanifest`, `sw.js`, `icons/`) are static and hold no case content.

    python3 build.py build     # src/ + assets/  ->  index.html + source.enc;  casefiles/ -> vault/
    python3 build.py unpack    # source.enc      ->  src/ + assets/;  vault/ -> casefiles/  (to edit later)

Originals (court filings, guides, screenshots) live in the git-ignored `casefiles/` and are encrypted one
file at a time into `vault/`, which the page fetches and decrypts only when a file is opened. That keeps
the page itself small. Vault encryption is deterministic, so an unchanged file never changes in git.

Every PDF also gets one greyscale WebP per page (`<id>-<n>.webp`, about 100 KB) beside it in `casefiles/`.
The in-app viewer shows those, so the first page appears without downloading the whole PDF. Making them
needs `pdftoppm` (poppler) and Pillow; pages that already exist are left alone.

The passcode is read from the CASE_PASSCODE env var, or prompted for.
Crypto: PBKDF2-HMAC-SHA256 (600k iterations) -> AES-256-GCM, matching the
WebCrypto calls in the unlock shell below. Requires `pip install cryptography`.
"""
import base64, getpass, hashlib, hmac, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).parent
ITERATIONS = 600_000
PLAINTEXT_DIRS = ("src", "assets")

SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow,noarchive"><meta name="referrer" content="no-referrer">
<title>Private</title>
<meta name="theme-color" content="#ede6fa"><link rel="manifest" href="manifest.webmanifest">
<meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default"><meta name="apple-mobile-web-app-title" content="Workspace">
<link rel="apple-touch-icon" href="icons/apple-touch-icon.png"><link rel="icon" href="icons/icon-192.png">
<style>
html,body{height:100%;margin:0;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Helvetica Neue",Arial,sans-serif;background:#ede6fa;color:#2e2740}
#gate{height:100%;display:grid;place-items:center;padding:20px;box-sizing:border-box}
.box{box-sizing:border-box;width:min(380px,100%);background:#fdfcff;border:1px solid rgba(74,58,110,.16);border-radius:26px;padding:34px 26px;text-align:center;box-shadow:0 12px 34px rgba(84,58,160,.14)}
#gate h1{font-weight:700;font-size:24px;letter-spacing:-.025em;margin:0 0 6px}#gate p{color:#6c6580;font-size:14px;margin:0 0 20px}
#gate input{width:100%;box-sizing:border-box;font:inherit;font-size:17px;padding:13px 14px;border-radius:14px;border:1px solid rgba(98,72,170,.2);background:#fff;color:#2e2740;text-align:center}
#gate button{width:100%;margin-top:12px;font:inherit;font-weight:600;font-size:16px;padding:13px;border:0;border-radius:24px;background:#7559cc;color:#fff;cursor:pointer}
#gate input:focus{outline:2px solid #7559cc;outline-offset:1px}#gate input::selection{background:#d9d0f0}
#gate label{display:flex;gap:8px;align-items:center;justify-content:center;margin-top:14px;font-size:14px;color:#6c6580}#gate label input{width:18px;height:18px;accent-color:#7559cc}
#err{color:#b5475a;font-size:13px;min-height:18px;margin-top:10px}
.shake{animation:s .35s}@keyframes s{25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
</style></head><body>
<div id="gate"><form class="box" id="f"><h1>Private workspace</h1><p>Enter the passcode to continue.</p>
<input id="p" type="password" autocomplete="current-password" autofocus aria-label="Passcode"><button>Unlock</button><label><input type="checkbox" id="keep">Stay unlocked on this device</label><div id="err"></div></form></div>
<script>
const B=__BUNDLE__;
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function unlock(pass,keep){
  const km=await crypto.subtle.importKey("raw",new TextEncoder().encode(pass),"PBKDF2",false,["deriveKey"]);
  const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt:b64(B.salt),iterations:B.iter,hash:"SHA-256"},km,{name:"AES-GCM",length:256},false,["decrypt"]);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64(B.iv)},key,b64(B.ct));
  const d=JSON.parse(new TextDecoder().decode(pt));
  sessionStorage.setItem("cc-key",pass);if(keep)localStorage.setItem("cc-key",pass);
  document.title=d.title;
  const st=document.createElement("style");st.textContent=d.css;document.head.appendChild(st);
  document.body.innerHTML=d.html;
  const sc=document.createElement("script");sc.textContent=d.js;document.body.appendChild(sc);
}
const f=document.getElementById("f"),p=document.getElementById("p"),err=document.getElementById("err");
f.addEventListener("submit",async e=>{e.preventDefault();err.textContent="Unlocking…";
  try{await unlock(p.value,document.getElementById("keep").checked)}catch(x){err.textContent="Wrong passcode.";f.classList.remove("shake");void f.offsetWidth;f.classList.add("shake");p.select()}});
const saved=sessionStorage.getItem("cc-key")||localStorage.getItem("cc-key");
if(saved)unlock(saved).catch(()=>{sessionStorage.removeItem("cc-key");localStorage.removeItem("cc-key")});
if("serviceWorker" in navigator&&(location.protocol==="https:"||location.hostname==="127.0.0.1")){const had=!!navigator.serviceWorker.controller;let done=false;
  navigator.serviceWorker.addEventListener("controllerchange",()=>{if(had&&!done){done=true;location.reload()}});
  navigator.serviceWorker.register("sw.js").then(r=>r.update()).catch(()=>{})}
</script></body></html>
"""


def passcode() -> str:
    """Return the passcode from CASE_PASSCODE or an interactive prompt."""
    value = os.environ.get("CASE_PASSCODE") or getpass.getpass("Passcode: ")
    if len(value) < 12:
        sys.exit("Passcode must be at least 12 characters: the ciphertext is public.")
    return value


def derive_key(secret: str, salt: bytes) -> bytes:
    """Stretch the passcode into a 256-bit AES key."""
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITERATIONS).derive(secret.encode())


def encrypt(secret: str, plaintext: bytes) -> dict:
    """Encrypt with a fresh salt and nonce; returns base64 fields for JSON."""
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive_key(secret, salt)).encrypt(iv, plaintext, None)
    enc = lambda b: base64.b64encode(b).decode()
    return {"salt": enc(salt), "iv": enc(iv), "iter": ITERATIONS, "ct": enc(ct)}


def decrypt(secret: str, bundle: dict) -> bytes:
    """Inverse of encrypt(); raises InvalidTag on a wrong passcode."""
    dec = base64.b64decode
    return AESGCM(derive_key(secret, dec(bundle["salt"]))).decrypt(dec(bundle["iv"]), dec(bundle["ct"]), None)


def vault_keys(secret: str) -> tuple:
    """Keys for vault/: the same master the page derives for sync (see cloud.js), split by HKDF label."""
    master = PBKDF2HMAC(hashes.SHA256(), 32, b"cc-sync-v1", ITERATIONS).derive(secret.encode())
    part = lambda info: HKDF(hashes.SHA256(), 32, None, info).derive(master)
    return part(b"files"), part(b"files-iv")


PAGE_WIDTH, PAGE_QUALITY = 1240, 35
PREVIEW = re.compile(r"^(.+)-(\d+)\.webp$")


def make_previews() -> None:
    """Render each casefiles/<id>.pdf to casefiles/<id>-<n>.webp, one greyscale image per page.

    Skips PDFs whose first page already exists, and removes previews whose PDF is gone.
    """
    src = ROOT / "casefiles"
    if not src.is_dir():
        return
    pdfs = {f.stem for f in src.glob("*.pdf")}
    for f in src.glob("*.webp"):
        m = PREVIEW.match(f.name)
        if m and m.group(1) not in pdfs:
            f.unlink()
    todo = sorted(i for i in pdfs if not (src / f"{i}-1.webp").exists())
    if not todo:
        return
    if not shutil.which("pdftoppm"):
        sys.exit("pdftoppm (poppler) is needed to make page previews for: " + ", ".join(todo))
    from PIL import Image
    for stem in todo:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["pdftoppm", "-q", "-r", "150", "-gray", "-png", str(src / f"{stem}.pdf"), f"{tmp}/p"], check=True)
            for n, png in enumerate(sorted(Path(tmp).glob("p-*.png")), 1):
                im = Image.open(png).convert("L")
                im = im.resize((PAGE_WIDTH, round(im.height * PAGE_WIDTH / im.width)), Image.LANCZOS)
                im.save(src / f"{stem}-{n}.webp", "WEBP", quality=PAGE_QUALITY, method=6)
    print(f"Previews: made pages for {len(todo)} PDFs")


def seal_vault(secret: str) -> dict:
    """Encrypt casefiles/* into vault/*.bin (nonce + ciphertext) and drop vault files with no source.

    The nonce is an HMAC of the file's own bytes, so identical input gives identical output and a
    nonce is only ever reused with the plaintext it was derived from.
    Returns {file name: 8 hex digits of the ciphertext hash}, which the page puts in each URL so a
    cached copy can be kept for good and still be replaced when the file changes.
    """
    src, out = ROOT / "casefiles", ROOT / "vault"
    if not src.is_dir():
        return {}
    key, iv_key = vault_keys(secret)
    out.mkdir(exist_ok=True)
    versions, written = {}, 0
    for f in sorted(p for p in src.iterdir() if p.is_file() and not p.name.startswith(".")):
        data = f.read_bytes()
        iv = hmac.new(iv_key, data, "sha256").digest()[:12]
        blob = iv + AESGCM(key).encrypt(iv, data, None)
        dst = out / (f.name + ".bin")
        versions[f.name] = hashlib.sha256(blob).hexdigest()[:8]
        if not dst.exists() or dst.read_bytes() != blob:
            dst.write_bytes(blob)
            written += 1
    for stale in out.glob("*.bin"):
        if stale.name[:-4] not in versions:
            stale.unlink()
    print(f"Vault: {len(versions)} files, {written} written")
    return versions


def open_vault(secret: str) -> None:
    """Inverse of seal_vault(): restore casefiles/ from vault/."""
    src, out = ROOT / "vault", ROOT / "casefiles"
    if not src.is_dir():
        return
    key, _ = vault_keys(secret)
    out.mkdir(exist_ok=True)
    for f in sorted(src.glob("*.bin")):
        blob = f.read_bytes()
        (out / f.name[:-4]).write_bytes(AESGCM(key).decrypt(blob[:12], blob[12:], None))


def build() -> None:
    """Seal the case files, inline the evidence images into the page, encrypt it, and encrypt the sources alongside."""
    secret = passcode()
    make_previews()
    versions = seal_vault(secret)
    html = (ROOT / "src/dashboard.html").read_text()
    for img in sorted((ROOT / "assets/evidence").glob("*.jpg")):
        uri = "data:image/jpeg;base64," + base64.b64encode(img.read_bytes()).decode()
        html = html.replace("{{IMG:%s}}" % img.stem, uri)
    if "{{IMG:" in html:
        sys.exit("Missing asset for an {{IMG:...}} placeholder.")
    scripts = ("files.js", "app.js", "calendar.js", "logbook.js", "cloud.js", "library.js", "features.js")
    size = sum(f.stat().st_size for f in (ROOT / "vault").glob("*.bin")) if versions else 0
    js = "window.CASE_FILE_V = %s; window.CASE_FILE_MB = %d;\n" % (json.dumps(versions, separators=(",", ":")), round(size / 1e6))
    page = {"title": "Case Command", "html": html, "css": (ROOT / "src/styles.css").read_text(),
            "js": js + "\n".join((ROOT / "src" / f).read_text() for f in scripts)}
    bundle = encrypt(secret, json.dumps(page).encode())
    (ROOT / "index.html").write_text(SHELL.replace("__BUNDLE__", json.dumps(bundle)))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for d in PLAINTEXT_DIRS:
            tar.add(ROOT / d, arcname=d)
    (ROOT / "source.enc").write_text(json.dumps(encrypt(secret, buf.getvalue())))
    print("Wrote index.html and source.enc")


def unpack() -> None:
    """Restore src/ and assets/ from source.enc, and casefiles/ from vault/."""
    secret = passcode()
    data = decrypt(secret, json.loads((ROOT / "source.enc").read_text()))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(ROOT, filter="data")
    open_vault(secret)
    print("Restored", ", ".join(PLAINTEXT_DIRS), "and casefiles")


if __name__ == "__main__":
    {"build": build, "unpack": unpack}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
