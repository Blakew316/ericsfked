#!/usr/bin/env python3
"""Build the passcode-locked Case Command dashboard.

The repo only ever holds ciphertext: `index.html` (the page) and `source.enc`
(the editable sources). Plaintext lives in the git-ignored `src/` and `assets/`.

    python3 build.py build     # src/ + assets/  ->  index.html + source.enc
    python3 build.py unpack    # source.enc      ->  src/ + assets/  (to edit later)

The passcode is read from the CASE_PASSCODE env var, or prompted for.
Crypto: PBKDF2-HMAC-SHA256 (600k iterations) -> AES-256-GCM, matching the
WebCrypto calls in the unlock shell below. Requires `pip install cryptography`.
"""
import base64, getpass, io, json, os, sys, tarfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).parent
ITERATIONS = 600_000
PLAINTEXT_DIRS = ("src", "assets")

SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow,noarchive"><meta name="referrer" content="no-referrer">
<title>Private</title>
<style>
html,body{height:100%;margin:0;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","Helvetica Neue",Arial,sans-serif;background:#f5f5f7;color:#1d1d1f}
@media (prefers-color-scheme:dark){html,body{background:#000;color:#f5f5f7}.box{background:#1c1c1e!important;border-color:rgba(255,255,255,.1)!important}#gate input{background:#2c2c2e!important;color:#f5f5f7!important;border-color:rgba(255,255,255,.12)!important}}
#gate{height:100%;display:grid;place-items:center;padding:20px;box-sizing:border-box}
.box{width:min(380px,100%);background:#fff;border:1px solid rgba(0,0,0,.08);border-radius:24px;padding:36px 30px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.1)}
.lock{font-size:40px}#gate h1{font-size:24px;letter-spacing:-.02em;margin:10px 0 6px}#gate p{color:#6e6e73;font-size:14px;margin:0 0 20px}
#gate input{width:100%;box-sizing:border-box;font:inherit;font-size:17px;padding:13px 14px;border-radius:12px;border:1px solid rgba(0,0,0,.12);background:#fbfbfd;text-align:center}
#gate button{width:100%;margin-top:12px;font:inherit;font-weight:600;font-size:16px;padding:13px;border:0;border-radius:980px;background:#0071e3;color:#fff;cursor:pointer}
#err{color:#ff3b30;font-size:13px;min-height:18px;margin-top:10px}
.shake{animation:s .35s}@keyframes s{25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
</style></head><body>
<div id="gate"><form class="box" id="f"><div class="lock">🔒</div><h1>Private workspace</h1><p>Enter the passcode to continue.</p>
<input id="p" type="password" autocomplete="current-password" autofocus aria-label="Passcode"><button>Unlock</button><div id="err"></div></form></div>
<script>
const B=__BUNDLE__;
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function unlock(pass){
  const km=await crypto.subtle.importKey("raw",new TextEncoder().encode(pass),"PBKDF2",false,["deriveKey"]);
  const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt:b64(B.salt),iterations:B.iter,hash:"SHA-256"},km,{name:"AES-GCM",length:256},false,["decrypt"]);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:b64(B.iv)},key,b64(B.ct));
  const d=JSON.parse(new TextDecoder().decode(pt));
  sessionStorage.setItem("cc-key",pass);
  document.title=d.title;
  const st=document.createElement("style");st.textContent=d.css;document.head.appendChild(st);
  document.body.innerHTML=d.html;
  const sc=document.createElement("script");sc.textContent=d.js;document.body.appendChild(sc);
}
const f=document.getElementById("f"),p=document.getElementById("p"),err=document.getElementById("err");
f.addEventListener("submit",async e=>{e.preventDefault();err.textContent="Unlocking…";
  try{await unlock(p.value)}catch(x){err.textContent="Wrong passcode.";f.classList.remove("shake");void f.offsetWidth;f.classList.add("shake");p.select()}});
const saved=sessionStorage.getItem("cc-key");if(saved)unlock(saved).catch(()=>sessionStorage.removeItem("cc-key"));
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


def build() -> None:
    """Inline images and PDFs into the page, encrypt it, and encrypt the sources alongside."""
    secret = passcode()
    html = (ROOT / "src/dashboard.html").read_text()
    for img in sorted((ROOT / "assets/evidence").glob("*.jpg")):
        uri = "data:image/jpeg;base64," + base64.b64encode(img.read_bytes()).decode()
        html = html.replace("{{IMG:%s}}" % img.stem, uri)
    for doc in sorted((ROOT / "assets/docs").glob("*.pdf")):
        html = html.replace("{{DOC:%s}}" % doc.stem, base64.b64encode(doc.read_bytes()).decode())
    if "{{IMG:" in html or "{{DOC:" in html:
        sys.exit("Missing asset for an {{IMG:...}} or {{DOC:...}} placeholder.")
    page = {"title": "Case Command", "html": html,
            "css": (ROOT / "src/styles.css").read_text(), "js": (ROOT / "src/app.js").read_text()}
    bundle = encrypt(secret, json.dumps(page).encode())
    (ROOT / "index.html").write_text(SHELL.replace("__BUNDLE__", json.dumps(bundle)))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for d in PLAINTEXT_DIRS:
            tar.add(ROOT / d, arcname=d)
    (ROOT / "source.enc").write_text(json.dumps(encrypt(secret, buf.getvalue())))
    print("Wrote index.html and source.enc")


def unpack() -> None:
    """Restore src/ and assets/ from source.enc."""
    data = decrypt(passcode(), json.loads((ROOT / "source.enc").read_text()))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(ROOT, filter="data")
    print("Restored", ", ".join(PLAINTEXT_DIRS))


if __name__ == "__main__":
    {"build": build, "unpack": unpack}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
