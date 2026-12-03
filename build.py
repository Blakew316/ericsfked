#!/usr/bin/env python3
"""Build the passcode-locked Case Command dashboard.

The repo only ever holds ciphertext: `index.html` (the page) and `source.enc`
(the editable sources). Plaintext lives in the git-ignored `src/` and `casefiles/`.
The installable-app files (`manifest.webmanifest`, `sw.js`, `icons/`) and the two PDF libraries in `lib/`
are static and hold no case content.

    python3 build.py build     # src/       ->  index.html + source.enc;  casefiles/ -> vault/
    python3 build.py unpack    # source.enc ->  src/;  vault/ -> casefiles/  (to edit later)

Originals (court filings, guides, screenshots) live in the git-ignored `casefiles/` and are encrypted one
file at a time into `vault/`, which the page fetches and decrypts only when a file is opened. That keeps
the page itself small. Vault encryption is deterministic, so an unchanged file never changes in git.

Every PDF also gets one greyscale WebP per page (`<id>-<n>.webp`, about 100 KB) beside it in `casefiles/`.
The in-app viewer shows those, so the first page appears without downloading the whole PDF. Making them
needs `pdftoppm` (poppler) and Pillow; pages that already exist are left alone.

The passcode is read from the CASE_PASSCODE env var, or prompted for.
Crypto: PBKDF2-HMAC-SHA256 (600k iterations) gives one master key; HKDF splits it into the page key, the
vault key and the sync keys, and AES-256-GCM does the encryption. This matches the WebCrypto calls in the
unlock shell below and in src/cloud.js. Requires `pip install cryptography`.

A second, read-only passcode can be issued with CASE_COUNSEL_PASSCODE. It unlocks a grant holding the page,
vault and data keys plus a read-only sync token, never the master key, so its holder cannot derive the token
that writes. Once issued, the grant is carried forward by later builds; CASE_COUNSEL_PASSCODE=off removes it.
Removing it does not recall copies already opened: to cut someone off for good, change the main passcode.
"""
import base64, getpass, hashlib, hmac, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).parent
ITERATIONS = 600_000
PLAINTEXT_DIRS = ("src",)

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
.box{box-sizing:border-box;width:min(380px,100%);background:#fdfcff;border:1px solid rgba(74,58,110,.16);border-radius:26px;padding:34px 26px;text-align:center;box-shadow:0 12px 34px rgba(84,58,160,.14);display:flex;flex-direction:column}
#gate h1{font-weight:700;font-size:24px;letter-spacing:-.025em;margin:0 0 6px}#gate p{color:#6c6580;font-size:14px;margin:0 0 20px}
#gate input{width:100%;box-sizing:border-box;font:inherit;font-size:17px;padding:13px 14px;border-radius:14px;border:1px solid rgba(98,72,170,.2);background:#fff;color:#2e2740;text-align:center}
#gate button{width:100%;margin-top:12px;font:inherit;font-weight:600;font-size:16px;padding:13px;border:0;border-radius:24px;background:#7559cc;color:#fff;cursor:pointer}
#gate input:focus{outline:2px solid #7559cc;outline-offset:1px}#gate input::selection{background:#d9d0f0}
#gate label{display:flex;gap:8px;align-items:center;justify-content:center;margin-top:14px;font-size:14px;color:#6c6580}#gate label input{width:18px;height:18px;accent-color:#7559cc}
#gate #bio{order:-1;margin:0 0 18px}#gate .pk #go{background:#ece6f8;color:#4f3d91}#gate [hidden]{display:none}
#err{color:#b5475a;font-size:13px;min-height:18px;margin-top:10px}
.shake{animation:s .35s}@keyframes s{25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
.edge{position:fixed;top:0;left:0;right:0;height:calc(env(safe-area-inset-top) + 12px);background-color:#ede6fa}
</style></head><body>
<div class="edge" aria-hidden="true"></div><div id="gate"><form class="box" id="f"><h1>Private workspace</h1><p id="hint">Enter the passcode to continue.</p>
<input id="p" type="password" autocomplete="current-password" autofocus aria-label="Passcode"><button id="go">Unlock</button><button type="button" id="bio" hidden></button><label id="keepRow"><input type="checkbox" id="keep">Stay unlocked on this device</label><div id="err" role="status"></div></form></div>
<script>
const B=__BUNDLE__,S=crypto.subtle,T=new TextEncoder(),D=new TextDecoder();
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const gcm=async(raw,iv,ct)=>S.decrypt({name:"AES-GCM",iv:b64(iv)},await S.importKey("raw",raw,"AES-GCM",false,["decrypt"]),b64(ct));
/* One slow derivation gives the master key. The page key is split from it; a read-only passcode opens a grant instead. */
async function open(pass){
  const km=await S.importKey("raw",T.encode(pass),"PBKDF2",false,["deriveBits"]);
  const slow=salt=>S.deriveBits({name:"PBKDF2",salt,iterations:B.iter,hash:"SHA-256"},km,256);
  const master=await slow(T.encode("cc-sync-v1"));
  const hk=await S.importKey("raw",master,"HKDF",false,["deriveBits"]);
  const page=await S.deriveBits({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(0),info:T.encode("page")},hk,256);
  try{return{pt:await gcm(page,B.iv,B.ct),auth:{role:"owner",master}}}catch(e){if(!B.counsel)throw e}
  const g=JSON.parse(D.decode(await gcm(await slow(b64(B.counsel.salt)),B.counsel.iv,B.counsel.ct)));
  return{pt:await gcm(b64(g.page),B.iv,B.ct),auth:g};
}
async function unlock(pass,keep){
  const o=await open(pass),d=JSON.parse(D.decode(o.pt));
  sessionStorage.setItem("cc-key",pass);if(keep)localStorage.setItem("cc-key",pass);
  window.CC_AUTH=o.auth;document.title=d.title;
  const st=document.createElement("style");st.textContent=d.css;document.head.appendChild(st);
  document.body.innerHTML=d.html;
  const sc=document.createElement("script");sc.textContent=d.js;document.body.appendChild(sc);
}
/* Face ID or Touch ID: a passkey on this device releases a key that opens the stored passcode. See src/secure.js. */
const pk=(()=>{try{return JSON.parse(localStorage.getItem("cc-pk"))}catch(e){return null}})();
let asking;
async function bioPass(){
  if(asking)asking.abort();asking=new AbortController();
  const a=await navigator.credentials.get({signal:asking.signal,publicKey:{challenge:crypto.getRandomValues(new Uint8Array(32)),allowCredentials:[{type:"public-key",id:b64(pk.id)}],userVerification:"required",extensions:{prf:{eval:{first:b64(pk.salt)}}}}});
  const r=(a.getClientExtensionResults().prf||{}).results;if(!r||!r.first)throw new Error("prf");
  const hk=await S.importKey("raw",r.first,"HKDF",false,["deriveKey"]);
  const key=await S.deriveKey({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(0),info:T.encode("cc-passkey")},hk,{name:"AES-GCM",length:256},false,["decrypt"]);
  return D.decode(await S.decrypt({name:"AES-GCM",iv:b64(pk.iv)},key,b64(pk.ct)));
}
const f=document.getElementById("f"),p=document.getElementById("p"),err=document.getElementById("err"),bio=document.getElementById("bio");
const wrong=m=>{err.textContent=m;f.classList.remove("shake");void f.offsetWidth;f.classList.add("shake")};
f.addEventListener("submit",async e=>{e.preventDefault();err.textContent="Unlocking…";
  try{await unlock(p.value,!pk&&document.getElementById("keep").checked)}catch(x){wrong("Wrong passcode.");p.select()}});
async function useBio(quiet){
  if(!quiet)err.textContent="";
  let pass;try{pass=await bioPass()}catch(x){if(!quiet)err.textContent="That did not work. Try again, or enter the passcode.";return}
  err.textContent="Unlocking…";
  try{await unlock(pass)}catch(x){localStorage.removeItem("cc-pk");wrong("The passcode has changed. Enter the new one.")}
}
if(pk&&window.PublicKeyCredential){const ua=navigator.userAgent,name=/iP(hone|ad|od)/.test(ua)?"Face ID":/Mac/.test(ua)?"Touch ID":"this device";
  bio.textContent="Unlock with "+name;bio.hidden=false;f.classList.add("pk");document.getElementById("keepRow").hidden=true;
  document.getElementById("hint").textContent="Locked.";p.placeholder="Passcode";p.removeAttribute("autofocus");bio.onclick=()=>useBio()}
const saved=sessionStorage.getItem("cc-key")||localStorage.getItem("cc-key");
if(saved)unlock(saved).catch(()=>{sessionStorage.removeItem("cc-key");localStorage.removeItem("cc-key")});
else if(!bio.hidden)useBio(true);
if("serviceWorker" in navigator&&(location.protocol==="https:"||location.hostname==="127.0.0.1"||location.hostname==="localhost")){const had=!!navigator.serviceWorker.controller;let done=false;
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


def master_key(secret: str) -> bytes:
    """The one slow derivation. The unlock shell and cloud.js derive the same 32 bytes from the passcode."""
    return PBKDF2HMAC(hashes.SHA256(), 32, b"cc-sync-v1", ITERATIONS).derive(secret.encode())


def part(master: bytes, info: bytes, size: int = 32) -> bytes:
    """One independent key split from the master by HKDF label."""
    return HKDF(hashes.SHA256(), size, None, info).derive(master)


def vault_keys(secret: str) -> tuple:
    """Keys for vault/: the file key and the key that makes each file's nonce."""
    master = master_key(secret)
    return part(master, b"files"), part(master, b"files-iv")


def counsel_grant(master: bytes, previous: dict) -> dict:
    """The read-only grant for the bundle, or None.

    With CASE_COUNSEL_PASSCODE set, a new grant is sealed under that passcode. Without it, the grant in the
    last build is kept as long as it was made for the same master key. "off" drops it.
    """
    kid = hashlib.sha256(part(master, b"page")).hexdigest()[:8]
    code = os.environ.get("CASE_COUNSEL_PASSCODE", "")
    if code.lower() == "off":
        return None
    if not code:
        return previous if previous and previous.get("kid") == kid else None
    if len(code) < 12:
        sys.exit("The read-only passcode must be at least 12 characters.")
    enc = lambda b: base64.b64encode(b).decode()
    grant = {"role": "read", "page": enc(part(master, b"page")), "data": enc(part(master, b"data")), "files": enc(part(master, b"files")),
             "id": part(master, b"vault-id", 16).hex(), "token": part(master, b"vault-read").hex()}
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive_key(code, salt)).encrypt(iv, json.dumps(grant).encode(), None)
    return {"kid": kid, "salt": enc(salt), "iv": enc(iv), "ct": enc(ct)}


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
    """Seal the case files, encrypt the page under the page key, and encrypt the sources alongside."""
    secret = passcode()
    make_previews()
    versions = seal_vault(secret)
    scripts = ("files.js", "app.js", "calendar.js", "logbook.js", "cloud.js", "library.js", "secure.js", "capture.js", "messages.js", "binder.js", "features.js", "layout.js")
    size = sum(f.stat().st_size for f in (ROOT / "vault").glob("*.bin")) if versions else 0
    js = "window.CASE_FILE_V = %s; window.CASE_FILE_MB = %d;\n" % (json.dumps(versions, separators=(",", ":")), round(size / 1e6))
    page = {"title": "Case Command", "html": (ROOT / "src/dashboard.html").read_text(), "css": (ROOT / "src/styles.css").read_text(),
            "js": js + "\n".join((ROOT / "src" / f).read_text() for f in scripts)}
    master, iv = master_key(secret), os.urandom(12)
    enc = lambda b: base64.b64encode(b).decode()
    old = re.search(r"const B=(\{.*?\}),S=crypto", (ROOT / "index.html").read_text()) if (ROOT / "index.html").exists() else None
    grant = counsel_grant(master, json.loads(old.group(1)).get("counsel") if old else None)
    bundle = {"v": 2, "iter": ITERATIONS, "iv": enc(iv), "ct": enc(AESGCM(part(master, b"page")).encrypt(iv, json.dumps(page).encode(), None))}
    if grant:
        bundle["counsel"] = grant
    (ROOT / "index.html").write_text(SHELL.replace("__BUNDLE__", json.dumps(bundle)))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for d in PLAINTEXT_DIRS:
            tar.add(ROOT / d, arcname=d)
    (ROOT / "source.enc").write_text(json.dumps(encrypt(secret, buf.getvalue())))
    print("Wrote index.html and source.enc" + (" with a read-only grant" if grant else ""))


def unpack() -> None:
    """Restore src/ from source.enc, and casefiles/ from vault/."""
    secret = passcode()
    data = decrypt(secret, json.loads((ROOT / "source.enc").read_text()))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(ROOT, filter="data")
    open_vault(secret)
    print("Restored", ", ".join(PLAINTEXT_DIRS), "and casefiles")


if __name__ == "__main__":
    {"build": build, "unpack": unpack}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
