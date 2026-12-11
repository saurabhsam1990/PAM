"""MiniPAM - a small privileged access / password vault (MVP).

Features: envelope encryption (AES-256-GCM), sealed/unsealed vault (scrypt passphrase),
users + roles + TOTP MFA, time-boxed checkout with approval, hash-chained audit log.

Usage:
  python pam.py init                 # create vault + first admin (prints MFA secret)
  python pam.py serve                # start server on 127.0.0.1:8000, then unseal in UI
"""
import os, sys, json, time, hmac, hashlib, secrets, sqlite3, getpass, threading
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import pyotp
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB = os.environ.get("PAM_DB", "pam.db")
SESSION_TTL = 3600
MAX_FAILS, LOCK_SECS = 5, 300
MK = None  # master key, held in memory only while unsealed
LOCK = threading.Lock()
FAILS = {}  # username -> (count, first_fail_time)


# ---------- crypto helpers ----------
def kdf(pw: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(pw.encode())

def enc(key: bytes, data: bytes, aad: bytes) -> bytes:
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, data, aad)

def dec(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

def hash_pw(pw: str) -> str:
    s = os.urandom(16)
    return s.hex() + ":" + kdf(pw, s).hex()

def check_pw(pw: str, stored: str) -> bool:
    s, h = stored.split(":")
    return hmac.compare_digest(kdf(pw, bytes.fromhex(s)).hex(), h)


# ---------- database ----------
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT,
  role TEXT, totp TEXT, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INT, expires REAL);
CREATE TABLE IF NOT EXISTS secrets(id INTEGER PRIMARY KEY, name TEXT UNIQUE, target TEXT,
  account TEXT, wrapped_dek BLOB, ciphertext BLOB, created REAL);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, secret_id INT, user_id INT,
  reason TEXT, minutes INT, status TEXT, approver_id INT, created REAL, expires REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT,
  detail TEXT, prev TEXT, hash TEXT);
"""

def audit(actor, action, detail=""):
    with LOCK, db() as c:
        row = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        ts = time.time()
        h = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()
        c.execute("INSERT INTO audit(ts,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                  (ts, actor, action, detail, prev, h))


# ---------- init ----------
def init_vault():
    if os.path.exists(DB):
        sys.exit("Vault already exists.")
    pw = os.environ.get("PAM_PASSPHRASE") or getpass.getpass("Vault unseal passphrase: ")
    adm = os.environ.get("PAM_ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    if len(pw) < 12 or len(adm) < 12:
        sys.exit("Use at least 12 characters for both.")
    with db() as c:
        c.executescript(SCHEMA)
        salt, mk = os.urandom(16), os.urandom(32)
        c.execute("INSERT INTO meta VALUES('salt',?)", (salt,))
        c.execute("INSERT INTO meta VALUES('wrapped_mk',?)", (enc(kdf(pw, salt), mk, b"mk"),))
        totp = pyotp.random_base32()
        c.execute("INSERT INTO users(username,pw,role,totp) VALUES('admin',?,?,?)",
                  (hash_pw(adm), "admin", totp))
    audit("system", "vault_init")
    print("Vault created. Admin user: admin")
    print("MFA secret (add to Google Authenticator/Authy):", totp)
    print("URI:", pyotp.TOTP(totp).provisioning_uri("admin", issuer_name="MiniPAM"))


# ---------- API ----------
app = FastAPI(title="MiniPAM")

def sealed_check():
    if MK is None:
        raise HTTPException(503, "Vault is sealed")

def current_user(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    th = hashlib.sha256(authorization[7:].encode()).hexdigest()
    with db() as c:
        r = c.execute("""SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
                         WHERE s.token_hash=? AND s.expires>? AND u.active=1""",
                      (th, time.time())).fetchone()
    if not r:
        raise HTTPException(401, "Session expired")
    return dict(r)

def need(*roles):
    def dep(u=Depends(current_user)):
        if u["role"] not in roles:
            raise HTTPException(403, "Insufficient role")
        return u
    return dep


class Unseal(BaseModel): passphrase: str
class Login(BaseModel): username: str; password: str; otp: str
class NewUser(BaseModel): username: str; password: str; role: str
class NewSecret(BaseModel): name: str; target: str; account: str; value: str
class NewReq(BaseModel): secret_id: int; reason: str; minutes: int = 30


@app.post("/api/unseal")
def unseal(b: Unseal):
    global MK
    with db() as c:
        salt = c.execute("SELECT v FROM meta WHERE k='salt'").fetchone()["v"]
        w = c.execute("SELECT v FROM meta WHERE k='wrapped_mk'").fetchone()["v"]
    try:
        MK = dec(kdf(b.passphrase, salt), w, b"mk")
    except Exception:
        audit("anonymous", "unseal_failed")
        raise HTTPException(403, "Wrong passphrase")
    audit("operator", "unsealed")
    return {"sealed": False}

@app.post("/api/seal")
def seal(u=Depends(need("admin"))):
    global MK
    MK = None
    audit(u["username"], "sealed")
    return {"sealed": True}

@app.get("/api/status")
def status():
    return {"sealed": MK is None}

@app.post("/api/login")
def login(b: Login):
    n, t0 = FAILS.get(b.username, (0, 0))
    if n >= MAX_FAILS and time.time() - t0 < LOCK_SECS:
        raise HTTPException(429, "Account temporarily locked")
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=? AND active=1", (b.username,)).fetchone()
    ok = bool(u) and check_pw(b.password, u["pw"]) and pyotp.TOTP(u["totp"]).verify(b.otp, valid_window=1)
    if not ok:
        FAILS[b.username] = (n + 1 if time.time() - t0 < LOCK_SECS else 1,
                             t0 if n and time.time() - t0 < LOCK_SECS else time.time())
        audit(b.username, "login_failed")
        raise HTTPException(401, "Invalid credentials or MFA code")
    FAILS.pop(b.username, None)
    tok = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("INSERT INTO sessions VALUES(?,?,?)",
                  (hashlib.sha256(tok.encode()).hexdigest(), u["id"], time.time() + SESSION_TTL))
    audit(b.username, "login")
    return {"token": tok, "role": u["role"], "username": u["username"]}

@app.post("/api/users")
def add_user(b: NewUser, u=Depends(need("admin"))):
    if b.role not in ("admin", "approver", "user") or len(b.password) < 12:
        raise HTTPException(400, "Bad role or password shorter than 12 chars")
    totp = pyotp.random_base32()
    try:
        with db() as c:
            c.execute("INSERT INTO users(username,pw,role,totp) VALUES(?,?,?,?)",
                      (b.username, hash_pw(b.password), b.role, totp))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "User exists")
    audit(u["username"], "user_created", f"{b.username}:{b.role}")
    return {"mfa_secret": totp,
            "uri": pyotp.TOTP(totp).provisioning_uri(b.username, issuer_name="MiniPAM")}

@app.post("/api/secrets")
def add_secret(b: NewSecret, u=Depends(need("admin"))):
    sealed_check()
    dek = os.urandom(32)  # per-secret data key (envelope encryption)
    try:
        with db() as c:
            cur = c.execute("INSERT INTO secrets(name,target,account,wrapped_dek,ciphertext,created) "
                            "VALUES(?,?,?,?,?,?)",
                            (b.name, b.target, b.account, b"", b"", time.time()))
            sid = cur.lastrowid
            aad = str(sid).encode()
            c.execute("UPDATE secrets SET wrapped_dek=?, ciphertext=? WHERE id=?",
                      (enc(MK, dek, aad), enc(dek, b.value.encode(), aad), sid))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Name exists")
    audit(u["username"], "secret_created", b.name)
    return {"id": sid}

@app.get("/api/secrets")  # metadata only, never values
def list_secrets(u=Depends(current_user)):
    with db() as c:
        return [dict(r) for r in c.execute("SELECT id,name,target,account FROM secrets")]

@app.post("/api/requests")
def request_access(b: NewReq, u=Depends(current_user)):
    if not 1 <= b.minutes <= 240 or not b.reason.strip():
        raise HTTPException(400, "Reason required; duration 1-240 minutes")
    with db() as c:
        s = c.execute("SELECT name FROM secrets WHERE id=?", (b.secret_id,)).fetchone()
        if not s:
            raise HTTPException(404, "No such secret")
        cur = c.execute("INSERT INTO requests(secret_id,user_id,reason,minutes,status,created) "
                        "VALUES(?,?,?,?,'pending',?)",
                        (b.secret_id, u["id"], b.reason, b.minutes, time.time()))
    audit(u["username"], "access_requested", f"{s['name']} for {b.minutes}m: {b.reason}")
    return {"id": cur.lastrowid}

@app.get("/api/requests")
def my_requests(scope: str = "mine", u=Depends(current_user)):
    q = """SELECT r.id,r.status,r.reason,r.minutes,r.expires,s.name secret,us.username requester
           FROM requests r JOIN secrets s ON s.id=r.secret_id JOIN users us ON us.id=r.user_id """
    with db() as c:
        if scope == "pending" and u["role"] in ("approver", "admin"):
            rows = c.execute(q + "WHERE r.status='pending'").fetchall()
        else:
            rows = c.execute(q + "WHERE r.user_id=? ORDER BY r.id DESC", (u["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/requests/{rid}/{decision}")
def decide(rid: int, decision: str, u=Depends(need("approver", "admin"))):
    if decision not in ("approve", "deny"):
        raise HTTPException(400, "approve or deny")
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE id=? AND status='pending'", (rid,)).fetchone()
        if not r:
            raise HTTPException(404, "No pending request")
        if r["user_id"] == u["id"]:
            raise HTTPException(403, "You cannot approve your own request")
        st = "approved" if decision == "approve" else "denied"
        exp = time.time() + r["minutes"] * 60 if st == "approved" else None
        c.execute("UPDATE requests SET status=?,approver_id=?,expires=? WHERE id=?",
                  (st, u["id"], exp, rid))
    audit(u["username"], f"request_{st}", f"request #{rid}")
    return {"status": st}

@app.post("/api/reveal/{rid}")
def reveal(rid: int, u=Depends(current_user)):
    sealed_check()
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE id=? AND user_id=?", (rid, u["id"])).fetchone()
        if not r or r["status"] != "approved" or time.time() > (r["expires"] or 0):
            if r and r["status"] == "approved":
                c.execute("UPDATE requests SET status='expired' WHERE id=?", (rid,))
            raise HTTPException(403, "No valid approved checkout")
        s = c.execute("SELECT * FROM secrets WHERE id=?", (r["secret_id"],)).fetchone()
    aad = str(s["id"]).encode()
    value = dec(dec(MK, s["wrapped_dek"], aad), s["ciphertext"], aad).decode()
    audit(u["username"], "secret_revealed", f"{s['name']} (request #{rid})")
    return {"name": s["name"], "account": s["account"], "target": s["target"], "value": value,
            "valid_until": r["expires"]}

@app.get("/api/audit")
def get_audit(u=Depends(need("admin"))):
    with db() as c:
        rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return [dict(r) for r in rows]

@app.get("/api/audit/verify")
def verify_audit(u=Depends(need("admin"))):
    prev = "0" * 64
    with db() as c:
        for r in c.execute("SELECT * FROM audit ORDER BY id"):
            h = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest()
            if r["prev"] != prev or r["hash"] != h:
                return {"intact": False, "broken_at": r["id"]}
            prev = r["hash"]
    return {"intact": True}


# ---------- minimal UI ----------
UI = """<!doctype html><html><head><meta charset=utf-8><title>MiniPAM</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>body{font:15px system-ui;max-width:900px;margin:2em auto;padding:0 1em;color:#222}
input,select,button{padding:7px;margin:3px;font:inherit}button{cursor:pointer}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left}
.card{border:1px solid #ccc;border-radius:8px;padding:1em;margin:1em 0}code{background:#eee;padding:2px 5px}
#msg{color:#b00}</style></head><body><h2>MiniPAM</h2><div id=msg></div><div id=app></div>
<script>
let T=null,ROLE=null;const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(p,m='GET',b){const r=await fetch('/api'+p,{method:m,headers:{'Content-Type':'application/json',...(T?{Authorization:'Bearer '+T}:{})},body:b?JSON.stringify(b):undefined});
const j=await r.json().catch(()=>({}));if(!r.ok){$('#msg').textContent=j.detail||r.status;throw j}$('#msg').textContent='';return j}
async function start(){const s=await api('/status');
if(s.sealed){$('#app').innerHTML='<div class=card><h3>Vault is sealed</h3><input id=pp type=password placeholder="Unseal passphrase"><button onclick="unseal()">Unseal</button></div>'}
else if(!T){$('#app').innerHTML='<div class=card><h3>Login</h3><input id=u placeholder=username><input id=p type=password placeholder=password><input id=o placeholder="MFA code"><button onclick="login()">Login</button></div>'}
else main()}
async function unseal(){await api('/unseal','POST',{passphrase:$('#pp').value});start()}
async function login(){const j=await api('/login','POST',{username:$('#u').value,password:$('#p').value,otp:$('#o').value});T=j.token;ROLE=j.role;start()}
async function main(){const sec=await api('/secrets'),mine=await api('/requests');let h='<p>Role: <b>'+esc(ROLE)+'</b></p>';
h+='<div class=card><h3>Secrets</h3><table><tr><th>Name<th>Target<th>Account<th></tr>'+sec.map(s=>`<tr><td>${esc(s.name)}<td>${esc(s.target)}<td>${esc(s.account)}<td><button onclick="reqAcc(${s.id})">Request access</button>`).join('')+'</table></div>';
h+='<div class=card><h3>My requests</h3><table><tr><th>#<th>Secret<th>Status<th>Reason<th></tr>'+mine.map(r=>`<tr><td>${r.id}<td>${esc(r.secret)}<td>${esc(r.status)}<td>${esc(r.reason)}<td>${r.status=='approved'?`<button onclick="rev(${r.id})">Reveal</button>`:''}`).join('')+'</table><pre id=out></pre></div>';
if(ROLE!='user'){const pen=await api('/requests?scope=pending');h+='<div class=card><h3>Pending approvals</h3><table>'+pen.map(r=>`<tr><td>${r.id}<td>${esc(r.requester)}<td>${esc(r.secret)}<td>${r.minutes}m<td>${esc(r.reason)}<td><button onclick="dec(${r.id},'approve')">Approve</button><button onclick="dec(${r.id},'deny')">Deny</button>`).join('')+'</table></div>'}
if(ROLE=='admin'){h+='<div class=card><h3>Admin</h3><b>Add secret</b><br><input id=n placeholder=name><input id=t placeholder="target host"><input id=a placeholder=account><input id=v type=password placeholder=password><button onclick="addS()">Save</button><br><b>Add user</b><br><input id=nu placeholder=username><input id=np type=password placeholder="password (12+)"><select id=nr><option>user<option>approver<option>admin</select><button onclick="addU()">Create</button><br><button onclick="aud()">View audit log</button><button onclick="ver()">Verify audit chain</button><button onclick="api(\\'/seal\\',\\'POST\\').then(()=>{T=null;start()})">Seal vault</button><pre id=adm></pre></div>'}
$('#app').innerHTML=h}
async function reqAcc(id){const reason=prompt('Reason for access?');if(!reason)return;await api('/requests','POST',{secret_id:id,reason,minutes:30});main()}
async function dec(id,d){await api('/requests/'+id+'/'+d,'POST');main()}
async function rev(id){const j=await api('/reveal/'+id,'POST');$('#out').textContent=j.account+'@'+j.target+' : '+j.value+'\\n(valid until '+new Date(j.valid_until*1000).toLocaleTimeString()+')'}
async function addS(){await api('/secrets','POST',{name:$('#n').value,target:$('#t').value,account:$('#a').value,value:$('#v').value});main()}
async function addU(){const j=await api('/users','POST',{username:$('#nu').value,password:$('#np').value,role:$('#nr').value});$('#adm').textContent='Give this MFA secret to the user: '+j.mfa_secret}
async function aud(){const j=await api('/audit');$('#adm').textContent=j.map(r=>new Date(r.ts*1000).toISOString()+' '+r.actor+' '+r.action+' '+r.detail).join('\\n')}
async function ver(){$('#adm').textContent=JSON.stringify(await api('/audit/verify'))}
start()</script></body></html>"""

@app.get("/", response_class=HTMLResponse)
def ui():
    return UI


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "init":
        init_vault()
    elif len(sys.argv) > 1 and sys.argv[1] == "serve":
        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=8000)
    else:
        print(__doc__)
