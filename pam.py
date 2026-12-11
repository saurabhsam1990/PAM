"""MiniPAM v2 - multi-tenant privileged access vault with SSO (OIDC/SAML) and subscription plans.
  python pam.py init    # create vault (unseal passphrase)
  python pam.py serve   # http://127.0.0.1:8000  (PAM_BASE_URL for production, PAM_PASSPHRASE to auto-unseal)
"""
import os, sys, re, json, time, hmac, hashlib, secrets, sqlite3, getpass, threading
from urllib.parse import urlencode
import httpx, pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel

DB = os.environ.get("PAM_DB", "pam.db")
BASE = os.environ.get("PAM_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
HERE = os.path.dirname(os.path.abspath(__file__))
SESSION_TTL, MAX_FAILS, LOCK_SECS = 3600, 5, 300
PLANS = {  # price in INR/month
    "free": dict(price=0, users=3, secrets=10, sso=[]),
    "pro": dict(price=999, users=25, secrets=200, sso=["oidc"]),
    "business": dict(price=2999, users=10**6, secrets=10**6, sso=["oidc", "saml"]),
}
MK = None
LOCK = threading.Lock()
FAILS, STATES = {}, {}

# ---------- crypto ----------
def kdf(pw, salt): return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(pw.encode())
def enc(k, d, aad): n = os.urandom(12); return n + AESGCM(k).encrypt(n, d, aad)
def dec(k, b, aad): return AESGCM(k).decrypt(b[:12], b[12:], aad)
def hash_pw(pw): s = os.urandom(16); return s.hex() + ":" + kdf(pw, s).hex()
def check_pw(pw, st):
    if ":" not in st: return False
    s, h = st.split(":"); return hmac.compare_digest(kdf(pw, bytes.fromhex(s)).hex(), h)

# ---------- db ----------
def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);
CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY, name TEXT, slug TEXT UNIQUE, plan TEXT DEFAULT 'free', sso BLOB, created REAL);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, org_id INT, email TEXT, name TEXT, pw TEXT, role TEXT, totp TEXT,
  active INTEGER DEFAULT 1, via_sso INTEGER DEFAULT 0, UNIQUE(org_id,email));
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INT, expires REAL);
CREATE TABLE IF NOT EXISTS secrets(id INTEGER PRIMARY KEY, org_id INT, name TEXT, target TEXT, account TEXT,
  wrapped_dek BLOB, ciphertext BLOB, created REAL, UNIQUE(org_id,name));
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, org_id INT, secret_id INT, user_id INT, reason TEXT,
  minutes INT, status TEXT, approver_id INT, created REAL, expires REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, org_id INT, ts REAL, actor TEXT, action TEXT, detail TEXT, prev TEXT, hash TEXT);
"""

def audit(org_id, actor, action, detail=""):
    with LOCK, db() as c:
        r = c.execute("SELECT hash FROM audit WHERE org_id=? ORDER BY id DESC LIMIT 1", (org_id,)).fetchone()
        prev, ts = (r["hash"] if r else "0" * 64), time.time()
        h = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()
        c.execute("INSERT INTO audit(org_id,ts,actor,action,detail,prev,hash) VALUES(?,?,?,?,?,?,?)",
                  (org_id, ts, actor, action, detail, prev, h))

def init_vault():
    if os.path.exists(DB): sys.exit("Vault already exists.")
    pw = os.environ.get("PAM_PASSPHRASE") or getpass.getpass("Vault unseal passphrase (12+ chars): ")
    if len(pw) < 12: sys.exit("Passphrase too short.")
    with db() as c:
        c.executescript(SCHEMA)
        salt = os.urandom(16)
        c.execute("INSERT INTO meta VALUES('salt',?)", (salt,))
        c.execute("INSERT INTO meta VALUES('wrapped_mk',?)", (enc(kdf(pw, salt), os.urandom(32), b"mk"),))
    print("Vault created. Now run: python pam.py serve  and open", BASE)

def do_unseal(pw):
    global MK
    with db() as c:
        salt = c.execute("SELECT v FROM meta WHERE k='salt'").fetchone()["v"]
        w = c.execute("SELECT v FROM meta WHERE k='wrapped_mk'").fetchone()["v"]
    MK = dec(kdf(pw, salt), w, b"mk")

# ---------- auth ----------
app = FastAPI(title="MiniPAM")

def sealed_check():
    if MK is None: raise HTTPException(503, "Vault is sealed")

def new_session(uid):
    tok = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), uid, time.time() + SESSION_TTL))
    return tok

def current_user(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401, "Not authenticated")
    th = hashlib.sha256(authorization[7:].encode()).hexdigest()
    with db() as c:
        r = c.execute("""SELECT u.*, o.plan, o.name org_name, o.slug FROM sessions s JOIN users u ON u.id=s.user_id
                         JOIN orgs o ON o.id=u.org_id WHERE s.token_hash=? AND s.expires>? AND u.active=1""",
                      (th, time.time())).fetchone()
    if not r: raise HTTPException(401, "Session expired")
    return dict(r)

def need(*roles):
    def dep(u=Depends(current_user)):
        if u["role"] not in roles: raise HTTPException(403, "Your role cannot do this")
        return u
    return dep

ADMINS = ("owner", "admin")
def count(table, org_id, extra=""):
    with db() as c: return c.execute(f"SELECT COUNT(*) n FROM {table} WHERE org_id=? {extra}", (org_id,)).fetchone()["n"]

def check_limit(u, what):
    lim = PLANS[u["plan"]][what]
    if count(what, u["org_id"], "AND active=1" if what == "users" else "") >= lim:
        raise HTTPException(402, f"{u['plan'].title()} plan allows {lim} {what}. Upgrade in Billing.")

class Unseal(BaseModel): passphrase: str
class Signup(BaseModel): org: str; name: str; email: str; password: str
class Login(BaseModel): org: str; email: str; password: str; otp: str
class NewUser(BaseModel): email: str; name: str; password: str; role: str
class UserEdit(BaseModel): role: str | None = None; active: bool | None = None
class NewSecret(BaseModel): name: str; target: str; account: str; value: str
class NewReq(BaseModel): secret_id: int; reason: str; minutes: int = 30
class SSOCfg(BaseModel):
    type: str; domains: str
    issuer: str = ""; client_id: str = ""; client_secret: str = ""
    idp_entity: str = ""; idp_sso_url: str = ""; idp_cert: str = ""
class PlanChange(BaseModel): plan: str

@app.get("/api/status")
def status(): return {"sealed": MK is None}

@app.post("/api/unseal")
def unseal(b: Unseal):
    try: do_unseal(b.passphrase)
    except Exception: raise HTTPException(403, "Wrong passphrase")
    return {"sealed": False}

@app.post("/api/signup")
def signup(b: Signup):
    if len(b.password) < 12: raise HTTPException(400, "Password needs 12+ characters")
    slug = re.sub(r"[^a-z0-9]+", "-", b.org.lower()).strip("-")
    if not slug: raise HTTPException(400, "Invalid company name")
    totp = pyotp.random_base32()
    try:
        with db() as c:
            oid = c.execute("INSERT INTO orgs(name,slug,created) VALUES(?,?,?)", (b.org, slug, time.time())).lastrowid
            c.execute("INSERT INTO users(org_id,email,name,pw,role,totp) VALUES(?,?,?,?,?,?)",
                      (oid, b.email.lower(), b.name, hash_pw(b.password), "owner", totp))
    except sqlite3.IntegrityError: raise HTTPException(409, "That company name is taken")
    audit(oid, b.email, "org_created", b.org)
    return {"slug": slug, "mfa_secret": totp, "uri": pyotp.TOTP(totp).provisioning_uri(b.email, issuer_name="MiniPAM")}

@app.post("/api/login")
def login(b: Login):
    key = (b.org, b.email.lower()); n, t0 = FAILS.get(key, (0, 0))
    if n >= MAX_FAILS and time.time() - t0 < LOCK_SECS: raise HTTPException(429, "Too many attempts. Try again in 5 minutes")
    with db() as c:
        u = c.execute("SELECT u.* FROM users u JOIN orgs o ON o.id=u.org_id WHERE o.slug=? AND u.email=? AND u.active=1 AND u.via_sso=0",
                      (b.org, b.email.lower())).fetchone()
    if not (u and check_pw(b.password, u["pw"]) and pyotp.TOTP(u["totp"]).verify(b.otp, valid_window=1)):
        FAILS[key] = (n + 1 if time.time() - t0 < LOCK_SECS else 1, t0 if n and time.time() - t0 < LOCK_SECS else time.time())
        if u: audit(u["org_id"], b.email, "login_failed")
        raise HTTPException(401, "Wrong company, email, password or MFA code")
    FAILS.pop(key, None); audit(u["org_id"], u["email"], "login")
    return {"token": new_session(u["id"])}

@app.get("/api/me")
def me(u=Depends(current_user)):
    return {k: u[k] for k in ("email", "name", "role", "plan", "org_name", "slug")} | {"features": PLANS[u["plan"]]["sso"]}

# ---------- users ----------
@app.get("/api/users")
def list_users(u=Depends(need(*ADMINS))):
    with db() as c:
        return [dict(r) for r in c.execute("SELECT id,email,name,role,active,via_sso FROM users WHERE org_id=?", (u["org_id"],))]

@app.post("/api/users")
def add_user(b: NewUser, u=Depends(need(*ADMINS))):
    if b.role not in ("admin", "approver", "user") or len(b.password) < 12: raise HTTPException(400, "Bad role or password shorter than 12")
    check_limit(u, "users"); totp = pyotp.random_base32()
    try:
        with db() as c:
            c.execute("INSERT INTO users(org_id,email,name,pw,role,totp) VALUES(?,?,?,?,?,?)",
                      (u["org_id"], b.email.lower(), b.name, hash_pw(b.password), b.role, totp))
    except sqlite3.IntegrityError: raise HTTPException(409, "User already exists")
    audit(u["org_id"], u["email"], "user_added", f"{b.email}:{b.role}")
    return {"mfa_secret": totp, "uri": pyotp.TOTP(totp).provisioning_uri(b.email, issuer_name="MiniPAM")}

@app.patch("/api/users/{uid}")
def edit_user(uid: int, b: UserEdit, u=Depends(need(*ADMINS))):
    with db() as c:
        t = c.execute("SELECT * FROM users WHERE id=? AND org_id=?", (uid, u["org_id"])).fetchone()
        if not t or t["role"] == "owner" or uid == u["id"]: raise HTTPException(403, "Cannot change this user")
        if b.role in ("admin", "approver", "user"): c.execute("UPDATE users SET role=? WHERE id=?", (b.role, uid))
        if b.active is not None:
            if b.active: check_limit(u, "users")
            c.execute("UPDATE users SET active=? WHERE id=?", (int(b.active), uid))
            if not b.active: c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    audit(u["org_id"], u["email"], "user_changed", f"{t['email']} {b.model_dump(exclude_none=True)}")
    return {"ok": True}

# ---------- secrets ----------
@app.post("/api/secrets")
def add_secret(b: NewSecret, u=Depends(need(*ADMINS))):
    sealed_check(); check_limit(u, "secrets"); dek = os.urandom(32)
    try:
        with db() as c:
            sid = c.execute("INSERT INTO secrets(org_id,name,target,account,wrapped_dek,ciphertext,created) VALUES(?,?,?,?,?,?,?)",
                            (u["org_id"], b.name, b.target, b.account, b"", b"", time.time())).lastrowid
            aad = f"{u['org_id']}:{sid}".encode()
            c.execute("UPDATE secrets SET wrapped_dek=?, ciphertext=? WHERE id=?", (enc(MK, dek, aad), enc(dek, b.value.encode(), aad), sid))
    except sqlite3.IntegrityError: raise HTTPException(409, "A secret with that name exists")
    audit(u["org_id"], u["email"], "secret_added", b.name)
    return {"id": sid}

@app.get("/api/secrets")
def list_secrets(u=Depends(current_user)):
    with db() as c:
        return [dict(r) for r in c.execute("SELECT id,name,target,account,created FROM secrets WHERE org_id=?", (u["org_id"],))]

@app.delete("/api/secrets/{sid}")
def del_secret(sid: int, u=Depends(need(*ADMINS))):
    with db() as c:
        s = c.execute("SELECT name FROM secrets WHERE id=? AND org_id=?", (sid, u["org_id"])).fetchone()
        if not s: raise HTTPException(404, "Not found")
        c.execute("DELETE FROM secrets WHERE id=?", (sid,))
    audit(u["org_id"], u["email"], "secret_deleted", s["name"]); return {"ok": True}

# ---------- checkout workflow ----------
@app.post("/api/requests")
def request_access(b: NewReq, u=Depends(current_user)):
    if not 1 <= b.minutes <= 240 or not b.reason.strip(): raise HTTPException(400, "Give a reason and 1-240 minutes")
    with db() as c:
        s = c.execute("SELECT name FROM secrets WHERE id=? AND org_id=?", (b.secret_id, u["org_id"])).fetchone()
        if not s: raise HTTPException(404, "No such secret")
        rid = c.execute("INSERT INTO requests(org_id,secret_id,user_id,reason,minutes,status,created) VALUES(?,?,?,?,?,'pending',?)",
                        (u["org_id"], b.secret_id, u["id"], b.reason, b.minutes, time.time())).lastrowid
    audit(u["org_id"], u["email"], "access_requested", f"{s['name']} {b.minutes}m: {b.reason}")
    return {"id": rid}

@app.get("/api/requests")
def list_requests(scope: str = "mine", u=Depends(current_user)):
    q = """SELECT r.id,r.status,r.reason,r.minutes,r.expires,r.created,s.name secret,us.email requester FROM requests r
           JOIN secrets s ON s.id=r.secret_id JOIN users us ON us.id=r.user_id WHERE r.org_id=? """
    with db() as c:
        if scope == "pending" and u["role"] in ("owner", "admin", "approver"):
            rows = c.execute(q + "AND r.status='pending' ORDER BY r.id DESC", (u["org_id"],)).fetchall()
        else: rows = c.execute(q + "AND r.user_id=? ORDER BY r.id DESC LIMIT 50", (u["org_id"], u["id"])).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/requests/{rid}/{decision}")
def decide(rid: int, decision: str, u=Depends(need("owner", "admin", "approver"))):
    if decision not in ("approve", "deny"): raise HTTPException(400, "approve or deny")
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE id=? AND org_id=? AND status='pending'", (rid, u["org_id"])).fetchone()
        if not r: raise HTTPException(404, "No pending request")
        if r["user_id"] == u["id"]: raise HTTPException(403, "You cannot approve your own request")
        st = "approved" if decision == "approve" else "denied"
        c.execute("UPDATE requests SET status=?,approver_id=?,expires=? WHERE id=?",
                  (st, u["id"], time.time() + r["minutes"] * 60 if st == "approved" else None, rid))
    audit(u["org_id"], u["email"], f"request_{st}", f"#{rid}"); return {"status": st}

@app.post("/api/reveal/{rid}")
def reveal(rid: int, u=Depends(current_user)):
    sealed_check()
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE id=? AND user_id=? AND org_id=?", (rid, u["id"], u["org_id"])).fetchone()
        if not r or r["status"] != "approved" or time.time() > (r["expires"] or 0):
            if r and r["status"] == "approved": c.execute("UPDATE requests SET status='expired' WHERE id=?", (rid,))
            raise HTTPException(403, "No valid approved checkout")
        s = c.execute("SELECT * FROM secrets WHERE id=?", (r["secret_id"],)).fetchone()
    aad = f"{u['org_id']}:{s['id']}".encode()
    val = dec(dec(MK, s["wrapped_dek"], aad), s["ciphertext"], aad).decode()
    audit(u["org_id"], u["email"], "secret_revealed", f"{s['name']} #{rid}")
    return {"name": s["name"], "account": s["account"], "target": s["target"], "value": val, "valid_until": r["expires"]}

# ---------- dashboard, audit, billing ----------
@app.get("/api/dashboard")
def dashboard(u=Depends(current_user)):
    o, p, since = u["org_id"], PLANS[u["plan"]], time.time() - 7 * 86400
    with db() as c:
        ev = [dict(r) for r in c.execute("SELECT ts,actor,action,detail FROM audit WHERE org_id=? ORDER BY id DESC LIMIT 8", (o,))]
        days = {}
        for r in c.execute("SELECT ts FROM audit WHERE org_id=? AND ts>? AND action='secret_revealed'", (o, since)):
            d = time.strftime("%a", time.localtime(r["ts"])); days[d] = days.get(d, 0) + 1
        pend = c.execute("SELECT COUNT(*) n FROM requests WHERE org_id=? AND status='pending'", (o,)).fetchone()["n"]
        fails = c.execute("SELECT COUNT(*) n FROM audit WHERE org_id=? AND ts>? AND action='login_failed'", (o, since)).fetchone()["n"]
    labels = [time.strftime("%a", time.localtime(time.time() - i * 86400)) for i in range(6, -1, -1)]
    return {"users": count("users", o, "AND active=1"), "secrets": count("secrets", o), "pending": pend, "failed_logins": fails,
            "limits": {"users": p["users"], "secrets": p["secrets"]}, "plan": u["plan"],
            "chart": [{"d": d, "n": days.get(d, 0)} for d in labels], "events": ev}

@app.get("/api/audit")
def get_audit(u=Depends(need(*ADMINS))):
    with db() as c: return [dict(r) for r in c.execute("SELECT ts,actor,action,detail FROM audit WHERE org_id=? ORDER BY id DESC LIMIT 200", (u["org_id"],))]

@app.get("/api/audit/verify")
def verify_audit(u=Depends(need(*ADMINS))):
    prev = "0" * 64
    with db() as c:
        for r in c.execute("SELECT * FROM audit WHERE org_id=? ORDER BY id", (u["org_id"],)):
            h = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode()).hexdigest()
            if r["prev"] != prev or r["hash"] != h: return {"intact": False, "broken_at": r["id"]}
            prev = r["hash"]
    return {"intact": True}

@app.get("/api/plans")
def plans(): return PLANS

@app.post("/api/billing/plan")
def change_plan(b: PlanChange, u=Depends(need("owner"))):
    # DEMO MODE: switches plan immediately. For real billing, create a Razorpay/Stripe checkout here and
    # only change the plan inside their signed payment webhook.
    if b.plan not in PLANS: raise HTTPException(400, "Unknown plan")
    if count("users", u["org_id"], "AND active=1") > PLANS[b.plan]["users"] or count("secrets", u["org_id"]) > PLANS[b.plan]["secrets"]:
        raise HTTPException(400, "You have more users or secrets than that plan allows")
    with db() as c: c.execute("UPDATE orgs SET plan=? WHERE id=?", (b.plan, u["org_id"]))
    audit(u["org_id"], u["email"], "plan_changed", b.plan); return {"plan": b.plan}

# ---------- SSO ----------
def get_sso(slug, kind):
    sealed_check()
    with db() as c: o = c.execute("SELECT * FROM orgs WHERE slug=?", (slug,)).fetchone()
    if not o or not o["sso"]: raise HTTPException(404, "SSO is not set up for this company")
    cfg = json.loads(dec(MK, o["sso"], f"sso:{o['id']}".encode()))
    if cfg["type"] != kind or kind not in PLANS[o["plan"]]["sso"]: raise HTTPException(403, "SSO type not available on this plan")
    return dict(o), cfg

@app.put("/api/sso")
def set_sso(b: SSOCfg, u=Depends(need(*ADMINS))):
    sealed_check()
    if b.type not in PLANS[u["plan"]]["sso"]: raise HTTPException(402, f"{b.type.upper()} SSO is not included in the {u['plan']} plan")
    if not b.domains.strip(): raise HTTPException(400, "List the allowed email domains")
    cfg = b.model_dump(); cfg["domains"] = [d.strip().lower() for d in b.domains.split(",") if d.strip()]
    with db() as c: c.execute("UPDATE orgs SET sso=? WHERE id=?", (enc(MK, json.dumps(cfg).encode(), f"sso:{u['org_id']}".encode()), u["org_id"]))
    audit(u["org_id"], u["email"], "sso_configured", b.type)
    return {"login_url": f"{BASE}/sso/{b.type}/{u['slug']}/login", "redirect_uri": f"{BASE}/sso/oidc/callback",
            "saml_acs": f"{BASE}/sso/saml/{u['slug']}/acs", "saml_metadata": f"{BASE}/sso/saml/{u['slug']}/metadata"}

def sso_login_user(o, cfg, email):
    email = email.lower()
    if email.split("@")[-1] not in cfg["domains"]: raise HTTPException(403, "Your email domain is not allowed for this company")
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE org_id=? AND email=?", (o["id"], email)).fetchone()
    if not u:
        if count("users", o["id"], "AND active=1") >= PLANS[o["plan"]]["users"]: raise HTTPException(402, "User limit reached for this plan")
        with db() as c:
            uid = c.execute("INSERT INTO users(org_id,email,name,pw,role,totp,via_sso) VALUES(?,?,?,?,?,?,1)",
                            (o["id"], email, email.split("@")[0], "", "user", "")).lastrowid
        audit(o["id"], email, "sso_user_created")
    elif not u["active"]: raise HTTPException(403, "Account disabled")
    else: uid = u["id"]
    audit(o["id"], email, "sso_login")
    return RedirectResponse(f"{BASE}/#sso={new_session(uid)}")

@app.get("/sso/oidc/{slug}/login")
def oidc_login(slug: str):
    o, cfg = get_sso(slug, "oidc")
    meta = httpx.get(cfg["issuer"].rstrip("/") + "/.well-known/openid-configuration", timeout=10).json()
    st = secrets.token_urlsafe(16); STATES[st] = (slug, time.time())
    q = urlencode(dict(client_id=cfg["client_id"], response_type="code", scope="openid email profile",
                       redirect_uri=f"{BASE}/sso/oidc/callback", state=st))
    return RedirectResponse(meta["authorization_endpoint"] + "?" + q)

@app.get("/sso/oidc/callback")
def oidc_callback(code: str, state: str):
    slug, t = STATES.pop(state, (None, 0))
    if not slug or time.time() - t > 600: raise HTTPException(400, "Login expired. Start again")
    o, cfg = get_sso(slug, "oidc")
    meta = httpx.get(cfg["issuer"].rstrip("/") + "/.well-known/openid-configuration", timeout=10).json()
    tok = httpx.post(meta["token_endpoint"], timeout=10, data=dict(grant_type="authorization_code", code=code,
                     redirect_uri=f"{BASE}/sso/oidc/callback", client_id=cfg["client_id"], client_secret=cfg["client_secret"]))
    if tok.status_code != 200: raise HTTPException(401, "Identity provider rejected the login")
    info = httpx.get(meta["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok.json()["access_token"]}, timeout=10).json()
    if not info.get("email") or info.get("email_verified") is False: raise HTTPException(401, "Verified email required")
    return sso_login_user(o, cfg, info["email"])

def saml_auth(slug, cfg, req, form=None):
    try:
        from onelogin.saml2.auth import OneLogin_Saml2_Auth
    except ImportError: raise HTTPException(501, "SAML needs: pip install python3-saml")
    st = {"strict": True, "sp": {"entityId": f"{BASE}/sso/saml/{slug}/metadata",
          "assertionConsumerService": {"url": f"{BASE}/sso/saml/{slug}/acs", "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
          "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
          "idp": {"entityId": cfg["idp_entity"], "x509cert": cfg["idp_cert"],
                  "singleSignOnService": {"url": cfg["idp_sso_url"], "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"}}}
    host = BASE.split("://")[1]
    r = {"https": "on" if BASE.startswith("https") else "off", "http_host": host.split(":")[0],
         "server_port": host.split(":")[1] if ":" in host else ("443" if BASE.startswith("https") else "80"),
         "script_name": req.url.path, "get_data": {}, "post_data": form or {}}
    return OneLogin_Saml2_Auth(r, st), st

@app.get("/sso/saml/{slug}/login")
def saml_login(slug: str, request: Request):
    o, cfg = get_sso(slug, "saml"); auth, _ = saml_auth(slug, cfg, request)
    return RedirectResponse(auth.login())

@app.post("/sso/saml/{slug}/acs")
async def saml_acs(slug: str, request: Request):
    o, cfg = get_sso(slug, "saml"); form = dict(await request.form()); auth, _ = saml_auth(slug, cfg, request, form)
    auth.process_response()
    if auth.get_errors() or not auth.is_authenticated(): raise HTTPException(401, "SAML login failed")
    return sso_login_user(o, cfg, auth.get_nameid())

@app.get("/sso/saml/{slug}/metadata")
def saml_meta(slug: str, request: Request):
    o, cfg = get_sso(slug, "saml"); _, st = saml_auth(slug, cfg, request)
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    return Response(OneLogin_Saml2_Settings(st, sp_validation_only=True).get_sp_metadata(), media_type="text/xml")

@app.get("/", response_class=HTMLResponse)
def ui(): return open(os.path.join(HERE, "ui.html"), encoding="utf-8").read()

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "init": init_vault()
    elif len(sys.argv) > 1 and sys.argv[1] == "serve":
        import uvicorn
        if os.environ.get("PAM_PASSPHRASE"): do_unseal(os.environ["PAM_PASSPHRASE"])
        uvicorn.run(app, host="127.0.0.1", port=8000)
    else: print(__doc__)
