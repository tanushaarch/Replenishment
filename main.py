import sqlite3, secrets, hashlib, hmac, csv, io, statistics, traceback
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Cookie, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "app.db"
RAW_DIR = DATA_DIR / "raw_uploads"
RAW_DIR.mkdir(exist_ok=True)
TTL = 12
app = FastAPI()

def get_db():
    c = sqlite3.connect(DB_PATH, timeout=60)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c

def init_db():
    c = get_db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS rows_t (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        so_date TEXT, so_week TEXT, so_month TEXT,
        con_date TEXT, con_week TEXT, con_month TEXT,
        supplier TEXT, store TEXT, city TEXT,
        entity_raw TEXT, entity_group TEXT,
        is_pvt_label INTEGER, so_status TEXT,
        is_pending INTEGER, is_cancelled INTEGER, is_jit INTEGER, is_auto INTEGER,
        criticality TEXT, po_type TEXT,
        processed_qty REAL, pushback_qty REAL, distinct_count REAL, pvt_label_qty REAL,
        proc_tat_hours REAL, grn_tat_hours REAL,
        so_created_at TEXT, consignment_created_at TEXT, grn_created_at TEXT,
        order_id TEXT, batch_id TEXT
    );
    CREATE INDEX IF NOT EXISTS i1 ON rows_t(so_date);
    CREATE INDEX IF NOT EXISTS i2 ON rows_t(so_week);
    CREATE INDEX IF NOT EXISTS i3 ON rows_t(so_month);
    CREATE TABLE IF NOT EXISTS uploads (id INTEGER PRIMARY KEY AUTOINCREMENT, batch_id TEXT, filename TEXT, uploaded_by TEXT, uploaded_at TEXT, row_count INTEGER, skipped_count INTEGER, min_date TEXT, max_date TEXT);
    CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER DEFAULT 0);
    """)
    c.commit()
    if c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] == 0:
        s = secrets.token_hex(16)
        c.execute("INSERT INTO users (username,password_hash,salt,role,created_at) VALUES (?,?,?,?,?)",
                   ("admin", pw_hash("changeme123", s), s, "admin", datetime.utcnow().isoformat()))
        c.commit()
        print("Default admin -> admin / changeme123")
    if c.execute("SELECT COUNT(*) n FROM meta").fetchone()["n"] == 0:
        c.execute("INSERT INTO meta (id,version) VALUES (1,0)")
        c.commit()
    c.close()

def bump():
    c = get_db()
    c.execute("UPDATE meta SET version=version+1 WHERE id=1")
    c.commit(); c.close()

def pw_hash(p, s):
    return hashlib.pbkdf2_hmac("sha256", p.encode(), s.encode(), 200000).hex()

def pw_ok(p, s, h):
    return hmac.compare_digest(pw_hash(p, s), h)

def new_session(uid):
    t = secrets.token_urlsafe(32)
    e = (datetime.utcnow() + timedelta(hours=TTL)).isoformat()
    c = get_db()
    c.execute("INSERT INTO sessions (token,user_id,expires_at) VALUES (?,?,?)", (t, uid, e))
    c.commit(); c.close()
    return t

def cur_user(session: Optional[str] = Cookie(default=None)):
    if not session: return None
    c = get_db()
    r = c.execute("SELECT u.id,u.username,u.role,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?", (session,)).fetchone()
    c.close()
    if not r or datetime.fromisoformat(r["expires_at"]) < datetime.utcnow(): return None
    return {"id": r["id"], "username": r["username"], "role": r["role"]}

def need_login(session: Optional[str] = Cookie(default=None)):
    u = cur_user(session)
    if not u: raise HTTPException(401, "Not authenticated")
    return u

def need_admin(session: Optional[str] = Cookie(default=None)):
    u = need_login(session)
    if u["role"] != "admin": raise HTTPException(403, "Admin required")
    return u

FMTS = ["%m/%d/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y", "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M", "%d-%m-%Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y"]

def pdt(s):
    if not s: return None
    s = str(s).strip()
    if s in ("", "nan", "NaT", "None", "null"): return None
    for f in FMTS:
        try: return datetime.strptime(s, f)
        except: pass
    try: return datetime.fromisoformat(s)
    except: return None

def dhrs(a, b):
    if a is None or b is None: return None
    d = (b - a).total_seconds() / 3600.0
    return round(d, 4) if 0 <= d <= 99999 else None

def wkey(d):
    return (d - timedelta(days=(d.weekday() + 1) % 7)).strftime("%Y-%m-%d")

def tofloat(v, d=0.0):
    if v is None: return d
    s = str(v).strip()
    if s in ("", "nan", "NaT", "None"): return d
    try: return float(s.replace(",", ""))
    except: return d

def toboolflag(v):
    return str(v).strip().upper() in ("1", "TRUE", "YES", "Y")

HOSP = {"lfs", "hospital", "hospitals", "lifecraft"}

def grp_entity(ent, cname):
    e = str(ent).strip() if ent else ""
    if e and e.lower() not in ("nan", "none"):
        return "Hospital" if e.lower() in HOSP else e
    cn = str(cname).strip().lower() if cname else ""
    if "slot" in cn or "retail" in cn: return "New Retail Store"
    return "Other"

OK_STATUS = {"shipped", "splitted"}

def parse_csv(content):
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = content.decode(enc); break
        except: text = content.decode("latin-1", errors="replace")
    line1 = text.split("\n")[0]
    delim = "\t" if line1.count("\t") > line1.count(",") else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    out = []
    skipped = 0
    for raw in reader:
        raw = {(k.strip().lstrip("\ufeff") if k else ""): (v.strip() if isinstance(v, str) else (v or "")) for k, v in raw.items()}
        so = pdt(raw.get("so_created_at"))
        if not so:
            skipped += 1
            continue
        con = pdt(raw.get("consignment_created_at"))
        grn = pdt(raw.get("grn_created_at"))
        proc_tat = dhrs(so, con)
        grn_tat = dhrs(so, grn)
        status = (raw.get("so_status") or "").lower().strip()
        is_cancel = status == "cancelled"
        is_pending = (not is_cancel) and (status not in OK_STATUS)
        jit_v = (raw.get("JIT Flag") or "").strip().upper()
        is_jit = 1 if jit_v == "JIT" else 0
        po_type = (raw.get("po_generated_typee") or "").strip()
        auto_v = (raw.get("auto_grn_flag") or "").strip()
        is_auto = 0
        if po_type.lower() == "auto": is_auto = 1
        elif po_type.lower() == "manual": is_auto = 0
        elif toboolflag(auto_v): is_auto = 1
        pvt_v = (raw.get("Pvt label flag") or "").strip().lower()
        is_pvt = 1 if pvt_v in ("1", "true", "yes", "pvt label") else 0
        ent_raw = (raw.get("entity_type") or "").strip()
        cname = (raw.get("customer_name") or "").strip()
        ent_grp = grp_entity(ent_raw, cname)
        out.append({
            "so_date": so.strftime("%Y-%m-%d"), "so_week": wkey(so), "so_month": so.strftime("%Y-%m"),
            "con_date": con.strftime("%Y-%m-%d") if con else None,
            "con_week": wkey(con) if con else None,
            "con_month": con.strftime("%Y-%m") if con else None,
            "supplier": (raw.get("supplier_store") or "Unknown").strip() or "Unknown",
            "store": (raw.get("store") or "Unknown").strip() or "Unknown",
            "city": (raw.get("city") or "Unknown").strip() or "Unknown",
            "entity_raw": ent_raw, "entity_group": ent_grp,
            "is_pvt_label": is_pvt, "so_status": status,
            "is_pending": 1 if is_pending else 0, "is_cancelled": 1 if is_cancel else 0,
            "is_jit": is_jit, "is_auto": is_auto,
            "criticality": (raw.get("criticality_flag") or "").strip(), "po_type": po_type,
            "processed_qty": tofloat(raw.get("processed_sku_quantity")),
            "pushback_qty": tofloat(raw.get("pushback_quantity")),
            "distinct_count": tofloat(raw.get("distinct count")),
            "pvt_label_qty": tofloat(raw.get("Pvt label qty")),
            "proc_tat_hours": proc_tat, "grn_tat_hours": grn_tat,
            "so_created_at": so.isoformat(),
            "consignment_created_at": con.isoformat() if con else None,
            "grn_created_at": grn.isoformat() if grn else None,
            "order_id": (raw.get("supplier_source_order_id") or "").strip(),
        })
    return out, skipped

def avgf(a):
    f = [x for x in a if x is not None]
    return round(statistics.mean(f) * 10) / 10 if f else None

def p80f(a, p=80):
    f = [x for x in a if x is not None]
    if not f: return None
    s = sorted(f); i = p/100*(len(s)-1); lo=int(i); hi=min(lo+1,len(s)-1)
    return round((s[lo]+(s[hi]-s[lo])*(i-lo))*10)/10

def pc(a, b):
    return round(a/b*1000)/10 if b and b > 0 else 0.0

def group(rows, key_fn, total_by_key=None):
    """
    total_by_key: optional dict {key -> total_landing_qty_for_that_key (JIT+Non-JIT)}.
    When provided, jit_pct = this group's qty / total_by_key[key] instead of
    qty/qty (which would always be 100% when `rows` is already JIT-only).
    """
    g = {}
    for r in rows:
        k = key_fn(r) or "Unknown"
        d = g.setdefault(k, {"qty":0.0,"sku":0.0,"pb":0.0,"pvt":0.0,"pendq":0.0,"pendo":set(),"proc":[],"grn":[],"jitq":0.0,"autoq":0.0,"ords":set()})
        d["qty"]+=r["processed_qty"]; d["sku"]+=r["distinct_count"]; d["pb"]+=r["pushback_qty"]; d["pvt"]+=r["pvt_label_qty"]
        if r["order_id"]: d["ords"].add(r["order_id"])
        if r["is_pending"]:
            d["pendq"]+=r["processed_qty"]
            if r["order_id"]: d["pendo"].add(r["order_id"])
        if r["proc_tat_hours"] is not None: d["proc"].append(r["proc_tat_hours"])
        if r["grn_tat_hours"] is not None: d["grn"].append(r["grn_tat_hours"])
        if r["is_jit"]: d["jitq"]+=r["processed_qty"]
        if r["is_auto"]: d["autoq"]+=r["processed_qty"]
    out=[]
    for k,d in g.items():
        dem=d["qty"]+d["pb"]
        if total_by_key is not None:
            denom_total = total_by_key.get(k, d["qty"])
            jit_pct_val = pc(d["qty"], denom_total)  # d["qty"] here IS the jit qty since rows passed in were jit-only
        else:
            jit_pct_val = pc(d["jitq"], d["qty"])
        out.append({"name":k,"qty":d["qty"],"sku":d["sku"],"pushback_qty":d["pb"],"pushback_pct":pc(d["pb"],dem),
                     "pvt_label_qty":d["pvt"],"pvt_label_pct":pc(d["pvt"],d["qty"]),
                     "pending_qty":d["pendq"],"pending_orders":len(d["pendo"]),"orders":len(d["ords"]),
                     "avg_proc_tat":avgf(d["proc"]),"p80_proc_tat":p80f(d["proc"]),"avg_grn_tat":avgf(d["grn"]),
                     "jit_qty":d["jitq"] if total_by_key is None else d["qty"],
                     "jit_pct":jit_pct_val,"auto_pct":pc(d["autoq"],d["qty"])})
    return sorted(out,key=lambda x:-x["qty"])

@app.on_event("startup")
def _start(): init_db()

@app.post("/api/login")
def login(username: str = Form(...), password: str = Form(...)):
    c = get_db()
    r = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    c.close()
    if not r or not pw_ok(password, r["salt"], r["password_hash"]):
        raise HTTPException(401, "Invalid username or password")
    t = new_session(r["id"])
    resp = JSONResponse({"ok": True, "role": r["role"], "username": r["username"]})
    resp.set_cookie("session", t, httponly=True, max_age=TTL*3600, samesite="lax")
    return resp

@app.post("/api/logout")
def logout(session: Optional[str] = Cookie(default=None)):
    if session:
        c = get_db(); c.execute("DELETE FROM sessions WHERE token=?", (session,)); c.commit(); c.close()
    r = JSONResponse({"ok": True}); r.delete_cookie("session"); return r

@app.get("/api/me")
def me(session: Optional[str] = Cookie(default=None)):
    u = cur_user(session)
    if not u: raise HTTPException(401, "Not authenticated")
    return u

@app.get("/api/users")
def users_list(a=Depends(need_admin)):
    c = get_db()
    r = c.execute("SELECT id,username,role,created_at FROM users ORDER BY id").fetchall()
    c.close(); return [dict(x) for x in r]

@app.post("/api/users")
def users_create(username: str = Form(...), password: str = Form(...), role: str = Form(...), a=Depends(need_admin)):
    if role not in ("admin","viewer"): raise HTTPException(400,"bad role")
    s = secrets.token_hex(16)
    c = get_db()
    try:
        c.execute("INSERT INTO users (username,password_hash,salt,role,created_at) VALUES (?,?,?,?,?)",
                   (username, pw_hash(password,s), s, role, datetime.utcnow().isoformat()))
        c.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already exists")
    finally: c.close()
    return {"ok": True}

@app.delete("/api/users/{uid}")
def users_delete(uid: int, a=Depends(need_admin)):
    if uid == a["id"]: raise HTTPException(400, "Cannot delete yourself")
    c = get_db()
    c.execute("DELETE FROM users WHERE id=?", (uid,))
    c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    c.commit(); c.close(); return {"ok": True}

@app.post("/api/upload")
async def upload(file: UploadFile = File(...), mode: str = Form("replace_all"), a=Depends(need_admin)):
    try:
        content = await file.read()
        if not content: raise HTTPException(400, "Empty file")
        rows, skipped = parse_csv(content)
        if not rows: raise HTTPException(400, f"No valid rows. {skipped} skipped (bad so_created_at).")
        bid = secrets.token_hex(8)
        try:
            (RAW_DIR / f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{bid}_{file.filename[:50]}").write_bytes(content)
        except: pass
        dates = sorted({r["so_date"] for r in rows})
        mn, mx = dates[0], dates[-1]
        c = get_db()
        if mode == "replace_all":
            c.execute("DELETE FROM rows_t")
        else:
            c.execute("DELETE FROM rows_t WHERE so_date BETWEEN ? AND ?", (mn, mx))
        c.commit()
        sql = """INSERT INTO rows_t (so_date,so_week,so_month,con_date,con_week,con_month,supplier,store,city,
                  entity_raw,entity_group,is_pvt_label,so_status,is_pending,is_cancelled,is_jit,is_auto,
                  criticality,po_type,processed_qty,pushback_qty,distinct_count,pvt_label_qty,
                  proc_tat_hours,grn_tat_hours,so_created_at,consignment_created_at,grn_created_at,order_id,batch_id)
                  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""
        B = 2000
        for i in range(0, len(rows), B):
            batch = rows[i:i+B]
            c.executemany(sql, [(
                r["so_date"],r["so_week"],r["so_month"],r["con_date"],r["con_week"],r["con_month"],
                r["supplier"],r["store"],r["city"],r["entity_raw"],r["entity_group"],r["is_pvt_label"],
                r["so_status"],r["is_pending"],r["is_cancelled"],r["is_jit"],r["is_auto"],
                r["criticality"],r["po_type"],r["processed_qty"],r["pushback_qty"],r["distinct_count"],
                r["pvt_label_qty"],r["proc_tat_hours"],r["grn_tat_hours"],r["so_created_at"],
                r["consignment_created_at"],r["grn_created_at"],r["order_id"],bid
            ) for r in batch])
            c.commit()
        c.execute("INSERT INTO uploads (batch_id,filename,uploaded_by,uploaded_at,row_count,skipped_count,min_date,max_date) VALUES (?,?,?,?,?,?,?,?)",
                   (bid, file.filename, a["username"], datetime.utcnow().isoformat(), len(rows), skipped, mn, mx))
        c.commit(); c.close()
        bump()
        return {"ok": True, "rows": len(rows), "skipped": skipped, "date_range": [mn, mx], "mode": mode}
    except HTTPException: raise
    except Exception as e:
        print(traceback.format_exc())
        raise HTTPException(500, f"Server error during upload: {str(e)}")

@app.get("/api/version")
def version(u=Depends(need_login)):
    c = get_db()
    v = c.execute("SELECT version FROM meta WHERE id=1").fetchone()
    lu = c.execute("SELECT * FROM uploads ORDER BY id DESC LIMIT 1").fetchone()
    tr = c.execute("SELECT COUNT(*) n FROM rows_t").fetchone()["n"]
    ds = c.execute("SELECT MIN(so_date) mn, MAX(so_date) mx FROM rows_t").fetchone()
    c.close()
    return {"version": v["version"] if v else 0, "total_rows": tr, "min_date": ds["mn"], "max_date": ds["mx"],
            "last_upload": dict(lu) if lu else None}

@app.get("/api/upload-log")
def upload_log(a=Depends(need_admin)):
    c = get_db()
    r = c.execute("SELECT * FROM uploads ORDER BY id DESC LIMIT 30").fetchall()
    c.close(); return [dict(x) for x in r]

def get_rows(c, gran, period, supplier, entity, store, city):
    where, params = ["1=1"], []
    if period:
        col = {"day":"so_date","week":"so_week","month":"so_month"}.get(gran,"so_date")
        where.append(f"{col}=?"); params.append(period)
    if supplier: where.append("supplier=?"); params.append(supplier)
    if entity: where.append("entity_group=?"); params.append(entity)
    if store: where.append("store=?"); params.append(store)
    if city: where.append("city=?"); params.append(city)
    sql = f"SELECT * FROM rows_t WHERE {' AND '.join(where)}"
    return [dict(r) for r in c.execute(sql, params).fetchall()]

@app.get("/api/data")
def data(gran: str = "day", period: str = "", supplier: str = "", entity: str = "", store: str = "", city: str = "", u=Depends(need_login)):
    try:
        c = get_db()
        rows = get_rows(c, gran, period, supplier, entity, store, city)
        def dist(col):
            return sorted({r[col] for r in [dict(x) for x in c.execute(f"SELECT DISTINCT {col} FROM rows_t WHERE {col} IS NOT NULL AND {col}!='' AND {col}!='Unknown'").fetchall()]})
        fm = {"suppliers":dist("supplier"),"entities":dist("entity_group"),"stores":dist("store"),"cities":dist("city"),
              "days":dist("so_date"),"weeks":dist("so_week"),"months":dist("so_month")}
        c.close()
        if not rows: return {"summary": None, "filters_meta": fm}

        jit = [r for r in rows if r["is_jit"]]
        jit_nc = [r for r in rows if r["is_jit"] and not r["is_cancelled"]]
        pend = [r for r in rows if r["is_pending"]]
        auto = [r for r in rows if r["is_auto"]]

        tq = sum(r["processed_qty"] for r in rows)
        tsku = sum(r["distinct_count"] for r in rows)
        tpb = sum(r["pushback_qty"] for r in rows)
        tpvt = sum(r["pvt_label_qty"] for r in rows)
        proc = [r["proc_tat_hours"] for r in rows if r["proc_tat_hours"] is not None]
        grn = [r["grn_tat_hours"] for r in rows if r["grn_tat_hours"] is not None]

        jq = sum(r["processed_qty"] for r in jit)
        jsku = sum(r["distinct_count"] for r in jit)
        jproc = [r["proc_tat_hours"] for r in jit if r["proc_tat_hours"] is not None]
        jgrn = [r["grn_tat_hours"] for r in jit if r["grn_tat_hours"] is not None]
        jpend = [r for r in jit if r["is_pending"]]
        jcreated = sum(r["processed_qty"] for r in jit_nc)
        jpb = sum(r["pushback_qty"] for r in jit)

        summary = {
            "total_qty":tq,"total_sku":tsku,"row_count":len(rows),
            "total_pushback_qty":tpb,"pushback_pct":pc(tpb,tq+tpb),
            "pvt_label_qty":tpvt,"pvt_label_pct":pc(tpvt,tq),
            "pending_qty":sum(r["processed_qty"] for r in pend),"pending_sku":sum(r["distinct_count"] for r in pend),
            "pending_orders":len({r["order_id"] for r in pend if r["order_id"]}),
            "jit_qty":jq,"jit_sku":jsku,"jit_pct":pc(jq,tq),"jit_created_qty":jcreated,"jit_pushback_qty":jpb,
            "jit_pend_qty":sum(r["processed_qty"] for r in jpend),
            "jit_pend_orders":len({r["order_id"] for r in jpend if r["order_id"]}),
            "jit_avg_proc_tat":avgf(jproc),"jit_p80_proc_tat":p80f(jproc),
            "jit_avg_grn_tat":avgf(jgrn),"jit_p80_grn_tat":p80f(jgrn),
            "auto_pct":pc(sum(r["processed_qty"] for r in auto),tq),
            "manual_pct":round(100-pc(sum(r["processed_qty"] for r in auto),tq),1),
            "avg_proc_tat":avgf(proc),"p80_proc_tat":p80f(proc),"avg_grn_tat":avgf(grn),"p80_grn_tat":p80f(grn),
            "proc_tat_sample_count":len(proc),
        }

        now = datetime.utcnow()
        bdefs = [("0-1 days",0,1),("2-3 days",2,3),("4-7 days",4,7),("8-15 days",8,15),("16-30 days",16,30),("30+ days",31,999999)]
        pend_age = []
        for lbl,lo,hi in bdefs:
            b=[]
            for r in pend:
                if not r["so_created_at"]: continue
                try:
                    age=(now-datetime.fromisoformat(r["so_created_at"])).days
                    if lo<=age<=hi: b.append(r)
                except: pass
            pend_age.append({"label":lbl,"qty":sum(r["processed_qty"] for r in b),"sku":sum(r["distinct_count"] for r in b),
                              "orders":len({r["order_id"] for r in b if r["order_id"]})})

        def pend_by(kf):
            g={}
            for r in pend:
                k=kf(r) or "Unknown"
                try: age=(now-datetime.fromisoformat(r["so_created_at"])).days if r["so_created_at"] else 0
                except: age=0
                d=g.setdefault(k,{"qty":0.0,"sku":0.0,"ords":set(),"maxage":0})
                d["qty"]+=r["processed_qty"]; d["sku"]+=r["distinct_count"]; d["maxage"]=max(d["maxage"],age)
                if r["order_id"]: d["ords"].add(r["order_id"])
            return sorted([{"name":k,"qty":v["qty"],"sku":v["sku"],"orders":len(v["ords"]),"max_age_days":v["maxage"]} for k,v in g.items()],key=lambda x:-x["qty"])

        c2 = get_db()
        trend = get_rows(c2, "day", "", supplier, entity, store, city)
        c2.close()

        dm = {}
        for r in trend:
            d = r["so_date"]
            x = dm.setdefault(d,{"qty":0.0,"sku":0.0,"pendq":0.0,"proc":[],"grn":[],"jitq":0.0,"pb":0.0,"autoq":0.0})
            x["qty"]+=r["processed_qty"]; x["sku"]+=r["distinct_count"]; x["pb"]+=r["pushback_qty"]
            if r["is_pending"]: x["pendq"]+=r["processed_qty"]
            if r["proc_tat_hours"] is not None: x["proc"].append(r["proc_tat_hours"])
            if r["grn_tat_hours"] is not None: x["grn"].append(r["grn_tat_hours"])
            if r["is_jit"]: x["jitq"]+=r["processed_qty"]
            if r["is_auto"]: x["autoq"]+=r["processed_qty"]
        daily = [{"date":d,"qty":v["qty"],"sku":v["sku"],"pending_qty":v["pendq"],"avg_proc_tat":avgf(v["proc"]),
                   "avg_grn_tat":avgf(v["grn"]),"jit_pct":pc(v["jitq"],v["qty"]),"pushback_pct":pc(v["pb"],v["qty"]+v["pb"]),
                   "auto_pct":pc(v["autoq"],v["qty"])} for d,v in sorted(dm.items())]

        jdm = {}
        for r in trend:
            if not r["is_jit"]: continue
            d = r["so_date"]
            x = jdm.setdefault(d,{"qty":0.0,"sku":0.0,"proc":[],"grn":[],"pendq":0.0})
            x["qty"]+=r["processed_qty"]; x["sku"]+=r["distinct_count"]
            if r["proc_tat_hours"] is not None: x["proc"].append(r["proc_tat_hours"])
            if r["grn_tat_hours"] is not None: x["grn"].append(r["grn_tat_hours"])
            if r["is_pending"]: x["pendq"]+=r["processed_qty"]
        jdaily = [{"date":d,"qty":v["qty"],"sku":v["sku"],"pend_qty":v["pendq"],"avg_proc_tat":avgf(v["proc"]),"avg_grn_tat":avgf(v["grn"])} for d,v in sorted(jdm.items())]

        bif = {}
        for r in rows:
            k=(r["supplier"],r["entity_group"]); bif[k]=bif.get(k,0.0)+r["processed_qty"]
        bifurc = [{"supplier":s,"entity":e,"qty":q} for (s,e),q in bif.items()]

        pdetail=[]
        for r in pend[:500]:
            try: age=(now-datetime.fromisoformat(r["so_created_at"])).days if r["so_created_at"] else 0
            except: age=0
            pdetail.append({"order_id":r["order_id"],"supplier":r["supplier"],"store":r["store"],"entity":r["entity_group"],
                             "status":r["so_status"],"qty":r["processed_qty"],"age_days":age,"so_created_at":r["so_created_at"]})

        hbuckets=[("12am-2am",0,2),("2am-4am",2,4),("4am-6am",4,6),("6am-8am",6,8),("8am-10am",8,10),("10am-12pm",10,12),
                   ("12pm-2pm",12,14),("2pm-4pm",14,16),("4pm-6pm",16,18),("6pm-8pm",18,20),("8pm-10pm",20,22),("10pm-12am",22,24)]
        hland=[]
        for lbl,lo,hi in hbuckets:
            b=[]
            for r in rows:
                if not r["so_created_at"]: continue
                try:
                    h=datetime.fromisoformat(r["so_created_at"]).hour
                    if lo<=h<hi: b.append(r)
                except: pass
            q=sum(r["processed_qty"] for r in b)
            hland.append({"label":lbl,"qty":q,"sku":sum(r["distinct_count"] for r in b),"pct_of_total":pc(q,tq),
                           "auto_qty":sum(r["processed_qty"] for r in b if r["is_auto"]),
                           "manual_qty":sum(r["processed_qty"] for r in b if not r["is_auto"])})

        pabuckets=[("≤ 12 hours",0,12),("12-24 hours",12,24),("24-48 hours",24,48),("48-72 hours",48,72),("> 72 hours",72,999999),("Not processed",None,None)]
        pa=[]
        for lbl,lo,hi in pabuckets:
            if lbl=="Not processed":
                b=[r for r in rows if r["proc_tat_hours"] is None]
            else:
                b=[r for r in rows if r["proc_tat_hours"] is not None and lo<=r["proc_tat_hours"]<hi]
            pa.append({"label":lbl,"qty":sum(r["processed_qty"] for r in b),"sku":sum(r["distinct_count"] for r in b),
                       "orders":len({r["order_id"] for r in b if r["order_id"]}),"pct_of_total":pc(sum(r["processed_qty"] for r in b),tq),
                       "auto_qty":sum(r["processed_qty"] for r in b if r["is_auto"]),"auto_sku":sum(r["distinct_count"] for r in b if r["is_auto"]),
                       "manual_qty":sum(r["processed_qty"] for r in b if not r["is_auto"]),"manual_sku":sum(r["distinct_count"] for r in b if not r["is_auto"])})

        jbe = group(jit, lambda r: r["entity_group"])
        jbs = group(jit, lambda r: r["store"])
        jbc = group(jit, lambda r: r["city"])

        jexp = sorted([r for r in jit if r["proc_tat_hours"] is not None and r["proc_tat_hours"]>24], key=lambda r:-(r["proc_tat_hours"] or 0))[:200]
        jexg = sorted([r for r in jit if r["grn_tat_hours"] is not None and r["grn_tat_hours"]>48], key=lambda r:-(r["grn_tat_hours"] or 0))[:200]
        jpd = sorted([r for r in jit if r["is_pending"]], key=lambda r:-(r["processed_qty"] or 0))[:300]

        return {
            "summary":summary,"daily_series":daily,"jit_daily":jdaily,
            "by_supplier":group(rows,lambda r:r["supplier"]),"by_entity":group(rows,lambda r:r["entity_group"]),"by_store":group(rows,lambda r:r["store"]),
            "by_jit_supplier":group(jit,lambda r:r["supplier"]),"by_jit_entity":jbe,"by_jit_store":jbs,"by_jit_city":jbc,
            "jit_exceptions_proc":[{"order_id":r["order_id"],"supplier":r["supplier"],"store":r["store"],"entity":r["entity_group"],"status":r["so_status"],"proc_tat":r["proc_tat_hours"],"qty":r["processed_qty"]} for r in jexp],
            "jit_exceptions_grn":[{"order_id":r["order_id"],"supplier":r["supplier"],"store":r["store"],"entity":r["entity_group"],"status":r["so_status"],"grn_tat":r["grn_tat_hours"],"qty":r["processed_qty"]} for r in jexg],
            "jit_pend_detail":[{"order_id":r["order_id"],"supplier":r["supplier"],"store":r["store"],"entity":r["entity_group"],"status":r["so_status"],"qty":r["processed_qty"],"age_days":(now-datetime.fromisoformat(r["so_created_at"])).days if r["so_created_at"] else 0} for r in jpd],
            "bifurcation":bifurc,"pendency_ageing":pend_age,
            "pendency_by_supplier":pend_by(lambda r:r["supplier"]),"pendency_by_entity":pend_by(lambda r:r["entity_group"]),"pendency_by_store":pend_by(lambda r:r["store"]),
            "pendency_detail":pdetail,"hour_landing":hland,"proc_ageing":pa,"filters_meta":fm,
        }
    except Exception as e:
        print(traceback.format_exc())
        raise HTTPException(500, f"Error computing metrics: {str(e)}")

@app.get("/api/export/rows")
def export(gran: str = "day", period: str = "", supplier: str = "", entity: str = "", store: str = "", city: str = "", u=Depends(need_login)):
    c = get_db()
    rows = get_rows(c, gran, period, supplier, entity, store, city)
    c.close()
    if not rows: raise HTTPException(404, "No rows match")
    cols = ["order_id","supplier","store","city","entity_group","so_status","is_pending","is_jit","processed_qty","distinct_count","pushback_qty","pvt_label_qty","is_auto","po_type","proc_tat_hours","grn_tat_hours","so_created_at","consignment_created_at","grn_created_at"]
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(cols)
    for r in rows: w.writerow([r.get(c2,"") for c2 in cols])
    return Response(content=buf.getvalue(), media_type="text/csv", headers={"Content-Disposition":"attachment; filename=export.csv"})

STATIC_DIR = BASE_DIR / "static"
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/", response_class=HTMLResponse)
def root():
    p = STATIC_DIR / "index.html"
    return HTMLResponse(p.read_text(encoding="utf-8") if p.exists() else "<h1>Place index.html in ./static/</h1>")

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)