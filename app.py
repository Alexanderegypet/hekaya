import os, re, io, json, time, uuid, hashlib, hmac, secrets, sqlite3, threading, subprocess, asyncio, urllib.request, urllib.parse, datetime
from flask import Flask, request, jsonify, session, send_file, send_from_directory, abort, make_response
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import arabic_reshaper
from bidi.algorithm import get_display
import edge_tts

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("HK_DATA") or os.path.join(BASE, "data"); os.makedirs(DATA, exist_ok=True)
VID = os.path.join(DATA, "videos"); os.makedirs(VID, exist_ok=True)
DB = os.path.join(DATA, "hekaya.db")
app = Flask(__name__, static_folder=os.path.join(BASE, "static"))
kf = os.path.join(DATA, "secret.key")
if not os.path.exists(kf): open(kf, "w").write(secrets.token_hex(32))
app.secret_key = open(kf).read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=40*1024*1024, PERMANENT_SESSION_LIFETIME=datetime.timedelta(days=30))
W, H = 720, 1280
FONT_AR = os.path.join(BASE, "fonts", "NotoSansArabic-Bold.ttf")
FONT_LA = os.path.join(BASE, "fonts", "NotoSans-Bold.ttf")
if not os.path.exists(FONT_AR):
    import glob; FONT_AR = (glob.glob("/usr/share/fonts/truetype/noto/NotoSansArabic-*Bold*.ttf") or glob.glob("/usr/share/fonts/truetype/noto/NotoSansArabic*.ttf"))[0]
if not os.path.exists(FONT_LA): FONT_LA = FONT_AR

def db():
    c = sqlite3.connect(DB, timeout=30); c.row_factory = sqlite3.Row; return c
def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, pw TEXT, salt TEXT, is_admin INTEGER DEFAULT 0, plan TEXT DEFAULT 'free', plan_until TEXT, lang TEXT DEFAULT 'ar', watermark INTEGER DEFAULT 1, created TEXT);
    CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, name TEXT, price TEXT, daily INTEGER, maxsec INTEGER, sort INTEGER);
    CREATE TABLE IF NOT EXISTS videos(id TEXT PRIMARY KEY, user_id INTEGER, title TEXT, status TEXT, progress INTEGER DEFAULT 0, message TEXT, error TEXT, params TEXT, script TEXT, file TEXT, created TEXT, secs REAL);
    CREATE TABLE IF NOT EXISTS payreq(id INTEGER PRIMARY KEY, user_id INTEGER, plan TEXT, note TEXT, status TEXT DEFAULT 'pending', created TEXT);
    """)
    if not c.execute("SELECT 1 FROM plans").fetchone():
        c.executemany("INSERT INTO plans VALUES(?,?,?,?,?,?)", [("free","مجانية","0",3,60,1),("pro","احترافية","149 ج.م / شهر",20,60,2),("studio","ستوديو","399 ج.م / شهر",60,60,3)])
    c.commit(); c.close()
init()

def hp(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 260000).hex()
def now(): return datetime.datetime.utcnow().isoformat(timespec="seconds")
def me():
    uid = session.get("uid")
    if not uid: return None
    c = db(); u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone(); c.close(); return u
def need_user():
    u = me()
    if not u: abort(make_response(jsonify(error="login_required"), 401))
    return u
def need_admin():
    u = need_user()
    if not u["is_admin"]: abort(make_response(jsonify(error="forbidden"), 403))
    return u
def user_plan(u, c):
    p = u["plan"]
    if p != "free" and u["plan_until"] and u["plan_until"] < now(): p = "free"
    return c.execute("SELECT * FROM plans WHERE id=?", (p,)).fetchone() or c.execute("SELECT * FROM plans WHERE id='free'").fetchone()
def pub(u, c):
    p = user_plan(u, c); today = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    used = c.execute("SELECT count(*) FROM videos WHERE user_id=? AND created>=? AND status!='failed'", (u["id"], today)).fetchone()[0]
    return dict(id=u["id"], email=u["email"], name=u["name"], admin=bool(u["is_admin"]), plan=p["id"], plan_name=p["name"], daily=p["daily"], maxsec=p["maxsec"], used=used, lang=u["lang"], watermark=bool(u["watermark"]), plan_until=u["plan_until"])

# ---------- auth ----------
@app.post("/api/register")
def register():
    d = request.get_json(force=True, silent=True) or {}
    email = (d.get("email") or "").strip().lower(); pw = d.get("password") or ""; name = (d.get("name") or "").strip()[:60]
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email): return jsonify(error="bad_email"), 400
    if len(pw) < 8: return jsonify(error="short_password"), 400
    c = db()
    if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone(): c.close(); return jsonify(error="email_exists"), 409
    first = c.execute("SELECT count(*) FROM users").fetchone()[0] == 0
    salt = secrets.token_hex(16)
    cur = c.execute("INSERT INTO users(email,name,pw,salt,is_admin,created) VALUES(?,?,?,?,?,?)", (email, name or email.split("@")[0], hp(pw, salt), salt, 1 if first else 0, now()))
    c.commit(); uid = cur.lastrowid; session.clear(); session["uid"] = uid; session.permanent = True
    u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone(); r = pub(u, c); c.close(); return jsonify(user=r)
LOGIN_FAILS = {}
@app.post("/api/login")
def login():
    d = request.get_json(force=True, silent=True) or {}
    email = (d.get("email") or "").strip().lower(); pw = d.get("password") or ""
    k = (request.remote_addr, email); f = LOGIN_FAILS.get(k, (0, 0))
    if f[0] >= 8 and time.time() - f[1] < 300: return jsonify(error="too_many"), 429
    c = db(); u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not u or not hmac.compare_digest(hp(pw, u["salt"]), u["pw"]):
        LOGIN_FAILS[k] = (f[0] + 1, time.time()); c.close(); return jsonify(error="bad_login"), 401
    LOGIN_FAILS.pop(k, None); session.clear(); session["uid"] = u["id"]; session.permanent = True
    r = pub(u, c); c.close(); return jsonify(user=r)
@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)
@app.get("/api/me")
def get_me():
    u = need_user(); c = db(); r = pub(u, c); c.close(); return jsonify(user=r)
@app.post("/api/settings")
def settings():
    u = need_user(); d = request.get_json(force=True, silent=True) or {}
    c = db()
    if d.get("lang") in ("ar", "en", "fr", "es"): c.execute("UPDATE users SET lang=? WHERE id=?", (d["lang"], u["id"]))
    if "watermark" in d: c.execute("UPDATE users SET watermark=? WHERE id=?", (1 if d["watermark"] else 0, u["id"]))
    if d.get("name"): c.execute("UPDATE users SET name=? WHERE id=?", (d["name"][:60], u["id"]))
    c.commit(); u = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone(); r = pub(u, c); c.close(); return jsonify(user=r)
@app.get("/api/plans")
def plans():
    need_user(); c = db(); r = [dict(x) for x in c.execute("SELECT * FROM plans ORDER BY sort")]; c.close(); return jsonify(plans=r)
@app.post("/api/subscribe")
def subscribe():
    u = need_user(); d = request.get_json(force=True, silent=True) or {}
    c = db()
    if not c.execute("SELECT 1 FROM plans WHERE id=?", (d.get("plan"),)).fetchone(): c.close(); return jsonify(error="bad_plan"), 400
    c.execute("INSERT INTO payreq(user_id,plan,note,created) VALUES(?,?,?,?)", (u["id"], d["plan"], (d.get("note") or "")[:300], now())); c.commit(); c.close()
    return jsonify(ok=True)

# ---------- research + script ----------
VOICES = {"ar": ("ar-EG-SalmaNeural", "ar-EG-ShakirNeural"), "en": ("en-US-AriaNeural", "en-US-GuyNeural"), "fr": ("fr-FR-DeniseNeural", "fr-FR-HenriNeural"), "es": ("es-ES-ElviraNeural", "es-ES-AlvaroNeural")}
def http_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Hekaya/1.0 (video maker)"})
    with urllib.request.urlopen(req, timeout=12) as r: return json.loads(r.read().decode())
def research(topic, lang):
    """Real lookup on Wikipedia (extracts of the top matches). Returns (facts list, source titles)."""
    facts, srcs = [], []
    try:
        q = urllib.parse.quote(topic[:120])
        s = http_json(f"https://{lang}.wikipedia.org/w/api.php?action=query&list=search&srsearch={q}&srlimit=3&format=json")
        for hit in s["query"]["search"][:2]:
            t = urllib.parse.quote(hit["title"])
            e = http_json(f"https://{lang}.wikipedia.org/w/api.php?action=query&prop=extracts&exintro=1&explaintext=1&titles={t}&format=json&redirects=1")
            for p in e["query"]["pages"].values():
                txt = p.get("extract") or ""
                sents = [x.strip() for x in re.split(r"(?<=[\.\!\?؟۔])\s+", txt) if 25 < len(x.strip()) < 220]
                if sents: facts += sents[:6]; srcs.append(p["title"])
    except Exception:
        pass
    return facts, srcs
def split_sents(t):
    return [x.strip() for x in re.split(r"(?<=[\.\!\?؟\n])\s+", t.strip()) if x.strip()]
HOOKS = {
 "ar": {"story": "حكاية مختلفة...", "facts": "هل كنت تعرف؟", "promo": "اكتشف الجديد", "quote": "فكرة تستاهل تتقال"},
 "en": {"story": "A different kind of story...", "facts": "Did you know?", "promo": "Discover something new", "quote": "A thought worth sharing"},
 "fr": {"story": "Une histoire pas comme les autres...", "facts": "Le saviez-vous ?", "promo": "Découvrez la nouveauté", "quote": "Une pensée à partager"},
 "es": {"story": "Una historia diferente...", "facts": "¿Sabías que...?", "promo": "Descubre lo nuevo", "quote": "Una idea que vale la pena"}}
OUTRO = {"ar": "تابعنا للمزيد", "en": "Follow for more", "fr": "Suivez-nous", "es": "Síguenos"}
def make_script(text, vtype, lang, secs, use_research, nphotos):
    wps = 1.8 if lang == "ar" else 2.2
    budget = int(secs * wps)
    srcs = []; sents = split_sents(text)
    long_input = len(text.split()) > 25
    if use_research and not long_input:
        facts, srcs = research(text, lang)
        if facts: sents = ([text] if len(text.split()) < 12 else []) + facts
    out = [HOOKS[lang][vtype]]; used = len(out[0].split())
    for s in sents:
        w = len(s.split())
        if w > 28: s = " ".join(s.split()[:28]) + "..."; w = 28
        if used + w > budget - 4: break
        out.append(s); used += w
    out.append(OUTRO[lang])
    return out, srcs

# ---------- render ----------
STYLES = {
 "blood": dict(top=(10, 0, 0), bot=(139, 0, 0), accent=(212, 175, 55), text=(255, 255, 255)),
 "gold": dict(top=(20, 14, 4), bot=(92, 64, 10), accent=(255, 214, 102), text=(255, 250, 235)),
 "clean": dict(top=(14, 22, 38), bot=(30, 64, 120), accent=(120, 200, 255), text=(255, 255, 255)),
 "neon": dict(top=(10, 0, 28), bot=(90, 10, 110), accent=(255, 80, 200), text=(255, 255, 255))}
def shape(t, lang): return t  # Pillow+raqm shapes and reorders Arabic itself
def wrap(draw, t, font, maxw, lang):
    words, lines, cur = t.split(), [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if draw.textlength(shape(trial, lang), font=font) <= maxw: cur = trial
        else:
            if cur: lines.append(cur)
            cur = w
    if cur: lines.append(cur)
    return lines
def gradient(st):
    img = Image.new("RGB", (W, H)); px = ImageDraw.Draw(img)
    for y in range(H):
        k = y / H
        px.line([(0, y), (W, y)], fill=tuple(int(st["top"][i] * (1 - k) + st["bot"][i] * k) for i in range(3)))
    return img
def cover(im):
    r = max(W * 1.25 / im.width, H * 1.25 / im.height)
    im = im.resize((int(im.width * r), int(im.height * r)))
    l, t = (im.width - W) // 2, (im.height - H) // 2
    return im.crop((l, t, l + W, t + H))
def scene_png(path, text, lang, st, bg, idx, total, wm):
    base = cover(bg).filter(ImageFilter.GaussianBlur(0)) if bg else gradient(st)
    if bg:
        ov = Image.new("RGBA", (W, H), (0, 0, 0, 0)); d0 = ImageDraw.Draw(ov)
        for y in range(H // 3, H):
            d0.line([(0, y), (W, y)], fill=(0, 0, 0, int(190 * (y - H // 3) / (H * 2 / 3))))
        base = Image.alpha_composite(base.convert("RGBA"), ov).convert("RGB")
    d = ImageDraw.Draw(base)
    font = ImageFont.truetype(FONT_AR if lang == "ar" else FONT_LA, 54 if len(text) < 90 else 44)
    lines = wrap(d, text, font, W - 120, lang); lh = int(font.size * 1.55)
    y = (H - lh * len(lines)) // 2 + (180 if bg else 0)
    for ln in lines:
        s = shape(ln, lang); w = d.textlength(s, font=font); x = (W - w) / 2
        d.text((x + 3, y + 3), s, font=font, fill=(0, 0, 0)); d.text((x, y), s, font=font, fill=st["text"]); y += lh
    d.rectangle([W // 2 - 60, 150, W // 2 + 60, 154], fill=st["accent"])
    d.rectangle([60, H - 60, 60 + int((W - 120) * (idx + 1) / total), H - 54], fill=st["accent"])
    if wm:
        f2 = ImageFont.truetype(FONT_AR if re.search(r"[\u0600-\u06ff]", wm) else FONT_LA, 26); s = wm if re.search(r"[\u0600-\u06ff]", wm) else "@" + wm
        d.text((W - 40 - d.textlength(s, font=f2), H - 110), s, font=f2, fill=(255, 255, 255))
    base.save(path, "PNG")
async def tts(text, voice, rate, out):
    await edge_tts.Communicate(text, voice, rate=rate).save(out)
def dur(f):
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f], capture_output=True, text=True)
    return float(r.stdout.strip())
def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr[-400:])
def setp(vid, status, prog, msg, err=None, **kw):
    c = db(); c.execute("UPDATE videos SET status=?,progress=?,message=?,error=? WHERE id=?", (status, prog, msg, err, vid))
    for k, v in kw.items(): c.execute(f"UPDATE videos SET {k}=? WHERE id=?", (v, vid))
    c.commit(); c.close()
MSG = {"ar": ["بندوّر على المعلومات…", "بنكتب الحكاية…", "بنجهّز مشاهدك…", "بنركّب الفيديو…", "خلاص جاهز!"],
       "en": ["Researching…", "Writing the story…", "Preparing your scenes…", "Assembling the video…", "Done!"],
       "fr": ["Recherche…", "Écriture…", "Préparation des scènes…", "Montage…", "Terminé !"],
       "es": ["Investigando…", "Escribiendo…", "Preparando escenas…", "Montando…", "¡Listo!"]}
def render_job(vid):
    c = db(); v = c.execute("SELECT * FROM videos WHERE id=?", (vid,)).fetchone(); c.close()
    p = json.loads(v["params"]); lang = p["lang"]; M = MSG[lang]; wd = os.path.join(VID, vid); os.makedirs(wd, exist_ok=True)
    try:
        # resume: reuse finished scene clips on retry
        setp(vid, "running", 5, M[0])
        if v["script"]: script = json.loads(v["script"])["scenes"]
        else:
            script, srcs = make_script(p["text"], p["vtype"], lang, p["secs"], p.get("research", True), len(p.get("photos", [])))
            setp(vid, "running", 15, M[1], script=json.dumps({"scenes": script, "sources": srcs}, ensure_ascii=False))
        st = STYLES.get(p["style"], STYLES["blood"]); voice = VOICES[lang][0 if p.get("voice", "f") == "f" else 1]
        photos = []
        for f in p.get("photos", []):
            try: photos.append(Image.open(os.path.join(wd, f)).convert("RGB"))
            except Exception: pass
        n = len(script); clips = []
        for i, t in enumerate(script):
            clip = os.path.join(wd, f"clip{i}.mp4")
            if not os.path.exists(clip):
                setp(vid, "running", 20 + int(65 * i / n), M[2] + f" ({i+1}/{n})")
                png = os.path.join(wd, f"s{i}.png"); mp3 = os.path.join(wd, f"a{i}.mp3")
                scene_png(png, t, lang, st, photos[i % len(photos)] if photos else None, i, n, p.get("wm_name"))
                asyncio.run(tts(t, voice, "+0%", mp3))
                d = dur(mp3) + 0.45; frames = int(d * 30)
                z = f"zoompan=z='1.0+0.0006*on':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={W}x{H}:fps=30"
                run(["ffmpeg", "-y", "-loop", "1", "-i", png, "-i", mp3, "-filter_complex", f"[0:v]scale=1440:-2,{z},format=yuv420p[v];[1:a]aresample=44100,apad=pad_dur=0.45[a]", "-map", "[v]", "-map", "[a]", "-t", f"{d:.2f}", "-c:v", "libx264", "-preset", "veryfast", "-crf", "24", "-r", "30", "-c:a", "aac", "-ar", "44100", "-ac", "2", "-b:a", "128k", "-shortest", clip])
            clips.append(clip)
        setp(vid, "running", 90, M[3])
        lst = os.path.join(wd, "list.txt"); open(lst, "w").write("".join(f"file '{x}'\n" for x in clips))
        out = os.path.join(wd, "final.mp4")
        run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", "-movflags", "+faststart", out])
        setp(vid, "done", 100, M[4], file=out, secs=dur(out))
    except Exception as e:
        setp(vid, "failed", 0, "", str(e)[:300])
SEM = threading.Semaphore(2)
def bg(vid):
    with SEM: render_job(vid)

@app.post("/api/videos")
def create():
    u = need_user(); c = db(); pl = user_plan(u, c); info = pub(u, c)
    d = request.form
    text = (d.get("text") or "").strip(); lang = d.get("lang") if d.get("lang") in VOICES else "ar"
    secs = max(15, min(int(d.get("secs") or 30), pl["maxsec"], 60))
    if info["used"] >= pl["daily"]: c.close(); return jsonify(error="limit", daily=pl["daily"]), 429
    if len(text) < 3: c.close(); return jsonify(error="empty"), 400
    vid = uuid.uuid4().hex[:12]; wd = os.path.join(VID, vid); os.makedirs(wd, exist_ok=True); photos = []
    for i, f in enumerate(request.files.getlist("photos")[:6]):
        try:
            im = Image.open(f.stream); im.verify(); f.stream.seek(0); im = Image.open(f.stream).convert("RGB"); im.thumbnail((1600, 1600)); n = f"p{i}.jpg"; im.save(os.path.join(wd, n), "JPEG", quality=88); photos.append(n)
        except Exception: pass
    params = dict(text=text[:2000], vtype=d.get("vtype") if d.get("vtype") in HOOKS["en"] else "story", style=d.get("style") or "blood", secs=secs, lang=lang, voice=d.get("voice") or "f", research=d.get("research") != "0", photos=photos, wm_name=(u["name"] if u["watermark"] else None))
    c.execute("INSERT INTO videos(id,user_id,title,status,progress,message,params,created) VALUES(?,?,?,?,?,?,?,?)", (vid, u["id"], text[:60], "queued", 0, "", json.dumps(params, ensure_ascii=False), now()))
    c.commit(); c.close(); threading.Thread(target=bg, args=(vid,), daemon=True).start(); return jsonify(id=vid)
def own_video(vid, u):
    c = db(); v = c.execute("SELECT * FROM videos WHERE id=?", (vid,)).fetchone(); c.close()
    if not v or (v["user_id"] != u["id"]): abort(404)
    return v
def vpub(v):
    s = json.loads(v["script"]) if v["script"] else {}
    return dict(id=v["id"], title=v["title"], status=v["status"], progress=v["progress"], message=v["message"], error=v["error"], created=v["created"], secs=v["secs"], script=s.get("scenes"), sources=s.get("sources"), owner=None)
@app.get("/api/videos")
def vlist():
    u = need_user(); c = db(); r = [vpub(v) for v in c.execute("SELECT * FROM videos WHERE user_id=? ORDER BY created DESC LIMIT 100", (u["id"],))]; c.close(); return jsonify(videos=r)
@app.get("/api/videos/<vid>")
def vget(vid):
    u = need_user(); v = own_video(vid, u); r = vpub(v); r["owner"] = u["name"]; return jsonify(video=r)
@app.post("/api/videos/<vid>/retry")
def vretry(vid):
    u = need_user(); v = own_video(vid, u)
    if v["status"] != "failed": return jsonify(error="not_failed"), 400
    setp(vid, "queued", 0, ""); threading.Thread(target=bg, args=(vid,), daemon=True).start(); return jsonify(ok=True)
@app.delete("/api/videos/<vid>")
def vdel(vid):
    u = need_user(); own_video(vid, u)
    import shutil; shutil.rmtree(os.path.join(VID, vid), ignore_errors=True)
    c = db(); c.execute("DELETE FROM videos WHERE id=?", (vid,)); c.commit(); c.close(); return jsonify(ok=True)
@app.get("/api/videos/<vid>/file")
def vfile(vid):
    u = need_user(); v = own_video(vid, u)
    if v["status"] != "done" or not v["file"] or not os.path.exists(v["file"]): abort(404)
    return send_file(v["file"], mimetype="video/mp4", as_attachment=request.args.get("dl") == "1", download_name=f"hekaya-{vid}.mp4", conditional=True)

# ---------- admin ----------
@app.get("/api/admin/overview")
def a_over():
    need_admin(); c = db()
    users = [dict(id=x["id"], email=x["email"], name=x["name"], plan=x["plan"], plan_until=x["plan_until"], admin=bool(x["is_admin"]), created=x["created"], videos=x["n"]) for x in c.execute("SELECT u.*, (SELECT count(*) FROM videos WHERE user_id=u.id) n FROM users u ORDER BY id")]
    reqs = [dict(x) for x in c.execute("SELECT p.*, u.email FROM payreq p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 100")]
    pl = [dict(x) for x in c.execute("SELECT * FROM plans ORDER BY sort")]; c.close(); return jsonify(users=users, requests=reqs, plans=pl)
@app.post("/api/admin/plan")
def a_plan():
    need_admin(); d = request.get_json(force=True, silent=True) or {}; c = db()
    c.execute("UPDATE plans SET name=?, price=?, daily=?, maxsec=? WHERE id=?", (str(d["name"])[:40], str(d["price"])[:40], int(d["daily"]), min(60, int(d["maxsec"])), d["id"])); c.commit(); c.close(); return jsonify(ok=True)
@app.post("/api/admin/activate")
def a_act():
    need_admin(); d = request.get_json(force=True, silent=True) or {}; c = db()
    if not c.execute("SELECT 1 FROM plans WHERE id=?", (d.get("plan"),)).fetchone(): c.close(); return jsonify(error="bad_plan"), 400
    until = (datetime.datetime.utcnow() + datetime.timedelta(days=int(d.get("days") or 30))).isoformat(timespec="seconds") if d["plan"] != "free" else None
    c.execute("UPDATE users SET plan=?, plan_until=? WHERE id=?", (d["plan"], until, int(d["user_id"])))
    if d.get("req_id"): c.execute("UPDATE payreq SET status='activated' WHERE id=?", (int(d["req_id"]),))
    c.commit(); c.close(); return jsonify(ok=True)

# ---------- pages ----------
@app.get("/")
def index(): return send_from_directory(app.static_folder, "index.html")
@app.get("/healthz")
def hz(): return "ok"
