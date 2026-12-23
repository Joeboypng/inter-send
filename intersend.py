"""Inter-Send: share chosen files from your PC by link and QR code, without copying them."""
import ctypes, hashlib, hmac, html, io, json, os, re, secrets, shutil, socket, subprocess, sys, threading, time
import tkinter as tk
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import parse_qs, quote

import qrcode
from PIL import Image, ImageDraw, ImageOps, ImageTk
from tkinterdnd2 import DND_FILES, TkinterDnD

PORT = 8765
NAVY, AMBER, TEAL, MIST = "#14213D", "#FCA311", "#0B7285", "#F3F6FA"
ARROW_OUT = [(52,64),(150,64),(150,40),(208,80),(150,120),(150,96),(52,96)]
ARROW_IN = [(204,192),(106,192),(106,216),(48,176),(106,136),(106,160),(204,160)]


def logo(size):
    image = Image.new("RGBA", (256, 256))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, 255, 255), 56, fill=NAVY)
    draw.polygon(ARROW_OUT, fill="white")
    draw.polygon(ARROW_IN, fill=AMBER)
    return image.resize((size, size), Image.LANCZOS)

DATA = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Inter-Send")
OLD = os.path.join(os.path.dirname(DATA), "Inter-Send")
if os.path.isdir(OLD) and not os.path.exists(DATA):
    os.rename(OLD, DATA)
CONFIG = os.path.join(DATA, "config.json")
LOG = os.path.join(DATA, "downloads.log")
LOCK = threading.RLock()
SESSIONS = set()      # (session id, link token)
FAILS = {}            # ip -> (count, time of last failure)
WRONG = [0]           # wrong PINs since the app opened


def load():
    try:
        with open(CONFIG, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"token": secrets.token_urlsafe(16), "files": {}, "pin": None}


def save():
    with LOCK:
        os.makedirs(DATA, exist_ok=True)
        with open(CONFIG + ".tmp", "w", encoding="utf-8") as f:
            json.dump(STATE, f, indent=1)
        os.replace(CONFIG + ".tmp", CONFIG)


STATE = load()


def pin_hash(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), 200_000).hex()


def who(token):
    with LOCK:
        ok = hmac.compare_digest(token.encode(), STATE["token"].encode())
    return "link" if ok else None


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


HASHES = {}  # (path, size, modified time) -> SHA-256, or None while calculating

# Runs in the receiver's browser. Own SHA-256 because crypto.subtle is unavailable on plain HTTP.
VERIFY_JS = r"""<script>
const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function sha256(){
 let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],n=0,len=0;
 const W=new Int32Array(64),buf=new Uint8Array(64),r=(x,c)=>x>>>c|x<<32-c;
 function block(d,o){
  for(let i=0;i<16;i++)W[i]=d[o+4*i]<<24|d[o+4*i+1]<<16|d[o+4*i+2]<<8|d[o+4*i+3];
  for(let i=16;i<64;i++){const x=W[i-15],y=W[i-2];W[i]=(r(y,17)^r(y,19)^y>>>10)+W[i-7]+(r(x,7)^r(x,18)^x>>>3)+W[i-16]|0}
  let [a,b,c,d_,e,f,g,h]=H;
  for(let i=0;i<64;i++){
   const t=h+(r(e,6)^r(e,11)^r(e,25))+(e&f^~e&g)+K[i]+W[i]|0,u=(r(a,2)^r(a,13)^r(a,22))+(a&b^a&c^b&c)|0;
   h=g;g=f;f=e;e=d_+t|0;d_=c;c=b;b=a;a=t+u|0}
  const v=[a,b,c,d_,e,f,g,h];H=H.map((x,i)=>x+v[i]|0)}
 function update(data){
  len+=data.length;
  for(let i=0;i<data.length;){
   if(n==0&&data.length-i>=64){block(data,i);i+=64;continue}
   buf[n++]=data[i++];if(n==64){block(buf,0);n=0}}}
 function hex(){
  const L=new Uint8Array(8),d=new DataView(L.buffer);d.setUint32(0,Math.floor(len/536870912));d.setUint32(4,(len*8)>>>0);
  update([128]);while(n!=56)update([0]);update(L);
  return H.map(x=>(x>>>0).toString(16).padStart(8,'0')).join('')}
 return {update,hex}}
async function verify(btn){
 const box=btn.parentNode,out=box.querySelector('output'),typed=box.querySelector('input').value;
 const want=(typed.replace(/sha-?256:?/i,'').replace(/\s/g,'')||btn.dataset.hash).toLowerCase();
 if(+btn.dataset.size>500*1048576){out.textContent='Too big to check in the browser (limit 500 MB). Do not open it unless you trust the sender.';return}
 btn.disabled=true;const old=box.querySelector('.dl');if(old)old.remove();
 try{
  const res=await fetch(btn.dataset.url);if(!res.ok)throw 0;
  const reader=res.body.getReader(),h=sha256();let parts=[],got=0;
  for(;;){const {done,value}=await reader.read();if(done)break;
   h.update(value);parts.push(value);got+=value.length;
   out.textContent='Checking '+Math.round(got/btn.dataset.size*100)+'%'}
  const mine=h.hex(),ok=mine===want;
  out.textContent='Hash of the file you received:\n'+mine+'\nHash to compare with:\n'+want+
   (ok?'\n✅ They match.':'\n❌ They do NOT match. Do not use this file. Ask the sender.');
  if(ok){const blob=new Blob(parts),d=document.createElement('button');d.className='dl';d.textContent='Download';
   d.onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=btn.dataset.name;
    document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),60000)};
   box.appendChild(d)}
 }catch(e){out.textContent='Check failed. Nothing was saved. ('+((e&&e.message)||e)+')'}
 btn.disabled=false}
</script>"""


def file_hash(path):
    """Return the SHA-256 if ready; otherwise start calculating it in the background."""
    info = os.stat(path)
    key = (path, info.st_size, info.st_mtime_ns)

    def work():
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    digest.update(chunk)
            HASHES[key] = digest.hexdigest()
        except OSError:
            HASHES.pop(key, None)

    with LOCK:
        if key not in HASHES:
            HASHES[key] = None
            threading.Thread(target=work, daemon=True).start()
        return HASHES[key]


def file_card(fid, path):
    name = html.escape(os.path.basename(path))
    card = "<section>"
    if path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")):
        card += f"<img src='v/{fid}' alt='' loading=lazy onerror='this.remove()'>"
    card += f"<a href='f/{fid}' download>{name} ({human(os.path.getsize(path))})</a>"
    digest = file_hash(path)
    if not digest:
        return card + "<small>Calculating SHA-256. Refresh in a moment.</small></section>"
    return card + (f"<small>SHA-256: {digest}</small><p><input placeholder='Hash from sender (optional)'> "
                   f"<button data-hash={digest} data-url='f/{fid}' data-name='{name}' "
                   f"data-size={os.path.getsize(path)} onclick='verify(this)'>Verify</button> "
                   "<output></output></p></section>")


def page(body):
    css = (":root{color-scheme:light dark;--bg:#F3F6FA;--card:#fff;--ink:#14213D;--line:#dbe2ec;--link:#0B7285}"
           "@media(prefers-color-scheme:dark){:root{--bg:#0d1526;--card:#17223b;--ink:#eef2f8;--line:#2c3a59;--link:#5cc8d8}}"
           "body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 'Segoe UI',system-ui,sans-serif}"
           "header{display:flex;gap:.7rem;align-items:center;background:#14213D;color:#fff;padding:1rem;"
           "border-bottom:4px solid #FCA311;font-size:1.4rem;font-weight:700}main{max-width:38rem;margin:auto;padding:1rem}"
           "section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1rem;margin-bottom:1rem}"
           "img{display:block;max-width:100%;max-height:220px;margin:0 auto .7rem;border-radius:8px}.off img{display:none}"
           "a{color:var(--link);font-weight:600;word-break:break-word}small,output{display:block;word-break:break-all}"
           "small{opacity:.7;margin:.4rem 0}output{white-space:pre-wrap;margin:.5rem 0;font-family:Consolas,monospace}"
           "input{font:inherit;padding:.6rem;border:1px solid var(--line);border-radius:8px;width:100%;"
           "box-sizing:border-box;margin-bottom:.5rem}button{font:inherit;font-weight:600;padding:.6rem 1.2rem;border:0;"
           "border-radius:8px;background:#0B7285;color:#fff;cursor:pointer}.dl{background:#FCA311;color:#14213D}")
    points = lambda shape: " ".join(f"{x},{y}" for x, y in shape)
    mark = ("<svg width=40 height=40 viewBox='0 0 256 256'><rect width=256 height=256 rx=56 fill='#22345c'/>"
            f"<polygon points='{points(ARROW_OUT)}' fill=white /><polygon points='{points(ARROW_IN)}' fill='#FCA311'/></svg>")
    return ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>Inter-Send</title><style>{css}</style><header>{mark}Inter-Send</header><main>{body}</main>")


class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def log_message(self, *args):
        pass

    def client_ip(self):
        ip = self.client_address[0]
        # Tunnel traffic arrives from this PC; Cloudflare passes the real address in a header.
        return self.headers.get("CF-Connecting-IP", ip) if ip == "127.0.0.1" else ip

    def route(self):
        m = re.fullmatch(r"/s/([\w-]+)/(?:(f|v)/([0-9a-f]+))?", self.path)
        if not m or not who(m[1]):
            self.send_error(404)
            return None
        return m[1], m[2], m[3]

    def authed(self, token):
        if not STATE["pin"]:
            return True
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return "sid" in c and (c["sid"].value, token) in SESSIONS

    def reply(self, status, text):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def pin_form(self, status=200, note=""):
        self.reply(status, page(f"<p>{note or 'Enter the PIN from the sender.'}</p><form method=post>"
                                "<input name=pin type=password required autofocus> <button>Open files</button></form>"))

    def do_POST(self):
        r = self.route()
        if not r:
            return
        ip, now = self.client_ip(), time.time()
        with LOCK:
            for key in [k for k, v in FAILS.items() if now - v[1] > 300]:
                del FAILS[key]
            blocked = FAILS.get(ip, (0, 0))[0] >= 5 or sum(v[0] for v in FAILS.values()) >= 30
        if blocked:
            return self.pin_form(429, "Too many wrong tries. Wait 5 minutes.")
        try:
            length = min(max(int(self.headers.get("Content-Length", 0)), 0), 200)
        except ValueError:
            return self.send_error(400)
        pin = parse_qs(self.rfile.read(length).decode(errors="ignore")).get("pin", [""])[0]
        saved = STATE["pin"]
        if saved and not hmac.compare_digest(pin_hash(pin, saved[0]), saved[1]):
            with LOCK:
                tries = FAILS.get(ip, (0, 0))[0] + 1
                FAILS[ip] = (tries, now)
                WRONG[0] += 1
                # The typed PIN is deliberately never written to the log.
                with open(LOG, "a", encoding="utf-8") as log:
                    log.write(f"{time.ctime()} | WRONG PIN | {ip} | try {tries}"
                              f"{' | now blocked for 5 minutes' if tries >= 5 else ''}\n")
            return self.pin_form(401, "Wrong PIN.")
        sid = secrets.token_urlsafe(24)
        SESSIONS.add((sid, r[0]))
        self.send_response(303)
        self.send_header("Set-Cookie", f"sid={sid}; Path=/s/{r[0]}/; HttpOnly; SameSite=Strict")
        self.send_header("Location", f"/s/{r[0]}/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        r = self.route()
        if not r:
            return
        token, kind, fid = r
        if not self.authed(token):
            return self.pin_form()
        with LOCK:
            files = dict(STATE["files"])
        if fid is None:
            rows = "".join(file_card(i, p) for i, p in files.items() if os.path.isfile(p))
            if rows:
                rows = ("<p><button onclick=\"document.body.classList.toggle('off')\">&#128065; "
                        "Show or hide previews</button></p>" + rows + VERIFY_JS)
            return self.reply(200, page(rows or "<p>No files are being shared right now.</p>"))
        path = files.get(fid)
        if not path or not os.path.isfile(path):
            return self.send_error(404)
        if kind == "v":
            return self.send_thumbnail(path)
        self.send_file(path, who(token))

    do_HEAD = do_GET

    def send_thumbnail(self, path):
        try:  # a small copy made in memory saves data and leaves out photo metadata
            with Image.open(path) as image:
                small = ImageOps.exif_transpose(image).convert("RGB")
            small.thumbnail((360, 220))
            out = io.BytesIO()
            small.save(out, "JPEG", quality=70)
        except Exception:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Length", str(out.tell()))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out.getvalue())

    def send_file(self, path, name):
        info = os.stat(path)
        size, etag = info.st_size, f'"{info.st_size}-{info.st_mtime_ns}"'
        start, end, status = 0, size - 1, 200
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", ""))
        if m and (m[1] or m[2]) and self.headers.get("If-Range", etag) == etag:
            if m[1]:
                start = int(m[1])
                end = min(int(m[2]), size - 1) if m[2] else size - 1
            else:
                start = max(size - int(m[2]), 0)
            if start > end:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            status = 206
        left = end - start + 1
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(os.path.basename(path)))
        self.send_header("Content-Length", str(left))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", etag)
        self.send_header("X-Content-Type-Options", "nosniff")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD":
            return
        sent = 0
        try:
            with open(path, "rb") as f:
                f.seek(start)
                while left:
                    chunk = f.read(min(262144, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    sent += len(chunk)
                    left -= len(chunk)
        except OSError:
            pass  # receiver disconnected; they can resume
        with LOCK, open(LOG, "a", encoding="utf-8") as log:
            log.write(f"{time.ctime()} | {name} | {self.client_ip()} | {os.path.basename(path)} | "
                      f"{human(sent)} {'complete' if not left else 'stopped early'}\n")


class Server(ThreadingHTTPServer):
    allow_reuse_address = False  # stops a second copy taking the same port on Windows
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def lan_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for target in ("8.8.8.8", "10.255.255.255"):
            try:
                s.connect((target, 80))
                return s.getsockname()[0]
            except OSError:
                pass
    return "127.0.0.1"


class App:
    def __init__(self, root):
        self.root, self.tunnel, self.public, self.shown = root, None, None, None
        self.preview_on = True
        root.title("Inter-Send")
        root.configure(bg=MIST)
        self.icon = ImageTk.PhotoImage(logo(64))
        root.iconphoto(True, self.icon)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=MIST)
        style.configure("TLabel", background=MIST, foreground=NAVY, font=("Segoe UI", 10))
        style.configure("TEntry", padding=4)
        style.configure("TCombobox", padding=4)
        width = min(900, root.winfo_screenwidth() - 40)
        height = min(640, root.winfo_screenheight() - 90)
        root.geometry(f"{width}x{height}+20+10")
        bar = tk.Frame(root, bg=NAVY)
        bar.pack(fill="x")
        self.mark = ImageTk.PhotoImage(logo(36))
        tk.Label(bar, image=self.mark, bg=NAVY).pack(side="left", padx=(14, 10), pady=8)
        tk.Label(bar, text="Inter-Send", bg=NAVY, fg="white", font=("Segoe UI", 16, "bold")).pack(side="left")
        tk.Label(bar, text="Share from your PC", bg=NAVY, fg=AMBER, font=("Segoe UI", 10)).pack(side="right", padx=14)
        tk.Frame(root, bg=AMBER, height=3).pack(fill="x")
        f = ttk.Frame(root, padding=12)
        f.pack(fill="both", expand=True)
        right = ttk.Frame(f, width=320)
        right.pack(side="right", fill="y", padx=(14, 0))
        left = ttk.Frame(f)
        left.pack(side="left", fill="both", expand=True)

        head = ttk.Frame(left)
        head.pack(fill="x")
        ttk.Label(head, text="Drag your files here to share them", font=("Segoe UI", 13, "bold")).pack(side="left")
        self.eye = tk.Canvas(head, width=36, height=24, highlightthickness=1, cursor="hand2", takefocus=1)
        self.eye.pack(side="right")
        for event in ("<Button-1>", "<Return>", "<space>"):
            self.eye.bind(event, self.toggle_preview)
        self.draw_eye()

        # Bottom items are packed first so a small window shrinks the list, not the buttons.
        self.box = ttk.Frame(left, height=140)
        self.box.pack(side="bottom", fill="x")
        self.box.pack_propagate(False)
        self.preview = ttk.Label(self.box, anchor="center")
        self.preview.pack(fill="both", expand=True)
        self.hash_box = ttk.Entry(left, font=("Consolas", 9))
        self.hash_box.pack(side="bottom", fill="x", pady=(0, 6))
        self.total = ttk.Label(left, wraplength=480)
        self.total.pack(side="bottom", anchor="w", pady=(0, 6))
        self.row(left, ("Add files", lambda: self.add(filedialog.askopenfilenames())),
                 ("Stop sharing", self.remove), ("Set PIN", self.set_pin),
                 ("View log", self.view_log), side="bottom")
        self.list = tk.Listbox(left, height=4, font=("Segoe UI", 10), selectmode="extended",
                               bg="white", fg=NAVY, relief="flat", highlightthickness=2, highlightcolor=TEAL,
                               highlightbackground="#c7d2e0", selectbackground=TEAL, activestyle="none",
                               exportselection=False)
        self.list.pack(fill="both", expand=True, pady=8)
        self.list.drop_target_register(DND_FILES)
        self.list.dnd_bind("<<Drop>>", lambda e: self.add(root.tk.splitlist(e.data)))
        self.list.bind("<<ListboxSelect>>", lambda e: self.show_preview())

        ttk.Label(right, text="Anyone with this link can get the files").pack(anchor="w")
        self.row(right, ("Reset link", self.reset_link))
        self.qr = ttk.Label(right)
        self.qr.pack(pady=8)
        self.link = ttk.Entry(right, justify="center")
        self.link.pack(fill="x")
        self.alert = ttk.Label(right, foreground="#c0392b", wraplength=300)
        self.alert.pack(anchor="w")
        self.net_button = self.row(right, ("Copy link", self.copy),
                                   ("Start internet sharing", self.toggle_internet))[1]
        self.refresh_files()
        self.tick()

    def row(self, parent, *buttons, side="top"):
        bar = ttk.Frame(parent)
        bar.pack(side=side, fill="x", pady=4)
        made = [tk.Button(bar, text=t, command=c, relief="flat", cursor="hand2", padx=10, pady=3,
                          font=("Segoe UI", 9, "bold"),
                          bg=TEAL if t in ("Add files", "Copy link") else "#dfe7f1",
                          fg="white" if t in ("Add files", "Copy link") else NAVY,
                          activebackground=AMBER, activeforeground=NAVY) for t, c in buttons]
        for b in made:
            b.pack(side="left", padx=(0, 6))
        return made

    def draw_eye(self):
        self.eye.delete("all")
        self.eye.create_oval(6, 6, 32, 20, width=2)
        self.eye.create_oval(15, 9, 23, 17, fill="black")
        if not self.preview_on:
            self.eye.create_line(8, 23, 30, 3, fill="red", width=3)

    def toggle_preview(self, event=None):
        self.preview_on = not self.preview_on
        self.draw_eye()
        if self.preview_on:
            self.box.pack(side="bottom", fill="x", before=self.total)
            self.show_preview()
        else:
            self.box.pack_forget()

    def show_hash(self):
        picked = self.list.curselection()
        text = "Select a file to see its SHA-256"
        if picked:
            path = list(STATE["files"].values())[picked[-1]]
            if os.path.isfile(path):
                text = "SHA-256: " + (file_hash(path) or "calculating...")
        if self.hash_box.get() != text:
            self.hash_box.delete(0, "end")
            self.hash_box.insert(0, text)

    def show_preview(self):
        if not self.preview_on:
            return
        self.photo_preview = None
        picked = self.list.curselection()
        text = "Click a file to preview it"
        if picked:
            path = list(STATE["files"].values())[picked[-1]]
            try:
                with Image.open(path) as image:
                    small = ImageOps.exif_transpose(image)
                    small.thumbnail((440, 136))
                    self.photo_preview = ImageTk.PhotoImage(small)
            except Exception:  # not an image, damaged, too large or missing
                text = "No preview for this file"
        self.preview.config(image=self.photo_preview or "", text="" if self.photo_preview else text)

    def add(self, paths):
        folders = 0
        with LOCK:
            for p in map(os.path.abspath, paths):
                if os.path.isdir(p):
                    folders += 1
                elif p not in STATE["files"].values():
                    STATE["files"][secrets.token_hex(8)] = p
        save()
        self.refresh_files()
        if folders:
            messagebox.showinfo("Inter-Send", "Folders aren't supported yet. Drop the files inside them.")

    def remove(self):
        ids = list(STATE["files"])
        with LOCK:
            for i in self.list.curselection():
                STATE["files"].pop(ids[i], None)
        save()
        self.refresh_files()

    def refresh_files(self):
        self.list.delete(0, "end")
        total = 0
        for p in STATE["files"].values():
            ok = os.path.isfile(p)
            size = os.path.getsize(p) if ok else 0
            total += size
            self.list.insert("end", f"{os.path.basename(p)}  ({human(size) if ok else 'missing: moved or deleted'})")
        self.total.config(text=f"Sharing {human(total)}. Over the internet, each person who downloads "
                               f"everything uses a bit more than that of your data. PIN: {'on' if STATE['pin'] else 'off'}")
        if self.list.size():
            self.list.selection_set("end")
        self.show_preview()

    def set_pin(self):
        pin = simpledialog.askstring("PIN", "New PIN, 6+ characters. Leave empty to turn it off.", show="*")
        if pin is None:
            return
        if pin and len(pin) < 6:
            return messagebox.showwarning("PIN", "Use at least 6 characters.")
        if not pin and self.tunnel:
            return messagebox.showwarning("PIN", "Stop internet sharing before turning the PIN off.")
        salt = secrets.token_hex(16)
        STATE["pin"] = [salt, pin_hash(pin, salt)] if pin else None
        SESSIONS.clear()
        save()
        self.refresh_files()

    def reset_link(self):
        if not messagebox.askyesno("Reset link", "The old link and QR code will stop working. Continue?"):
            return
        with LOCK:
            STATE["token"] = secrets.token_urlsafe(16)
            FAILS.clear()     # the new link starts with no blocked devices
            SESSIONS.clear()  # everyone must enter the PIN again
        save()
        self.refresh_link()

    def url(self):
        token = STATE["token"]
        base = self.public if self.tunnel and self.public else f"http://{lan_ip()}:{PORT}"
        return f"{base}/s/{token}/"

    def refresh_link(self):
        url = self.url()
        if url == self.shown:
            return
        self.shown = url
        image = qrcode.make(url).get_image().resize((210, 210), 0)
        self.photo = ImageTk.PhotoImage(image)
        self.qr.config(image=self.photo)
        self.link.delete(0, "end")
        self.link.insert(0, url)

    def copy(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.url())

    def view_log(self):
        if os.path.exists(LOG):
            os.startfile(LOG)
        else:
            messagebox.showinfo("Log", "Nothing has been logged yet.")

    def toggle_internet(self):
        if self.tunnel:
            return self.stop_internet()
        if not STATE["pin"]:
            return messagebox.showwarning("Internet sharing", "Set a PIN first.")
        here = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
        exe = shutil.which("cloudflared") or os.path.join(here, "cloudflared.exe")
        if not os.path.isfile(exe):
            return messagebox.showerror("Internet sharing", "Put cloudflared.exe in the app folder (see README).")
        self.tunnel = subprocess.Popen(
            [exe, "tunnel", "--url", f"http://127.0.0.1:{PORT}"], stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True, errors="ignore", creationflags=subprocess.CREATE_NO_WINDOW)
        self.net_button.config(text="Stop internet sharing")
        threading.Thread(target=self.read_tunnel, args=(self.tunnel,), daemon=True).start()

    def read_tunnel(self, proc):
        for line in proc.stderr:  # keep draining so cloudflared never blocks
            found = re.search(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", line)
            if found and proc is self.tunnel:
                self.public = found[0]

    def stop_internet(self):
        if self.tunnel:
            self.tunnel.terminate()
        self.tunnel = self.public = None
        self.net_button.config(text="Start internet sharing")

    def tick(self):
        if self.tunnel and self.tunnel.poll() is not None:
            self.stop_internet()
            messagebox.showerror("Internet sharing", "The tunnel stopped. Check your connection and try again.")
        if self.tunnel:
            self.net_button.config(text="Stop internet sharing" if self.public else "Connecting... (click to cancel)")
        self.refresh_link()
        self.show_hash()
        self.alert.config(text=f"⚠ Wrong PIN attempts since opening: {WRONG[0]}. See View log." if WRONG[0] else "")
        self.root.after(1500, self.tick)


def main():
    root = TkinterDnD.Tk()
    try:
        server = Server(("0.0.0.0", PORT), Handler)
    except OSError:
        messagebox.showerror("Inter-Send", f"Port {PORT} is busy. Is Inter-Send already open?")
        return
    save()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # keep the PC from sleeping
    app = App(root)
    try:
        root.mainloop()
    finally:
        if app.tunnel:  # the window is gone here, so do not touch its buttons
            app.tunnel.terminate()
        server.shutdown()


if __name__ == "__main__":
    main()
