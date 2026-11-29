"""NEXUS - servidor de retransmissao em TEMPO REAL (so biblioteca padrao do Python 3.9+).

O jogador manda eventos CIFRADOS ponta a ponta (so quem gerou o PIN tem a chave); este servidor apenas guarda e repassa.
Ele NAO consegue ler nada do que passa por aqui. Variaveis de ambiente:
  NEXUS_KEY  (obrigatoria) senha compartilhada: a mesma que voce informa no COMPILAR_EXE.bat
  PORT       porta (a hospedagem costuma definir sozinha; padrao 8080)
  DATA_DIR   (opcional) pasta para guardar em disco e sobreviver a reinicios
Rodar:  NEXUS_KEY=minha-senha-forte python nexus_server.py
"""
import os, sys, json, time, hmac, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

KEY = os.environ.get("NEXUS_KEY", "")
PORT = int(os.environ.get("PORT", "8080"))
DATA_DIR = os.environ.get("DATA_DIR", "")
TTL = 3 * 86400                    # canal some 3 dias depois do ultimo evento
MAX_BODY = 14 * 1024 * 1024
MAX_EVENTS = 8000
MAX_CHAN_BYTES = 80 * 1024 * 1024
MAX_REPLY = 8 * 1024 * 1024
RATE = 1200                        # requisicoes por minuto por IP
HEX = lambda n: re.compile(r"^[0-9a-f]{%d}$" % n)
CID, H64, H32 = HEX(32), HEX(64), HEX(32)
chans, lock, hits = {}, threading.Lock(), {}


def _persist(cid, lines):
    if DATA_DIR:
        with open(os.path.join(DATA_DIR, cid + ".jsonl"), "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


def _load():
    if not DATA_DIR:
        return
    os.makedirs(DATA_DIR, exist_ok=True)
    for fn in os.listdir(DATA_DIR):
        if fn.endswith(".jsonl") and CID.match(fn[:-6]):
            p = os.path.join(DATA_DIR, fn)
            if time.time() - os.path.getmtime(p) > TTL:
                os.remove(p)
                continue
            with open(p, encoding="utf-8") as f:
                ev = [x.strip() for x in f if x.strip()]
            chans[fn[:-6]] = {"ev": ev, "bytes": sum(map(len, ev)), "t": os.path.getmtime(p)}


def _janitor():
    while True:
        time.sleep(3600)
        with lock:
            for cid in [c for c, v in chans.items() if time.time() - v["t"] > TTL]:
                del chans[cid]
                if DATA_DIR:
                    try:
                        os.remove(os.path.join(DATA_DIR, cid + ".jsonl"))
                    except OSError:
                        pass


class H(BaseHTTPRequestHandler):
    server_version = "NEXUS-relay"

    def _send(self, code, obj=None, raw=None):
        b = raw if raw is not None else json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _guard(self):
        ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        now = time.time()
        w, c = hits.get(ip, (now, 0))
        if now - w > 60:
            w, c = now, 0
        hits[ip] = (w, c + 1)
        if c + 1 > RATE:
            self._send(429, {"erro": "devagar"})
            return None
        if not hmac.compare_digest(self.headers.get("X-Nexus-Key", ""), KEY):
            self._send(401, {"erro": "chave"})
            return None
        m = re.match(r"^/v1/c/([0-9a-f]{32})$", urlparse(self.path).path)
        if not m:
            self._send(404, {"erro": "rota"})
            return None
        return m.group(1)

    def do_GET(self):
        if urlparse(self.path).path == "/health":
            return self._send(200, {"ok": True})
        cid = self._guard()
        if not cid:
            return
        try:
            after = max(0, int(parse_qs(urlparse(self.path).query).get("after", ["0"])[0]))
        except ValueError:
            after = 0
        with lock:
            ev = chans.get(cid, {}).get("ev", [])
            n, out, size = len(ev), [], 0
            for x in ev[after:]:
                if out and size + len(x) > MAX_REPLY:
                    break
                out.append(x)
                size += len(x)
        self._send(200, raw=('{"n":%d,"events":[%s]}' % (n, ",".join(out))).encode())

    def do_POST(self):
        cid = self._guard()
        if not cid:
            return
        try:
            ln = int(self.headers.get("Content-Length", 0))
            if ln <= 0 or ln > MAX_BODY:
                return self._send(413, {"erro": "tamanho"})
            evs = json.loads(self.rfile.read(ln).decode("utf-8"))["events"]
            assert isinstance(evs, list) and 0 < len(evs) <= 200
            lines = []
            for e in evs:
                assert H64.match(e["e"]) and H32.match(e["n"]) and H64.match(e["m"]) and isinstance(e["c"], str)
                lines.append(json.dumps({"e": e["e"], "n": e["n"], "c": e["c"], "m": e["m"]}, separators=(",", ":")))
        except Exception:
            return self._send(400, {"erro": "formato"})
        with lock:
            ch = chans.setdefault(cid, {"ev": [], "bytes": 0, "t": time.time()})
            add = sum(map(len, lines))
            if len(ch["ev"]) + len(lines) > MAX_EVENTS or ch["bytes"] + add > MAX_CHAN_BYTES:
                return self._send(413, {"erro": "canal cheio"})
            ch["ev"] += lines
            ch["bytes"] += add
            ch["t"] = time.time()
            n = len(ch["ev"])
            _persist(cid, lines)
        self._send(200, {"n": n})

    def log_message(self, *a):
        pass


def main():
    if not KEY or len(KEY) < 8:
        sys.exit("Defina NEXUS_KEY (minimo 8 caracteres). Ex.: NEXUS_KEY=minha-senha-forte python nexus_server.py")
    _load()
    threading.Thread(target=_janitor, daemon=True).start()
    print("NEXUS relay ouvindo na porta %d" % PORT)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()


if __name__ == "__main__":
    main()
