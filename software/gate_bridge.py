"""SafeTap gate bridge: real MIFARE card (NodeMCU + RC522) + laptop face engine.

The NodeMCU reads the sealed template from the card and sends it here over
USB. This program opens it with the key, compares it with the live camera
image and sends the decision back to the gate. No face data is stored on
the laptop; the template lives only on the card.

Usage (from the software folder, NodeMCU running safetap_gate.ino):
    python gate_bridge.py ports                 # list serial ports
    python gate_bridge.py enroll --port COM8    # tap card, look at camera, template is written to the card
    python gate_bridge.py verify --port COM8    # turnstile: tap the card, the camera checks the face
    python gate_bridge.py wipe --port COM8      # erase the SafeTap area of a card
    python gate_bridge.py telegram-setup        # connect the security staff's Telegram (once)
Add --camera 1 if the laptop has more than one camera.
"""

from __future__ import annotations

import argparse
import calendar
import csv
import json
import queue
import threading
import statistics
import sys
import time
from datetime import datetime

import cv2
import numpy as np

try:
    import serial
    import serial.tools.list_ports
except ImportError:
    sys.exit("pyserial eksik: pip install pyserial")

from pathlib import Path
import os
from face_engine import (
    BLOB_BYTES, BLOB_VERSION, COSINE_THRESHOLD, TEMPLATE_BYTES,
    FaceEngine, cosine, dequantize, load_or_create_key, open_template, quantize, seal_template,
)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
KEY_FILE = DATA / "secret.key"          # same key as face_demo.py
STATION = "Bench-01"
NO_FACE_LIMIT = 3                         # consecutive taps without a face -> staff assistance

GREEN = (80, 200, 80)
RED = (60, 60, 230)
AMBER = (40, 170, 240)
WHITE = (255, 255, 255)

BAUD = 115200
AREA_BYTES = 160                      # 10 card blocks x 16 bytes (157-byte blob + padding)
MODEL_ID = "YuNet-2023mar/SFace-2021dec"
TELEGRAM_FILE = DATA / "telegram.json"   # bot token + chat id; data/ is never committed


# ------------------------------------------------------------------ camera
def open_camera(index: int) -> cv2.VideoCapture:
    backend = cv2.CAP_DSHOW if os.name == "nt" else cv2.CAP_ANY
    cap = cv2.VideoCapture(index, backend)
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
    if not cap.isOpened():
        sys.exit(f"Kamera {index} acilamadi. Baska bir program kamerayi kullaniyor olabilir, ya da --camera 1 deneyin.")
    return cap


def fresh_frame(cap: cv2.VideoCapture) -> np.ndarray:
    """Drop the buffered frame so the picture is taken *after* the tap."""
    cap.grab()
    ok, frame = cap.read()
    if not ok:
        sys.exit("Kameradan goruntu alinamadi.")
    return frame


def draw_face(frame, face, color):
    if face is None:
        return
    x, y, w, h = [int(v) for v in face[:4]]
    cv2.rectangle(frame, (x, y), (x + w, y + h), color, 2)


def banner(frame, text, color):
    cv2.rectangle(frame, (0, 0), (frame.shape[1], 40), (30, 30, 30), -1)
    cv2.putText(frame, text, (12, 27), cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2, cv2.LINE_AA)


def footer(frame, text):
    h = frame.shape[0]
    cv2.putText(frame, text, (12, h - 14), cv2.FONT_HERSHEY_SIMPLEX, 0.55, WHITE, 1, cv2.LINE_AA)


def verify_once(engine, cap, card_template):
    t_tap = time.perf_counter()
    frame = fresh_frame(cap)
    t_cap = time.perf_counter()
    vec, face, timings = engine.template_from_frame(frame)
    score = None if vec is None else cosine(vec, card_template)
    ok = score is not None and score >= COSINE_THRESHOLD
    timings.update(capture_ms=(t_cap - t_tap) * 1000, total_ms=(time.perf_counter() - t_tap) * 1000)
    return ok, score, face, frame, timings


# ------------------------------------------------------------------ serial
class Gate:
    """Line-based link to the NodeMCU gate controller."""

    def __init__(self, port: str):
        s = serial.Serial()
        s.port, s.baudrate, s.timeout = port, BAUD, 0
        s.dtr = False          # keep the NodeMCU out of reset / flash mode
        s.rts = False
        try:
            s.open()
        except serial.SerialException as e:
            sys.exit(f"{port} acilamadi: {e}\nArduino IDE'nin Seri Port Ekrani aciksa kapatin.")
        self.s = s
        self.buf = b""
        self.backlog: list[str] = []     # lines read while waiting for something else
        self.wifi: tuple[str, str] | None = None

    def lines(self) -> list[str]:
        data = self.s.read(self.s.in_waiting or 1)
        if data:
            self.buf += data
        out, self.backlog = self.backlog, []
        while b"\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n", 1)
            line = raw.decode("utf-8", errors="ignore").strip()
            if line:
                out.append(line)
        return out

    def send(self, text: str):
        self.s.write((text + "\n").encode("utf-8"))   # NOTE lines carry Turkish letters and emoji

    def wait_for(self, prefixes: tuple[str, ...], timeout: float) -> str | None:
        end = time.time() + timeout
        while time.time() < end:
            got = self.lines()
            for i, line in enumerate(got):
                if line.startswith(prefixes):
                    self.backlog = got[i + 1:] + self.backlog
                    return line
                if line.startswith(("ERR", "INFO", "READY")):
                    print("  turnike:", line)
                elif not line.startswith(("PONG", "WIFI")):
                    self.backlog.append(line)
            time.sleep(0.01)
        return None

    def hello(self) -> str:
        time.sleep(0.5)
        for _ in range(8):
            self.send("PING")
            pong = self.wait_for(("PONG",), 1.0)
            if pong:
                # Give the gate the local time for the security page, then ask for its Wi-Fi status.
                self.send(f"TIME {calendar.timegm(time.localtime())}")
                self.send("STATUS")
                wifi = self.wait_for(("WIFI",), 1.0)
                if wifi and len(wifi.split()) >= 4:
                    _, mode, ssid, ip = wifi.split()[:4]
                    self.wifi = (ssid, ip)
                    print(f"Guvenlik sayfasi: telefonu '{ssid}' Wi-Fi agina baglayin, http://{ip}/ adresini acin.")
                return pong
        sys.exit("Turnike cevap vermiyor. NodeMCU'ya safetap_gate.ino yuklendi mi, port dogru mu?")

    def pubkey(self) -> bytes | None:
        self.send("PUBKEY")
        line = self.wait_for(("PUBKEY",), 2.0)
        try:
            return bytes.fromhex(line.split()[1]) if line else None
        except (IndexError, ValueError):
            return None

    def close(self):
        self.s.close()


def parse_tap(line: str):
    """'TAP <UID> <ms> <hex> [<boot>:<n>]' -> (uid, read_ms, bytes, line_length, gate_tap) or None."""
    parts = line.split()
    if len(parts) not in (4, 5) or parts[0] != "TAP" or len(parts[3]) != AREA_BYTES * 2:
        return None
    try:
        gate_tap = parts[4] if len(parts) == 5 else ""
        return parts[1], int(parts[2]), bytes.fromhex(parts[3]), len(line) + 1, gate_tap
    except ValueError:
        return None


def card_state(key: bytes, uid: str, area: bytes):
    """EMPTY (no SafeTap data), INVALID (altered / copied / other key) or OK with the template."""
    blob = area[:BLOB_BYTES]
    if blob[0] != BLOB_VERSION:
        return "EMPTY", None
    try:
        return "OK", dequantize(open_template(key, uid, blob))
    except Exception:
        return "INVALID", None


def link_ms(n_chars: int) -> float:
    """Estimated USB-serial transfer time of one line (10 bits per character)."""
    return n_chars * 10 / BAUD * 1000


def open_travel_log(gate, accept_new_key: bool = False):
    """Signed travel log (travel_log.py). The signing key lives on the gate controller, not here."""
    import travel_log as TL
    TL.configure(DATA, ROOT)
    raw = gate.pubkey()
    if raw is None:
        print("UYARI: turnike imza anahtari vermedi (eski firmware?). Satirlar IMZASIZ yazilacak.")
    else:
        state = TL.save_gate_pubkey(STATION, raw, accept_new_key)
        if state == "different":
            sys.exit("DUR: turnikenin anahtari keys/ klasorundeki acik anahtarlarla uyusmuyor. Turnike degismis "
                     "ya da hafizasi silinmis olabilir. Bilerek yeni anahtara geciyorsaniz --accept-new-gate-key "
                     "ile calistirin; eski kayitlar eski anahtarla dogrulanmaya devam eder.")
        if state in ("new", "added"):
            print(f"Turnikenin acik anahtari keys/ klasorune kaydedildi -> GitHub'a yukleyin.")
    log = TL.TravelLog(STATION)
    fp = TL.fingerprint(TL.load_public(STATION)) if raw else "-"
    print(f"Seyahat kaydi: {TL.LOG_DIR} (turnike imzali, anahtar {fp}) | saat: {log.clock}")
    return log


def witness(tg, tlog, reason: str):
    """Send the log head to outside witnesses: Telegram and an RFC 3161 time-stamping authority."""
    import travel_log as TL
    short, full = tlog.anchor()
    print(f"   -> Kayit muhuru ({reason}): {short}")

    def run():
        if tg:
            try:
                nice = reason.replace("kapandi", "kapandı").replace("kayit", "kayıt")
                _telegram_api(tg["token"], "sendMessage", chat_id=tg["chat_id"],
                              text=f"🔒 SafeTap {STATION} – {nice}\nKayıt mühürü: {short}")
            except Exception as e:
                print(f"   -> Muhur Telegram'a gonderilemedi ({e}); yukaridaki degeri not edin.")
        try:
            path = TL.stamp(full)
            print(f"   -> Zaman damgasi alindi: {path.name}")
        except Exception as e:
            print(f"   -> Zaman damgasi alinamadi ({type(e).__name__}); muhur yerel olarak saklandi.")
    th = threading.Thread(target=run, daemon=True)
    th.start()
    return th


# ---------------------------------------------------------------- telegram
def _telegram_api(token: str, method: str, **params):
    import requests
    r = requests.post(f"https://api.telegram.org/bot{token}/{method}", json=params, timeout=8)
    data = r.json()
    if not data.get("ok"):
        raise RuntimeError(data.get("description", "Telegram hatasi"))
    return data["result"]


NOTIFY_DEFAULTS = {          # which non-alarm messages go to the security chat (alarms always go)
    "system": True,          # panel connected to the gate / closed
    "session": True,         # gate session started / closed, with a summary
    "taps": True,            # every card read during a session (silent notification)
    "read_errors": True,     # card could not be read
}
NOTIFY_LABELS = {
    "system": "Sistem açıldı / kapandı",
    "session": "Turnike oturumu başladı / kapandı (özetli)",
    "taps": "Her kart okutması (sessiz bildirim)",
    "read_errors": "Okunamayan kartlar",
}


def _telegram_raw() -> dict:
    try:
        return json.loads(TELEGRAM_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def telegram_config():
    """{token, chat_id, notify} or None when Telegram is not set up."""
    cfg = _telegram_raw()
    if not (cfg.get("token") and cfg.get("chat_id")):
        return None
    cfg["notify"] = {**NOTIFY_DEFAULTS, **cfg.get("notify", {})}
    return cfg


def notify_settings() -> dict:
    return {**NOTIFY_DEFAULTS, **_telegram_raw().get("notify", {})}


def save_telegram(token: str | None = None, chat_id=None, notify: dict | None = None):
    """Update data/telegram.json, keeping the fields that are not given."""
    cfg = _telegram_raw()
    if token is not None:
        cfg["token"] = token
    if chat_id is not None:
        cfg["chat_id"] = chat_id
    if notify is not None:
        cfg["notify"] = {k: bool(notify.get(k, v)) for k, v in NOTIFY_DEFAULTS.items()}
    DATA.mkdir(parents=True, exist_ok=True)
    TELEGRAM_FILE.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")


def _now() -> str:
    return datetime.now().strftime("%d.%m.%Y %H:%M:%S")


def _card(uid: str) -> str:
    return "…" + uid[-4:]


def alert_text(decision: str, uid: str) -> str:
    """Only what staff need: station, time, last 4 digits of the card. No face, photo or score."""
    when, card = _now(), _card(uid)
    if decision == "DENY_ALERT":
        return (f"🚨 SafeTap – {STATION}\nKart sahibi doğrulanamadı (2 deneme).\n"
                f"Turnike kapalı kaldı.\n{when} · Kart {card}")
    if decision == "CARD_INVALID":
        return (f"🚨 SafeTap – {STATION}\nKart verisi geçersiz: kart değiştirilmiş ya da başka karttan kopyalanmış.\n"
                f"Turnike kapalı kaldı.\n{when} · Kart {card}")
    return (f"🟡 SafeTap – {STATION}\nGörevli yardımı gerekiyor: {NO_FACE_LIMIT} kez üst üste yüz görülemedi.\n"
            f"{when} · Kart {card}")


ALERT_TITLE = {
    "DENY_ALERT": "kart sahibi doğrulanamadı",
    "CARD_INVALID": "geçersiz kart",
    "STAFF_ASSIST": "görevli çağrısı",
}


def ack_text(decision: str = "", uid: str = "") -> str:
    """Staff pressed "Gördüm" on the gate's Wi-Fi page: the alarm has been seen, no need to ring again."""
    what = ALERT_TITLE.get(decision, "alarm")
    card = f" · Kart {_card(uid)}" if uid else ""
    return f"✔️ Alarm görüldü ({what}) – güvenlik noktasından susturuldu.\n{STATION} · {_now()}{card}"


TAP_TEXT = {
    "OPEN": "✅ Geçiş onaylandı",
    "RETRY": "🟠 Yüz eşleşmedi – yolcu tekrar deniyor",
    "NO_FACE": "⚪ Kamerada yüz görülemedi (deneme sayılmadı)",
    "NOT_ENROLLED": "🔵 Kayıtsız kart – normal hat",
}


def tap_text(decision: str, uid: str) -> str:
    return f"{TAP_TEXT.get(decision, decision)}\n{STATION} · {_now()} · Kart {_card(uid)}"


def read_error_text(uid: str = "") -> str:
    card = f" · Kart {_card(uid)}" if uid else ""
    return (f"⚠️ Kart okunamadı\n{STATION} · {_now()}{card}\n"
            "Kart hızlı çekildi ya da iki kart üst üste okutuldu; yolcunun kartı tekrar okutması gerekiyor.")


def page_note(text: str, limit: int = 300) -> str:
    """One line for the gate's security page (NOTE command).

    The page adds its own time and shows the station at the top, so both are removed here;
    new lines become ' | ' (the page shows the first part in bold); at most `limit` bytes.
    """
    import re
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    head = re.match(rf"^(\S+)\s+SafeTap – {re.escape(STATION)}$", lines[0]) if lines else None
    if head and len(lines) > 1:                    # "🟢 SafeTap – Bench-01" + "Sistem başlatıldı." -> one title
        lines = [f"{head.group(1)} {lines[1]}"] + lines[2:]
    out = []
    for ln in lines:
        ln = re.sub(r"\s*·?\s*\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}", "", ln)
        ln = ln.replace(f"{STATION} · ", "").strip(" ·")
        if ln and ln != STATION:
            out.append(ln)
    t = " | ".join(out).replace("bu sohbete bildirilecek", "burada listelenecek")
    raw = t.encode("utf-8")
    if len(raw) > limit:
        t = raw[:limit].decode("utf-8", "ignore")
    return t


def system_start_text(version: str, camera_ok: bool, clock: str) -> str:
    return (f"🟢 SafeTap – {STATION}\nSistem başlatıldı.\nTurnike: bağlı ({version})\n"
            f"Kamera: {'hazır' if camera_ok else 'HATA – açılamadı'}\nSaat: {clock}\n{_now()}")


def system_stop_text(reason: str) -> str:
    return f"🔴 SafeTap – {STATION}\nSistem kapatıldı ({reason}).\n{_now()}"


def session_start_text() -> str:
    return (f"▶️ SafeTap – {STATION}\nTurnike oturumu başladı. Okutulan kartlar bu sohbete bildirilecek.\n{_now()}")


def session_end_text(seconds: float, counts: dict, read_errors: int, median_ms) -> str:
    m, sec = divmod(int(seconds), 60)
    c = lambda k: counts.get(k, 0)
    total = sum(counts.values())
    lines = [f"⏹️ SafeTap – {STATION}", "Turnike oturumu kapandı.",
             f"Süre: {m} dk {sec} sn", f"Okunan kart: {total} · Okunamayan: {read_errors}",
             f"✅ Geçen: {c('OPEN')} · 🟠 Tekrar: {c('RETRY')} · 🚨 Reddedilen: {c('DENY_ALERT')}",
             f"⚪ Yüz yok: {c('NO_FACE')} · 🟡 Görevli: {c('STAFF_ASSIST')}",
             f"🔵 Kayıtsız: {c('NOT_ENROLLED')} · ⛔ Geçersiz: {c('CARD_INVALID')}"]
    if median_ms is not None:
        lines.append(f"Medyan karar süresi: {median_ms:.0f} ms")
    lines.append(_now())
    return "\n".join(lines)


class Notifier:
    """Sends Telegram messages in order from one background thread, so the gate never waits for the network.

    kind is "alert" (always sent when Telegram is set up) or one of NOTIFY_DEFAULTS (can be switched off).
    """

    def __init__(self, cfg_getter, on_result=None):
        self.cfg_getter, self.on_result = cfg_getter, on_result
        self.q: queue.Queue = queue.Queue()
        threading.Thread(target=self._run, daemon=True).start()

    def send(self, text: str, kind: str = "alert", silent: bool = False) -> bool:
        cfg = self.cfg_getter()
        if not cfg or (kind != "alert" and not cfg["notify"].get(kind, True)):
            return False
        self.q.put((cfg["token"], cfg["chat_id"], text, silent))
        return True

    def _run(self):
        while True:
            token, chat, text, silent = self.q.get()
            try:
                _telegram_api(token, "sendMessage", chat_id=chat, text=text, disable_notification=silent)
                ok, err = True, None
            except Exception as e:      # no internet, wrong token ... the gate keeps working
                ok, err = False, f"{type(e).__name__}: {e}"
            if self.on_result:
                self.on_result(ok, text, err)
            self.q.task_done()
            time.sleep(0.35)            # Telegram allows about one message per second per chat

    def flush(self, timeout: float = 6.0):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.05)


def send_alert(cfg, decision: str, uid: str):
    """Send in the background so the gate decision is never delayed by the network (command-line tool)."""
    def run():
        try:
            _telegram_api(cfg["token"], "sendMessage", chat_id=cfg["chat_id"], text=alert_text(decision, uid))
            print("   -> Telegram bildirimi gonderildi.")
        except Exception as e:  # no internet, wrong token ... the gate keeps working
            print(f"   -> Telegram bildirimi gonderilemedi ({e}); alarm yerel kayitta ve NodeMCU sayfasinda.")
    threading.Thread(target=run, daemon=True).start()


def cmd_telegram_setup(_args):
    print("1) Telegram'da @BotFather ile bir bot olusturun (/newbot) ve verdigi token'i kopyalayin.")
    token = input("Bot token: ").strip()
    try:
        me = _telegram_api(token, "getMe")
    except Exception as e:
        sys.exit(f"Token gecersiz ya da internet yok: {e}")
    print(f"2) Guvenlik telefonundan Telegram'da @{me['username']} botunu acip /start yazin.")
    print("   (Grup kullanacaksaniz botu gruba ekleyip grupta bir mesaj yazin.)")
    input("   Yazdiktan sonra burada Enter'a basin...")
    chat = None
    for _ in range(3):
        updates = _telegram_api(token, "getUpdates")
        for u in reversed(updates):
            msg = u.get("message") or u.get("my_chat_member") or {}
            if msg.get("chat"):
                chat = msg["chat"]
                break
        if chat:
            break
        time.sleep(2)
    if not chat:
        sys.exit("Mesaj bulunamadi. Bota /start yazip tekrar deneyin.")
    name = chat.get("title") or chat.get("first_name") or str(chat["id"])
    save_telegram(token, chat["id"])
    _telegram_api(token, "sendMessage", chat_id=chat["id"],
                  text=f"✅ SafeTap güvenlik bildirimleri bu sohbete gelecek ({STATION}).")
    print(f"Tamam: bildirimler '{name}' sohbetine gidecek. Ayarlar {TELEGRAM_FILE} dosyasinda (GitHub'a yuklenmez).")


# ------------------------------------------------------------------- ports
def cmd_ports(_args):
    ports = list(serial.tools.list_ports.comports())
    if not ports:
        print("Seri port bulunamadi. NodeMCU takili mi?")
    for p in ports:
        print(f"{p.device:8} {p.description}")


# ------------------------------------------------------------------ enroll
def cmd_enroll(args):
    key = load_or_create_key(KEY_FILE)
    engine = FaceEngine()
    gate = Gate(args.port)
    print(gate.hello())
    cap = open_camera(args.camera)
    phase, uid, deadline = "tap", None, 0.0
    print("Kaydedilecek karti okuyucuya yaklastirin (cikis: Q).")

    while True:
        frame = fresh_frame(cap)
        view = frame.copy()
        if phase == "tap":
            banner(view, "Enrollment: tap the card on the reader", WHITE)
            for line in gate.lines():
                if line.startswith("ERR"):
                    print("  turnike:", line)
                tap = parse_tap(line)
                if not tap:
                    continue
                uid = tap[0]
                state, _ = card_state(key, uid, tap[2])
                print(f"Kart okundu: UID {uid}")
                if state == "OK":
                    print("  Bu kartta zaten bir SafeTap sablonu var; uzerine yazilacak.")
                elif state == "INVALID":
                    print("  Kartta baska bir anahtarla yazilmis veri var; uzerine yazilacak.")
                print("Kameraya bakin ve SPACE'e basin. Karti okuyucunun uzerinde tutun.")
                phase = "face"
        elif phase == "face":
            face = engine.detect(frame)
            draw_face(view, face, GREEN if face is not None else RED)
            banner(view, f"Card {uid}: look at the camera, SPACE", WHITE)
        else:  # write
            banner(view, "Writing... keep the card on the reader", AMBER)
            for line in gate.lines():
                if line.startswith("WROTE"):
                    print(f"Sablon karta yazildi ve geri okunarak dogrulandi (UID {uid}).")
                    print(f"  Karta yazilan: {BLOB_BYTES} bayt sifreli veri, 10 blok (4-6, 8-10, 12-14, 16).")
                    print("  Laptopta yuz verisi ya da fotograf saklanmadi.")
                    phase = "done"
                elif line.startswith("ERR"):
                    print("  turnike:", line)
                    print("Yazma basarisiz. Karti okuyucuya koyup tekrar deneyin (SPACE).")
                    phase = "face"
                elif line.startswith("INFO"):
                    print("  turnike:", line, "(baska bir kart)")
            if phase == "write" and time.time() > deadline:
                print("Turnike cevap vermedi; tekrar deneyin.")
                phase = "face"
        footer(view, "SPACE: capture   Q: quit")
        cv2.imshow("SafeTap - enrollment", view)
        k = cv2.waitKey(1) & 0xFF
        if phase == "done" or k in (ord("q"), 27):
            break
        if phase != "face" or k != 32:
            continue

        vecs = []
        for _ in range(3):
            vec, _, _ = engine.template_from_frame(fresh_frame(cap))
            if vec is not None:
                vecs.append(vec)
        if len(vecs) < 3:
            print("Yuz net algilanamadi, tekrar deneyin (isik, mesafe).")
            continue
        mean = np.mean(vecs, axis=0)
        mean /= np.linalg.norm(mean)
        template = quantize(mean)
        blob = seal_template(key, uid, template)
        area = blob + bytes(AREA_BYTES - len(blob))
        print(f"  8-bit sablon kaybi: benzerlik {cosine(mean, dequantize(template)):.4f} (1.0 = kayipsiz)")
        gate.send(f"WRITE {uid} {area.hex().upper()}")
        phase, deadline = "write", time.time() + 20

    cap.release()
    cv2.destroyAllWindows()
    gate.close()


# ------------------------------------------------------------------ verify
def decide(st: dict, score):
    """Gate rules: 2 attempts per card, no-face taps are not failed attempts."""
    if score is None:
        st["no_face"] += 1
        if st["no_face"] >= NO_FACE_LIMIT:
            st["no_face"] = st["attempts"] = 0
            return "STAFF_ASSIST", "No face seen - staff assistance", AMBER
        return "NO_FACE", "Please look at the camera", AMBER
    if score >= COSINE_THRESHOLD:
        st["no_face"] = st["attempts"] = 0
        return "OPEN", "ACCESS GRANTED", GREEN
    st["no_face"] = 0
    st["attempts"] += 1
    if st["attempts"] < 2:
        return "RETRY", "No match - please try again", AMBER
    st["attempts"] = 0
    return "DENY_ALERT", "DENIED - please see staff", RED


def cmd_verify(args):
    key = load_or_create_key(KEY_FILE)
    engine = FaceEngine()
    gate = Gate(args.port)
    print(gate.hello())
    cap = open_camera(args.camera)
    states: dict[str, dict] = {}
    message, color, until = "Tap your card", WHITE, 0.0
    last_face, last_color = None, WHITE
    totals, decisions = [], []
    tg = telegram_config()
    tlog = open_travel_log(gate, args.accept_new_gate_key)
    sign_ms: list[str] = []
    print("Telegram bildirimi: " + ("acik" if tg else "kapali (kurmak icin: python gate_bridge.py telegram-setup)"))
    print("Turnike hazir. Karti okutun (cikis: Q).")

    while True:
        frame = fresh_frame(cap)
        view = frame.copy()
        if time.time() > until:
            message, color, last_face = "Tap your card", WHITE, None
        draw_face(view, last_face, last_color)
        banner(view, message, color)
        footer(view, f"{STATION}   threshold {COSINE_THRESHOLD}   Q: quit")
        cv2.imshow("SafeTap - gate", view)
        if (cv2.waitKey(1) & 0xFF) in (ord("q"), 27):
            break

        written = tlog.expire()
        for line in gate.lines():
            if line.startswith("SIG "):
                p = line.split()
                written += tlog.complete(p[1], p[2])
                if len(p) > 3 and not sign_ms:
                    sign_ms.append(p[3])
                    print(f"   (turnike imzasi {p[3]} ms surdu)")
                continue
            if line.startswith("ERR SIGN"):
                p = line.split()
                print("  turnike:", line)
                written += tlog.fail(p[2], p[3] if len(p) > 3 else "refused")
                continue
            if line.startswith("ERR"):
                print("  turnike:", line)
                message, color, until = "Card read error - tap again", AMBER, time.time() + 2
                continue
            tap = parse_tap(line)
            if not tap:
                continue
            uid, read_ms, area, n_chars, gate_tap = tap
            t_rx = time.perf_counter()
            state, card_template = card_state(key, uid, area)
            score, t = None, {}
            if state == "EMPTY":
                decision, message, color = "NOT_ENROLLED", "Card not enrolled - use staff lane", AMBER
            elif state == "INVALID":
                decision, message, color = "CARD_INVALID", "Card data invalid - see staff", RED
            else:
                ok, score, last_face, _, t = verify_once(engine, cap, card_template)
                st = states.setdefault(uid, {"attempts": 0, "no_face": 0})
                decision, message, color = decide(st, score)
                last_color = color
            gate.send(f"RESULT {decision}")
            host_ms = (time.perf_counter() - t_rx) * 1000
            lk = link_ms(n_chars)
            total = read_ms + lk + host_ms
            until = time.time() + 2.0
            decisions.append(decision)
            if score is not None:
                totals.append(total)   # OBJ-01 timing: only taps where a face was verified

            score_txt = "-" if score is None else f"{score:.3f}"
            print(f"[{decision:12}] UID {uid}  benzerlik={score_txt}  toplam~{total:.0f} ms "
                  f"(kart {read_ms} / USB ~{lk:.0f} / laptop {host_ms:.0f})")
            if decision == "DENY_ALERT":
                print("   -> Alarm: NodeMCU guvenlik sayfasina gonderildi.")
            elif decision == "STAFF_ASSIST":
                print(f"   -> {NO_FACE_LIMIT} kez ust uste yuz gorulemedi: gorevli yardimi (guvenlik alarmi degil).")
            if tg and decision in ("DENY_ALERT", "STAFF_ASSIST", "CARD_INVALID"):
                send_alert(tg, decision, uid)
            row = tlog.prepare({
                "card_uid": uid,
                "gate_tap": gate_tap,
                "decision": decision,
                "score": "" if score is None else f"{score:.4f}",
                "threshold": COSINE_THRESHOLD,
                "model": MODEL_ID,
                "total_ms": f"{total:.1f}",
                "card_read_ms": read_ms,
                "link_ms_est": f"{lk:.1f}",
                "host_ms": f"{host_ms:.1f}",
                "capture_ms": f"{t.get('capture_ms', 0):.1f}",
                "detect_ms": f"{t.get('detect_ms', 0):.1f}",
                "embed_ms": f"{t.get('embed_ms', 0):.1f}",
            })
            if gate_tap:   # the gate signs its own tap with the decision it executed
                gate.send(f"SIGN {gate_tap} {uid} {decision} {row['hash']}")
        for r in written:
            if int(r["seq"]) % 10 == 0:
                witness(tg, tlog, f"{r['seq']}. kayit")

    cap.release()
    cv2.destroyAllWindows()
    end = time.time() + 5                      # collect the last signatures
    while tlog.pending and time.time() < end:
        for line in gate.lines():
            p = line.split()
            if line.startswith("SIG "):
                tlog.complete(p[1], p[2])
            elif line.startswith("ERR SIGN"):
                tlog.fail(p[2], p[3] if len(p) > 3 else "refused")
        time.sleep(0.02)
    tlog.expire(0)
    gate.close()
    if tlog.written_seq:
        witness(tg, tlog, "oturum kapandi").join(timeout=15)
    if totals:
        totals.sort()
        p95 = totals[min(len(totals) - 1, int(round(0.95 * (len(totals) - 1))))]
        print(f"\n{len(totals)} okutma | medyan {statistics.median(totals):.0f} ms | 95. yuzdelik {p95:.0f} ms "
              f"| OBJ-01 hedefi: medyan < 500 ms, 95. yuzdelik < 1000 ms")
    if decisions:
        print("Kararlar:", {d: decisions.count(d) for d in sorted(set(decisions))})
        print("Kayitlar: data/log (kontrol: python travel_log.py verify)")


# -------------------------------------------------------------- crosscheck
def cmd_crosscheck(args):
    """Compare the signed log with the gate's own tap list in its flash (an independent record)."""
    import travel_log as TL
    TL.configure(DATA, ROOT)
    since = (datetime.now() - __import__("datetime").timedelta(days=args.days)).strftime("%Y-%m-%d")
    rows = [r for r in TL.read_all()[1] if r["gate_tap"] and r["timestamp"][:10] >= since]
    if not rows:
        sys.exit(f"Son {args.days} gunde turnike numarali kayit yok.")
    first = min(int(r["gate_tap"].split(":")[1]) for r in rows)
    gate = Gate(args.port)
    print(gate.hello())
    gate.send(f"TAPS {first}")
    taps, end, done = {}, time.time() + 60, False
    while time.time() < end and not done:
        for line in gate.lines():
            p = line.split()
            if line.startswith("TAPLOG END"):
                done = True
            elif p[:1] == ["TAPLOG"] and len(p) >= 4:
                taps[int(p[2])] = (p[1], p[3])
        time.sleep(0.01)
    gate.close()
    logged = {int(r["gate_tap"].split(":")[1]): r for r in rows}
    fake = [r for n, r in logged.items() if n not in taps or taps[n][1] != r["card_uid"]
            or taps[n][0] != r["gate_tap"].split(":")[0]]
    missing = [n for n in taps if n not in logged]
    print(f"Turnikenin listesi: {len(taps)} okutma (no {first} ve sonrasi) | imzali kayit: {len(rows)} satir (son {args.days} gun)")
    for r in fake:
        print(f"UYARI  Kayitta var, turnikenin listesinde yok: seq {r['seq']} {r['timestamp'][:19]} "
              f"okutma {r['gate_tap']} kart {r['card_uid']} {r['decision']}")
    for n in missing:
        print(f"Bilgi  Turnikede var, kayitta karar satiri yok: okutma {taps[n][0]}:{n} kart {taps[n][1]} "
              "(kayit/silme okutmasi, yarida kalan oturum ya da silinmis satir)")
    if not fake and not missing:
        print("TAMAM  Kayittaki her gecis turnikenin kendi listesinde var, eksik de yok.")
    sys.exit(1 if fake else 0)

# -------------------------------------------------------------------- wipe
def cmd_wipe(args):
    gate = Gate(args.port)
    print(gate.hello())
    print("Silinecek karti okuyucuya yaklastirin (30 sn).")
    line = gate.wait_for(("TAP",), 30)
    tap = parse_tap(line) if line else None
    if not tap:
        sys.exit("Kart okunamadi.")
    uid = tap[0]
    gate.send(f"WRITE {uid} {'00' * AREA_BYTES}")
    res = gate.wait_for(("WROTE", "ERR WRITE"), 20)
    print(f"Kart {uid} SafeTap alani silindi." if res and res.startswith("WROTE") else f"Silinemedi: {res}")
    gate.close()


def main():
    ap = argparse.ArgumentParser(description="SafeTap gate bridge (NodeMCU + RC522)")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--port", required=True, help="NodeMCU seri portu, ornek COM8")
    common.add_argument("--camera", type=int, default=0, help="kamera numarasi (varsayilan 0)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ports", help="seri portlari listele")
    sub.add_parser("enroll", parents=[common], help="karta yuz sablonu yaz")
    vp = sub.add_parser("verify", parents=[common], help="turnike: kart + yuz dogrulama")
    vp.add_argument("--accept-new-gate-key", action="store_true",
                    help="turnikenin yeni anahtarini kabul et (hafiza silindiyse ya da turnike degistiyse)")
    sub.add_parser("wipe", parents=[common], help="karttaki SafeTap verisini sil")
    sub.add_parser("telegram-setup", help="guvenlik bildirimleri icin Telegram botunu bagla")
    cc = sub.add_parser("crosscheck", parents=[common], help="imzali kaydi turnikenin kendi okutma listesiyle karsilastir")
    cc.add_argument("--days", type=int, default=7, help="son kac gun (varsayilan 7)")
    args = ap.parse_args()
    {"ports": cmd_ports, "enroll": cmd_enroll, "verify": cmd_verify, "wipe": cmd_wipe,
     "telegram-setup": cmd_telegram_setup, "crosscheck": cmd_crosscheck}[args.cmd](args)


if __name__ == "__main__":
    main()
