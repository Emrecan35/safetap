"""SafeTap control panel: the whole bench prototype in one window.

Start (from the software folder, virtual environment active):
    python safetap_app.py
or double-click SafeTap.bat.

Tabs:
  Turnike         start/stop the gate, live decisions, latency
  Kartlar         enroll a card (template written to the card), erase a card
  Seyahat kaydi   signed log: verify, time stamps, cross-check, export, retention
  Ayarlar         Telegram alerts, security page, data backup
"""

from __future__ import annotations

import base64
import csv
import os
import queue
import shutil
import statistics
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

import cv2
import numpy as np

import gate_bridge as GB
import travel_log as TL
from face_engine import (COSINE_THRESHOLD, FaceEngine, cosine, dequantize, load_or_create_key,
                         quantize, seal_template)

try:
    import serial.tools.list_ports as list_ports
except ImportError:
    list_ports = None

APP_TITLE = "SafeTap – Kontrol Paneli"
ALERTS = ("DENY_ALERT", "STAFF_ASSIST", "CARD_INVALID")   # always sent to the security chat
DECISION_UI = {   # text, background
    "OPEN": ("GEÇİŞ ONAYLANDI", "#2e7d32"),
    "RETRY": ("Eşleşmedi – tekrar deneyin", "#ef8f00"),
    "DENY_ALERT": ("REDDEDİLDİ – alarm gönderildi", "#c62828"),
    "NO_FACE": ("Lütfen kameraya bakın", "#ef8f00"),
    "STAFF_ASSIST": ("Görevli yardımı çağrıldı", "#ef8f00"),
    "NOT_ENROLLED": ("Kart kayıtlı değil", "#6d4c41"),
    "CARD_INVALID": ("Kart verisi geçersiz", "#c62828"),
}
DECISION_TR = {"OPEN": "Geçti", "RETRY": "Tekrar", "DENY_ALERT": "Reddedildi", "NO_FACE": "Yüz yok",
               "STAFF_ASSIST": "Görevli", "NOT_ENROLLED": "Kayıtsız", "CARD_INVALID": "Geçersiz"}
BOX_BGR = {"OPEN": (60, 160, 60), "DENY_ALERT": (40, 40, 200), "RETRY": (0, 140, 240)}


# ------------------------------------------------------------ card registry
def registry_file() -> Path:
    return GB.DATA / "cards.csv"


def load_registry() -> dict[str, dict]:
    """Which card UIDs are enrolled, with an optional label. No biometric data."""
    f = registry_file()
    if not f.exists():
        return {}
    with open(f, newline="", encoding="utf-8") as fh:
        return {r["uid"]: r for r in csv.DictReader(fh)}


def save_registry(reg: dict[str, dict]):
    GB.DATA.mkdir(parents=True, exist_ok=True)
    with open(registry_file(), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["uid", "label", "enrolled_at"])
        w.writeheader()
        for r in sorted(reg.values(), key=lambda r: r["enrolled_at"]):
            w.writerow(r)


# ------------------------------------------------------------------ camera
class Camera(threading.Thread):
    def __init__(self, index: int):
        super().__init__(daemon=True)
        self.index, self.running, self.error = index, True, None
        self.frame, self.t, self.lock = None, 0.0, threading.Lock()

    def run(self):
        backend = cv2.CAP_DSHOW if os.name == "nt" else cv2.CAP_ANY
        cap = cv2.VideoCapture(self.index, backend)
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        if not cap.isOpened():
            self.error = f"Kamera {self.index} açılamadı (başka bir program kullanıyor olabilir)."
            return
        while self.running:
            ok, f = cap.read()
            if ok:
                with self.lock:
                    self.frame, self.t = f, time.time()
            else:
                time.sleep(0.02)
        cap.release()

    def latest(self):
        with self.lock:
            return (None if self.frame is None else self.frame.copy()), self.t

    def frame_after(self, t0: float, timeout: float = 0.5):
        """First frame taken after t0 (the tap), so the face is the one at the gate now."""
        end = time.time() + timeout
        while time.time() < end:
            f, t = self.latest()
            if f is not None and t > t0:
                return f
            time.sleep(0.005)
        return self.latest()[0]


# --------------------------------------------------------- station worker
class Station(threading.Thread):
    """Owns the serial link, the camera and the face engine; talks to the window through a queue."""

    def __init__(self, port: str, cam_index: int, events: queue.Queue, accept_new_key: bool = False):
        super().__init__(daemon=True)
        self.port, self.cam_index, self.events = port, cam_index, events
        self.accept_new_key = accept_new_key
        self.cmds: queue.Queue = queue.Queue()
        self.running, self.mode = True, "idle"
        self.gate = self.cam = self.engine = self.tlog = None
        self.elock = threading.Lock()
        self.preview_face, self.last_detect = None, 0.0
        self.tg = GB.telegram_config()
        self.notifier = GB.Notifier(lambda: self.tg, on_result=self.tg_result)
        self.session_t0, self.read_errors, self.last_read_note = None, 0, 0.0
        self.stop_reason = "panel kapatıldı"
        self.reset_stats()

    # ---- helpers
    def post(self, kind: str, **data):
        self.events.put((kind, data))

    def cmd(self, *c):
        self.cmds.put(c)

    def gate_note(self, lvl: str, text: str):
        """Same event on the gate's Wi-Fi security page (works without internet; firmware 0.6 or newer)."""
        if not (self.gate and getattr(self, "page_notes", False)):
            return
        try:
            self.gate.send(f"NOTE {lvl} {GB.page_note(text)}")
        except Exception:
            pass

    def tg_result(self, ok, text, err):
        if not ok:
            self.post("log_line", text=f"Telegram mesajı gönderilemedi ({err}).")

    def reset_stats(self):
        self.states, self.totals, self.counts = {}, [], Counter()
        self.sign_ms, self.stop_deadline = None, None

    # ---- life cycle
    def run(self):
        try:
            self.setup()
        except SystemExit as e:
            msg = str(e.code)
            self.post("key_mismatch" if msg.startswith("DUR:") else "error", msg=msg)
            self.shutdown()
            self.post("disconnected")
            return
        except Exception as e:
            self.post("error", msg=f"Bağlantı kurulamadı: {e}")
            self.shutdown()
            self.post("disconnected")
            return
        try:
            while self.running:
                self.handle_cmds()
                for line in self.gate.lines():
                    self.on_line(line)
                self.tick()
                time.sleep(0.01)
        except Exception as e:
            self.post("error", msg=f"Turnike bağlantısı koptu: {e}")
            self.stop_reason = "turnike bağlantısı koptu"
        if self.mode == "verify" and self.tlog:
            self.finish_session(wait=False)
        stop = GB.system_stop_text(self.stop_reason)
        self.gate_note("W", stop)
        self.notifier.send(stop, "system")
        self.notifier.flush(5)
        self.shutdown()
        self.post("disconnected")

    def setup(self):
        self.post("status", text=f"{self.port} portuna bağlanılıyor…")
        self.gate = GB.Gate(self.port)
        pong = self.gate.hello()
        self.version = pong.replace("PONG ", "")
        try:
            self.page_notes = float(self.version.split()[-1]) >= 0.6
        except ValueError:
            self.page_notes = False
        self.last_ping = time.time()
        self.key = load_or_create_key(GB.KEY_FILE)
        self.tlog = GB.open_travel_log(self.gate, self.accept_new_key)
        fp = TL.fingerprint(TL.load_public(GB.STATION)) if TL.public_files(GB.STATION) else "-"
        self.post("status", text="Kamera açılıyor…")
        self.cam = Camera(self.cam_index)
        self.cam.start()
        self.post("status", text="Yüz modelleri yükleniyor (ilk açılışta indirilebilir)…")
        self.engine = FaceEngine()
        for _ in range(100):
            if self.cam.error or self.cam.latest()[0] is not None:
                break
            time.sleep(0.05)
        if self.cam.error:
            self.post("error", msg=self.cam.error)
        self.post("ready", version=self.version, wifi=self.gate.wifi, fp=fp, clock=self.tlog.clock,
                  telegram=bool(self.tg))
        start = GB.system_start_text(self.version, not self.cam.error, self.tlog.clock)
        self.gate_note("I", start)
        self.notifier.send(start, "system")

    def shutdown(self):
        if self.cam:
            self.cam.running = False
        if self.gate:
            try:
                self.gate.close()
            except Exception:
                pass

    # ---- commands from the window
    def handle_cmds(self):
        while not self.cmds.empty():
            c = self.cmds.get()
            name = c[0]
            if name == "quit":
                self.running = False
                if len(c) > 1:
                    self.stop_reason = c[1]
            elif name == "verify_start" and self.mode == "idle":
                self.reset_stats()
                self.mode = "verify"
                self.session_t0, self.read_errors = time.time(), 0
                self.gate_note("I", GB.session_start_text())
                self.notifier.send(GB.session_start_text(), "session")
                self.post("verify_started")
            elif name == "verify_stop" and self.mode == "verify":
                self.stop_deadline = time.time() + 5
            elif name == "enroll" and self.mode == "idle":
                self.mode, self.phase, self.enroll_label = "enroll", "tap", c[1]
                self.post("enroll_step", step=1, text="Kaydedilecek kartı okuyucuya koyun ve orada bırakın.")
            elif name == "capture" and self.mode == "enroll" and self.phase == "face":
                self.enroll_capture()
            elif name == "wipe" and self.mode == "idle":
                self.mode, self.phase, self.wipe_target = "wipe", "tap", c[1]
                self.post("wipe_step", text=f"Silinecek kartı ({c[1] or 'herhangi bir kart'}) okuyucuya koyun.")
            elif name == "cancel" and self.mode in ("enroll", "wipe"):
                self.mode = "idle"
                self.post("cancelled")
            elif name == "crosscheck" and self.mode == "idle":
                self.start_crosscheck(c[1])
            elif name == "telegram_reload":
                self.tg = GB.telegram_config()

    # ---- serial lines
    def on_line(self, line: str):
        p = line.split()
        if line.startswith("SIG ") and len(p) >= 3:
            if len(p) > 3 and self.sign_ms is None:
                self.sign_ms = p[3]
                self.post("sign_ms", ms=p[3])
            self.after_written(self.tlog.complete(p[1], p[2]))
        elif line.startswith("ERR SIGN"):
            self.post("log_line", text="Turnike imzalamadı: " + line)
            self.after_written(self.tlog.fail(p[2], p[3] if len(p) > 3 else "refused"))
        elif line.startswith("TAPLOG") and self.mode == "crosscheck":
            self.crosscheck_line(line, p)
        elif line.startswith(("ERR READ", "ERR TYPE")):
            self.post("read_error", text="Kart okunamadı, kartı tekrar okutun ve 1 saniye tutun.")
            if self.mode == "verify":
                self.read_errors += 1
                if time.time() - self.last_read_note > 5:      # one message per 5 s, not one per glitch
                    self.last_read_note = time.time()
                    note = GB.read_error_text(p[2] if len(p) > 2 else "")
                    self.gate_note("I", note)
                    self.notifier.send(note, "read_errors", silent=True)
        elif line.startswith("ACK"):                       # "Gördüm" pressed on the security page
            dec, uid = getattr(self, "last_alert", ("", ""))
            self.post("log_line", text="Güvenlik noktası alarmı gördü ve susturdu.")
            self.notifier.send(GB.ack_text(dec, uid), "alert", silent=True)
        elif line.startswith(("WROTE", "ERR WRITE", "INFO other_card")):
            self.write_reply(line, p)
        elif line.startswith("TAP "):
            tap = GB.parse_tap(line)
            if not tap:
                return
            if self.mode == "verify" and not self.stop_deadline:
                self.verify_tap(tap)
            elif self.mode == "enroll" and self.phase == "tap":
                self.enroll_tap(tap)
            elif self.mode == "wipe" and self.phase == "tap":
                self.wipe_tap(tap)
            elif self.mode == "idle":
                state, _ = GB.card_state(self.key, tap[0], tap[2])
                self.post("card_seen", uid=tap[0], state=state)

    def tick(self):
        if self.gate and time.time() - getattr(self, "last_ping", 0) > 10:   # heartbeat for the security page
            self.last_ping = time.time()
            self.gate.send("PING")
        if self.tlog and self.tlog.pending:
            self.after_written(self.tlog.expire())
        if self.mode == "verify" and self.stop_deadline and (not self.tlog.pending or time.time() > self.stop_deadline):
            self.finish_session(wait=True)
        if self.mode == "enroll" and self.phase == "face" and self.engine and time.time() - self.last_detect > 0.15:
            f, _ = self.cam.latest()
            if f is not None:
                with self.elock:
                    self.preview_face = self.engine.detect(f)
            self.last_detect = time.time()
        if self.mode in ("enroll", "wipe") and self.phase == "write" and time.time() > self.write_deadline:
            self.write_reply("ERR WRITE no_reply", ["ERR", "WRITE", "no_reply"])
        if self.mode == "crosscheck" and time.time() > self.cc_deadline:
            self.mode = "idle"
            self.post("crosscheck_done", text="Turnike listeyi göndermedi (zaman aşımı).", ok=False)

    # ---- verify
    def verify_tap(self, tap):
        uid, read_ms, area, n_chars, gate_tap = tap
        t_wall, t_rx = time.time(), time.perf_counter()
        state, tpl = GB.card_state(self.key, uid, area)
        score, face, t = None, None, {}
        if state == "EMPTY":
            decision = "NOT_ENROLLED"
        elif state == "INVALID":
            decision = "CARD_INVALID"
        else:
            frame = self.cam.frame_after(t_wall)
            t_cap = time.perf_counter()
            vec = None
            if frame is not None:
                with self.elock:
                    vec, face, t = self.engine.template_from_frame(frame)
            t["capture_ms"] = (t_cap - t_rx) * 1000
            score = None if vec is None else cosine(vec, tpl)
            st = self.states.setdefault(uid, {"attempts": 0, "no_face": 0})
            decision = GB.decide(st, score)[0]
        self.gate.send(f"RESULT {decision}")
        host_ms = (time.perf_counter() - t_rx) * 1000
        lk = GB.link_ms(n_chars)
        total = read_ms + lk + host_ms
        if score is not None:
            self.totals.append(total)
        self.counts[decision] += 1
        row = self.tlog.prepare({
            "card_uid": uid, "gate_tap": gate_tap, "decision": decision,
            "score": "" if score is None else f"{score:.4f}", "threshold": COSINE_THRESHOLD, "model": GB.MODEL_ID,
            "total_ms": f"{total:.1f}", "card_read_ms": read_ms, "link_ms_est": f"{lk:.1f}",
            "host_ms": f"{host_ms:.1f}", "capture_ms": f"{t.get('capture_ms', 0):.1f}",
            "detect_ms": f"{t.get('detect_ms', 0):.1f}", "embed_ms": f"{t.get('embed_ms', 0):.1f}"})
        if gate_tap:
            self.gate.send(f"SIGN {gate_tap} {uid} {decision} {row['hash']}")
        if decision in ALERTS:
            self.last_alert = (decision, uid)
            alert_sent = self.notifier.send(GB.alert_text(decision, uid), "alert")
        else:                       # alarms are put on the security page by the gate itself (RESULT)
            alert_sent = False
            self.gate_note("I", GB.tap_text(decision, uid))
            self.notifier.send(GB.tap_text(decision, uid), "taps", silent=True)
        tot = sorted(self.totals)
        self.post("decision", uid=uid, decision=decision, score=score, total=total, read_ms=read_ms,
                  face=None if face is None else [float(v) for v in face[:4]],
                  counts=dict(self.counts), median=statistics.median(tot) if tot else None,
                  p95=tot[min(len(tot) - 1, int(round(0.95 * (len(tot) - 1))))] if tot else None,
                  alert_sent=alert_sent)

    def after_written(self, rows):
        for r in rows:
            self.post("logged", seq=r["seq"], signed=not r["sig"].startswith("UNSIGNED"))
            if int(r["seq"]) % 10 == 0:
                self.witness(f"{r['seq']}. kayıt")

    def finish_session(self, wait: bool):
        self.tlog.expire(0) if not wait else self.after_written(self.tlog.expire(0))
        tot = sorted(self.totals)
        end = GB.session_end_text(time.time() - (self.session_t0 or time.time()), dict(self.counts),
                                  self.read_errors, statistics.median(tot) if tot else None)
        self.gate_note("I", end)
        self.notifier.send(end, "session")
        if self.tlog.written_seq:
            self.witness("oturum kapandı")
        self.mode, self.stop_deadline = "idle", None
        self.post("verify_stopped")

    def witness(self, reason: str):
        short, full = self.tlog.anchor()
        tg = self.tg

        def run():
            res = {"short": short, "reason": reason, "telegram": None, "tsa": None}
            if tg:
                try:
                    GB._telegram_api(tg["token"], "sendMessage", chat_id=tg["chat_id"],
                                     text=f"🔒 SafeTap {GB.STATION} – {reason}\nKayıt mühürü: {short}")
                    res["telegram"] = "gönderildi"
                except Exception as e:
                    res["telegram"] = f"gönderilemedi ({type(e).__name__})"
            try:
                res["tsa"] = "alındı: " + TL.stamp(full).name
            except Exception as e:
                res["tsa"] = f"alınamadı ({type(e).__name__})"
            self.post("seal", **res)
        threading.Thread(target=run, daemon=True).start()

    # ---- enroll / wipe
    def enroll_tap(self, tap):
        uid, _, area = tap[0], tap[1], tap[2]
        state, _ = GB.card_state(self.key, uid, area)
        self.enroll_uid, self.phase = uid, "face"
        note = {"OK": "Bu kartta zaten şablon var; üzerine yazılacak.",
                "INVALID": "Kartta başka bir anahtarla yazılmış veri var; üzerine yazılacak.",
                "EMPTY": ""}[state]
        self.post("enroll_step", step=2, uid=uid,
                  text=f"Kart {uid} okundu. Kartı kaldırmayın. Kameraya bakın ve 'Yüzü yakala'ya basın. {note}")

    def enroll_capture(self):
        vecs = []
        for _ in range(3):
            f = self.cam.frame_after(time.time())
            if f is None:
                continue
            with self.elock:
                vec, _, _ = self.engine.template_from_frame(f)
            if vec is not None:
                vecs.append(vec)
        if len(vecs) < 3:
            self.post("enroll_step", step=2, uid=self.enroll_uid,
                      text="Yüz net algılanamadı. Işığı ve mesafeyi düzeltip tekrar 'Yüzü yakala'ya basın.")
            return
        mean = np.mean(vecs, axis=0)
        mean /= np.linalg.norm(mean)
        blob = seal_template(self.key, self.enroll_uid, quantize(mean))
        area = blob + bytes(GB.AREA_BYTES - len(blob))
        self.gate.send(f"WRITE {self.enroll_uid} {area.hex().upper()}")
        self.phase, self.write_deadline, self.other_warned = "write", time.time() + 20, False
        self.enroll_quality = cosine(mean, dequantize(quantize(mean)))
        self.post("enroll_step", step=3, uid=self.enroll_uid, text="Şablon karta yazılıyor… Kartı okuyucuda tutun.")

    def wipe_tap(self, tap):
        uid = tap[0]
        if self.wipe_target and uid != self.wipe_target:
            self.post("wipe_step", text=f"Okutulan kart {uid}, seçilen kart {self.wipe_target}. Seçilen kartı okutun.")
            return
        self.wipe_uid = uid
        self.gate.send(f"WRITE {uid} {'00' * GB.AREA_BYTES}")
        self.phase, self.write_deadline, self.other_warned = "write", time.time() + 20, False
        self.post("wipe_step", text=f"Kart {uid} siliniyor… Kartı okuyucuda tutun.")

    def write_reply(self, line, p):
        if self.mode not in ("enroll", "wipe") or self.phase != "write":
            return
        if line.startswith("INFO other_card"):
            if not self.other_warned:
                self.other_warned = True
                msg = (f"Okuyucuda başka bir kart var ({p[2] if len(p) > 2 else '?'}). "
                       "Yalnızca bir kart bırakın, diğerlerini uzaklaştırın.")
                self.post("enroll_step" if self.mode == "enroll" else "wipe_step", step=3, text=msg)
            return
        if line.startswith("WROTE"):
            reg = load_registry()
            if self.mode == "enroll":
                old = reg.get(self.enroll_uid, {})
                reg[self.enroll_uid] = {"uid": self.enroll_uid, "label": self.enroll_label or old.get("label", ""),
                                        "enrolled_at": datetime.now().strftime("%Y-%m-%d %H:%M")}
                save_registry(reg)
                self.post("enroll_done", uid=self.enroll_uid, quality=self.enroll_quality)
            else:
                reg.pop(self.wipe_uid, None)
                save_registry(reg)
                self.post("wipe_done", uid=self.wipe_uid)
            self.mode = "idle"
            return
        reason = p[2] if len(p) > 2 else "?"
        if self.mode == "enroll":
            self.phase = "face"
            self.post("enroll_step", step=2, uid=self.enroll_uid,
                      text=f"Yazma başarısız ({reason}). Aynı kartı okuyucuya koyup tekrar 'Yüzü yakala'ya basın.")
        else:
            self.phase = "tap"
            self.post("wipe_step", text=f"Silme başarısız ({reason}). Kartı tekrar okutun.")

    # ---- cross-check
    def start_crosscheck(self, days: int):
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        self.cc_rows = [r for r in TL.read_all()[1] if r["gate_tap"] and r["timestamp"][:10] >= since]
        if not self.cc_rows:
            self.post("crosscheck_done", text=f"Son {days} günde turnike numaralı kayıt yok.", ok=True)
            return
        self.cc_first = min(int(r["gate_tap"].split(":")[1]) for r in self.cc_rows)
        self.cc_taps, self.cc_days = {}, days
        self.mode, self.cc_deadline = "crosscheck", time.time() + 60
        self.gate.send(f"TAPS {self.cc_first}")

    def crosscheck_line(self, line, p):
        if not line.startswith("TAPLOG END"):
            if len(p) >= 4:
                self.cc_taps[int(p[2])] = (p[1], p[3])
            return
        self.mode = "idle"
        taps, rows = self.cc_taps, self.cc_rows
        logged = {int(r["gate_tap"].split(":")[1]): r for r in rows}
        fake = [r for n, r in logged.items() if n not in taps or taps[n][1] != r["card_uid"]
                or taps[n][0] != r["gate_tap"].split(":")[0]]
        missing = [n for n in taps if n not in logged]
        out = [f"Turnikenin listesi: {len(taps)} okutma (no {self.cc_first} ve sonrası); "
               f"imzalı kayıt: {len(rows)} satır (son {self.cc_days} gün)."]
        out += [f"UYARI  Kayıtta var, turnikenin listesinde yok: seq {r['seq']} {r['timestamp'][:19]} "
                f"kart {r['card_uid']} {r['decision']}" for r in fake]
        out += [f"Bilgi  Turnikede var, karar satırı yok: okutma {taps[n][0]}:{n} kart {taps[n][1]} "
                "(kayıt/silme okutması ya da turnike kapalıyken okutma)" for n in missing]
        if not fake:
            out.append("TAMAM  Kayıttaki her geçiş turnikenin kendi listesinde var.")
        self.post("crosscheck_done", text="\n".join(out), ok=not fake)


# ----------------------------------------------------------------- window
class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("1320x800")
        root.minsize(1100, 680)
        TL.configure(GB.DATA, GB.ROOT)
        self.events: queue.Queue = queue.Queue()
        self.station: Station | None = None
        self.ready = False
        self.photo = None
        self.overlay = None          # (face box, decision, until)
        self.enroll_step = 0
        self.decision_until = 0.0
        self.reconnect_accept = False
        self.build()
        self.refresh_ports()
        self.refresh_cards()
        self.refresh_log()
        self.refresh_settings()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(30, self.poll_events)
        root.after(40, self.update_preview)

    # ---------------------------------------------------------------- layout
    def build(self):
        style = ttk.Style()
        style.configure("Big.TButton", font=("Segoe UI", 11, "bold"), padding=8)
        style.configure("Treeview", rowheight=24)

        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text="Turnike portu:").pack(side="left")
        self.port_var = tk.StringVar()
        self.port_box = ttk.Combobox(top, textvariable=self.port_var, width=34, state="readonly")
        self.port_box.pack(side="left", padx=4)
        ttk.Button(top, text="⟳", width=3, command=self.refresh_ports).pack(side="left")
        ttk.Label(top, text="   Kamera:").pack(side="left")
        self.cam_var = tk.IntVar(value=0)
        ttk.Spinbox(top, from_=0, to=4, width=3, textvariable=self.cam_var).pack(side="left", padx=4)
        self.connect_btn = ttk.Button(top, text="Bağlan", style="Big.TButton", command=self.toggle_connect)
        self.connect_btn.pack(side="left", padx=10)
        self.status_var = tk.StringVar(value="Bağlı değil. Portu seçip 'Bağlan'a basın.")
        status = ttk.Frame(self.root, padding=(10, 4))
        status.pack(side="bottom", fill="x")
        ttk.Label(status, textvariable=self.status_var, foreground="#444").pack(side="left")

        main = ttk.Frame(self.root, padding=(10, 0, 10, 6))
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        left = ttk.Frame(main, width=644)
        left.grid(row=0, column=0, sticky="ns")
        holder = tk.Frame(left, width=640, height=480, bg="#111")
        holder.pack()
        holder.pack_propagate(False)
        self.video = tk.Label(holder, bg="#111", text="Kamera görüntüsü bağlanınca gelir", fg="#aaa")
        self.video.pack(fill="both", expand=True)
        self.decision_lbl = tk.Label(left, text="Bağlı değil", font=("Segoe UI", 20, "bold"), fg="white",
                                     bg="#455a64", pady=12, wraplength=620)
        self.decision_lbl.pack(fill="x", pady=(8, 0))
        self.detail_var = tk.StringVar(value="")
        ttk.Label(left, textvariable=self.detail_var, font=("Segoe UI", 10), wraplength=630,
                  justify="left").pack(anchor="w", pady=6)

        self.tabs = ttk.Notebook(main)
        self.tabs.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        self.build_gate_tab()
        self.build_cards_tab()
        self.build_log_tab()
        self.build_settings_tab()

    def build_gate_tab(self):
        tab = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(tab, text="  Turnike  ")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.start_btn = ttk.Button(bar, text="▶  Turnikeyi başlat", style="Big.TButton",
                                    command=self.start_verify, state="disabled")
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(bar, text="■  Durdur", style="Big.TButton", command=self.stop_verify,
                                   state="disabled")
        self.stop_btn.pack(side="left", padx=8)
        ttk.Label(tab, text="Turnike çalışırken kartı okutun; kamera yüzü kartın şablonuyla karşılaştırır.",
                  foreground="#555").pack(anchor="w", pady=(8, 4))

        stats = ttk.LabelFrame(tab, text="Bu oturum", padding=8)
        stats.pack(fill="x", pady=4)
        self.stat_vars = {}
        for i, key in enumerate(["OPEN", "RETRY", "DENY_ALERT", "NO_FACE", "STAFF_ASSIST", "NOT_ENROLLED",
                                 "CARD_INVALID"]):
            v = tk.StringVar(value="0")
            self.stat_vars[key] = v
            ttk.Label(stats, text=DECISION_TR[key] + ":").grid(row=i // 3, column=(i % 3) * 2, sticky="e", padx=(10, 2))
            ttk.Label(stats, textvariable=v, font=("Segoe UI", 11, "bold"), width=5).grid(
                row=i // 3, column=(i % 3) * 2 + 1, sticky="w")
        self.latency_var = tk.StringVar(value="Süre: –")
        ttk.Label(stats, textvariable=self.latency_var, wraplength=580).grid(row=3, column=0, columnspan=6, sticky="w",
                                                                          pady=(6, 0))
        self.seal_var = tk.StringVar(value="Mühür: –")
        ttk.Label(stats, textvariable=self.seal_var, foreground="#555", wraplength=580).grid(row=4, column=0,
                                                                                          columnspan=6, sticky="w")

        cols = ("time", "uid", "label", "decision", "score", "ms")
        self.events_tv = ttk.Treeview(tab, columns=cols, show="headings", height=14)
        for c, t, w in zip(cols, ["Saat", "Kart", "Etiket", "Karar", "Benzerlik", "Süre (ms)"],
                           [80, 100, 110, 110, 90, 80]):
            self.events_tv.heading(c, text=t)
            self.events_tv.column(c, width=w, anchor="w")
        self.events_tv.pack(fill="both", expand=True, pady=(8, 0))
        for d, color in [("OPEN", "#e8f5e9"), ("DENY_ALERT", "#ffebee"), ("RETRY", "#fff3e0"),
                         ("STAFF_ASSIST", "#fff3e0"), ("NO_FACE", "#fff8e1")]:
            self.events_tv.tag_configure(d, background=color)

    def build_cards_tab(self):
        tab = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(tab, text="  Kartlar  ")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.enroll_btn = ttk.Button(bar, text="+  Yeni kart kaydet", style="Big.TButton", command=self.start_enroll,
                                     state="disabled")
        self.enroll_btn.pack(side="left")
        self.capture_btn = ttk.Button(bar, text="📷  Yüzü yakala", style="Big.TButton", command=self.capture,
                                      state="disabled")
        self.capture_btn.pack(side="left", padx=6)
        self.wipe_btn = ttk.Button(bar, text="🗑  Seçili kartı sil", command=self.start_wipe, state="disabled")
        self.wipe_btn.pack(side="left", padx=6)
        self.cancel_btn = ttk.Button(bar, text="İptal", command=self.cancel_card_op, state="disabled")
        self.cancel_btn.pack(side="left")

        self.card_step_var = tk.StringVar(value="Kart eklemek için turnikeye bağlanın.")
        step = tk.Label(tab, textvariable=self.card_step_var, font=("Segoe UI", 12), wraplength=560,
                        justify="left", bg="#eef3f8", anchor="w", padx=10, pady=10)
        step.pack(fill="x", pady=10)

        cols = ("uid", "label", "date")
        self.cards_tv = ttk.Treeview(tab, columns=cols, show="headings", height=10, selectmode="browse")
        for c, t, w in zip(cols, ["Kart UID", "Etiket (isteğe bağlı)", "Kayıt tarihi"], [130, 220, 150]):
            self.cards_tv.heading(c, text=t)
            self.cards_tv.column(c, width=w, anchor="w")
        self.cards_tv.pack(fill="both", expand=True)
        ttk.Button(tab, text="Etiketi değiştir", command=self.rename_card).pack(anchor="w", pady=6)
        self.seen_var = tk.StringVar(value="Okutulan kart: –")
        ttk.Label(tab, textvariable=self.seen_var, font=("Segoe UI", 11)).pack(anchor="w", pady=(4, 0))
        ttk.Label(tab, text="Yüz şablonu yalnızca kartın kendisinde, şifreli olarak saklanır. Bu liste yalnızca "
                            "hangi kartların kayıtlı olduğunu gösterir; yüz verisi içermez.",
                  foreground="#555", wraplength=560, justify="left").pack(anchor="w", pady=6)

    def build_log_tab(self):
        tab = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(tab, text="  Seyahat kaydı  ")
        bar1 = ttk.Frame(tab)
        bar1.pack(fill="x")
        for text, fn in [("Yenile", self.refresh_log), ("✔ Kaydı doğrula", self.verify_log),
                         ("⏱ Zaman damgaları", self.verify_stamps), ("⇄ Çapraz kontrol", self.crosscheck)]:
            ttk.Button(bar1, text=text, command=fn).pack(side="left", padx=(0, 6))
        bar2 = ttk.Frame(tab)
        bar2.pack(fill="x", pady=6)
        for text, fn in [("⇩ Emniyet talebi: kayıt raporu", self.export_dialog),
                         ("Dışa aktarılanı doğrula", self.verify_export),
                         ("Saklama süresiyle sil", self.purge_dialog), ("Klasörü aç", self.open_log_folder)]:
            ttk.Button(bar2, text=text, command=fn).pack(side="left", padx=(0, 6))

        cols = ("seq", "time", "tap", "uid", "decision", "score", "clock", "sig")
        self.log_tv = ttk.Treeview(tab, columns=cols, show="headings", height=13)
        for c, t, w in zip(cols, ["Seq", "Zaman", "Okutma", "Kart", "Karar", "Skor", "Saat", "İmza"],
                           [38, 110, 58, 86, 92, 58, 92, 56]):
            self.log_tv.heading(c, text=t)
            self.log_tv.column(c, width=w, minwidth=w, anchor="w", stretch=False)
        self.log_tv.pack(fill="both", expand=True)
        self.log_tv.tag_configure("unsigned", foreground="#c62828")
        self.result = tk.Text(tab, height=8, wrap="word", font=("Consolas", 10), bg="#fafafa")
        self.result.pack(fill="x", pady=(8, 0))

    def build_settings_tab(self):
        tab = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(tab, text="  Ayarlar  ")
        tg = ttk.LabelFrame(tab, text="Telegram güvenlik bildirimi", padding=10)
        tg.pack(fill="x")
        self.tg_status = tk.StringVar()
        ttk.Label(tg, textvariable=self.tg_status, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        ttk.Label(tg, text="1) Telegram'da @BotFather → /newbot ile bot oluşturun, verdiği token'ı yapıştırın.",
                  wraplength=560).pack(anchor="w", pady=(6, 0))
        row = ttk.Frame(tg)
        row.pack(fill="x", pady=4)
        self.token_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.token_var, show="•", width=50).pack(side="left")
        ttk.Button(row, text="Botu doğrula", command=self.tg_check).pack(side="left", padx=6)
        self.tg_hint = tk.StringVar(value="2) Sonra güvenlik telefonundan botunuza /start yazın.")
        ttk.Label(tg, textvariable=self.tg_hint, wraplength=560).pack(anchor="w")
        row2 = ttk.Frame(tg)
        row2.pack(fill="x", pady=4)
        ttk.Button(row2, text="3) Sohbeti bul ve kaydet", command=self.tg_find).pack(side="left")
        ttk.Button(row2, text="Test bildirimi gönder", command=self.tg_test).pack(side="left", padx=6)
        ttk.Button(row2, text="Telegram'ı kapat", command=self.tg_remove).pack(side="left")
        kinds = ttk.Frame(tg)
        kinds.pack(fill="x", pady=(8, 0))
        ttk.Label(kinds, text="Bildirim türleri (alarmlar – reddedilen, geçersiz kart, görevli çağrısı – her zaman gider):",
                  wraplength=560).pack(anchor="w")
        saved = GB.notify_settings()
        self.notify_vars = {}
        for key, text in GB.NOTIFY_LABELS.items():
            var = tk.BooleanVar(value=saved[key])
            ttk.Checkbutton(kinds, text=text, variable=var, command=self.save_notify).pack(anchor="w", padx=12)
            self.notify_vars[key] = var

        sec = ttk.LabelFrame(tab, text="Turnikenin güvenlik sayfası (internetsiz yedek)", padding=10)
        sec.pack(fill="x", pady=10)
        self.wifi_var = tk.StringVar(value="Turnikeye bağlanınca gösterilir.")
        ttk.Label(sec, textvariable=self.wifi_var, wraplength=560, justify="left").pack(anchor="w")

        info = ttk.LabelFrame(tab, text="Veri ve anahtarlar", padding=10)
        info.pack(fill="x")
        self.data_var = tk.StringVar()
        ttk.Label(info, textvariable=self.data_var, wraplength=560, justify="left").pack(anchor="w")
        row3 = ttk.Frame(info)
        row3.pack(fill="x", pady=6)
        ttk.Button(row3, text="💾 Veri klasörünü yedekle…", command=self.backup).pack(side="left")
        ttk.Button(row3, text="Veri klasörünü aç", command=lambda: self.open_path(GB.DATA)).pack(side="left", padx=6)

    # ------------------------------------------------------------- connection
    def refresh_ports(self):
        ports = []
        if list_ports:
            ports = [f"{p.device} – {p.description}" for p in list_ports.comports()]
        self.port_box["values"] = ports
        if ports and not self.port_var.get():
            pick = next((p for p in ports if "CH340" in p or "CP210" in p or "USB" in p), ports[0])
            self.port_var.set(pick)

    def toggle_connect(self, accept_new_key=False):
        if self.station:
            self.disconnect()
            return
        port = self.port_var.get().split(" – ")[0].strip()
        if not port:
            messagebox.showwarning(APP_TITLE, "Önce turnikenin portunu seçin (NodeMCU takılı olmalı).")
            return
        self.station = Station(port, int(self.cam_var.get()), self.events, accept_new_key)
        self.station.start()
        self.connect_btn.config(text="Bağlantıyı kes")
        self.set_decision("Bağlanıyor…", "#455a64")

    def disconnect(self, reason: str = "bağlantı panelden kesildi"):
        if self.station:
            if self.station.mode == "verify":
                self.station.cmd("verify_stop")
                time.sleep(0.2)
            self.station.cmd("quit", reason)
            self.status_var.set("Bağlantı kapatılıyor…")

    def on_close(self):
        if self.station:
            self.disconnect("panel kapatıldı")
            self.station.join(timeout=8)
        self.root.destroy()

    # ---------------------------------------------------------------- events
    def poll_events(self):
        try:
            while True:
                kind, d = self.events.get_nowait()
                getattr(self, "ev_" + kind, lambda **_: None)(**d)
        except queue.Empty:
            pass
        self.root.after(30, self.poll_events)

    def ev_status(self, text):
        self.status_var.set(text)

    def ev_error(self, msg):
        messagebox.showerror(APP_TITLE, msg)

    def ev_key_mismatch(self, msg):
        if messagebox.askyesno(APP_TITLE, "Turnikenin imza anahtarı, kayıtlı açık anahtarla uyuşmuyor.\n\n"
                               "Turnike değiştiyse ya da hafızası silindiyse yeni anahtarı kabul edebilirsiniz; "
                               "eski kayıtlar eski anahtarla doğrulanmaya devam eder.\n\nYeni anahtar kabul edilsin mi?"):
            self.reconnect_accept = True      # reconnect once the old link has closed

    def ev_ready(self, version, wifi, fp, clock, telegram):
        self.ready = True
        self.status_var.set(f"Bağlı: {version} · imza anahtarı {fp} · saat {clock} · "
                            f"Telegram {'açık' if telegram else 'kapalı'}")
        self.set_decision("Hazır – turnikeyi başlatın", "#455a64")
        self.start_btn.config(state="normal")
        self.enroll_btn.config(state="normal")
        self.wipe_btn.config(state="normal")
        self.card_step_var.set("Yeni kart kaydetmek için '+ Yeni kart kaydet'e basın. Kart okutursanız durumu "
                               "aşağıda görünür.")
        if wifi:
            self.wifi_var.set(f"Telefonu '{wifi[0]}' Wi-Fi ağına bağlayın (şifre: turnike yazılımındaki AP_PASS değeri) ve tarayıcıda "
                              f"http://{wifi[1]}/ adresini açın. Alarm sesini açmak için sayfadaki düğmeye bir kez "
                              "dokunun.")
        self.refresh_settings()

    def ev_disconnected(self):
        self.station, self.ready = None, False
        self.connect_btn.config(text="Bağlan")
        for b in (self.start_btn, self.stop_btn, self.enroll_btn, self.capture_btn, self.wipe_btn, self.cancel_btn):
            b.config(state="disabled")
        self.status_var.set("Bağlı değil.")
        self.set_decision("Bağlı değil", "#455a64")
        self.video.config(image="")
        self.photo = None
        if self.reconnect_accept:
            self.reconnect_accept = False
            self.toggle_connect(accept_new_key=True)

    def ev_verify_started(self):
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.enroll_btn.config(state="disabled")
        self.wipe_btn.config(state="disabled")
        for v in self.stat_vars.values():
            v.set("0")
        self.latency_var.set("Süre: –")
        self.set_decision("Kartı okutun", "#37474f")

    def ev_verify_stopped(self):
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.enroll_btn.config(state="normal")
        self.wipe_btn.config(state="normal")
        self.set_decision("Turnike durdu", "#455a64")
        self.refresh_log()

    def ev_decision(self, uid, decision, score, total, read_ms, face, counts, median, p95, alert_sent):
        text, bg = DECISION_UI[decision]
        self.set_decision(text, bg, hold=2.5)
        label = load_registry().get(uid, {}).get("label", "")
        sc = "–" if score is None else f"{score:.3f}"
        self.detail_var.set(f"Kart {uid}{(' · ' + label) if label else ''} · benzerlik {sc} "
                            f"(eşik {COSINE_THRESHOLD}) · {total:.0f} ms" + (" · Telegram'a bildirildi" if alert_sent else ""))
        for k, v in self.stat_vars.items():
            v.set(str(counts.get(k, 0)))
        if median is not None:
            self.latency_var.set(f"Süre (yüzlü okutmalar): medyan {median:.0f} ms · 95. yüzdelik {p95:.0f} ms "
                                 f"· hedef < 500 / < 1000 ms")
        self.events_tv.insert("", 0, values=(datetime.now().strftime("%H:%M:%S"), uid, label, DECISION_TR[decision],
                                              sc, f"{total:.0f}"), tags=(decision,))
        self.overlay = (face, decision, time.time() + 2.5) if face else None

    def ev_sign_ms(self, ms):
        self.latency_var.set(self.latency_var.get() + f" · turnike imzası {ms} ms")

    def ev_logged(self, seq, signed):
        pass

    def ev_log_line(self, text):
        self.result.insert("end", text + "\n")

    def ev_seal(self, short, reason, telegram, tsa):
        self.seal_var.set(f"Mühür ({reason}): {short} · zaman damgası {tsa}"
                          + (f" · Telegram {telegram}" if telegram else ""))
        self.refresh_log()

    def ev_read_error(self, text):
        self.detail_var.set(text)

    def ev_card_seen(self, uid, state):
        label = load_registry().get(uid, {}).get("label", "")
        st = {"OK": "kayıtlı (şablon var)", "EMPTY": "boş (kayıtlı değil)",
              "INVALID": "başka bir anahtarla yazılmış"}[state]
        self.seen_var.set(f"Okutulan kart: {uid}{(' · ' + label) if label else ''} · {st}")
        self.detail_var.set(f"Kart okundu: {uid} · {st} (turnike kapalı, karar verilmedi)")
        for iid in self.cards_tv.get_children():
            if self.cards_tv.item(iid, "values")[0] == uid:
                self.cards_tv.selection_set(iid)

    def ev_enroll_step(self, step=0, text="", uid=None):
        self.enroll_step = step
        self.card_step_var.set(f"Adım {step}/3 – {text}" if step else text)
        self.capture_btn.config(state="normal" if step == 2 else "disabled")
        self.cancel_btn.config(state="normal")
        self.tabs.select(1)
        self.set_decision({1: "Kayıt 1/3: kartı okutun", 2: "Kayıt 2/3: kameraya bakın",
                           3: "Kayıt 3/3: kartı tutun, yazılıyor"}.get(step, "Kart kaydı"), "#1565c0")

    def ev_enroll_done(self, uid, quality):
        self.enroll_step = 0
        self.card_step_var.set(f"✔ Kart {uid} kaydedildi. Şifreli şablon (157 bayt) karta yazıldı ve geri okunarak "
                               f"doğrulandı. Laptopta yüz verisi saklanmadı.")
        self.after_card_op()
        self.refresh_cards()
        self.set_decision(f"Kart {uid} kaydedildi", "#2e7d32", hold=3)

    def ev_wipe_step(self, text, step=0):
        self.card_step_var.set(text)
        self.cancel_btn.config(state="normal")
        self.tabs.select(1)
        self.set_decision("Kart silme: kartı okutun", "#6d4c41")

    def ev_wipe_done(self, uid):
        self.card_step_var.set(f"✔ Kart {uid} silindi: kartın SafeTap alanı sıfırlandı ve listeden çıkarıldı.")
        self.after_card_op()
        self.refresh_cards()
        self.set_decision(f"Kart {uid} silindi", "#455a64", hold=3)

    def ev_cancelled(self):
        self.card_step_var.set("İşlem iptal edildi.")
        self.after_card_op()
        self.set_decision("Hazır", "#455a64")

    def ev_crosscheck_done(self, text, ok):
        self.show_result(text)
        if not ok:
            messagebox.showwarning(APP_TITLE, "Çapraz kontrol uyuşmazlık buldu; ayrıntılar Seyahat kaydı sekmesinde.")

    def after_card_op(self):
        self.enroll_step = 0
        self.capture_btn.config(state="disabled")
        self.cancel_btn.config(state="disabled")
        self.enroll_btn.config(state="normal" if self.ready else "disabled")
        self.wipe_btn.config(state="normal" if self.ready else "disabled")
        self.start_btn.config(state="normal" if self.ready else "disabled")

    # ---------------------------------------------------------------- video
    def set_decision(self, text, bg, hold: float = 0):
        self.decision_lbl.config(text=text, bg=bg)
        self.decision_until = time.time() + hold if hold else 0

    def update_preview(self):
        st = self.station
        if st and st.cam:
            f, _ = st.cam.latest()
            if f is not None:
                box, color = None, None
                if st.mode == "enroll" and self.enroll_step == 2:
                    box = st.preview_face
                    color = (60, 180, 60) if box is not None else None
                elif self.overlay and time.time() < self.overlay[2]:
                    box, color = self.overlay[0], BOX_BGR.get(self.overlay[1], (0, 160, 240))
                if box is not None and color:
                    x, y, w, h = [int(v) for v in box[:4]]
                    cv2.rectangle(f, (x, y), (x + w, y + h), color, 3)
                f = cv2.resize(f, (640, 480))
                ok, png = cv2.imencode(".png", f, [cv2.IMWRITE_PNG_COMPRESSION, 1])
                if ok:
                    self.photo = tk.PhotoImage(data=base64.b64encode(png.tobytes()).decode("ascii"))
                    self.video.config(image=self.photo)
        if self.decision_until and time.time() > self.decision_until:
            self.decision_until = 0
            if st and st.mode == "verify":
                self.set_decision("Kartı okutun", "#37474f")
            elif st and st.mode == "idle" and self.ready:
                self.set_decision("Hazır", "#455a64")
        self.root.after(40, self.update_preview)

    # ---------------------------------------------------------------- gate
    def start_verify(self):
        if self.station and self.ready:
            self.station.cmd("verify_start")

    def stop_verify(self):
        if self.station:
            self.stop_btn.config(state="disabled")
            self.set_decision("Son imzalar bekleniyor…", "#455a64")
            self.station.cmd("verify_stop")

    # ---------------------------------------------------------------- cards
    def refresh_cards(self):
        self.cards_tv.delete(*self.cards_tv.get_children())
        for r in sorted(load_registry().values(), key=lambda r: r["enrolled_at"], reverse=True):
            self.cards_tv.insert("", "end", values=(r["uid"], r.get("label", ""), r["enrolled_at"]))

    def start_enroll(self):
        if not (self.station and self.ready):
            return
        label = simpledialog.askstring(APP_TITLE, "Kart için bir etiket (isteğe bağlı, ör. 'Test kartı 1').\n"
                                                  "Kişinin adını yazmanız gerekmez.", parent=self.root)
        if label is None:
            return
        self.enroll_btn.config(state="disabled")
        self.wipe_btn.config(state="disabled")
        self.start_btn.config(state="disabled")
        self.station.cmd("enroll", label.strip())

    def capture(self):
        if self.station:
            self.capture_btn.config(state="disabled")
            self.card_step_var.set("Yüz yakalanıyor… kameraya bakmaya devam edin.")
            self.station.cmd("capture")

    def start_wipe(self):
        if not (self.station and self.ready):
            return
        sel = self.cards_tv.selection()
        uid = self.cards_tv.item(sel[0], "values")[0] if sel else None
        q = (f"Kart {uid} silinsin mi?" if uid else "Listeden kart seçilmedi. Okutulacak herhangi bir kart silinsin mi?")
        if not messagebox.askyesno(APP_TITLE, q + "\n\nKarttaki şifreli yüz şablonu sıfırlanır; kart yeniden "
                                                  "kaydedilene kadar turnikeden geçemez."):
            return
        self.enroll_btn.config(state="disabled")
        self.wipe_btn.config(state="disabled")
        self.start_btn.config(state="disabled")
        self.station.cmd("wipe", uid)

    def cancel_card_op(self):
        if self.station:
            self.station.cmd("cancel")

    def rename_card(self):
        sel = self.cards_tv.selection()
        if not sel:
            return
        uid = self.cards_tv.item(sel[0], "values")[0]
        reg = load_registry()
        new = simpledialog.askstring(APP_TITLE, f"{uid} için yeni etiket:", initialvalue=reg[uid].get("label", ""),
                                     parent=self.root)
        if new is not None:
            reg[uid]["label"] = new.strip()
            save_registry(reg)
            self.refresh_cards()

    # ---------------------------------------------------------------- log
    def refresh_log(self):
        self.log_tv.delete(*self.log_tv.get_children())
        try:
            rows = TL.read_all()[1][-500:]
        except Exception as e:
            self.show_result(f"Kayıt okunamadı: {e}")
            return
        for r in reversed(rows):
            signed = not r["sig"].startswith("UNSIGNED")
            self.log_tv.insert("", "end", values=(r["seq"], r["timestamp"][5:19].replace("T", " "), r["gate_tap"] or "–",
                                                  r["card_uid"], DECISION_TR.get(r["decision"], r["decision"]),
                                                  r["score"] or "–",
                                                  r["clock"].replace("ntp_ok", "NTP ").replace("unchecked", "kontrolsüz"),
                                                  "imzalı" if signed else "İMZASIZ"),
                               tags=() if signed else ("unsigned",))

    def show_result(self, text):
        self.result.delete("1.0", "end")
        self.result.insert("end", text)
        self.tabs.select(2)

    def verify_log(self):
        try:
            ok, msg, notes = TL.verify_all()
        except SystemExit as e:
            ok, msg, notes = False, str(e.code), []
        out = [("TAMAM  " if ok else "UYARI  ") + msg] + ["Not    " + n for n in notes]
        if ok:
            out.append("Not    Sondan silinen satırları yakalamak için 'Zaman damgaları' kontrolünü de çalıştırın.")
        self.show_result("\n".join(out))
        if not ok:
            messagebox.showwarning(APP_TITLE, "Kayıt bütünlüğü bozuk:\n\n" + msg)

    def verify_stamps(self):
        try:
            res = TL.verify_timestamps()
        except Exception as e:
            self.show_result(f"Zaman damgaları okunamadı: {e}")
            return
        if not res:
            self.show_result("Henüz zaman damgası yok. İnternet varken turnike oturumu kapanınca alınır.")
            return
        lines = [f"{'TAMAM' if r['ok'] else 'UYARI'}  seq {r['seq']:>5}  {r['gen_time']}  {r['tsa']}  {r['log']}"
                 for r in res]
        self.show_result("\n".join(lines))

    def crosscheck(self):
        if not (self.station and self.ready):
            messagebox.showinfo(APP_TITLE, "Çapraz kontrol turnikenin kendi listesini okur; önce turnikeye bağlanın.")
            return
        if self.station.mode != "idle":
            messagebox.showinfo(APP_TITLE, "Önce turnikeyi durdurun.")
            return
        self.show_result("Turnikenin okutma listesi okunuyor…")
        self.station.cmd("crosscheck", 7)

    def export_dialog(self):
        """Law-enforcement request: one card, one period -> signed JSON export + readable HTML report."""
        win = tk.Toplevel(self.root)
        win.title("Emniyet talebi – kart sahibinin geçiş kayıtları")
        win.transient(self.root)
        win.grab_set()
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both")
        reg = load_registry()
        uids = sorted(set(reg) | {r["card_uid"] for r in TL.read_all()[1]})
        choices = [f"{u} – {reg[u]['label']}" if u in reg and reg[u].get("label") else u for u in uids]
        today = date.today()
        card = tk.StringVar(value=choices[0] if choices else "")
        d1 = tk.StringVar(value=(today - timedelta(days=30)).isoformat())
        d2 = tk.StringVar(value=today.isoformat())
        authority, document, reason = tk.StringVar(), tk.StringVar(), tk.StringVar()
        fields = [("Kart", ttk.Combobox(frm, textvariable=card, values=choices, width=38)),
                  ("Başlangıç (YYYY-AA-GG)", ttk.Entry(frm, textvariable=d1, width=40)),
                  ("Bitiş (YYYY-AA-GG)", ttk.Entry(frm, textvariable=d2, width=40)),
                  ("Talep eden kurum", ttk.Entry(frm, textvariable=authority, width=40)),
                  ("Yazı / evrak no", ttk.Entry(frm, textvariable=document, width=40)),
                  ("Talep gerekçesi", ttk.Entry(frm, textvariable=reason, width=40))]
        for i, (lbl, w) in enumerate(fields):
            ttk.Label(frm, text=lbl).grid(row=i, column=0, sticky="e", padx=6, pady=4)
            w.grid(row=i, column=1, sticky="w", pady=4)
        ttk.Label(frm, text="Yalnızca bu kartın bu tarihlerdeki geçişleri çıkarılır (zaman, karar, yüz benzerliği, "
                            "imza durumu). Talep, talep defterine yazılır. Yüz fotoğrafı yoktur.",
                  foreground="#555", wraplength=460, justify="left").grid(row=len(fields), column=0, columnspan=2, pady=6)

        def go():
            uid = card.get().split(" – ")[0].strip()
            missing = [n for n, v in (("kart", uid), ("kurum", authority.get()), ("evrak no", document.get()),
                                      ("gerekçe", reason.get())) if not v.strip()]
            if missing:
                messagebox.showwarning(APP_TITLE, "Eksik alan: " + ", ".join(missing), parent=win)
                return
            req = {"authority": authority.get().strip(), "document": document.get().strip(),
                   "reason": reason.get().strip()}
            try:
                res = TL.export_card(uid, d1.get().strip(), d2.get().strip(), req["reason"],
                                     req["authority"], req["document"])
                report = TL.write_report(res["path"], req, reg.get(uid, {}).get("label", ""))
            except Exception as e:
                messagebox.showerror(APP_TITLE, str(e), parent=win)
                return
            win.destroy()
            ok, msg = TL.verify_export_file(res["path"])
            lines = [f"{len(res['records'])} kayıt çıkarıldı ({req['authority']}, evrak {req['document']}).",
                     f"Rapor: {report}", f"İmzalı veri: {res['path']}"]
            if res["gone"]:
                lines.append(f"Not: {', '.join(res['gone'])} günleri saklama süresi dolduğu için silinmiş.")
            for r in res["records"]:
                sim = f"%{float(r['score']) * 100:.1f}" if r["score"] else "-"
                lines.append(f"  {r['timestamp'][:19].replace('T', ' ')}  {DECISION_TR.get(r['decision'], r['decision']):10} "
                             f"benzerlik {sim}")
            lines.append(("TAMAM  " if ok else "UYARI  ") + msg)
            self.show_result("\n".join(lines))
            if messagebox.askyesno(APP_TITLE, "Rapor hazır. Şimdi açılsın mı? (Tarayıcıdan PDF olarak yazdırılabilir.)"):
                self.open_file(report)
        ttk.Button(frm, text="Raporu oluştur", style="Big.TButton", command=go).grid(
            row=len(fields) + 1, column=0, columnspan=2, pady=6)

    @staticmethod
    def open_file(path: Path):
        if os.name == "nt":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", str(path)])

    def verify_export(self):
        path = filedialog.askopenfilename(title="Dışa aktarılan dosya", initialdir=str(TL.EXPORT_DIR),
                                          filetypes=[("JSON", "*.json")])
        if path:
            ok, msg = TL.verify_export_file(path)
            self.show_result(("TAMAM  " if ok else "UYARI  ") + msg)

    def purge_dialog(self):
        days = simpledialog.askinteger(APP_TITLE, "Kaç günden eski kayıtlar silinsin?\n(Gerçek süreyi işletmeci "
                                                  "belirler; örnek değer 90.)", initialvalue=90, minvalue=1,
                                       parent=self.root)
        if not days:
            return
        old = TL.purge_candidates(days)
        if not old:
            self.show_result(f"{days} günden eski kayıt yok; silinecek bir şey yok.")
            return
        if not messagebox.askyesno(APP_TITLE, f"{len(old)} günlük kayıt silinecek: "
                                              f"{', '.join(f.stem[-10:] for f in old)}\n\nHer gün için imha tutanağı "
                                              "yazılır. Devam edilsin mi?"):
            return
        try:
            done = TL.purge(days)
        except ValueError as e:
            messagebox.showerror(APP_TITLE, str(e))
            return
        self.show_result("\n".join(f"{d}: {n} satır silindi, tutanak yazıldı." for d, n in done))
        self.refresh_log()

    def open_log_folder(self):
        self.open_path(TL.LOG_DIR)

    @staticmethod
    def open_path(path: Path):
        path.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", str(path)])

    # ---------------------------------------------------------------- settings
    def refresh_settings(self):
        cfg = GB.telegram_config()
        self.tg_status.set("Durum: " + ("bağlı – alarmlar Telegram'a gidiyor" if cfg else "kapalı"))
        keys = ", ".join(f.name for f in TL.public_files(GB.STATION)) or "henüz yok (turnikeye ilk bağlanınca oluşur)"
        has_key = GB.KEY_FILE.exists()
        self.data_var.set(f"Veri klasörü: {GB.DATA}\n"
                          f"Kart şifreleme anahtarı (secret.key): {'var' if has_key else 'YOK – ilk kart kaydında oluşur'}\n"
                          f"Turnikenin açık anahtarları (keys/): {keys}\n"
                          "secret.key kaybolursa kartlar yeniden kaydedilmelidir; veri klasörünü düzenli yedekleyin.")

    def tg_check(self):
        token = self.token_var.get().strip()
        if not token:
            messagebox.showinfo(APP_TITLE, "Önce BotFather'ın verdiği token'ı yapıştırın.")
            return

        def run():
            try:
                me = GB._telegram_api(token, "getMe")
                self.events.put(("tg_msg", {"text": f"Bot bulundu: @{me['username']}. Şimdi güvenlik telefonundan "
                                                    f"@{me['username']} botuna /start yazın, sonra 3. adıma basın."}))
            except Exception as e:
                self.events.put(("tg_msg", {"text": f"Token geçersiz ya da internet yok: {e}"}))
        threading.Thread(target=run, daemon=True).start()

    def ev_tg_msg(self, text):
        self.tg_hint.set(text)
        self.refresh_settings()

    def tg_find(self):
        token = self.token_var.get().strip()
        if not token:
            messagebox.showinfo(APP_TITLE, "Önce token'ı yapıştırıp 'Botu doğrula'ya basın.")
            return

        def run():
            try:
                chat = None
                for u in reversed(GB._telegram_api(token, "getUpdates")):
                    msg = u.get("message") or u.get("my_chat_member") or {}
                    if msg.get("chat"):
                        chat = msg["chat"]
                        break
                if not chat:
                    self.events.put(("tg_msg", {"text": "Mesaj bulunamadı. Bota /start yazıp tekrar deneyin."}))
                    return
                GB.save_telegram(token, chat["id"], {k: v.get() for k, v in self.notify_vars.items()})
                GB._telegram_api(token, "sendMessage", chat_id=chat["id"],
                                 text=f"✅ SafeTap güvenlik bildirimleri bu sohbete gelecek ({GB.STATION}).")
                name = chat.get("title") or chat.get("first_name") or chat["id"]
                self.events.put(("tg_msg", {"text": f"Kaydedildi: bildirimler '{name}' sohbetine gidecek."}))
                if self.station:
                    self.station.cmd("telegram_reload")
            except Exception as e:
                self.events.put(("tg_msg", {"text": f"Olmadı: {e}"}))
        threading.Thread(target=run, daemon=True).start()

    def tg_test(self):
        cfg = GB.telegram_config()
        if not cfg:
            messagebox.showinfo(APP_TITLE, "Telegram henüz bağlı değil.")
            return

        def run():
            try:
                GB._telegram_api(cfg["token"], "sendMessage", chat_id=cfg["chat_id"],
                                 text="🔔 SafeTap test bildirimi. Bu bir alarm değildir.")
                self.events.put(("tg_msg", {"text": "Test bildirimi gönderildi."}))
            except Exception as e:
                self.events.put(("tg_msg", {"text": f"Gönderilemedi: {e}"}))
        threading.Thread(target=run, daemon=True).start()

    def save_notify(self):
        GB.save_telegram(notify={k: v.get() for k, v in self.notify_vars.items()})
        if self.station:
            self.station.cmd("telegram_reload")

    def tg_remove(self):
        if GB.TELEGRAM_FILE.exists() and messagebox.askyesno(APP_TITLE, "Telegram bildirimleri kapatılsın mı?"):
            notify = GB.notify_settings()
            GB.TELEGRAM_FILE.unlink()
            GB.save_telegram(notify=notify)          # keep the chosen message types, drop token and chat
            if self.station:
                self.station.cmd("telegram_reload")
            self.refresh_settings()

    def backup(self):
        dest = filedialog.askdirectory(title="Yedeğin konacağı klasör (ör. USB bellek)")
        if not dest:
            return
        target = Path(dest) / f"safetap_data_{datetime.now():%Y%m%d_%H%M}"
        try:
            shutil.copytree(GB.DATA, target)
            messagebox.showinfo(APP_TITLE, f"Yedek alındı:\n{target}")
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Yedek alınamadı: {e}")


def main():
    root = tk.Tk()
    try:
        App(root)
        root.mainloop()
    except Exception:
        err = traceback.format_exc()
        try:
            GB.DATA.mkdir(parents=True, exist_ok=True)
            (GB.DATA / "app_error.log").write_text(err, encoding="utf-8")
        except OSError:
            pass
        messagebox.showerror(APP_TITLE, "Beklenmeyen hata:\n\n" + err[-1500:])
        raise


if __name__ == "__main__":
    main()
