"""SafeTap laptop demo: enrollment and gate verification with a virtual card.

Until the RC522 reader works, a "card" is a file in data/cards/. The file
holds exactly the bytes that will later be written to a MIFARE card:
an AES-GCM sealed, 8-bit face template (157 bytes).

Usage (from the software folder):
    python face_demo.py enroll emrecan          # register a face on card "emrecan"
    python face_demo.py verify emrecan          # gate simulation, SPACE = tap card
    python face_demo.py verify emrecan --auto 30   # 30 automatic taps, latency stats
    python face_demo.py compare a.jpg b.jpg     # compare two photos (float vs 8-bit)
"""

from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

import cv2
import numpy as np

from face_engine import (
    BLOB_BYTES,
    COSINE_THRESHOLD,
    MIFARE_1K_USER_BYTES,
    TEMPLATE_BYTES,
    FaceEngine,
    cosine,
    dequantize,
    load_or_create_key,
    open_template,
    quantize,
    seal_template,
)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CARDS = DATA / "cards"
KEY_FILE = DATA / "secret.key"
LOG_FILE = DATA / "travel_log.csv"
STATION = "Bench-01"
NO_FACE_LIMIT = 3   # consecutive taps without a visible face before staff assistance

GREEN = (80, 200, 80)
RED = (60, 60, 230)
AMBER = (40, 170, 240)
WHITE = (255, 255, 255)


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


def card_path(uid: str) -> Path:
    return CARDS / f"{uid}.bin"


# --------------------------------------------------------------------- enroll
def cmd_enroll(args):
    engine = FaceEngine()
    key = load_or_create_key(KEY_FILE)
    cap = open_camera(args.camera)
    print("Kameraya bakin ve SPACE'e basin (cikis: Q).")

    while True:
        frame = fresh_frame(cap)
        face = engine.detect(frame)
        view = frame.copy()
        draw_face(view, face, GREEN if face is not None else RED)
        banner(view, "Enrollment: look at the camera", WHITE)
        footer(view, "SPACE: capture   Q: quit")
        cv2.imshow("SafeTap - enrollment", view)
        k = cv2.waitKey(1) & 0xFF
        if k in (ord("q"), 27):
            print("Iptal edildi.")
            break
        if k != 32:
            continue

        # Average 3 consecutive captures for a steadier template.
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
        blob = seal_template(key, args.card, template)
        CARDS.mkdir(parents=True, exist_ok=True)
        card_path(args.card).write_bytes(blob)

        loss = cosine(mean, dequantize(template))
        print(f"Kart '{args.card}' kaydedildi -> {card_path(args.card)}")
        print(f"  Sablon: {TEMPLATE_BYTES} bayt, sifreli kart verisi: {len(blob)} bayt "
              f"(MIFARE 1K kullanilabilir alan: {MIFARE_1K_USER_BYTES} bayt)")
        print(f"  8-bit sikistirma sonrasi benzerlik: {loss:.4f} (1.0 = kayipsiz)")
        print("  Fotograf saklanmadi.")
        break

    cap.release()
    cv2.destroyAllWindows()


# --------------------------------------------------------------------- verify
def log_row(row: dict):
    DATA.mkdir(parents=True, exist_ok=True)
    new = not LOG_FILE.exists()
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(row.keys()))
        if new:
            w.writeheader()
        w.writerow(row)


def verify_once(engine, cap, card_template):
    t_tap = time.perf_counter()
    frame = fresh_frame(cap)
    t_cap = time.perf_counter()
    vec, face, timings = engine.template_from_frame(frame)
    if vec is None:
        score = None
        ok = False
    else:
        score = cosine(vec, card_template)
        ok = score >= COSINE_THRESHOLD
    t_end = time.perf_counter()
    timings.update(capture_ms=(t_cap - t_tap) * 1000, total_ms=(t_end - t_tap) * 1000)
    return ok, score, face, frame, timings


def cmd_verify(args):
    path = card_path(args.card)
    if not path.exists():
        sys.exit(f"Kart bulunamadi: {path}. Once 'enroll {args.card}' calistirin.")
    key = load_or_create_key(KEY_FILE)
    try:
        card_template = dequantize(open_template(key, args.card, path.read_bytes()))
    except Exception:
        sys.exit("Kart verisi acilamadi: veri degistirilmis ya da baska bir karta ait.")

    engine = FaceEngine()
    cap = open_camera(args.camera)
    attempts = 0
    no_face = 0
    message, color, until = "Tap card (SPACE)", WHITE, 0.0
    totals = []
    decisions = []
    auto_left = args.auto
    next_auto = time.time() + 1.5

    print(f"Kart '{args.card}' yuklendi. SPACE = kart okutma, Q = cikis.")
    while True:
        tap = False
        frame = fresh_frame(cap)
        view = frame.copy()
        if time.time() > until:
            message, color = "Tap card (SPACE)", WHITE
        banner(view, message, color)
        footer(view, f"Card: {args.card}   attempt {attempts + 1}/2   threshold {COSINE_THRESHOLD}")
        cv2.imshow("SafeTap - gate", view)
        k = cv2.waitKey(1) & 0xFF
        if k in (ord("q"), 27):
            break
        if k == 32:
            tap = True
        if auto_left and time.time() >= next_auto:
            tap, auto_left, next_auto = True, auto_left - 1, time.time() + 0.6
        if not tap:
            if args.auto and not auto_left:
                break
            continue

        ok, score, face, shot, t = verify_once(engine, cap, card_template)
        if score is not None:
            totals.append(t["total_ms"])   # OBJ-01 timing: only taps where a face was verified
        if score is None:
            # No face in view: not counted as a failed attempt, so a passenger
            # who looked away is not reported to security.
            no_face += 1
            if no_face >= NO_FACE_LIMIT:
                decision, message, color = "STAFF_ASSIST", "No face seen - staff assistance", AMBER
                no_face, attempts = 0, 0
            else:
                decision, message, color = "NO_FACE", "Please look at the camera", AMBER
        elif ok:
            decision, message, color = "OPEN", "ACCESS GRANTED", GREEN
            attempts, no_face = 0, 0
        else:
            no_face = 0
            attempts += 1
            if attempts < 2:
                decision, message, color = "RETRY", "No match - please try again", AMBER
            else:
                decision, message, color, attempts = "DENY_ALERT", "DENIED - please see staff", RED, 0
        decisions.append(decision)
        until = time.time() + 2.0

        score_txt = "yuz yok" if score is None else f"{score:.3f}"
        print(f"[{decision:10}] benzerlik={score_txt}  toplam={t['total_ms']:.0f} ms "
              f"(kamera {t['capture_ms']:.0f} / algilama {t['detect_ms']:.0f} / sablon {t.get('embed_ms', 0):.0f})")
        if decision == "DENY_ALERT":
            print("   -> Sessiz alarm: guvenlik noktasina bildirilecek (ESP8266, sonraki adim).")
        elif decision == "STAFF_ASSIST":
            print(f"   -> {NO_FACE_LIMIT} kez ust uste yuz gorulemedi: gorevli yardimi istendi (guvenlik alarmi degil).")
        log_row({
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "card_uid": args.card,
            "station": STATION,
            "decision": decision,
            "score": "" if score is None else f"{score:.4f}",
            "total_ms": f"{t['total_ms']:.1f}",
            "capture_ms": f"{t['capture_ms']:.1f}",
            "detect_ms": f"{t['detect_ms']:.1f}",
            "embed_ms": f"{t.get('embed_ms', 0):.1f}",
        })

    cap.release()
    cv2.destroyAllWindows()
    if totals:
        totals.sort()
        p95 = totals[min(len(totals) - 1, int(round(0.95 * (len(totals) - 1))))]
        print(f"\n{len(totals)} okutma | medyan {statistics.median(totals):.0f} ms | 95. yuzdelik {p95:.0f} ms "
              f"| OBJ-01 hedefi: medyan < 500 ms, 95. yuzdelik < 1000 ms")
        print("Kararlar:", {d: decisions.count(d) for d in sorted(set(decisions))})
        print(f"Kayitlar: {LOG_FILE}")


# -------------------------------------------------------------------- compare
def cmd_compare(args):
    engine = FaceEngine()
    vecs = []
    for p in (args.image_a, args.image_b):
        img = cv2.imread(p)
        if img is None:
            sys.exit(f"Resim okunamadi: {p}")
        vec, _, _ = engine.template_from_frame(img)
        if vec is None:
            sys.exit(f"Yuz bulunamadi: {p}")
        vecs.append(vec)
    s_float = cosine(vecs[0], vecs[1])
    s_int8 = cosine(dequantize(quantize(vecs[0])), vecs[1])
    same = "AYNI KISI" if s_int8 >= COSINE_THRESHOLD else "FARKLI KISI"
    print(f"32-bit benzerlik: {s_float:.4f} | 8-bit benzerlik: {s_int8:.4f} | esik {COSINE_THRESHOLD} -> {same}")


def main():
    ap = argparse.ArgumentParser(description="SafeTap face demo")
    cam = argparse.ArgumentParser(add_help=False)
    cam.add_argument("--camera", type=int, default=0, help="kamera numarasi (varsayilan 0)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", parents=[cam], help="yuz kaydi")
    e.add_argument("card")
    v = sub.add_parser("verify", parents=[cam], help="turnike simulasyonu")
    v.add_argument("card")
    v.add_argument("--auto", type=int, default=0, help="otomatik okutma sayisi (sure olcumu icin)")
    c = sub.add_parser("compare", help="iki fotografi karsilastir")
    c.add_argument("image_a")
    c.add_argument("image_b")
    args = ap.parse_args()
    {"enroll": cmd_enroll, "verify": cmd_verify, "compare": cmd_compare}[args.cmd](args)


if __name__ == "__main__":
    main()
