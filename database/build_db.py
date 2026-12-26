"""Build the local SafeTap SQLite database from the files in data/.

SQLite comes with Python: nothing to install. The database is one file,
data/safetap.db, kept on this computer only (data/ is never committed).
It is rebuilt from the signed files each time; the signed files stay the evidence.

    python database/build_db.py            # real data from data/  -> data/safetap.db
    python database/build_db.py --ornek    # 10 illustrative records -> docs/examples/safetap_ornek.db

No face data goes into the database: the face template exists only on the card.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import sys
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SCHEMA = Path(__file__).resolve().parent / "schema.sql"
GENESIS = "0" * 64


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def num(v):
    try:
        return float(v) if v not in (None, "") else None
    except ValueError:
        return None


def split_old_reason(text: str) -> tuple[str, str, str]:
    if " | Evrak: " not in text:
        return "", "", text
    authority, rest = text.split(" | Evrak: ", 1)
    document, _, reason = rest.partition(" | ")
    return authority.strip(), document.strip(), reason.strip()


def public_key_bytes(pem: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_public_key(pem)
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except Exception:
        return pem                                    # keep the PEM text if cryptography is missing


class Builder:
    def __init__(self, db: Path):
        db.parent.mkdir(parents=True, exist_ok=True)
        if db.exists():
            db.unlink()
        self.db = db
        self.c = sqlite3.connect(db)
        self.c.execute("PRAGMA foreign_keys = ON")
        self.c.executescript(SCHEMA.read_text(encoding="utf-8"))
        self.notes: list[str] = []
        self.models: dict[tuple, int] = {}

    # ---------------------------------------------------------------- helpers
    def card(self, uid: str, label=None, enrolled=None):
        self.c.execute("INSERT OR IGNORE INTO KART VALUES (?, ?, ?)", (uid, label or None, enrolled or None))

    def gate(self, station: str):
        self.c.execute("INSERT OR IGNORE INTO TURNIKE (istasyon_kodu) VALUES (?)", (station,))

    def model(self, name: str, thr) -> int | None:
        if not name:
            return None
        det, _, rec = name.partition("/")
        key = (det, rec or det, float(thr) if thr not in (None, "") else 0.363)
        if key not in self.models:
            cur = self.c.execute("INSERT INTO MODEL (tespit_modeli, tanima_modeli, esik) VALUES (?, ?, ?)", key)
            self.models[key] = cur.lastrowid
        return self.models[key]

    def passage(self, r: dict):
        station, uid = r["station"], r["card_uid"].strip().upper()
        self.gate(station)
        self.card(uid)
        m = re.fullmatch(r"(\d+):(\d+)", r.get("gate_tap", "") or "")
        boot, tap = (int(m.group(1)), int(m.group(2))) if m else (0, int(r["seq"]))
        if not m:
            self.notes.append(f"seq {r['seq']}: turnike okutma numarasi yok (eski satir), boot_no 0 kullanildi")
        if self.c.execute("SELECT 1 FROM OKUTMA WHERE istasyon=? AND boot_no=? AND tap_no=?",
                          (station, boot, tap)).fetchone():
            self.notes.append(f"seq {r['seq']}: okutma {boot}:{tap} ikinci kez gecti, boot_no 0 kullanildi")
            boot, tap = 0, int(r["seq"])
        self.c.execute("INSERT INTO OKUTMA (istasyon, boot_no, tap_no, kart_uid) VALUES (?, ?, ?, ?)",
                       (station, boot, tap, uid))
        self.c.execute(
            "INSERT INTO GECIS_KAYDI VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(r["seq"]), station, boot, tap, self.model(r.get("model", ""), r.get("threshold")),
             r["timestamp"], r.get("clock") or None, r["decision"], num(r.get("score")),
             num(r.get("card_read_ms")), num(r.get("link_ms_est")), num(r.get("host_ms")),
             num(r.get("capture_ms")), num(r.get("detect_ms")), num(r.get("embed_ms")),
             r["prev_hash"], r["hash"], r["sig"]))

    def kurum(self, name: str) -> int | None:
        if not name:
            return None
        self.c.execute("INSERT OR IGNORE INTO KURUM (kurum_adi) VALUES (?)", (name,))
        return self.c.execute("SELECT kurum_id FROM KURUM WHERE kurum_adi=?", (name,)).fetchone()[0]

    # ---------------------------------------------------------------- real data
    def from_data(self, data: Path, keys: Path):
        for r in read_csv(data / "cards.csv"):
            self.card(r["uid"].strip().upper(), r.get("label"), r.get("enrolled_at"))
        for f in sorted(keys.glob("*.pub.pem")):
            station = f.name.split(".")[0]
            self.gate(station)
            stamp = re.search(r"\.(\d{8}-\d{6})\.pub\.pem$", f.name)
            when = (datetime.strptime(stamp.group(1), "%Y%m%d-%H%M%S").isoformat(sep=" ") if stamp
                    else datetime.fromtimestamp(f.stat().st_mtime).isoformat(sep=" ", timespec="seconds"))
            self.c.execute("INSERT OR IGNORE INTO TURNIKE_ANAHTARI (istasyon, acik_anahtar, yayin_zamani) VALUES (?, ?, ?)",
                           (station, public_key_bytes(f.read_bytes()), when))
        rows = []
        for f in sorted((data / "log").glob("travel_log_????-??-??.csv")):
            rows += read_csv(f)
        for r in sorted(rows, key=lambda r: int(r["seq"])):
            self.passage(r)
        seqs = {int(r["seq"]) for r in rows}

        for a in read_csv(data / "anchors.csv"):
            n, _, prefix = a["anchor"].partition(":")
            if n.isdigit() and int(n) in seqs:
                self.c.execute("INSERT OR IGNORE INTO MUHUR VALUES (?, ?, ?)", (int(n), a["time"], prefix.rstrip("…")))
        for f in sorted((data / "timestamps").glob("seal_*.tsr")):
            m = re.match(r"seal_(\d+)_(\d{8}_\d{6})", f.stem)
            if not m or not self.c.execute("SELECT 1 FROM MUHUR WHERE seq=?", (int(m.group(1)),)).fetchone():
                self.notes.append(f"{f.name}: muhur kaydi yok, atlandi")
                continue
            when = datetime.strptime(m.group(2), "%Y%m%d_%H%M%S").isoformat(sep=" ")
            self.c.execute("INSERT INTO ZAMAN_DAMGASI (seq, olusturma, tsa_yaniti) VALUES (?, ?, ?)",
                           (int(m.group(1)), when, f.read_bytes()))

        runs: OrderedDict = OrderedDict()
        for p in read_csv(data / "log" / "purged.csv"):
            runs.setdefault((p["purged_at"], p["retention_days"], p["reason"]), []).append(p)
        for (when, days, reason), days_rows in runs.items():
            cur = self.c.execute("INSERT INTO SILME_ISLEMI (zaman, saklama_suresi_gun, gerekce) VALUES (?, ?, ?)",
                                 (when, int(days), reason))
            for p in days_rows:
                self.c.execute("INSERT INTO SILINEN_GUN VALUES (?, ?, ?, ?, ?)",
                               (p["day"], cur.lastrowid, int(p["first_seq"]), int(p["last_seq"]), p["last_hash"]))

        for r in read_csv(data / "export_register.csv"):
            authority, document, reason = r.get("authority"), r.get("document"), r.get("reason", "")
            if authority is None:                     # old one-column register
                authority, document, reason = split_old_reason(reason)
            uid = r["card_uid"].strip().upper()
            self.card(uid)
            cur = self.c.execute(
                "INSERT INTO EMNIYET_TALEBI (kart_uid, kurum_id, evrak_no, olusturma, baslangic, bitis, gerekce) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (uid, self.kurum(authority), document or None, r["created"], r["from"], r["to"], reason or None))
            export = data / "exports" / r.get("file", "")
            if r.get("file") and export.exists():
                for rec in json.loads(export.read_text(encoding="utf-8")).get("records", []):
                    if int(rec["seq"]) in seqs:
                        self.c.execute("INSERT OR IGNORE INTO TALEP_KAYDI VALUES (?, ?)", (cur.lastrowid, int(rec["seq"])))
                    else:
                        self.notes.append(f"talep {cur.lastrowid}: seq {rec['seq']} kayitta yok (silinmis gun)")

    # ---------------------------------------------------------------- illustrative data
    def example(self):
        """The 10 illustrative records of report Table 8.3 (not copied from the real log)."""
        uid, station = "A3F09C12", "Bench-01"
        self.card(uid, "Örnek kart", "2026-11-20 10:00")
        samples = [(12, "2026-11-24 09:12:05.214", "OPEN", 0.842, 128), (19, "2026-11-24 17:46:31.880", "OPEN", 0.781, 121),
                   (27, "2026-11-25 08:55:10.402", "NO_FACE", None, 117), (28, "2026-11-25 08:55:14.937", "OPEN", 0.803, 133),
                   (41, "2026-11-26 13:20:48.115", "RETRY", 0.091, 126), (42, "2026-11-26 13:20:53.660", "DENY_ALERT", 0.074, 131),
                   (55, "2026-11-27 10:04:22.509", "OPEN", 0.866, 119), (63, "2026-11-28 15:31:07.233", "OPEN", 0.745, 141),
                   (70, "2026-11-29 11:47:59.018", "OPEN", 0.829, 138), (78, "2026-11-30 09:03:41.576", "OPEN", 0.812, 116)]
        prev = GENESIS
        for n, (seq, t, dec, score, ms) in enumerate(samples, 1):
            row = {"seq": seq, "station": station, "card_uid": uid, "gate_tap": f"1:{n}", "model": "YuNet-2023mar/SFace-2021dec",
                   "threshold": "0.363", "timestamp": t, "clock": "ornek", "decision": dec, "score": score,
                   "card_read_ms": 35, "link_ms_est": 8, "host_ms": ms - 43, "prev_hash": prev}
            row["hash"] = hashlib.sha256(f"{prev}|{seq}|{t}|{uid}|{dec}|{score}".encode()).hexdigest()
            row["sig"] = "UNSIGNED:ornek kayit, gercek turnike imzasi degil"
            self.passage(row)
            prev = row["hash"]
        self.c.execute("INSERT INTO MUHUR VALUES (78, '2026-11-30 09:03:42', ?)", (prev[:16],))
        kid = self.kurum("Kolluk birimi (örnek)")
        self.c.execute("UPDATE KURUM SET kurum_turu='Emniyet' WHERE kurum_id=?", (kid,))
        cur = self.c.execute(
            "INSERT INTO EMNIYET_TALEBI (kart_uid, kurum_id, evrak_no, olusturma, baslangic, bitis, gerekce) "
            "VALUES (?, ?, 'ORNEK-2026/001', '2026-11-30 10:15', '2026-11-24', '2026-11-30', "
            "'Kart kullanımına ilişkin inceleme (örnek talep)')", (uid, kid))
        for s in samples:
            self.c.execute("INSERT INTO TALEP_KAYDI VALUES (?, ?)", (cur.lastrowid, s[0]))

    def finish(self):
        bad = self.c.execute("PRAGMA foreign_key_check").fetchall()
        self.c.commit()
        counts = {t: self.c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for (t,) in self.c.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY rowid").fetchall()}
        self.c.close()
        return counts, bad


def main():
    ap = argparse.ArgumentParser(description="SafeTap yerel SQLite veritabanini olustur")
    ap.add_argument("--ornek", action="store_true", help="gercek veri yerine 10 temsili kayitla ornek veritabani")
    ap.add_argument("--data", type=Path, default=DATA, help="veri klasoru (varsayilan: data/)")
    ap.add_argument("--keys", type=Path, default=ROOT / "keys", help="acik anahtar klasoru (varsayilan: keys/)")
    ap.add_argument("--out", type=Path, help="veritabani dosyasi")
    a = ap.parse_args()
    out = a.out or (ROOT / "docs" / "examples" / "safetap_ornek.db" if a.ornek else a.data / "safetap.db")
    b = Builder(out)
    if a.ornek:
        b.example()
    else:
        if not (a.data / "log").exists() and not (a.data / "cards.csv").exists():
            sys.exit(f"Veri bulunamadi: {a.data}. Ornek veritabani icin: python database/build_db.py --ornek")
        b.from_data(a.data, a.keys)
    counts, bad = b.finish()
    print(f"Veritabani: {out}")
    for t, n in counts.items():
        print(f"  {t:17} {n:5} satir")
    for n in b.notes[:10]:
        print(f"  Not: {n}")
    if len(b.notes) > 10:
        print(f"  ... {len(b.notes) - 10} not daha")
    print("Yabanci anahtar kontrolu:", "sorun yok" if not bad else f"{len(bad)} sorun {bad[:3]}")
    print("Yuz verisi: yok (sablon yalnizca kartta)")


if __name__ == "__main__":
    main()
