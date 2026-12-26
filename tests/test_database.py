"""Local database test: the files in data/ are imported into SQLite without breaking a foreign key.

Builds a signed log (with a deleted day, a seal, a time stamp, a card list and a lawful
request) in a temporary folder, runs database/build_db.py on it and checks the tables.

Run from the repository root:
    python tests/test_database.py
"""
from __future__ import annotations

import sqlite3
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_log_tamper import SignedLog, TL  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def run(verbose: bool = True) -> bool:
    log = SignedLog()
    try:
        data = log.tmp / "data"
        old = TL.day_file((date.today() - timedelta(days=120)).isoformat())
        log.file.rename(old)
        TL.purge(90)                                                  # deleted day -> SILME_ISLEMI / SILINEN_GUN
        new = TL.TravelLog()
        for n, (uid, dec) in enumerate([("A3F09C12", "OPEN"), ("A3F09C12", "RETRY"), ("A3F09C12", "DENY_ALERT"),
                                        ("C0FFEE01", "NOT_ENROLLED")], 1):
            row = new.prepare({"gate_tap": f"2:{n}", "card_uid": uid, "decision": dec, "score": "0.81" if dec == "OPEN" else "0.08",
                               "threshold": "0.363", "model": "YuNet-2023mar/SFace-2021dec", "card_read_ms": "35",
                               "link_ms_est": "8.0", "host_ms": "80.0"})
            new.complete(f"2:{n}", log.gate_key.sign(TL.signed_message(row)).hex())
        short, full = new.anchor()
        (data / "timestamps").mkdir(parents=True, exist_ok=True)
        (data / "timestamps" / f"seal_{new.written_seq:06d}_20261221_101500.tsr").write_bytes(b"\x30\x03fake")
        (data / "cards.csv").write_text("uid,label,enrolled_at\nA3F09C12,Test kartı,2026-11-20 10:00\n", encoding="utf-8")
        today = date.today().isoformat()
        TL.export_card("A3F09C12", today, today, "Inceleme", "Kolluk birimi", "2026/003")
        db = log.tmp / "safetap.db"
        out = subprocess.run([sys.executable, str(REPO / "database" / "build_db.py"), "--data", str(data), "--keys", str(log.tmp / "keys"), "--out", str(db)],
                             capture_output=True, text=True)
        c = sqlite3.connect(db)
        q = lambda s: c.execute(s).fetchall()
        checks = {
            "fk": q("PRAGMA foreign_key_check") == [],
            "rows": q("SELECT count(*) FROM GECIS_KAYDI") == [(4,)],
            "deleted day": q("SELECT count(*) FROM SILINEN_GUN") == [(1,)] and q("SELECT count(*) FROM SILME_ISLEMI") == [(1,)],
            "unenrolled card": q("SELECT kart_uid FROM KART WHERE kayit_tarihi IS NULL") == [("C0FFEE01",)],
            "model split": q("SELECT tespit_modeli, tanima_modeli FROM MODEL") == [("YuNet-2023mar", "SFace-2021dec")],
            "seal + stamp": q("SELECT count(*) FROM MUHUR") == [(1,)] and q("SELECT count(*) FROM ZAMAN_DAMGASI") == [(1,)],
            "request": q("SELECT k.kurum_adi, t.evrak_no FROM EMNIYET_TALEBI t JOIN KURUM k USING (kurum_id)") == [("Kolluk birimi", "2026/003")],
            "request lines": q("SELECT count(*) FROM TALEP_KAYDI") == [(3,)],
            "gate key": q("SELECT length(acik_anahtar) FROM TURNIKE_ANAHTARI") == [(32,)],
            "no face table": not [t for (t,) in q("SELECT name FROM sqlite_master") if "YUZ" in t],
        }
        passed = out.returncode == 0 and all(checks.values())
        if verbose:
            print(out.stdout.strip())
            for k, v in checks.items():
                print(f"  {'ok ' if v else 'HATA'} {k}")
            print("GECTI" if passed else "KALDI\n" + out.stderr)
        return passed
    finally:
        log.close()


def test_database_import():
    assert run(verbose=False)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
