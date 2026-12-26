"""NFR-06 test: every change to the signed travel log is caught.

The test builds a small signed log in a temporary folder, then tampers with it in
the ways an attacker (or a careless Excel save) could, and checks that the log
check finds each one. It never touches the real data/ folder.

The gate's Ed25519 key lives inside the NodeMCU and never leaves it, so here a
software key plays the gate. The laptop-side code under test (travel_log.py) is
the same code the real system runs.

Run from the repository root:
    python tests/test_log_tamper.py          # prints a result table
    python -m pytest tests/test_log_tamper.py
"""

from __future__ import annotations

import csv
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "software"))
import travel_log as TL  # noqa: E402

TL.clock_status = lambda: "test"          # no network (NTP) during the test
ROWS = 10
CARD = "A3F09C12"


def _write(path: Path, rows: list[dict]):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=TL.HEADER)
        w.writeheader()
        w.writerows(rows)


class SignedLog:
    """A fresh signed log with ROWS rows in a temporary folder."""

    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="safetap_tamper_"))
        TL.configure(self.tmp / "data", self.tmp)
        self.gate_key = Ed25519PrivateKey.generate()            # plays the NodeMCU
        raw = self.gate_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)
        TL.save_gate_pubkey(TL.STATION, raw)
        log = TL.TravelLog()
        for n in range(1, ROWS + 1):
            dec = "DENY_ALERT" if n == 6 else "OPEN"
            row = log.prepare({"gate_tap": f"1:{n}", "card_uid": CARD, "decision": dec,
                               "score": "0.0740" if dec != "OPEN" else "0.8120",
                               "threshold": "0.363", "total_ms": "128.0"})
            log.complete(f"1:{n}", self.gate_key.sign(TL.signed_message(row)).hex())
        self.anchor, _ = log.anchor()                            # seal of the last row
        self.file = TL.day_files()[0]

    def rows(self) -> list[dict]:
        return TL.read_csv(self.file)

    def save(self, rows: list[dict]):
        _write(self.file, rows)

    def check(self) -> tuple[bool, str]:
        ok, msg, _ = TL.verify_all()
        return ok, msg

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def _run(tamper) -> tuple[bool, str, SignedLog]:
    log = SignedLog()
    tamper(log)
    ok, msg = log.check()
    return ok, msg, log


# ------------------------------------------------------------------ cases
def case_untouched(log):
    pass


def case_change_field(log):
    """Change a decision in the file: DENY_ALERT -> OPEN, hash left as it was."""
    rows = log.rows()
    rows[5]["decision"] = "OPEN"
    log.save(rows)


def case_change_and_rehash(log):
    """Change a score and recompute every hash after it (a careful attacker)."""
    rows = log.rows()
    rows[3]["score"] = "0.9000"
    prev = rows[2]["hash"]
    for r in rows[3:]:
        r["prev_hash"] = prev
        r["hash"] = TL.row_hash(prev, r)
        prev = r["hash"]
    log.save(rows)


def case_delete_middle(log):
    rows = log.rows()
    del rows[4]
    log.save(rows)


def case_insert_fake(log):
    """Insert a made-up passage in the middle."""
    rows = log.rows()
    fake = dict(rows[2])
    fake["timestamp"] = fake["timestamp"].replace(fake["timestamp"][11:13], "03")
    rows.insert(3, fake)
    log.save(rows)


def case_append_forged(log):
    """Append a row with a correct seq and hash, signed by a key that is not the gate's."""
    rows = log.rows()
    last = rows[-1]
    new = dict(last)
    new["seq"] = str(int(last["seq"]) + 1)
    new["gate_tap"] = f"1:{ROWS + 1}"
    new["prev_hash"] = last["hash"]
    new["hash"] = TL.row_hash(last["hash"], new)
    new["sig"] = Ed25519PrivateKey.generate().sign(TL.signed_message(new)).hex()
    rows.append(new)
    log.save(rows)


def case_swap_rows(log):
    rows = log.rows()
    rows[2], rows[3] = rows[3], rows[2]
    log.save(rows)


def case_excel_save(log):
    """Open and save in a spreadsheet program: separators change to ';'."""
    text = log.file.read_text(encoding="utf-8").replace(",", ";")
    log.file.write_text(text, encoding="utf-8")


def case_delete_last(log):
    """Delete the newest row. The chain alone cannot see this; the seal (anchor) can."""
    rows = log.rows()
    log.save(rows[:-1])


CASES = [
    ("Kayda dokunulmadi", case_untouched, True),
    ("Bir karar degistirildi (DENY_ALERT -> OPEN)", case_change_field, False),
    ("Puan degistirildi, sonraki hash'ler yeniden hesaplandi", case_change_and_rehash, False),
    ("Ortadan bir satir silindi", case_delete_middle, False),
    ("Araya sahte satir eklendi", case_insert_fake, False),
    ("Sona baska anahtarla imzali satir eklendi", case_append_forged, False),
    ("Iki satirin yeri degistirildi", case_swap_rows, False),
    ("Dosya Excel'de acilip kaydedildi", case_excel_save, False),
]


def run_all(verbose: bool = True) -> int:
    failures = 0
    for name, tamper, expect_ok in CASES:
        ok, msg, log = _run(tamper)
        good = ok == expect_ok
        failures += not good
        if verbose:
            print(f"[{'GECTI' if good else 'KALDI'}] {name}\n        -> {msg}")
        log.close()
    # last row deleted: the chain still looks whole, the seal taken before catches it
    log = SignedLog()
    anchor = log.anchor
    case_delete_last(log)
    chain_ok, _ = log.check()
    seal_ok, seal_msg = TL.check_anchor(anchor)
    good = chain_ok and not seal_ok
    failures += not good
    if verbose:
        print(f"[{'GECTI' if good else 'KALDI'}] Son satir silindi (muhur {anchor} ile kontrol)\n"
              f"        -> zincir: {'saglam gorunuyor' if chain_ok else 'bozuk'}; muhur: {seal_msg}")
    log.close()
    if verbose:
        print(f"\n{len(CASES) + 1 - failures}/{len(CASES) + 1} durum beklendigi gibi.")
    return failures


def test_every_tamper_is_caught():
    assert run_all(verbose=False) == 0


if __name__ == "__main__":
    sys.exit(1 if run_all() else 0)
