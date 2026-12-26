"""FR-12 test: a lawful-request export holds only one card and one period, and the
request register keeps authority, document number and reason in separate columns (1NF).
Also checks that an old register (all three in one 'reason' column) is upgraded.

Run from the repository root:
    python tests/test_export_register.py
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_log_tamper import SignedLog, TL  # noqa: E402


def run(verbose: bool = True) -> bool:
    log = SignedLog()
    try:
        # an old-format register line written by the previous version
        TL.append_csv(TL.EXPORT_REGISTER, TL.OLD_REGISTER_FIELDS, {
            "created": "2026-11-30T10:15:00+03:00", "card_uid": "A3F09C12", "from": "2026-11-24",
            "to": "2026-11-30", "records": "10", "reason": "Kolluk birimi | Evrak: 2026/001 | Inceleme",
            "file": "export_old.json"})
        # one more card in the log, which must not appear in the export
        new = TL.TravelLog()
        row = new.prepare({"gate_tap": "3:1", "card_uid": "BBBB0001", "decision": "OPEN", "score": "0.8"})
        new.complete("3:1", log.gate_key.sign(TL.signed_message(row)).hex())

        today = date.today().isoformat()
        res = TL.export_card("a3f09c12", today, today, "Inceleme", "Kolluk birimi", "2026/002")
        body = json.loads(Path(res["path"]).read_text(encoding="utf-8"))
        with open(TL.EXPORT_REGISTER, newline="", encoding="utf-8") as f:
            reg = list(csv.DictReader(f))
        ok_card = {r["card_uid"] for r in body["records"]} == {"A3F09C12"} and len(body["records"]) == 10
        ok_cols = list(reg[0].keys()) == TL.REGISTER_FIELDS
        ok_old = (reg[0]["authority"], reg[0]["document"], reg[0]["reason"]) == ("Kolluk birimi", "2026/001", "Inceleme")
        ok_new = (reg[1]["authority"], reg[1]["document"], reg[1]["reason"]) == ("Kolluk birimi", "2026/002", "Inceleme")
        ok_verify, msg = TL.verify_export_file(res["path"])
        report = TL.write_report(res["path"])
        ok_report = "2026/002" in report.read_text(encoding="utf-8")
        passed = all([ok_card, ok_cols, ok_old, ok_new, ok_verify, ok_report])
        if verbose:
            print(f"Disa aktarilan satir: {len(body['records'])} (yalnizca A3F09C12: {ok_card})")
            print(f"Defter sutunlari: {list(reg[0].keys())}")
            print(f"Eski satir ayrildi: {ok_old}   yeni satir: {ok_new}")
            print(f"Dosya kontrolu: {msg}")
            print(f"Rapor evrak no iceriyor: {ok_report}")
            print("GECTI" if passed else "KALDI")
        return passed
    finally:
        log.close()


def test_export_register():
    assert run(verbose=False)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
