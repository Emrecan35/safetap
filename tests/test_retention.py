"""FR-13 test: old days are deleted after the retention period and the log check still passes.

Builds a signed log, pretends its day is 120 days old, runs the retention deletion
(90 days), writes new rows after it and checks the whole log. Uses a temporary folder.

Run from the repository root:
    python tests/test_retention.py
"""

from __future__ import annotations

import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_log_tamper import SignedLog, TL  # noqa: E402


def run(verbose: bool = True) -> bool:
    log = SignedLog()
    try:
        old_day = (date.today() - timedelta(days=120)).isoformat()
        old_file = TL.day_file(old_day)
        log.file.rename(old_file)                       # the day's file now looks 120 days old

        done = TL.purge(90)                             # retention deletion
        gone = not old_file.exists()
        purged = TL.read_csv(TL.PURGED_FILE)

        new = TL.TravelLog()                            # the chain continues after the deleted day
        for n in range(1, 4):
            row = new.prepare({"gate_tap": f"2:{n}", "card_uid": "A3F09C12", "decision": "OPEN",
                               "score": "0.8000", "threshold": "0.363"})
            new.complete(f"2:{n}", log.gate_key.sign(TL.signed_message(row)).hex())
        ok, msg, notes = TL.verify_all()

        passed = gone and len(purged) == 1 and ok and done == [(old_day, 10)]
        if verbose:
            print(f"Silinen gun: {done}  dosya silindi: {gone}")
            print(f"Silme tutanagi: gun {purged[0]['day']}, seq {purged[0]['first_seq']}-{purged[0]['last_seq']}, "
                  f"saklama {purged[0]['retention_days']} gun")
            print(f"Kayit kontrolu: {msg}")
            for n in notes:
                print(f"Not: {n}")
            print("GECTI" if passed else "KALDI")
        return passed
    finally:
        log.close()


def test_retention_keeps_log_valid():
    assert run(verbose=False)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
