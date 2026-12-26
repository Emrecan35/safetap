"""SafeTap signed travel log.

Every gate decision is one CSV row in a daily file (data/log/travel_log_YYYY-MM-DD.csv).
All rows form one SHA-256 hash chain, and each row is signed by the GATE CONTROLLER
(NodeMCU) with its own Ed25519 key. The laptop never holds that key: the gate signs
only a tap it really read, once, within two minutes, and only with the decision it
really executed. Anyone can check the log with the gate's public key
(keys/<station>.pub.pem); nobody can forge a row.

Seals of the log head are sent to outside witnesses (Telegram and an RFC 3161
time-stamping authority). Old days are deleted after the retention period; each
deletion leaves a deletion record so the chain can still be verified.

Usage (from the software folder):
    python travel_log.py verify [--anchor 20:3fa1c09b5e7d2a44]
    python travel_log.py show [-n 20]
    python travel_log.py export --card 10AAD956 --from 2026-10-19 --to 2026-10-19 \
        --authority "Izmir Emniyet" --document "2026/15" --reason "Investigation"
    python travel_log.py verify-export ../data/exports/<file>.json     # public key only
    python travel_log.py verify-timestamps
    python travel_log.py purge --days 90                                # retention
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import socket
import struct
import sys
import time
from datetime import date, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
PUBLIC_DIR = ROOT / "keys"                 # published with the repository
LOG_DIR = DATA / "log"
PURGED_FILE = LOG_DIR / "purged.csv"
ANCHOR_FILE = DATA / "anchors.csv"
STAMP_DIR = DATA / "timestamps"
EXPORT_DIR = DATA / "exports"
EXPORT_REGISTER = DATA / "export_register.csv"
STATION = "Bench-01"
RETENTION_DAYS = 90                        # example value; the operator decides the real period
SIGN_TIMEOUT = 10.0                        # seconds to wait for the gate's signature

GENESIS = "0" * 64
FIELDS = ["seq", "timestamp", "clock", "station", "gate_tap", "card_uid", "decision", "score", "threshold",
          "model", "total_ms", "card_read_ms", "link_ms_est", "host_ms", "capture_ms", "detect_ms", "embed_ms"]
HEADER = FIELDS + ["prev_hash", "hash", "sig"]
PURGE_FIELDS = ["day", "first_seq", "last_seq", "rows", "last_hash", "purged_at", "retention_days", "reason"]
# one value per column (1NF): authority, document number and reason are separate
REGISTER_FIELDS = ["created", "card_uid", "from", "to", "records", "authority", "document", "reason", "file"]
OLD_REGISTER_FIELDS = ["created", "card_uid", "from", "to", "records", "reason", "file"]


def configure(data: Path, root: Path):
    """Point the module at another data folder (used by gate_bridge and the tests)."""
    global DATA, PUBLIC_DIR, LOG_DIR, PURGED_FILE, ANCHOR_FILE, STAMP_DIR, EXPORT_DIR, EXPORT_REGISTER
    DATA, PUBLIC_DIR = data, root / "keys"
    LOG_DIR, ANCHOR_FILE, STAMP_DIR = data / "log", data / "anchors.csv", data / "timestamps"
    PURGED_FILE, EXPORT_DIR, EXPORT_REGISTER = LOG_DIR / "purged.csv", data / "exports", data / "export_register.csv"


# --------------------------------------------------------------------- keys
def public_path(station: str) -> Path:
    return PUBLIC_DIR / f"{station}.pub.pem"


def public_files(station: str) -> list[Path]:
    """All published keys of a gate: <station>.pub.pem and later ones, <station>.<date>.pub.pem."""
    return sorted(PUBLIC_DIR.glob(f"{station}.pub.pem")) + sorted(PUBLIC_DIR.glob(f"{station}.*.pub.pem"))


def save_gate_pubkey(station: str, raw: bytes, accept_new: bool = False) -> str:
    """'new' (first key written), 'same', 'added' (new key accepted) or 'different'."""
    pem = Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    files = public_files(station)
    if any(f.read_bytes().strip() == pem.strip() for f in files):
        return "same"
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    if not files:
        public_path(station).write_bytes(pem)
        return "new"
    if not accept_new:
        return "different"
    (PUBLIC_DIR / f"{station}.{datetime.now():%Y%m%d-%H%M%S}.pub.pem").write_bytes(pem)
    return "added"


def load_public(station: str) -> list[Ed25519PublicKey]:
    files = public_files(station)
    if not files:
        sys.exit(f"Acik anahtar bulunamadi: {public_path(station)}")
    return [serialization.load_pem_public_key(f.read_bytes()) for f in files]


def fingerprint(pub) -> str:
    if isinstance(pub, list):
        return "/".join(fingerprint(k) for k in pub)
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def row_hash(prev: str, row: dict) -> str:
    msg = prev + "|" + "|".join(str(row[f]) for f in FIELDS)
    return hashlib.sha256(msg.encode("utf-8")).hexdigest()


def signed_message(row: dict) -> bytes:
    """Exactly what the gate signs: its tap, the card, the decision it executed, the row hash."""
    return f"SafeTap|{row['gate_tap']}|{row['card_uid']}|{row['decision']}|{row['hash']}".encode()


# -------------------------------------------------------------------- clock
def ntp_offset(server: str = "pool.ntp.org", timeout: float = 2.0) -> float | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t0 = time.time()
            s.sendto(b"\x1b" + 47 * b"\0", (server, 123))
            data, _ = s.recvfrom(48)
            t1 = time.time()
        secs, frac = struct.unpack("!II", data[40:48])
        return secs - 2208988800 + frac / 2**32 - (t0 + t1) / 2
    except (OSError, struct.error):
        return None


def clock_status() -> str:
    off = ntp_offset()
    if off is None:
        return "unchecked"
    return f"ntp_ok({off:+.2f}s)" if abs(off) <= 2 else f"ntp_off({off:+.1f}s)"


# ------------------------------------------------------------- storage
def day_file(day: str) -> Path:
    return LOG_DIR / f"travel_log_{day}.csv"


def day_files() -> list[Path]:
    return sorted(LOG_DIR.glob("travel_log_????-??-??.csv"))


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def read_all() -> tuple[list[dict], list[dict]]:
    """(deletion records, all remaining rows in order)."""
    purged = sorted(read_csv(PURGED_FILE), key=lambda r: int(r["first_seq"]))
    rows = []
    for f in day_files():
        rows += read_csv(f)
    return purged, rows


def append_csv(path: Path, fields: list[str], row: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


# ------------------------------------------------------------------ the log
class TravelLog:
    """Rows are prepared (hash fixed), sent to the gate for signing, and written in order."""

    def __init__(self, station: str = STATION):
        self.station = station
        self.clock = clock_status()
        self.clock_checked = time.time()
        purged, rows = read_all()
        if rows:
            self.seq, self.prev = int(rows[-1]["seq"]), rows[-1]["hash"]
        elif purged:
            self.seq, self.prev = int(purged[-1]["last_seq"]), purged[-1]["last_hash"]
        else:
            self.seq, self.prev = 0, GENESIS
        self.written_seq, self.written_hash = self.seq, self.prev
        self.pending: list[tuple[float, dict]] = []

    def prepare(self, values: dict) -> dict:
        if time.time() - self.clock_checked > 600:
            self.clock, self.clock_checked = clock_status(), time.time()
        self.seq += 1
        row = {f: "" for f in FIELDS}
        row.update({k: v for k, v in values.items() if k in row})
        row.update(seq=self.seq, station=self.station, clock=self.clock,
                   timestamp=datetime.now().astimezone().isoformat(timespec="milliseconds"))
        row = {k: str(v) for k, v in row.items()}
        row["prev_hash"] = self.prev
        row["hash"] = row_hash(self.prev, row)
        row["sig"] = ""
        self.prev = row["hash"]
        self.pending.append((time.time(), row))
        if not row["gate_tap"]:
            self.fail("", "no_gate_tap (old firmware)")
        return row

    def complete(self, gate_tap: str, sig_hex: str) -> list[dict]:
        for _, r in self.pending:
            if r["gate_tap"] == gate_tap and not r["sig"]:
                r["sig"] = sig_hex
                break
        return self.flush()

    def fail(self, gate_tap: str, reason: str) -> list[dict]:
        for _, r in self.pending:
            if r["gate_tap"] == gate_tap and not r["sig"]:
                r["sig"] = "UNSIGNED:" + reason.replace(",", ";")
                break
        return self.flush()

    def expire(self, timeout: float = SIGN_TIMEOUT) -> list[dict]:
        now = time.time()
        for t, r in self.pending:
            if not r["sig"] and now - t > timeout:
                r["sig"] = "UNSIGNED:no_reply"
        return self.flush()

    def flush(self) -> list[dict]:
        """Write finished rows in chain order; returns the rows written."""
        out = []
        while self.pending and self.pending[0][1]["sig"]:
            _, r = self.pending.pop(0)
            append_csv(day_file(r["timestamp"][:10]), HEADER, r)
            self.written_seq, self.written_hash = int(r["seq"]), r["hash"]
            out.append(r)
        return out

    def anchor(self) -> tuple[str, str]:
        """(short seal for people, full statement for the time-stamping authority)."""
        short = f"{self.written_seq}:{self.written_hash[:16]}"
        full = f"SafeTap|{self.station}|{self.written_seq}|{self.written_hash}"
        append_csv(ANCHOR_FILE, ["time", "station", "anchor"],
                   {"time": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "station": self.station, "anchor": short})
        return short, full


# -------------------------------------------------------------- checks
def check_sig(row: dict, keys: dict) -> str:
    """'ok', 'unsigned' or 'bad'."""
    if row["sig"].startswith("UNSIGNED"):
        return "unsigned"
    st = row["station"]
    if st not in keys:
        keys[st] = load_public(st)
    for key in keys[st]:
        try:
            key.verify(bytes.fromhex(row["sig"]), signed_message(row))
            return "ok"
        except (InvalidSignature, ValueError):
            continue
    return "bad"


def verify_all(retention_days: int = RETENTION_DAYS) -> tuple[bool, str, list[str]]:
    purged, rows = read_all()
    prev, expect, notes = GENESIS, 1, []
    for p in purged:
        if int(p["first_seq"]) != expect:
            return False, f"Silme tutanaklari arasinda bosluk: seq {expect} beklenirken {p['first_seq']}.", notes
        prev, expect = p["last_hash"], int(p["last_seq"]) + 1
        kept = (date.fromisoformat(p["purged_at"][:10]) - date.fromisoformat(p["day"])).days
        if kept < int(p["retention_days"]):
            notes.append(f"{p['day']} gunu saklama suresi dolmadan silinmis ({kept} gun < {p['retention_days']}).")
    keys, unsigned = {}, 0
    for row in rows:
        if None in row or any(row.get(h) is None for h in HEADER):
            return False, f"seq {row.get('seq')} satirinin bicimi bozuk.", notes
        if int(row["seq"]) != expect:
            what = "silinmis" if int(row["seq"]) > expect else "eklenmis"
            return False, f"seq {expect} beklenirken {row['seq']} geldi: araya satir {what} (silme tutanagi yok).", notes
        if row["prev_hash"] != prev:
            return False, f"seq {row['seq']}: zincir kopuk, onceki satir degistirilmis ya da silinmis.", notes
        if row["hash"] != row_hash(prev, row):
            return False, f"seq {row['seq']} degistirilmis (kart {row['card_uid']}, {row['timestamp'][:19]}).", notes
        state = check_sig(row, keys)
        if state == "bad":
            return False, f"seq {row['seq']}: turnike imzasi gecersiz, satir turnikede imzalanmamis.", notes
        unsigned += state == "unsigned"
        prev, expect = row["hash"], expect + 1
    if unsigned:
        notes.append(f"{unsigned} satir imzasiz (turnike imzalamadi): kanit olarak sayilmaz.")
    fps = ", ".join(f"{st} {fingerprint(k)}" for st, k in keys.items())
    first = purged[0]["first_seq"] if purged else (rows[0]["seq"] if rows else "-")
    msg = (f"Kayit saglam: {len(rows)} satir ({len(purged)} gun saklama suresiyle silinmis, "
           f"zincir seq {first}'den kesintisiz), imzalar gecerli (turnike anahtari: {fps or '-'}).")
    return True, msg, notes


def check_anchor(anchor: str) -> tuple[bool, str]:
    purged, rows = read_all()
    n, prefix = anchor.split(":", 1)
    n, prefix = int(n), prefix.strip().rstrip("…")
    if purged and n <= int(purged[-1]["last_seq"]):
        p = next(p for p in purged if int(p["first_seq"]) <= n <= int(p["last_seq"]))
        if n == int(p["last_seq"]):
            ok = p["last_hash"].startswith(prefix)
            return ok, f"seq {n} silinmis bir gunun son satiri; tutanaktaki muhur {'uyusuyor' if ok else 'UYUSMUYOR'}."
        return True, f"seq {n} saklama suresiyle silinmis bir gunde; karsilastirilamaz."
    match = [r for r in rows if int(r["seq"]) == n]
    if not match:
        return False, f"seq {n} muhurlenmisti ama kayitta yok: sondan satir silinmis."
    if not match[0]["hash"].startswith(prefix):
        return False, f"seq {n} satirinin muhuru tanikta kayitli muhurle uyusmuyor."
    return True, f"seq {n} muhuru tanikla uyusuyor."


# ---------------------------------------------------------- timestamps
def stamp(full_anchor: str, url: str | None = None) -> Path:
    import tsa
    data = full_anchor.encode()
    tsr = tsa.request_timestamp(data, url)
    seq = full_anchor.split("|")[2]
    STAMP_DIR.mkdir(parents=True, exist_ok=True)
    base = STAMP_DIR / f"seal_{int(seq):06d}_{datetime.now():%Y%m%d_%H%M%S}"
    base.with_suffix(".txt").write_bytes(data)
    base.with_suffix(".tsr").write_bytes(tsr)
    return base.with_suffix(".tsr")


# ----------------------------------------------------------------- commands
def cmd_verify(args):
    ok, msg, notes = verify_all(args.retention)
    print(("TAMAM  " if ok else "UYARI  ") + msg)
    for n in notes:
        print("Not    " + n)
    for a in (args.anchor or []) if ok else []:
        a_ok, m = check_anchor(a)
        print(("       " if a_ok else "UYARI  ") + m)
        ok = ok and a_ok
    if ok and not args.anchor:
        print("Not    Sondan silinen satirlari yakalamak icin taniktaki muhurle kontrol edin: --anchor N:MUHUR "
              "(ya da verify-timestamps)")
    sys.exit(0 if ok else 1)


def cmd_show(args):
    for r in read_all()[1][-args.n:]:
        sig = "imzali" if not r["sig"].startswith("UNSIGNED") else "IMZASIZ"
        print(f"{r['seq']:>5}  {r['timestamp'][:19]}  {r['station']:9} {r['gate_tap'] or '-':10} {r['card_uid']:10} "
              f"{r['decision']:13} skor={r['score'] or '-':6} esik={r['threshold']}  saat={r['clock']}  {sig}")


def _day(s: str, end: bool) -> str:
    datetime.strptime(s, "%Y-%m-%d")
    return s + ("T23:59:59.999" if end else "T00:00:00.000")


# ------------------------------------------------- functions (CLI and app)
def split_old_reason(text: str) -> tuple[str, str, str]:
    """Old registers kept 'authority | Evrak: document | reason' in one column."""
    if " | Evrak: " not in text:
        return "", "", text
    authority, rest = text.split(" | Evrak: ", 1)
    document, _, reason = rest.partition(" | ")
    return authority.strip(), document.strip(), reason.strip()


def upgrade_register():
    """Rewrite an export register in the old one-column format with separate columns (done once)."""
    if not EXPORT_REGISTER.exists():
        return
    with open(EXPORT_REGISTER, newline="", encoding="utf-8") as f:
        header = next(csv.reader(f), [])
    if header == REGISTER_FIELDS or header != OLD_REGISTER_FIELDS:
        return
    rows = read_csv(EXPORT_REGISTER)
    for r in rows:
        r["authority"], r["document"], r["reason"] = split_old_reason(r.get("reason", ""))
    backup = EXPORT_REGISTER.with_suffix(".old.csv")
    EXPORT_REGISTER.replace(backup)
    for r in rows:
        append_csv(EXPORT_REGISTER, REGISTER_FIELDS, {k: r.get(k, "") for k in REGISTER_FIELDS})


def export_card(card: str, date_from: str, date_to: str, reason: str,
                authority: str = "", document: str = "") -> dict:
    """Write an export for one card and period; returns {path, records, gone}. Raises ValueError."""
    if not reason.strip():
        raise ValueError("Talep gerekcesi bos olamaz.")
    ok, msg, _ = verify_all()
    if not ok:
        raise ValueError("Kayit butunlugu bozuk: " + msg)
    purged, rows = read_all()
    lo, hi = _day(date_from, False), _day(date_to, True)
    gone = [p["day"] for p in purged if date_from <= p["day"] <= date_to]
    uid = card.strip().upper()
    picked = [r for r in rows if r["card_uid"] == uid and lo <= r["timestamp"][:23] <= hi]
    stations = sorted({r["station"] for r in picked})
    body = {
        "request_reason": reason,
        "request": {"authority": authority, "document": document, "reason": reason},
        "card_uid": uid,
        "period": [date_from, date_to],
        "days_already_deleted_by_retention": gone,
        "created": datetime.now().astimezone().isoformat(timespec="seconds"),
        "log_head": f"{rows[-1]['seq']}:{rows[-1]['hash'][:16]}" if rows else "-",
        "gate_key_fingerprints": {st: fingerprint(load_public(st)) for st in stations},
        "fields": HEADER,
        "records": picked,
        "how_to_verify": "Each record is signed by the gate controller. Check it with the gate's public key "
                         "(keys/<station>.pub.pem in the SafeTap repository): python travel_log.py verify-export <file>",
    }
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    out = EXPORT_DIR / f"export_{uid}_{date_from}_{date_to}_{datetime.now():%H%M%S}.json"
    out.write_text(json.dumps(body, indent=2, ensure_ascii=False), encoding="utf-8")
    upgrade_register()
    append_csv(EXPORT_REGISTER, REGISTER_FIELDS,
               {"created": body["created"], "card_uid": uid, "from": date_from, "to": date_to,
                "records": len(picked), "authority": authority, "document": document,
                "reason": reason, "file": out.name})
    return {"path": out, "records": picked, "gone": gone}


def verify_export_file(path) -> tuple[bool, str]:
    body = json.loads(Path(path).read_text(encoding="utf-8"))
    keys, bad, unsigned = {}, [], 0
    for r in body["records"]:
        state = check_sig(r, keys) if r["hash"] == row_hash(r["prev_hash"], r) else "bad"
        bad += [r.get("seq", "?")] if state == "bad" else []
        unsigned += state == "unsigned"
    if bad:
        return False, f"{len(bad)} kayit degistirilmis ya da turnikede imzalanmamis (seq {', '.join(bad)})."
    fps = ", ".join(f"{st} {fingerprint(k)}" for st, k in keys.items())
    msg = (f"{len(body['records']) - unsigned} kayit turnikenin imzasiyla dogrulandi (anahtar: {fps or '-'}); "
           f"kart {body['card_uid']}, donem {body['period'][0]} - {body['period'][1]}. "
           "Yalnizca acik anahtar kullanildi.")
    if unsigned:
        msg += f" {unsigned} kayit imzasiz: kanit olarak sayilmaz."
    return True, msg


DECISION_TR = {"OPEN": "Geçti", "RETRY": "Eşleşmedi – tekrar", "DENY_ALERT": "Reddedildi (alarm)",
               "NO_FACE": "Yüz görülemedi", "STAFF_ASSIST": "Görevli çağrıldı", "NOT_ENROLLED": "Kayıtsız kart",
               "CARD_INVALID": "Geçersiz kart (alarm)"}
SIG_TR = {"ok": "Doğrulandı", "unsigned": "İmzasız", "bad": "HATALI"}


def write_report(export_path, request: dict | None = None, label: str = "") -> Path:
    """Readable HTML report (printable to PDF) next to an export file, for a law-enforcement request.

    request: {"authority", "document", "reason"} as typed in the panel. The JSON export stays the evidence;
    the report only presents it and states how many lines carry a valid gate signature.
    """
    from html import escape as e
    export_path = Path(export_path)
    body = json.loads(export_path.read_text(encoding="utf-8"))
    req = request or body.get("request") or {}
    keys, rows, sims = {}, [], []
    counts = {"ok": 0, "unsigned": 0, "bad": 0}
    for r in body["records"]:
        state = check_sig(r, keys) if r["hash"] == row_hash(r["prev_hash"], r) else "bad"
        counts[state] += 1
        score = float(r["score"]) if r.get("score") else None
        if score is not None and r["decision"] == "OPEN":
            sims.append(score)
        when = datetime.fromisoformat(r["timestamp"]).strftime("%d.%m.%Y %H:%M:%S")
        rows.append(
            f"<tr class='{state}'><td>{e(r['seq'])}</td><td>{when}</td><td>{e(r['station'])}</td>"
            f"<td>{e(DECISION_TR.get(r['decision'], r['decision']))}</td>"
            f"<td class='n'>{'—' if score is None else f'%{score * 100:.1f}'}</td>"
            f"<td class='n'>{e(r.get('total_ms') or '—')}</td><td>{SIG_TR[state]}</td></tr>")
    n = len(body["records"])
    passed = sum(r["decision"] == "OPEN" for r in body["records"])
    denied = sum(r["decision"] in ("DENY_ALERT", "CARD_INVALID") for r in body["records"])
    thr = float(body["records"][0]["threshold"]) if n else 0.363
    sim_txt = (f"ortalama %{100 * sum(sims) / len(sims):.1f}, en düşük %{100 * min(sims):.1f}, "
               f"en yüksek %{100 * max(sims):.1f}" if sims else "—")
    gone = body.get("days_already_deleted_by_retention") or []
    fps = ", ".join(f"{st}: {fp}" for st, fp in body.get("gate_key_fingerprints", {}).items()) or "—"
    info = [("Talep eden kurum", req.get("authority", "")), ("Yazı / evrak no", req.get("document", "")),
            ("Talep gerekçesi", req.get("reason", "") or body.get("request_reason", "")),
            ("Kart numarası (UID)", body["card_uid"]), ("Kart etiketi", label or "—"),
            ("Dönem", f"{body['period'][0]} – {body['period'][1]}"),
            ("Raporun hazırlandığı an", body["created"]), ("Kayıt zinciri başı", body.get("log_head", "—")),
            ("Turnike anahtarı parmak izi", fps)]
    html = f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<title>SafeTap kayıt raporu – {e(body['card_uid'])}</title>
<style>
body{{font-family:Arial,Helvetica,sans-serif;margin:28px;color:#222;font-size:13px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:22px 0 6px}}
.sub{{color:#555;margin-bottom:14px}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #bbb;padding:5px 7px;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}} .info td:first-child{{width:220px;font-weight:bold;background:#fafafa}}
.n{{text-align:right}} tr.bad td{{background:#fde4e4}} tr.unsigned td{{color:#8a5a00}}
.box{{border:1px solid #bbb;background:#fafafa;padding:8px 10px;margin-top:8px}}
.sign td{{height:44px}} @media print{{body{{margin:12mm}}}}
</style></head><body>
<h1>SafeTap – kart sahibi geçiş kayıtları</h1>
<div class="sub">Yasal talep üzerine hazırlanmıştır. Yalnızca talepte belirtilen kart ve dönemi içerir.</div>
<h2>Talep bilgileri</h2><table class="info">
{''.join(f"<tr><td>{e(k)}</td><td>{e(str(v)) or '—'}</td></tr>" for k, v in info)}
</table>
<h2>Özet</h2><table class="info">
<tr><td>Kayıt sayısı</td><td>{n}</td></tr>
<tr><td>Onaylanan geçiş</td><td>{passed}</td></tr>
<tr><td>Reddedilen / geçersiz kart</td><td>{denied}</td></tr>
<tr><td>Onaylanan geçişlerde yüz benzerliği</td><td>{sim_txt}</td></tr>
<tr><td>İmza kontrolü</td><td>{counts['ok']} kayıt turnike imzasıyla doğrulandı; {counts['unsigned']} imzasız; {counts['bad']} hatalı</td></tr>
{f"<tr><td>Saklama süresiyle silinmiş günler</td><td>{e(', '.join(gone))}</td></tr>" if gone else ""}
</table>
<h2>Geçiş kayıtları</h2><table>
<tr><th>Sıra</th><th>Tarih – saat</th><th>İstasyon</th><th>Karar</th><th class="n">Yüz benzerliği</th><th class="n">Karar süresi (ms)</th><th>İmza</th></tr>
{''.join(rows) or "<tr><td colspan='7'>Bu dönemde kayıt yok.</td></tr>"}
</table>
<div class="box"><b>Yüz benzerliği nasıl okunur?</b> Kameradaki yüzden çıkarılan şablon ile kartta saklanan şablonun
kosinüs benzerliğidir (%100 = tamamen aynı). %{thr * 100:.1f} ve üstü “eşleşti” kabul edilir. Bu değer bir olasılık
ya da kesinlik yüzdesi değildir. SafeTap yüz fotoğrafı saklamaz; raporda görüntü yoktur.</div>
<div class="box"><b>Doğrulama.</b> Her satır turnike kontrolcüsünün kendi anahtarıyla imzalanmıştır. Raporun dayandığı
dosya: <code>{e(export_path.name)}</code>. Bağımsız kontrol için turnikenin açık anahtarıyla:
<code>python travel_log.py verify-export {e(export_path.name)}</code>. Kırmızı satırlar değiştirilmiş kayıttır ve
delil olarak kullanılamaz; imzasız satırlar delil sayılmaz.</div>
<h2>Teslim</h2><table class="sign">
<tr><th>Teslim eden (işletmeci)</th><th>Teslim alan (kurum)</th></tr><tr><td></td><td></td></tr></table>
</body></html>"""
    out = export_path.with_suffix(".html")
    out.write_text(html, encoding="utf-8")
    return out


def verify_timestamps() -> list[dict]:
    """One result per stored time stamp: seq, gen_time, tsa, log, ok."""
    import tsa
    purged, rows = read_all()
    by_seq = {r["seq"]: r["hash"] for r in rows}
    by_seq.update({p["last_seq"]: p["last_hash"] for p in purged})
    purged_upto = max((int(p["last_seq"]) for p in purged), default=0)
    out = []
    for f in sorted(STAMP_DIR.glob("seal_*.tsr")):
        data = f.with_suffix(".txt").read_bytes()
        info = tsa.check_response(f.read_bytes(), data)
        _, station, seq, h = data.decode().split("|")
        in_log = by_seq.get(seq)
        if in_log is not None:
            log_ok = in_log == h
            log_txt = "kayitla uyusuyor" if log_ok else "KAYITLA UYUSMUYOR"
        elif int(seq) <= purged_upto:
            log_ok, log_txt = True, "satir saklama suresiyle silinmis (tutanakla)"
        else:
            log_ok, log_txt = False, "SATIR KAYITTA YOK: tutanaksiz silinmis"
        ok = bool(info.get("imprint_ok") and info.get("signature_ok") and log_ok)
        tsa_name = info.get("tsa", "?")
        cn = [x[3:] for x in tsa_name.split(",") if x.startswith("CN=")]
        out.append({"seq": seq, "gen_time": info.get("gen_time", "?"), "tsa": cn[0] if cn else tsa_name,
                    "log": log_txt, "ok": ok})
    return out


def purge_candidates(days: int) -> list[Path]:
    limit = date.today() - timedelta(days=days)
    return [f for f in day_files() if date.fromisoformat(f.stem[-10:]) < limit]


def purge(days: int, reason: str = "retention period ended") -> list[tuple[str, int]]:
    """Delete whole days older than the retention period, leaving deletion records. Raises ValueError."""
    ok, msg, _ = verify_all()
    if not ok:
        raise ValueError("Kayit butunlugu bozuk: " + msg)
    done = []
    for f in purge_candidates(days):
        rows = read_csv(f)
        if rows:
            append_csv(PURGED_FILE, PURGE_FIELDS, {
                "day": f.stem[-10:], "first_seq": rows[0]["seq"], "last_seq": rows[-1]["seq"], "rows": len(rows),
                "last_hash": rows[-1]["hash"], "purged_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "retention_days": days, "reason": reason})
        f.unlink()
        done.append((f.stem[-10:], len(rows)))
    return done


# ----------------------------------------------------------- CLI wrappers
def cmd_export(args):
    try:
        res = export_card(args.card, args.date_from, args.date_to, args.reason, args.authority, args.document)
    except ValueError as e:
        sys.exit("Dis aktarma durduruldu: " + str(e))
    print(f"{len(res['records'])} kayit disa aktarildi -> {res['path']}")
    if res["gone"]:
        print(f"Not: {', '.join(res['gone'])} gunleri saklama suresi doldugu icin silinmis.")
    for r in res["records"]:
        print(f"  {r['timestamp'][:19]}  {r['station']:9} {r['decision']:13} skor={r['score'] or '-'}  saat={r['clock']}")
    print(f"Talep defterine islendi: {EXPORT_REGISTER}")
    print(f"Okunabilir rapor: {write_report(res['path'])}")


def cmd_verify_export(args):
    ok, msg = verify_export_file(args.export)
    print(("TAMAM  " if ok else "UYARI  ") + msg)
    sys.exit(0 if ok else 1)


def cmd_verify_timestamps(args):
    res = verify_timestamps()
    if not res:
        sys.exit("Zaman damgasi yok (data/timestamps). Internet varken oturum kapaninca olusur.")
    for r in res:
        print(f"{'TAMAM ' if r['ok'] else 'UYARI '} seq {r['seq']:>5}  {r['gen_time']}  TSA: {r['tsa']}  {r['log']}")
    print("Not    TSA sertifikasinin guven zinciri: openssl ts -verify -data <.txt> -in <.tsr> -CAfile cacert.pem")
    sys.exit(0 if all(r["ok"] for r in res) else 1)


def cmd_purge(args):
    old = purge_candidates(args.days)
    if not old:
        print(f"Saklama suresi {args.days} gun: silinecek gun dosyasi yok.")
        return
    print(f"Saklama suresi {args.days} gun: {', '.join(f.stem[-10:] for f in old)} silinecek.")
    if not args.yes and input("Devam? (evet/hayir): ").strip().lower() != "evet":
        sys.exit("Iptal edildi.")
    try:
        for day, n in purge(args.days, args.reason):
            print(f"  {day}: {n} satir silindi, tutanak yazildi.")
    except ValueError as e:
        sys.exit("Silme durduruldu: " + str(e))
    print("Zincir silme tutanagindan devam ediyor: python travel_log.py verify")


def main():
    ap = argparse.ArgumentParser(description="SafeTap signed travel log")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="zinciri, imzalari ve silme tutanaklarini kontrol et")
    v.add_argument("--anchor", action="append", help="tanikta kayitli muhur, ornek 20:3fa1c09b5e7d2a44")
    v.add_argument("--retention", type=int, default=RETENTION_DAYS)
    s = sub.add_parser("show", help="son satirlari goster")
    s.add_argument("-n", type=int, default=15)
    e = sub.add_parser("export", help="yasal talep: tek kartin belirli tarihlerdeki kayitlari")
    e.add_argument("--card", required=True)
    e.add_argument("--from", dest="date_from", required=True, help="YYYY-AA-GG")
    e.add_argument("--to", dest="date_to", required=True, help="YYYY-AA-GG")
    e.add_argument("--authority", required=True, help="talep eden kurum")
    e.add_argument("--document", required=True, help="yazi / evrak no")
    e.add_argument("--reason", required=True, help="talep gerekcesi")
    x = sub.add_parser("verify-export", help="disa aktarilan dosyayi acik anahtarla kontrol et")
    x.add_argument("export")
    sub.add_parser("verify-timestamps", help="zaman damgalarini kontrol et")
    pg = sub.add_parser("purge", help="saklama suresi dolan gunleri tutanakla sil")
    pg.add_argument("--days", type=int, default=RETENTION_DAYS)
    pg.add_argument("--reason", default="retention period ended")
    pg.add_argument("--yes", action="store_true", help="onay sormadan sil")
    args = ap.parse_args()
    {"verify": cmd_verify, "show": cmd_show, "export": cmd_export, "verify-export": cmd_verify_export,
     "verify-timestamps": cmd_verify_timestamps, "purge": cmd_purge}[args.cmd](args)


if __name__ == "__main__":
    main()
