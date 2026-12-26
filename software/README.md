# Software (edge processor)

Python code that runs on the laptop acting as the turnstile's edge processor.

## Current status

| File | Purpose | Status |
|---|---|---|
| `face_engine.py` | YuNet face detection, SFace 128-value template, 8-bit compression, AES-GCM sealing bound to the card UID | done |
| `face_demo.py` | Enrollment and gate simulation with a **virtual card** (file in `data/cards/`), travel log, latency stats | done |
| `gate_bridge.py` | Real card via the NodeMCU gate: write the template to the card, verify at the gate, send the decision back | done |
| (gate firmware) | Alert page served by the gate NodeMCU over its own Wi-Fi (works without internet) | done |
| `safetap_app.py` | Control panel (Tkinter): gate, cards, log, settings in one window | done |
| `travel_log.py` | Gate-signed travel log, witnesses, export for a lawful request, retention | done |
| `tsa.py` | RFC 3161 time stamps: request, parse and verify the TSA signature | done |
| `gate_bridge.py telegram-setup` | Alerts as Telegram notifications on the security staff's phone | done |

The virtual card file holds exactly the bytes that will later be written to a MIFARE Classic 1K card:
`1 version + 12 nonce + 128 template + 16 tag = 157 bytes` (card user memory: 752 bytes).

## Setup (Windows)

1. Install Python 3.11 or 3.12 from python.org and tick **"Add python.exe to PATH"**.
2. In this folder, open a terminal and run:

```bash
pip install -r ../requirements.txt
```

The two face models (~39 MB) download automatically on the first run and are checked with SHA-256.

## Control panel (recommended)

`safetap_app.py` runs the whole bench prototype in one window, no typing needed. Double-click **`SafeTap.bat`** (or `python safetap_app.py` with the virtual environment active).

| Tab | What it does |
|---|---|
| Turnike | Start/stop the gate, live camera with the decision, counts per decision, median and 95th-percentile time, gate signing time, last seal |
| Kartlar | Enroll a card in three steps (tap, look at the camera, keep the card on the reader), erase a card, label cards; the list holds card UIDs only, never face data |
| Seyahat kaydı | Signed log table, verify, time stamps, cross-check with the gate's own tap list, law-enforcement request report ("Emniyet talebi"), retention purge |
| Ayarlar | Telegram setup and test, choice of message types, the gate's Wi-Fi security page, data folder backup |

The serial link, camera and face engine run in a background thread, so the window never freezes. Tested end to end under a virtual display with a simulated gate and photos as camera.

## Usage

```bash
python face_demo.py enroll emrecan            # register your face on card "emrecan"
python face_demo.py verify emrecan            # gate simulation: SPACE = tap card, Q = quit
python face_demo.py verify emrecan --auto 30  # 30 automatic taps -> median / 95th percentile latency
python face_demo.py compare a.jpg b.jpg       # compare two photos (32-bit vs 8-bit score)
python gate_bridge.py ports                   # find the NodeMCU port (e.g. COM8)
python gate_bridge.py enroll --port COM8      # tap the card, look at the camera: template is written to the card
python gate_bridge.py verify --port COM8      # turnstile: tap the card, the camera checks the face
python gate_bridge.py wipe --port COM8        # erase the SafeTap area of a card
```

### Signed travel log (evidence for innocent passengers)

`gate_bridge.py verify` writes every decision to a daily file `data/log/travel_log_YYYY-MM-DD.csv`: time with time zone, clock status checked against an internet time server (`ntp_ok(+0.12s)` or `unchecked`), station, the gate's tap number (`boot:tap`), full card UID, decision, score, **threshold and model version**, and timings. All rows form one SHA-256 chain.

**The gate controller signs, not the laptop.** The NodeMCU creates its own Ed25519 key on first start and keeps it in its flash. For each row the laptop sends `SIGN <tap> <card> <decision> <row hash>`; the gate signs only if the tap is one it really read in this power-up, not signed before, at most 2 minutes old, and the decision is the one it really executed. So even someone who controls the laptop cannot get a signature for an invented pass or a changed decision. The public key is fetched from the gate and stored in [`keys/`](../keys) (publish it on GitHub).

| Weakness | Measure |
|---|---|
| Rows edited | SHA-256 chain + gate signature on every row |
| Laptop holds the key | Key generated and kept on the NodeMCU; the laptop never sees it |
| Only the key holder can verify | Anyone verifies with the public key, nobody can forge |
| Rows deleted from the end | Seal of the log head every 10 rows and at session end, sent to **Telegram** and to an **RFC 3161 time-stamping authority** (FreeTSA by default, `SAFETAP_TSA_URL` to change); `data/timestamps/*.tsr` |
| Invented rows | `gate_bridge.py crosscheck` compares the log with the gate's own tap list, kept in its **flash** (survives power loss, tap numbers never restart) |
| Data kept forever (KVKK) | `purge --days N` deletes whole days after the retention period and writes a deletion record; the chain stays verifiable |
| Gate replaced / flash erased | `verify --accept-new-gate-key` adds the new public key; old rows stay verifiable with the old one |

```bash
python travel_log.py verify                     # chain, signatures, deletion records
python travel_log.py verify --anchor 20:3fa1c09b5e7d2a44   # compare with the seal sent to Telegram
python travel_log.py verify-timestamps          # check the RFC 3161 time stamps against the log
python travel_log.py show -n 20
python travel_log.py export --card 10AAD956 --from 2026-10-19 --to 2026-10-19 --authority "Izmir Emniyet" --document "2026/15" --reason "Investigation"
python travel_log.py verify-export ../data/exports/<file>.json   # public key only
python travel_log.py purge --days 90            # retention (90 is an example; the operator decides)
python gate_bridge.py crosscheck --port COM8    # log vs the gate's tap list (last 7 days)
```

- A row proves that the enrolled card holder passed that gate at that moment; it says nothing about the time between taps. Names are not in the log: linking a card to a person stays with the operator's card registry, only for a lawful request.
- Remaining limits: the gate key sits in the ESP8266 flash, which can be read with physical access (a secure-element chip would fix this); the score is still computed by the laptop (the gate signs the decision it executed, not the face match itself); FreeTSA is a free service, not a legally recognised time stamp (Law 5070 providers would be used in production); `crosscheck` covers the taps still in the gate's flash (about 32,000).
- To demonstrate tampering, open a day file in **Notepad** (not Excel), change a decision or score, save and run `verify`.

### Telegram alerts (security staff's phone)

1. In Telegram, open **@BotFather**, send `/newbot` and copy the token.
2. Run `python gate_bridge.py telegram-setup`, paste the token, then send `/start` to the new bot from the security phone (or add the bot to a staff group and write a message there).
3. From now on `verify` sends `DENY_ALERT`, `CARD_INVALID` and `STAFF_ASSIST` as Telegram messages. The message holds only the station, time and the last four digits of the card: no face, photo or score. The token is stored in `data/telegram.json`, which is never committed.

In the control panel the security chat also receives (each type can be switched off under **Ayarlar → Bildirim türleri**; alarms are always sent):

| Message | When |
|---|---|
| 🟢 System started / 🔴 system closed | The panel connects to the gate / the connection is closed or lost |
| ▶️ Session started / ⏹️ session closed | **Turnikeyi başlat** / **Durdur**; the closing message lists read cards by result, unreadable cards and the median decision time |
| ✅ 🟠 ⚪ 🔵 every card read | Each tap during a session, as a silent notification |
| ⚠️ Card could not be read | Read error during a session (at most one message every 5 s) |
| ✔️ Alarm seen | A staff member pressed **Gördüm** on the gate's Wi-Fi page (silent) |

The same events also appear on the gate's Wi-Fi security page (`http://192.168.4.1/`, firmware 0.6 or newer; see `firmware/gate_controller/README.md`). That page works without internet, rings until **Gördüm** is pressed, and does not depend on the Telegram switches above.

### Law-enforcement request report

**Seyahat kaydı → Emniyet talebi: kayıt raporu** asks for the card, the period, the requesting authority, the document number and the reason. It writes the signed JSON export (the evidence, checked with `verify-export`) and a readable HTML report next to it: every pass with time, station, decision, face similarity (%) and signature status, plus a summary. The report opens in the browser and can be printed to PDF. Each request is written to `data/export_register.csv`. The command-line `export` writes the same report.

Messages are sent in the background, so the gate decision is not delayed; without internet the alert still appears on the laptop and on the NodeMCU page.

Close the Arduino IDE serial monitor before running `gate_bridge.py`; only one program can use the port.

`gate_bridge.py` also returns `NOT_ENROLLED` (card has no SafeTap data) and `CARD_INVALID` (data altered or copied from another card: the AES-GCM check fails because the UID is part of the sealed data). Its log is in `data/log/` (see below); the time per tap is split into card read (NodeMCU), USB transfer (estimated) and laptop processing.

Add `--camera 1` if the laptop has more than one camera.

## Gate logic

- Similarity ≥ 0.363 (OpenCV's SFace threshold) → `OPEN`
- First mismatch → `RETRY` (second attempt)
- Second mismatch → `DENY_ALERT` (gate stays closed, silent alert)
- No face in view → `NO_FACE` ("please look at the camera"); not counted as a failed attempt
- Three `NO_FACE` in a row → `STAFF_ASSIST` (staff help, not a security alert)

Latency statistics only include taps where a face was verified.

Every decision is written to `data/travel_log.csv` with the score and the time of each stage.

## First real-card run (NodeMCU + RC522, 18 Oct 2026)

Template written to the MIFARE Classic 1K card (UID `10AAD956`), then `gate_bridge.py verify`:

| Check | Result |
|---|---|
| Taps with a face | 8 – median 116 ms, slowest 238 ms (first tap, model warm-up) |
| Card read on the NodeMCU | 35–36 ms (USB transfer ≈ 29 ms, estimated) |
| Card holder | 6 × `OPEN`, scores 0.737 – 0.872 |
| Impostor photo | 0.098 → `RETRY`, 0.069 → `DENY_ALERT` |
| No face, three taps | `NO_FACE`, `NO_FACE`, `STAFF_ASSIST` |
| Unenrolled key fob | `NOT_ENROLLED` |
| Card pulled away during reading | 2 × read error, new tap requested |

## First measurements on the author's laptop (17 Oct 2026)

| Check | Result |
|---|---|
| Median tap-to-decision time (11 taps) | 52 ms (OBJ-01 target < 500 ms) |
| 95th percentile | 75 ms (target < 1000 ms) |
| Card holder's similarity scores | 0.785 – 0.890 |
| Impostor photo | 0.229 → `RETRY`, then `DENY_ALERT` |

Camera capture takes about 30 ms of each decision; detection and template about 20 ms. Card reading and the Arduino link are not included yet.

## First test results (sample photos, 17 Oct 2026)

| Check | Result |
|---|---|
| Same-person pairs (12) | lowest score 0.627 |
| Different-person pairs (93) | highest score 0.276 |
| Errors at threshold 0.363 | 0 false rejects, 0 false accepts |
| 8-bit vs 32-bit score difference | at most 0.002 |
| Sealed blob moved to another card UID | rejected |
| Tampered blob | rejected |

This is a small functional check, not the LFW benchmark planned for WP-05.
