# SafeTap

**Privacy-preserving facial verification for public transport turnstiles.**
The passenger's face template is stored on their own RFID card, not in a central database.
A bench-scale prototype built with Arduino and OpenCV for the İzmirim Kart use case.

> Course project — System Analysis and Design, Management Information Systems, İzmir Democracy University (2026–2027 Fall).
> Project code: **SAFE-TAP-26** · Author: **Emrecan Karaslan**

---

## How it works

1. **Enrollment:** the passenger looks at the camera once. A 128-value face template is extracted (OpenCV YuNet + SFace), compressed to 8-bit values, encrypted with AES and written to a MIFARE Classic 1K card. No photo is stored.
2. **Tap:** the card is tapped on the RC522 reader. The gate controller (NodeMCU ESP8266) reads the encrypted template and sends it to the edge processor (laptop) over USB serial.
3. **Verify:** the edge processor captures the live face, compares it with the card template and returns `OPEN` or `DENY`.
4. **Gate:** on a match, the servo opens the gate, the green LED lights and the LCD greets the passenger. On a mismatch, the passenger gets a second attempt.
5. **Log and silent alert:** every decision is logged (card ID, station, time, decision, score, latency). A repeated mismatch keeps the gate closed and sends a **silent alert over Wi-Fi** to the security post: the gate NodeMCU runs its own Wi-Fi network, and the guard's phone shows the alert on a web page with a sound and vibration. At the turnstile a buzzer sounds an alarm pattern (a setting in the firmware, `SILENT_DENY`, keeps the gate silent instead, as in the original design).

```
 TURNSTILE                                                         SECURITY POST
 RFID card ──► RC522 ──► NodeMCU ESP8266 ──USB serial──► Laptop
                         │ LED, buzzer (servo, LCD next) │ camera + OpenCV
                         │ ◄──── OPEN / RETRY / DENY ────┘ face match, log
                         │
                         └── own Wi-Fi network ──────────────────────► guard's phone
                                                                         alert page, sound
```

In this prototype the comparison runs on the edge processor (**store-on-card**). In the target production design, the comparison moves into the card's secure element (**match-on-card**), so the template never leaves the card.

## Objectives

| ID | Objective | Target |
|---|---|---|
| OBJ-01 | Fast on-turnstile verification | Median < 500 ms, 95th percentile < 1 s |
| OBJ-02 | Reliable detection of mismatched card use | False acceptance < 1%, false rejection < 3% |

## Hardware

| Part | Role |
|---|---|
| NodeMCU V3 ESP8266 | Gate controller (replaced the Uno, whose USB upload path is faulty) |
| RC522 RFID reader + MIFARE Classic 1K cards | Card reading and writing |
| SG90 micro servo | Gate arm |
| 20x4 LCD with I2C module | Passenger messages |
| Green/red LEDs | Gate feedback |
| Laptop with webcam | Edge processor |
| Active buzzer module (on the gate NodeMCU) | Sound feedback at the turnstile |
| Guard's phone (via the gate NodeMCU's Wi-Fi) | Security post: alert page |

Wiring: see [`hardware/wiring.md`](hardware/wiring.md).

## Repository structure

```
safetap/
├── firmware/gate_controller/   NodeMCU sketch for the turnstile (safetap_gate)
├── firmware/security_post/     Optional separate buzzer unit (later)
├── software/                   Python: enrollment, verification, logging, alert client
│   └── models/                 OpenCV face models (downloaded, not committed)
├── keys/                       Public keys of the gates (verify travel logs)
├── hardware/                   Wiring and parts list
├── tests/                      Automated log tests and benchmarks for OBJ-01 and OBJ-02
├── docs/
│   ├── report/                 Cumulative project report (latest version)
│   ├── elicitation/            Questionnaire, interview guide and observation form
│   ├── forms/                  Volunteer consent form (draft, awaiting approval)
│   ├── diagrams/               BPMN, use case and ER diagrams (draw.io + PNG)
│   └── examples/               Example lawful-request export (illustrative records)
└── data/                       Local test data (never committed)
```

## Roadmap

- [x] W02 – Problem definition and objectives (Section 1)
- [x] W03 – Project charter, feasibility, work plan and budget (Sections 2–3)
- [x] W03 – Main hardware on hand (Uno, RC522, servo, LCD, ESP8266)
- [x] W04 – Laptop face engine: enrollment, verification, 8-bit template, AES-GCM card blob (157 bytes)
- [x] W04 – RC522 reads MIFARE Classic 1K (UID, all 64 blocks); gate controller moved to NodeMCU
- [x] W04 – NodeMCU gate firmware and `gate_bridge.py` written (tested against a simulated gate)
- [x] W04 – Template written to the real card; first real-card run: median 116 ms over 8 taps
- [ ] W04 – Silent alert page on the gate NodeMCU's own Wi-Fi (phone as security post): written, to be tested on the board
- [x] W05 – Control panel (`software/safetap_app.py`): gate, card enrollment/erasing, signed log tools, Telegram setup in one window
- [x] W05 – Travel log signed by the gate controller (Ed25519 key kept on the NodeMCU), tap list in gate flash, RFC 3161 time stamps: tested with the real gate (25 Oct)
- [x] W05 – Buzzer on the gate; software reinstalled from this README and card re-enrolled (25 Oct)
- [ ] W05 – Telegram alerts, retention with deletion records, export for a lawful request, cross-check: tested on a simulated gate, to be tested with the real gate
- [x] W05 – Requirements specification (Section 5): MoSCoW priorities, business rules, traceability matrix
- [x] W05 – Fieldwork: questionnaire (23 answers), 5 interviews, gate observation at Sarnıç, operator reply
- [x] W08 – Business process analysis (Section 6): AS-IS and TO-BE BPMN models
- [x] W09 – Use cases (Section 7): actors, use case diagram, main success scenario for every use case
- [x] W09–W10 – Telegram notifications for security (system, session, every card read, read errors, alerts); lawful-request dialog with a readable report
- [x] W10 – Gate Wi-Fi security page (firmware 0.7): same events offline, alarms ring until "Gördüm" is pressed; tested in simulation, to be tested on the board
- [x] W12 – Data design (Section 8): ER diagram and normalisation to 3NF; no central database by design
- [x] W13 – Automated tests for the signed log (9 of 9 tamper cases caught) and retention; cumulative report v0.8
- [x] W13 – Final report v0.9 (Sections 8–13, Appendices B–D): data dictionary, screens, architecture, test records TC-01–TC-24, evaluation; local SQLite database; card-data test
- [x] W13 – Scope: NFR-01 (200-tap test), NFR-02 (accuracy test) and NFR-05 (consent approval) removed from the requirements; speed and accuracy reported against OBJ-01 and OBJ-02
- [ ] W14 – Test the Wi-Fi security page on the real board
- [x] W14 – Final report and presentation (release v1.0)

## Privacy

- No raw face images are stored after enrollment; only encrypted templates on the cards.
- No central biometric database is created.
- Volunteer data is collected only with explicit written consent (KVKK) and deleted at the end of the semester.
- Nothing under `data/` is ever committed to this repository.

## Status

Final prototype (release v1.0, December 2026). The NodeMCU gate, RC522 reader, card encryption, face check, signed travel log, Telegram alerts and control panel work end to end; median decision time 116 ms over 8 real taps. Not yet done: accuracy tests with volunteers and the LFW benchmark, liveness check, servo and LCD, and a test of the Wi-Fi security page on the board. See `docs/report/` (v0.9).

## License

MIT — see [LICENSE](LICENSE).
