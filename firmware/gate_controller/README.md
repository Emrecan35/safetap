# Gate controller firmware

`safetap_gate/safetap_gate.ino` runs on the **NodeMCU V3 (ESP8266)**. It reads the sealed face template from the MIFARE Classic 1K card with the RC522, sends it to the laptop over USB serial, and shows the gate decision. On enrollment it writes the template to the card and reads it back to check it.

The Arduino Uno was the first choice, but its USB-serial path fails on upload (tested on two PCs and two CH340 drivers; risk R-01). The NodeMCU uploads reliably, runs at 3.3 V like the RC522, and has Wi-Fi for the silent alert.

## Arduino IDE setup

1. Board package: **esp8266** (Boards Manager), board **NodeMCU 1.0 (ESP-12E Module)**.
2. Libraries: **MFRC522** by GithubCommunity (miguelbalboa) and **Crypto** by Rhys Weatherley (Ed25519 signatures).
   In Tools, keep **Flash Size: 4MB (FS:2MB …)** and **Erase Flash: Only Sketch**; erasing all flash contents deletes the gate key and the tap list.
3. Open `safetap_gate.ino`, select the port, upload.
4. Serial monitor at **115200** baud shows `READY SafeTap-Gate 0.7 reader=0x92` and `WIFI AP SafeTap-Guvenlik 192.168.4.1 clients=0`. Close the monitor before starting `gate_bridge.py`.

The on-board blue LED and the buzzer (D4) show the result until the servo and LCD are added:

| Decision | LED and sound |
|---|---|
| OPEN | long light, one short beep |
| RETRY / NO_FACE | 2 short beeps |
| DENY_ALERT | 6 long beeps (alarm); silent if `SILENT_DENY = true` |
| STAFF_ASSIST | 3 slow beeps |
| NOT_ENROLLED / CARD_INVALID / read error | 5 fast beeps |

One beep at start-up confirms the buzzer works. If it beeps all the time, the module is low-level triggered: set `BUZZER_ACTIVE_LOW = true`.

## Security post (silent alert)

The NodeMCU opens its own Wi-Fi network, so no hotspot, router or internet is needed (this also removes risk R-08: the ESP8266 cannot join eduroam).

1. On the phone, join Wi-Fi **SafeTap-Guvenlik** (password: the value of `AP_PASS` in the sketch; set your own before uploading). Android may say "no internet": choose to stay connected.
2. Open **http://192.168.4.1/** in the browser and tap **🔔 Sesli uyarıyı açmak için dokunun** once (browsers only allow sound after a tap). Keep the screen on: a locked phone pauses the page.
3. The page shows the same events as the Telegram chat: system start/stop, gate session start/end with its summary, every card read, unreadable cards and alarms. The laptop sends these as `NOTE` lines (firmware 0.6 or newer); the alarms come from the gate itself, so they appear even if the laptop's internet is down.
4. Alarms ring until someone presses **✔ Gördüm - alarmı sustur**:

| Event | Page | Sound on the phone |
|---|---|---|
| `DENY_ALERT`, `CARD_INVALID` | red, "ALARM" | 3 high beeps + vibration, repeated every ~4 s |
| `STAFF_ASSIST` | amber, "GÖREVLİ ÇAĞRISI" | 2 beeps + vibration, repeated every ~4 s |
| card read, session, system | list entry | warnings 2 beeps, info silent |
| control panel silent for 30 s | orange warning line | 2 beeps once |

**Gördüm** silences every phone on the page at once, adds "✔️ Alarm görüldü ve susturuldu" to the list and sends `ACK` to the laptop, which posts "✔️ Alarm görüldü … – güvenlik noktasından susturuldu" to the Telegram chat (silently). If more alarms came in before the press, the box shows "+N alarm daha" and one press covers them all. If the sound button is not tapped yet, it blinks red while an alarm is open.

The page keeps the last 25 events in the NodeMCU's memory (lost on restart). It shows the station, time and the last 4 digits of the card, never a face or score.

## Gate key and tap list (flash)

| File in the NodeMCU flash | Content |
|---|---|
| `/gate.key` | Ed25519 private key, created on first start from the hardware random generator; never sent out |
| `/boot.cnt` | power-up counter |
| `/taps.bin`, `/taps.old` | every tap: number, power-up, card UID, time; 32 bytes each, the previous file is kept when one reaches 512 KB |

The gate signs a log row only for a tap it read in the current power-up, once, within 2 minutes, and only with the decision it received and executed. Signing time is printed by `gate_bridge.py` (`turnike imzasi … ms`).

## Card layout

| Blocks | Content |
|---|---|
| 4, 5, 6, 8, 9, 10, 12, 13, 14, 16 | 160 bytes: 157-byte sealed template + 3 padding bytes |
| 7, 11, 15, 19 (sector trailers) | never written (factory key FF FF FF FF FF FF) |

## Serial protocol (115200 baud, one line per message)

| Direction | Message |
|---|---|
| gate → laptop | `TAP <UID> <read_ms> <320 hex> <boot>:<tap no>` when a card is tapped |
| laptop → gate | `TAPS [from]` → `TAPLOG <boot> <tap no> <UID> <unix time> <uptime ms>` lines, then `TAPLOG END <count>` (the gate's own tap list in flash, used by `crosscheck`) |
| laptop → gate | `SIGN <boot>:<tap> <UID> <DECISION> <row hash>` → `SIG <boot>:<tap> <signature> <ms>` or `ERR SIGN <ref> unknown_tap / uid_mismatch / decision_mismatch / already_signed / too_late` |
| laptop → gate | `PUBKEY` → `PUBKEY <64 hex>` (the gate's Ed25519 public key) |
| gate → laptop | `ERR READ …`, `ERR TYPE …` (not a MIFARE Classic card) |
| laptop → gate | `RESULT OPEN` / `RETRY` / `DENY_ALERT` / `NO_FACE` / `STAFF_ASSIST` / `NOT_ENROLLED` / `CARD_INVALID` |
| laptop → gate | `WRITE <UID> <320 hex>` → gate answers `WAIT card`, then `WROTE <UID>` or `ERR WRITE …` |
| laptop → gate | `PING` → `PONG SafeTap-Gate 0.5` |
| laptop → gate | `TIME <local unix time>` (clock for the alert page), `STATUS` → `WIFI AP <ssid> <ip> clients=<n>` |
