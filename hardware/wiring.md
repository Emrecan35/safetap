# Wiring

## 1. Turnstile – NodeMCU V3 ESP8266 (gate controller)

The Uno could not be programmed (USB-serial fault, see risk R-01), so the gate controller runs on the NodeMCU.

### RC522 RFID reader (SPI, 3.3 V)

Pin names are the labels printed on the **back** of this NodeMCU V3 board; they are the ESP8266 GPIO numbers used in the sketch.

| RC522 pin | NodeMCU (back label) | GPIO |
|---|---|---|
| SDA (SS) | D15 | 15 |
| SCK | D14 | 14 |
| MOSI | D13 | 13 |
| MISO | D12 | 12 |
| IRQ | not connected | – |
| GND | GND | – |
| RST | D16 | 16 |
| 3.3V | 3.3V | – |

**Do not use** the pins labelled MOSI, SCLK, MISO, CS0, D9 and D10 on this board: they are wired to the ESP8266's own flash chip.

Checked on 18 Oct 2026: firmware version read, card UID `10 AA D9 56`, all 64 blocks of the MIFARE Classic 1K card dumped.

### Gate and feedback

| Component | NodeMCU (back label) | Status |
|---|---|---|
| Active buzzer module I/O | D4 | fitted |
| Active buzzer module VCC / GND | 3.3V / GND | fitted |
| SG90 servo signal | D2 (also drives the on-board LED) | planned |
| 20x4 LCD I2C SDA / SCL | D5 / D0 | planned |

Use 3.3 V for the buzzer module: on 5 V a low-level-triggered module may not switch off with the 3.3 V signal.

Until the servo and LCD are fitted, the on-board blue LED and the buzzer show the decision.

### Original Uno plan (kept for reference)

| RC522 pin | Arduino Uno |
|---|---|
| SDA (SS) | D10 |
| SCK | D13 |
| MOSI | D11 |
| MISO | D12 |
| IRQ | not connected |
| GND | GND |
| RST | D9 |
| 3.3V | 3.3V (**not 5V**) |

Uno gate and feedback:

| Component | Arduino Uno |
|---|---|
| SG90 servo signal (orange) | D6 |
| SG90 servo power (red) / ground (brown) | 5V / GND |
| Green LED (+ 220 Ω resistor) | D4 |
| Red LED (+ 220 Ω resistor) | D5 |
| 20x4 LCD I2C SDA | A4 |
| 20x4 LCD I2C SCL | A5 |
| 20x4 LCD I2C VCC / GND | 5V / GND |

The turnstile has **no buzzer** on purpose: the alert is silent at the gate and sounds only at the security post.

## 2. Security post

No wiring needed for the prototype: the gate NodeMCU runs its own Wi-Fi network (`SafeTap-Guvenlik`) and the guard's phone opens the alert page at `http://192.168.4.1/`.

Optional separate buzzer unit (second ESP8266, later):

| Component | NodeMCU pin |
|---|---|
| Active buzzer module signal (I/O) | D5 (GPIO14) |
| Active buzzer module VCC / GND | 3V3 / GND |
| Red LED (+ 220 Ω resistor) | D6 (GPIO12) |

## Notes

- The RC522 runs on 3.3 V; connecting it to 5 V can damage it.
- RC522 header pins usually come unsoldered; solder them, or the reader will not work reliably.
- If the servo makes the Uno reset, power it from a separate 5 V supply and connect the grounds together.
- The usual I2C address of the LCD module is `0x27` (sometimes `0x3F`).
- The Uno uses a CH340 USB chip; install the CH340 driver if the port does not appear.
- The 125 kHz RFID card does **not** work with the RC522 (13.56 MHz).

## Parts list

| Part | Qty | Status |
|---|---|---|
| Arduino Uno R3 compatible (CH340) | 2 | on hand (the first cannot be programmed; second bought as replacement) |
| RC522 RFID kit (reader, card, key fob) | 4 | on hand (1 in use, 3 spares) |
| SG90 micro servo | 1 | on hand |
| 20x4 LCD with I2C module | 1 | on hand |
| NodeMCU V3 ESP8266 | 1 | on hand (gate controller) |
| Second NodeMCU V3 ESP8266 (optional buzzer unit) | 1 | optional |
| Active buzzer module | 1 | on hand |
| Mini breadboards | 4 | on hand |
| Jumper cables (male-male) and hook-up wire | 1 set | on hand |
| A4 cutting mat (work surface) | 1 | on hand |
| Green 5 mm LEDs | 10 | on hand |
| Extra 13.56 MHz MIFARE Classic 1K cards | 4 | to buy (the 3 spare kits already add 3 cards and 3 key fobs) |
| Red 5 mm LEDs | 2+ | to buy |
| 220 Ω resistors | 4+ | to buy |
