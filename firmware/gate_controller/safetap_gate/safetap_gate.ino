/*
 * SafeTap gate controller - NodeMCU V3 (ESP8266) + RC522
 *
 * Reads the sealed face template from a MIFARE Classic 1K card, sends it to
 * the laptop (face engine) over USB serial, and shows the gate decision.
 * The card never leaves the passenger: the template is stored only on it.
 *
 * Wiring (labels on the BACK of this NodeMCU V3 = ESP8266 GPIO numbers):
 *   RC522 SDA  -> D15      RC522 SCK  -> D14
 *   RC522 MOSI -> D13      RC522 MISO -> D12
 *   RC522 RST  -> D16      RC522 3.3V -> 3.3V, GND -> GND, IRQ not connected
 *   Buzzer module I/O -> D4, VCC -> 3.3V, GND -> GND
 *   Never use the pins labelled MOSI / SCLK / MISO / CS0 / D9 / D10:
 *   they belong to the board's own flash chip.
 *
 * Card layout: 160 bytes in data blocks 4,5,6, 8,9,10, 12,13,14, 16
 * (157-byte blob + 3 padding bytes). Sector trailers are never written.
 *
 * Serial protocol, 115200 baud, one line per message:
 *   gate -> laptop  READY SafeTap-Gate <ver> reader=0x92
 *                   TAP <UID> <read_ms> <320 hex chars> <boot>:<tap no>
 *                   SIG <boot>:<tap no> <128 hex signature> <sign ms> | ERR SIGN <ref> <reason>
 *                   PUBKEY <64 hex Ed25519 public key>
 *                   TAPLOG <boot> <tap no> <UID> <unix time> <uptime ms> ... TAPLOG END <count>
 *                   ERR READ <UID> <reason>   ERR TYPE <UID> <type>
 *                   WAIT card | WROTE <UID> | ERR WRITE <reason> | INFO ...
 *                   PONG SafeTap-Gate <ver>
 *                   ACK <event id>   staff pressed "Gördüm" on the security page
 *                   WIFI AP <ssid> <ip> clients=<n>
 *   laptop -> gate  PING | STATUS | TIME <local unix time> | PUBKEY | TAPS [from tap no]
 *                   SIGN <boot>:<tap no> <UID> <DECISION> <64 hex row hash>
 *                   RESULT OPEN|RETRY|DENY_ALERT|NO_FACE|STAFF_ASSIST|NOT_ENROLLED|CARD_INVALID
 *                   WRITE <UID> <320 hex chars>
 *                   NOTE A|W|I <text>   event for the security page (A alarm, W warning, I info;
 *                                       " | " starts a new line on the page)
 *
 * Security post: the NodeMCU opens its own Wi-Fi network. A phone joins it
 * and opens http://192.168.4.1/ . It works without internet and shows the same
 * events as the Telegram chat: system start/stop, gate session start/end with
 * a summary, every card read, unreadable cards and alarms. Alarms (DENY_ALERT,
 * CARD_INVALID) and staff calls (STAFF_ASSIST) are added by the gate itself; the
 * phone keeps ringing every 4 s until a staff member presses "Gördüm". That
 * press is written on the page and sent to the laptop (ACK), which tells the
 * Telegram chat. The rest comes from the laptop as NOTE lines. The page also
 * shows when the laptop (control panel) has stopped talking to the gate.
 *
 * Evidence (travel log):
 *   - The gate has its own Ed25519 key, created on first start and kept in
 *     its flash (/gate.key). The laptop never sees it.
 *   - The gate signs a log row only for a tap it really read in this power-up,
 *     only once, within 2 minutes, and only with the decision it really
 *     executed (the RESULT it received). The laptop cannot get a signature
 *     for an invented tap or a changed decision.
 *   - Every tap is also appended to the gate's own list in flash (/taps.bin),
 *     which survives power loss; the tap number never restarts.
 *
 * Board: NodeMCU 1.0 (ESP-12E Module), Flash Size "4MB (FS:2MB ...)".
 * Keep Tools > Erase Flash on "Only Sketch", or the gate key is erased.
 * Libraries: MFRC522 (miguelbalboa), Crypto (Rhys Weatherley).
 */

#include <SPI.h>
#include <MFRC522.h>
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <time.h>
#include <LittleFS.h>
#include <Ed25519.h>

#define SS_PIN   15            // D15 on the back of the board
#define RST_PIN  16            // D16
#define LED_PIN  LED_BUILTIN   // on-board blue LED (GPIO2), lit when LOW
#define BUZZER_PIN 4            // D4 on the back of the board

// If the buzzer beeps all the time after upload, change this to true.
const bool BUZZER_ACTIVE_LOW = false;
// true = the original silent-alert design: no sound at the gate on DENY_ALERT.
const bool SILENT_DENY = false;

const char FW_VERSION[] = "SafeTap-Gate 0.7";
const char STATION[] = "Bench-01";
const char AP_SSID[] = "SafeTap-Guvenlik";   // Wi-Fi network of the security post
const char AP_PASS[] = "change-me-123";      // set your own password (at least 8 characters) before uploading
const byte BLOB_BLOCKS[] = {4, 5, 6, 8, 9, 10, 12, 13, 14, 16};
const byte N_BLOCKS = sizeof(BLOB_BLOCKS);
const int AREA_BYTES = N_BLOCKS * 16;              // 160
const unsigned long SAME_CARD_MS = 1500;           // ignore the same card for 1.5 s
const unsigned long WRITE_WAIT_MS = 15000;         // wait up to 15 s for the card

MFRC522 rfid(SS_PIN, RST_PIN);
MFRC522::MIFARE_Key keyA;
String rxLine;
String lastUid;
unsigned long lastTapMs = 0;

// Gate key (Ed25519) and the gate's own tap records.
uint8_t gatePriv[32], gatePub[32];
uint32_t bootNo = 0;           // power-up counter, kept in flash
uint32_t tapCount = 0;         // tap number, never restarts (kept in flash)

// Persistent tap list (flash), 32 bytes per tap. Stands in for the fare system's records.
struct FlashTap { uint32_t n; uint32_t boot; uint32_t epoch; uint32_t upMs; char uid[16]; };
const char TAPS_FILE[] = "/taps.bin";
const char TAPS_OLD[] = "/taps.old";
const size_t TAPS_ROTATE = 512UL * 1024;   // 16384 taps per file, the previous file is kept

// Recent taps in RAM: what may still be signed.
struct RecentTap { uint32_t n; uint32_t upMs; char uid[15]; char decision[14]; bool signedOnce; };
const int MAX_RECENT = 32;
RecentTap recent[MAX_RECENT];
const unsigned long SIGN_WINDOW_MS = 120000;

ESP8266WebServer web(80);
// Events for the security page: alarms from the gate itself + NOTE lines from the laptop.
struct Event { uint32_t id; uint32_t upMs; char lvl; char text[304]; };
const int MAX_EVENTS = 25;
Event events[MAX_EVENTS];      // ring buffer, newest at events[(nEvents-1) % MAX_EVENTS]
uint32_t nEvents = 0;
bool alarmActive = false;      // set by DENY_ALERT / CARD_INVALID / STAFF_ASSIST, cleared by "Gördüm"
uint32_t alarmEvent = 0;       // id of the event that raised the alarm
char alarmLvl = 'A';           // 'A' alarm (red), 'W' staff call (amber)
uint8_t alarmOpen = 0;         // alarms since the last "Gördüm"
unsigned long lastRxMs = 0;    // last line from the laptop; the panel sends PING every 10 s
uint32_t epochBase = 0;        // local time from the laptop (TIME command)
unsigned long epochMillis = 0;

// ------------------------------------------------------------------ helpers
void ledOn(bool on) { digitalWrite(LED_PIN, on ? LOW : HIGH); }
void buzz(bool on) { digitalWrite(BUZZER_PIN, on != BUZZER_ACTIVE_LOW ? HIGH : LOW); }

// LED and buzzer together; sound = false keeps the buzzer quiet.
void blink(int times, int onMs, int offMs, bool sound = true) {
  for (int i = 0; i < times; i++) {
    ledOn(true);  if (sound) buzz(true);  delay(onMs);
    ledOn(false); buzz(false);            delay(offMs);
  }
}

String uidHex(const MFRC522::Uid &u) {
  String s;
  for (byte i = 0; i < u.size; i++) {
    if (u.uidByte[i] < 0x10) s += '0';
    s += String(u.uidByte[i], HEX);
  }
  s.toUpperCase();
  return s;
}

void printHex(const byte *data, int len) {
  const char digits[] = "0123456789ABCDEF";
  for (int i = 0; i < len; i++) {
    Serial.write(digits[data[i] >> 4]);
    Serial.write(digits[data[i] & 0x0F]);
  }
}

int hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

bool isMifareClassic() {
  MFRC522::PICC_Type t = MFRC522::PICC_GetType(rfid.uid.sak);
  return t == MFRC522::PICC_TYPE_MIFARE_1K || t == MFRC522::PICC_TYPE_MIFARE_4K;
}

void endCard() {
  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();
}

// Authenticate a sector only when the next block is in a new sector.
MFRC522::StatusCode authFor(byte block, int &authedSector) {
  int sector = block / 4;
  if (sector == authedSector) return MFRC522::STATUS_OK;
  MFRC522::StatusCode st = rfid.PCD_Authenticate(
      MFRC522::PICC_CMD_MF_AUTH_KEY_A, sector * 4 + 3, &keyA, &rfid.uid);
  if (st == MFRC522::STATUS_OK) authedSector = sector;
  return st;
}

MFRC522::StatusCode readArea(byte *out) {
  int authed = -1;
  for (byte i = 0; i < N_BLOCKS; i++) {
    MFRC522::StatusCode st = authFor(BLOB_BLOCKS[i], authed);
    if (st != MFRC522::STATUS_OK) return st;
    byte buf[18];
    byte size = sizeof(buf);
    st = rfid.MIFARE_Read(BLOB_BLOCKS[i], buf, &size);
    if (st != MFRC522::STATUS_OK) return st;
    memcpy(out + i * 16, buf, 16);
  }
  return MFRC522::STATUS_OK;
}

MFRC522::StatusCode writeArea(byte *data) {
  int authed = -1;
  for (byte i = 0; i < N_BLOCKS; i++) {
    byte block = BLOB_BLOCKS[i];
    if (block % 4 == 3 || block == 0) return MFRC522::STATUS_INTERNAL_ERROR;  // never touch trailers / block 0
    MFRC522::StatusCode st = authFor(block, authed);
    if (st != MFRC522::STATUS_OK) return st;
    st = rfid.MIFARE_Write(block, data + i * 16, 16);
    if (st != MFRC522::STATUS_OK) return st;
  }
  return MFRC522::STATUS_OK;
}

// ------------------------------------------------------- flash, key, taps
uint32_t readU32File(const char *path) {
  uint32_t v = 0;
  File f = LittleFS.open(path, "r");
  if (f) { f.read((uint8_t *)&v, sizeof(v)); f.close(); }
  return v;
}

void writeU32File(const char *path, uint32_t v) {
  File f = LittleFS.open(path, "w");
  if (f) { f.write((const uint8_t *)&v, sizeof(v)); f.close(); }
}

uint32_t lastTapIn(const char *path) {
  File f = LittleFS.open(path, "r");
  if (!f) return 0;
  FlashTap t;
  t.n = 0;
  size_t size = f.size();
  if (size >= sizeof(FlashTap)) {
    f.seek(size - size % sizeof(FlashTap) - sizeof(FlashTap));
    f.read((uint8_t *)&t, sizeof(t));
  }
  f.close();
  return t.n;
}

void loadOrCreateKey() {
  File f = LittleFS.open("/gate.key", "r");
  if (f && f.size() == 32) {
    f.read(gatePriv, 32);
    f.close();
  } else {
    if (f) f.close();
    for (int i = 0; i < 32; i += 4) {          // hardware random number generator
      uint32_t r = ESP.random();
      memcpy(gatePriv + i, &r, 4);
    }
    File w = LittleFS.open("/gate.key", "w");
    w.write(gatePriv, 32);
    w.close();
    Serial.println(F("INFO new gate key created"));
  }
  Ed25519::derivePublicKey(gatePub, gatePriv);
}

uint32_t nowEpoch() {
  return epochBase ? epochBase + (millis() - epochMillis) / 1000 : 0;
}

void recordTap(const String &uid) {
  tapCount++;
  FlashTap t;
  memset(&t, 0, sizeof(t));
  t.n = tapCount;
  t.boot = bootNo;
  t.epoch = nowEpoch();
  t.upMs = millis();
  strncpy(t.uid, uid.c_str(), sizeof(t.uid) - 1);
  File f = LittleFS.open(TAPS_FILE, "a");
  if (f) {
    f.write((const uint8_t *)&t, sizeof(t));
    size_t size = f.size();
    f.close();
    if (size >= TAPS_ROTATE) {                  // keep this file as the old one, start a new one
      LittleFS.remove(TAPS_OLD);
      LittleFS.rename(TAPS_FILE, TAPS_OLD);
    }
  } else {
    Serial.println(F("ERR FLASH tap not stored"));
  }
  RecentTap &r = recent[(tapCount - 1) % MAX_RECENT];
  r.n = tapCount;
  r.upMs = t.upMs;
  strncpy(r.uid, uid.c_str(), sizeof(r.uid) - 1);
  r.uid[sizeof(r.uid) - 1] = 0;
  r.decision[0] = 0;
  r.signedOnce = false;
}

void dumpTaps(uint32_t from) {
  const char *files[] = {TAPS_OLD, TAPS_FILE};
  for (int k = 0; k < 2; k++) {
    File f = LittleFS.open(files[k], "r");
    if (!f) continue;
    FlashTap t;
    while (f.read((uint8_t *)&t, sizeof(t)) == sizeof(t)) {
      if (t.n < from) continue;
      t.uid[sizeof(t.uid) - 1] = 0;
      Serial.print(F("TAPLOG ")); Serial.print((unsigned long)t.boot); Serial.print(' ');
      Serial.print((unsigned long)t.n); Serial.print(' '); Serial.print(t.uid); Serial.print(' ');
      Serial.print((unsigned long)t.epoch); Serial.print(' '); Serial.println((unsigned long)t.upMs);
      yield();
    }
    f.close();
  }
  Serial.print(F("TAPLOG END ")); Serial.println((unsigned long)tapCount);
}

// SIGN <boot>:<n> <UID> <DECISION> <hash>
void signCommand(const String &args) {
  int a = args.indexOf(' '), b = args.indexOf(' ', a + 1), c = args.indexOf(' ', b + 1);
  if (a < 0 || b < 0 || c < 0) { Serial.println(F("ERR SIGN - bad_format")); return; }
  String ref = args.substring(0, a), uid = args.substring(a + 1, b);
  String decision = args.substring(b + 1, c), hash = args.substring(c + 1);
  hash.trim();
  int colon = ref.indexOf(':');
  uint32_t boot = (uint32_t)ref.substring(0, colon).toInt();
  uint32_t n = (uint32_t)ref.substring(colon + 1).toInt();
  const char *why = nullptr;
  RecentTap &r = recent[(n - 1) % MAX_RECENT];
  if (colon < 0 || hash.length() != 64) why = "bad_format";
  else if (boot != bootNo || n == 0 || n > tapCount || r.n != n) why = "unknown_tap";
  else if (uid != r.uid) why = "uid_mismatch";
  else if (r.decision[0] == 0 || decision != r.decision) why = "decision_mismatch";
  else if (r.signedOnce) why = "already_signed";
  else if (millis() - r.upMs > SIGN_WINDOW_MS) why = "too_late";
  if (why) {
    Serial.print(F("ERR SIGN ")); Serial.print(ref); Serial.print(' '); Serial.println(why);
    return;
  }
  String msg = String("SafeTap|") + ref + "|" + uid + "|" + decision + "|" + hash;
  uint8_t sig[64];
  unsigned long t0 = millis();
  Ed25519::sign(sig, gatePriv, gatePub, msg.c_str(), msg.length());
  unsigned long ms = millis() - t0;
  r.signedOnce = true;
  Serial.print(F("SIG ")); Serial.print(ref); Serial.print(' ');
  printHex(sig, 64);
  Serial.print(' '); Serial.println(ms);
}

// ---------------------------------------------------------------- card tap
void pollCard() {
  if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) return;
  String uid = uidHex(rfid.uid);
  if (uid == lastUid && millis() - lastTapMs < SAME_CARD_MS) {
    endCard();
    return;
  }
  lastUid = uid;
  lastTapMs = millis();

  if (!isMifareClassic()) {
    Serial.print(F("ERR TYPE ")); Serial.print(uid); Serial.print(' ');
    Serial.println(MFRC522::PICC_GetTypeName(MFRC522::PICC_GetType(rfid.uid.sak)));
    endCard();
    blink(5, 80, 120);
    return;
  }

  byte area[AREA_BYTES];
  unsigned long t0 = millis();
  MFRC522::StatusCode st = readArea(area);
  unsigned long readMs = millis() - t0;
  endCard();

  if (st != MFRC522::STATUS_OK) {
    Serial.print(F("ERR READ ")); Serial.print(uid); Serial.print(' ');
    Serial.println(MFRC522::GetStatusCodeName(st));
    blink(5, 80, 120);
    return;
  }
  recordTap(uid);

  Serial.print(F("TAP ")); Serial.print(uid); Serial.print(' ');
  Serial.print(readMs); Serial.print(' ');
  printHex(area, AREA_BYTES);
  Serial.print(' '); Serial.print((unsigned long)bootNo); Serial.print(':'); Serial.println((unsigned long)tapCount);
}


// ------------------------------------------------------- security post page
const char PAGE[] PROGMEM = R"rawliteral(<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SafeTap Güvenlik</title>
<style>
body{margin:0;font-family:system-ui,sans-serif;background:#111418;color:#e8eaed}
header{padding:14px 16px;background:#1b1f24;font-weight:600;display:flex;justify-content:space-between}
#st{margin:14px 16px 8px;padding:20px 14px;border-radius:12px;text-align:center;font-size:1.2em;font-weight:700;background:#1e3a26;color:#8fe3a2}
#st small{display:block;margin-top:6px;font-size:.75em;font-weight:500;color:inherit;opacity:.9}
#st.A{background:#b3261e;color:#fff;animation:fa 1s infinite}
#st.W{background:#b7791f;color:#fff;animation:fw 1s infinite}
@keyframes fa{50%{background:#5c1410}}
@keyframes fw{50%{background:#6b4610}}
#ack{display:none;width:calc(100% - 32px);margin:0 16px 10px;padding:20px;border:0;border-radius:12px;font-size:1.25em;font-weight:800;background:#fff;color:#111418}
#ack.show{display:block}
#link{margin:0 16px 10px;font-size:.9em;color:#8fe3a2}
#link.off{color:#ffb74d;font-weight:600}
#snd{width:calc(100% - 32px);margin:0 16px;padding:14px;border:0;border-radius:10px;font-size:1em;font-weight:600;background:#e5484d;color:#fff}
#snd.ok{background:#2d333b;color:#e8eaed}
#snd.blink{animation:fa 1s infinite}
ul{list-style:none;margin:14px 16px;padding:0}
li{padding:10px 12px;margin-bottom:8px;border-radius:10px;background:#1b1f24;border-left:6px solid #3b82f6;line-height:1.35;overflow-wrap:anywhere}
li.A{border-left-color:#e5484d;background:#2a1517}
li.W{border-left-color:#e0a52c;background:#2a2213}
li b{display:block}
small{color:#9aa0a6}
</style></head><body>
<header><span>SafeTap - Güvenlik Noktası</span><span id="stn"></span></header>
<div id="st">Alarm yok</div>
<button id="ack">✔ Gördüm - alarmı sustur</button>
<div id="link">Panel bağlantısı bekleniyor…</div>
<button id="snd">🔔 Sesli uyarıyı açmak için dokunun</button>
<ul id="list"></ul>
<script>
let last=-1,ctx=null,linkOk=true,lastRing=0,active=false,lvl='A',muteUntil=0;
const $=id=>document.getElementById(id),st=$('st'),list=$('list'),link=$('link'),snd=$('snd'),ack=$('ack');
snd.onclick=()=>{if(!ctx)ctx=new(window.AudioContext||window.webkitAudioContext)();ctx.resume();snd.className='ok';snd.textContent='🔊 Ses açık (test için dokun)';tone(2);};
ack.onclick=()=>{active=false;muteUntil=Date.now()+3000;ack.className='';ack.disabled=true;
 fetch('/ack',{method:'POST'}).finally(()=>{ack.disabled=false;poll();});};
function tone(level){ // 3 = alarm, 2 = staff call / warning
 if(navigator.vibrate)navigator.vibrate(level==3?[300,150,300,150,300]:[200,100,200]);
 if(!ctx)return;ctx.resume();const n=level==3?3:2,f=level==3?880:660;
 for(let i=0;i<n;i++){const o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=f;o.connect(g);g.connect(ctx.destination);
  g.gain.value=0.35;o.start(ctx.currentTime+i*0.35);o.stop(ctx.currentTime+i*0.35+0.22);}}
function ring(){if(active&&Date.now()>muteUntil){tone(lvl=='A'?3:2);lastRing=Date.now();}}
const esc=s=>s.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function item(e){const p=e.text.split(' | ');
 return '<li class="'+e.lvl+'"><b>'+esc(p[0])+'</b>'+(p.length>1?esc(p.slice(1).join(' · '))+'<br>':'')+'<small>'+e.time+'</small></li>';}
function poll(){fetch('/api').then(r=>r.json()).then(d=>{
 $('stn').textContent=d.station;
 const was=active;active=d.active&&Date.now()>muteUntil;lvl=d.lvl;
 st.className=active?lvl:'';
 st.innerHTML=active?(lvl=='A'?'ALARM':'GÖREVLİ ÇAĞRISI')+'<small>'+esc(d.alarm)+(d.open>1?' (+'+(d.open-1)+' alarm daha)':'')+'</small>':'Alarm yok';
 ack.className=active?'show':'';
 snd.classList.toggle('blink',active&&!ctx);
 if(active&&!ctx)snd.textContent='🔔 ALARM VAR - sesi açmak için dokunun';
 document.title=active?'(!) ALARM - SafeTap':'SafeTap Güvenlik';
 const ok=d.panel>=0&&d.panel<30;
 link.className=ok?'':'off';
 link.textContent=d.panel<0?'⚠ Kontrol paneli henüz bağlanmadı':ok?'Kontrol paneli bağlı':'⚠ Kontrol paneli '+d.panel+' sn\'dir cevap vermiyor';
 if(last>=0&&linkOk&&!ok&&d.panel>=0)tone(2);
 linkOk=ok;
 list.innerHTML=d.events.map(item).join('')||'<small>Henüz olay yok</small>';
 const top=d.events.length?d.events[0].id:0;
 if(last>=0&&top>last){const fresh=d.events.filter(e=>e.id>last);
  if(active&&fresh.some(e=>e.lvl!='I'))ring();else if(fresh.some(e=>e.lvl=='W'))tone(2);}
 else if(active&&!was)ring();
 last=top;}).catch(()=>{st.className='';st.textContent='Turnikeye bağlanılamıyor';});}
setInterval(()=>{if(active&&Date.now()-lastRing>4000)ring();},500); // keeps ringing until "Gördüm"
poll();setInterval(poll,1500);
</script></body></html>)rawliteral";

String eventTime(uint32_t upMs) {
  char buf[40];
  if (epochBase == 0) {                       // laptop has not sent the time yet
    unsigned long s = upMs / 1000;
    snprintf(buf, sizeof(buf), "açılıştan +%lu:%02lu", s / 60, s % 60);
  } else {
    time_t t = (time_t)(epochBase + (long)(upMs - epochMillis) / 1000);
    struct tm *tm = gmtime(&t);               // epochBase is already local time
    snprintf(buf, sizeof(buf), "%02d.%02d.%04d %02d:%02d:%02d", tm->tm_mday, tm->tm_mon + 1,
             tm->tm_year + 1900, tm->tm_hour, tm->tm_min, tm->tm_sec);
  }
  return String(buf);
}

// Copy text into a fixed buffer without cutting a UTF-8 character in half.
void copyUtf8(char *dst, size_t cap, const char *src) {
  size_t n = strlen(src);
  if (n > cap - 1) {
    n = cap - 1;
    while (n > 0 && ((uint8_t)src[n] & 0xC0) == 0x80) n--;
  }
  memcpy(dst, src, n);
  dst[n] = 0;
}

uint32_t addEvent(char lvl, const String &text) {
  Event &e = events[nEvents % MAX_EVENTS];
  e.id = ++nEvents;
  e.upMs = millis();
  e.lvl = (lvl == 'A' || lvl == 'W') ? lvl : 'I';
  copyUtf8(e.text, sizeof(e.text), text.c_str());
  return e.id;
}

String cardTail() {
  return String("Kart …") + (lastUid.length() > 4 ? lastUid.substring(lastUid.length() - 4) : lastUid);
}

void raiseAlarm(char lvl, const String &text) {
  alarmEvent = addEvent(lvl, text);
  if (!alarmActive || lvl == 'A') alarmLvl = lvl;   // a red alarm is never downgraded to amber
  alarmActive = true;
  if (alarmOpen < 99) alarmOpen++;
}

String alarmTitle() {
  const Event &a = events[(alarmEvent - 1) % MAX_EVENTS];
  if (a.id != alarmEvent) return String("Alarm");   // already pushed out of the list
  String first = String(a.text);
  int cut = first.indexOf(" | ");
  return cut > 0 ? first.substring(0, cut) : first;
}

String jsonEsc(const char *s) {
  String o;
  for (; *s; s++) {
    char c = *s;
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if ((uint8_t)c < 0x20) o += ' ';
    else o += c;
  }
  return o;
}

void webPage() {
  web.sendHeader("Cache-Control", "no-store");
  web.send_P(200, "text/html", PAGE);
}

void webApi() {
  String j;
  j.reserve(10000);
  j = "{\"station\":\"";
  j += STATION;
  j += "\",\"active\":";
  j += alarmActive ? "true" : "false";
  j += ",\"lvl\":\"";
  j += alarmLvl;
  j += "\",\"open\":";
  j += String(alarmActive ? alarmOpen : 0);
  j += ",\"alarm\":\"";
  if (alarmActive) j += jsonEsc(alarmTitle().c_str());
  j += "\",\"panel\":";
  j += lastRxMs ? String((millis() - lastRxMs) / 1000) : String("-1");
  j += ",\"events\":[";
  int shown = nEvents < (uint32_t)MAX_EVENTS ? nEvents : MAX_EVENTS;
  for (int k = 0; k < shown; k++) {          // newest first
    const Event &e = events[(nEvents - 1 - k) % MAX_EVENTS];
    if (k) j += ',';
    j += "{\"id\":" + String(e.id) + ",\"lvl\":\"" + String(e.lvl) + "\",\"time\":\"" + eventTime(e.upMs) +
         "\",\"text\":\"" + jsonEsc(e.text) + "\"}";
  }
  j += "]}";
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", j);
}

// "Gördüm": silences every phone, is written on the page and reported to the laptop.
void webAck() {
  if (!alarmActive) { web.send(200, "text/plain", "none"); return; }
  String title = alarmTitle();
  alarmActive = false;
  String what = alarmOpen > 1 ? String(alarmOpen) + " alarm" : title;
  alarmOpen = 0;
  addEvent('I', "✔️ Alarm görüldü ve susturuldu | " + what);
  Serial.print(F("ACK ")); Serial.println((unsigned long)alarmEvent);
  web.send(200, "text/plain", "ok");
}

void startWifi() {
  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASS);
  web.on("/", webPage);
  web.on("/api", webApi);
  web.on("/ack", HTTP_POST, webAck);
  web.begin();
}

void printWifi() {
  Serial.print(F("WIFI AP ")); Serial.print(AP_SSID); Serial.print(' ');
  Serial.print(WiFi.softAPIP().toString()); Serial.print(F(" clients="));
  Serial.println(WiFi.softAPgetStationNum());
}

// ------------------------------------------------------------ commands
void showResult(const String &r) {
  if (tapCount) {                  // the decision the gate really executes, for SIGN
    RecentTap &t = recent[(tapCount - 1) % MAX_RECENT];
    if (t.n == tapCount && t.decision[0] == 0 && millis() - t.upMs < SIGN_WINDOW_MS) {
      strncpy(t.decision, r.c_str(), sizeof(t.decision) - 1);
      t.decision[sizeof(t.decision) - 1] = 0;
    }
  }
  if (r == "OPEN") {               // one short beep; later: servo opens, green LED
    ledOn(true); buzz(true); delay(120); buzz(false); delay(1380); ledOn(false);
  } else if (r == "RETRY" || r == "NO_FACE") {
    blink(2, 150, 150);
  } else if (r == "DENY_ALERT") {  // gate stays closed, alarm sound + alarm on the security page
    raiseAlarm('A', "🚨 Kart sahibi doğrulanamadı (2 deneme) | Turnike kapalı kaldı · yolcuyu sakin bir şekilde kontrol edin | " + cardTail());
    blink(6, 300, 150, !SILENT_DENY);
  } else if (r == "CARD_INVALID") { // changed or copied card
    raiseAlarm('A', "🚨 Kart verisi geçersiz: kart değiştirilmiş ya da kopyalanmış | Turnike kapalı kaldı · kartı kontrol edin | " + cardTail());
    blink(5, 80, 120);
  } else if (r == "STAFF_ASSIST") {
    raiseAlarm('W', "🟡 Görevli yardımı gerekiyor: 3 kez üst üste yüz görülemedi | Yolcunun yanına gidin (kamera, ışık ya da yüz kapalı olabilir) | " + cardTail());
    blink(3, 400, 200);
  } else {                         // NOT_ENROLLED
    blink(5, 80, 120);
  }
}

void writeCommand(const String &args) {
  int sp = args.indexOf(' ');
  if (sp < 0) { Serial.println(F("ERR WRITE bad_format")); return; }
  String wantUid = args.substring(0, sp);
  String hex = args.substring(sp + 1);
  wantUid.toUpperCase();
  hex.trim();
  if ((int)hex.length() != AREA_BYTES * 2) { Serial.println(F("ERR WRITE bad_length")); return; }

  byte data[AREA_BYTES];
  for (int i = 0; i < AREA_BYTES; i++) {
    int hi = hexValue(hex[2 * i]), lo = hexValue(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) { Serial.println(F("ERR WRITE bad_hex")); return; }
    data[i] = (hi << 4) | lo;
  }

  Serial.println(F("WAIT card"));
  unsigned long t0 = millis();
  bool found = false;
  while (millis() - t0 < WRITE_WAIT_MS) {
    byte atqa[2];
    byte size = sizeof(atqa);
    // WUPA also wakes a card that is still lying on the reader after the tap.
    if (rfid.PICC_WakeupA(atqa, &size) == MFRC522::STATUS_OK && rfid.PICC_ReadCardSerial()) {
      if (uidHex(rfid.uid) == wantUid) { found = true; break; }
      Serial.print(F("INFO other_card ")); Serial.println(uidHex(rfid.uid));
      endCard();
      delay(500);
    }
    delay(50);
  }
  if (!found) { Serial.println(F("ERR WRITE timeout")); return; }

  MFRC522::StatusCode st = writeArea(data);
  if (st == MFRC522::STATUS_OK) {
    byte check[AREA_BYTES];
    st = readArea(check);
    if (st == MFRC522::STATUS_OK && memcmp(check, data, AREA_BYTES) != 0) {
      endCard();
      Serial.println(F("ERR WRITE verify_failed"));
      blink(5, 80, 120);
      return;
    }
  }
  endCard();
  lastUid = wantUid;
  lastTapMs = millis();
  if (st != MFRC522::STATUS_OK) {
    Serial.print(F("ERR WRITE ")); Serial.println(MFRC522::GetStatusCodeName(st));
    blink(5, 80, 120);
    return;
  }
  Serial.print(F("WROTE ")); Serial.println(wantUid);
  blink(3, 100, 100);
}

void handleLine(String line) {
  line.trim();
  if (line.length() == 0) return;
  lastRxMs = millis();
  if (lastRxMs == 0) lastRxMs = 1;
  if (line == "TAPS" || line.startsWith("TAPS ")) {
    uint32_t from = line.length() > 5 ? (uint32_t)line.substring(5).toInt()
                                      : (tapCount > 200 ? tapCount - 199 : 1);
    dumpTaps(from);
  } else if (line.startsWith("SIGN ")) {
    signCommand(line.substring(5));
  } else if (line == "PUBKEY") {
    Serial.print(F("PUBKEY ")); printHex(gatePub, 32); Serial.println();
  } else if (line == "PING") {
    Serial.print(F("PONG ")); Serial.println(FW_VERSION);
  } else if (line == "STATUS") {
    printWifi();
  } else if (line.startsWith("TIME ")) {
    epochBase = (uint32_t)line.substring(5).toInt();
    epochMillis = millis();
  } else if (line.startsWith("RESULT ")) {
    showResult(line.substring(7));
  } else if (line.startsWith("WRITE ")) {
    writeCommand(line.substring(6));
  } else if (line.startsWith("NOTE ") && line.length() > 7) {
    addEvent(line[5], line.substring(7));
  } else {
    Serial.print(F("ERR CMD ")); Serial.println(line.substring(0, 20));
  }
}

// ------------------------------------------------------------- main
void setup() {
  Serial.setRxBufferSize(1024);   // a WRITE line is about 340 characters
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  ledOn(false);
  pinMode(BUZZER_PIN, OUTPUT);
  buzz(false);
  rxLine.reserve(400);

  if (!LittleFS.begin()) {          // first start: format the file system
    LittleFS.format();
    LittleFS.begin();
  }
  bootNo = readU32File("/boot.cnt") + 1;
  writeU32File("/boot.cnt", bootNo);
  tapCount = lastTapIn(TAPS_FILE);
  if (tapCount == 0) tapCount = lastTapIn(TAPS_OLD);
  loadOrCreateKey();

  SPI.begin();
  rfid.PCD_Init();
  delay(10);
  for (byte i = 0; i < 6; i++) keyA.keyByte[i] = 0xFF;   // factory key of a blank card

  byte v = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  Serial.println();
  Serial.print(F("READY ")); Serial.print(FW_VERSION);
  Serial.print(F(" reader=0x")); Serial.print(v, HEX);
  Serial.print(F(" boot=")); Serial.print((unsigned long)bootNo);
  Serial.print(F(" taps=")); Serial.println((unsigned long)tapCount);
  if (v == 0x00 || v == 0xFF) Serial.println(F("ERR READER not_found (check wiring)"));
  startWifi();
  printWifi();
  blink(1, 300, 0);
}

void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') {
      handleLine(rxLine);
      rxLine = "";
    } else if (c != '\r' && rxLine.length() < 600) {
      rxLine += c;
    }
  }
  pollCard();
  web.handleClient();
}
