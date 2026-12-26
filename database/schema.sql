-- SafeTap local database (SQLite), 3NF model of report Section 8 / Figure 8.2.
--
-- This is a LOCAL database on the gate's computer, not a central one.
-- It holds no face data: YUZ_SABLONU (the encrypted face template) exists only
-- on the passenger's card and is deliberately NOT a table here.
-- Table and field names are Turkish, as in the ER diagram and the code.

PRAGMA foreign_keys = ON;

-- Enrolled card. No name, no ID number: the label is optional.
CREATE TABLE KART (
    kart_uid      TEXT PRIMARY KEY CHECK (length(kart_uid) BETWEEN 4 AND 20),
    etiket        TEXT,                       -- optional label, e.g. "Test kartı"
    kayit_tarihi  TEXT                        -- NULL for a card that was read but never enrolled
);

-- Gate controller (NodeMCU).
CREATE TABLE TURNIKE (
    istasyon_kodu    TEXT PRIMARY KEY,
    firmware_surumu  TEXT,                    -- reported by the gate at runtime
    acilis_sayaci    INTEGER                  -- power-up counter kept in the gate's flash
);

-- Public signing keys of a gate (a gate may get a new key over time).
CREATE TABLE TURNIKE_ANAHTARI (
    anahtar_id    INTEGER PRIMARY KEY,
    istasyon      TEXT NOT NULL REFERENCES TURNIKE (istasyon_kodu),
    acik_anahtar  BLOB NOT NULL UNIQUE,       -- 32-byte Ed25519 public key
    yayin_zamani  TEXT
);

-- Tap list kept by the gate. Key: station + power-up number + tap number.
CREATE TABLE OKUTMA (
    istasyon    TEXT NOT NULL REFERENCES TURNIKE (istasyon_kodu),
    boot_no     INTEGER NOT NULL,             -- 0 = old line without a gate tap number
    tap_no      INTEGER NOT NULL,
    kart_uid    TEXT NOT NULL REFERENCES KART (kart_uid),
    unix_zaman  INTEGER,                      -- gate clock; filled by the cross-check, not in the laptop log
    uptime_ms   INTEGER,
    PRIMARY KEY (istasyon, boot_no, tap_no)
);

-- Face models and the decision threshold.
CREATE TABLE MODEL (
    model_id       INTEGER PRIMARY KEY,
    tespit_modeli  TEXT NOT NULL,             -- face detection (YuNet)
    tanima_modeli  TEXT NOT NULL,             -- face recognition (SFace)
    esik           REAL NOT NULL CHECK (esik > 0 AND esik < 1),
    UNIQUE (tespit_modeli, tanima_modeli, esik)
);

-- Signed travel-log line: one per gate decision.
CREATE TABLE GECIS_KAYDI (
    seq              INTEGER PRIMARY KEY,
    istasyon         TEXT NOT NULL,
    boot_no          INTEGER NOT NULL,
    tap_no           INTEGER NOT NULL,
    model_id         INTEGER REFERENCES MODEL (model_id),
    zaman            TEXT NOT NULL,           -- laptop time, ISO 8601 with milliseconds
    saat_kontrolu    TEXT,                    -- clock check result (NTP offset)
    karar            TEXT NOT NULL CHECK (karar IN ('OPEN', 'RETRY', 'DENY_ALERT', 'NO_FACE',
                                                    'STAFF_ASSIST', 'NOT_ENROLLED', 'CARD_INVALID')),
    benzerlik_puani  REAL CHECK (benzerlik_puani IS NULL OR benzerlik_puani BETWEEN -1 AND 1),
    kart_okuma_ms    REAL,
    usb_ms_tahmini   REAL,
    laptop_ms        REAL,
    kamera_ms        REAL,
    tespit_ms        REAL,
    gomme_ms         REAL,
    onceki_hash      TEXT NOT NULL,           -- hash of the line before (chain; checked by the log check)
    hash             TEXT NOT NULL UNIQUE,
    imza             TEXT NOT NULL,           -- Ed25519 signature of the gate, or UNSIGNED:<reason>
    UNIQUE (istasyon, boot_no, tap_no),
    FOREIGN KEY (istasyon, boot_no, tap_no) REFERENCES OKUTMA (istasyon, boot_no, tap_no)
);
-- onceki_hash has no FOREIGN KEY on purpose: the first line points to the genesis
-- value or to the last hash of a deleted day (SILINEN_GUN.son_hash).

-- Seal of the log head sent to outside witnesses (Telegram, time stamp).
CREATE TABLE MUHUR (
    seq          INTEGER PRIMARY KEY REFERENCES GECIS_KAYDI (seq),
    zaman        TEXT,
    hash_on_eki  TEXT NOT NULL                -- first 16 characters of the hash, kept as evidence
);

-- RFC 3161 time-stamp reply for a seal.
CREATE TABLE ZAMAN_DAMGASI (
    damga_id    INTEGER PRIMARY KEY,
    seq         INTEGER NOT NULL REFERENCES MUHUR (seq),
    olusturma   TEXT,
    tsa_yaniti  BLOB NOT NULL
);

-- One retention deletion run, and the days it deleted.
CREATE TABLE SILME_ISLEMI (
    islem_id            INTEGER PRIMARY KEY,
    zaman               TEXT NOT NULL,
    saklama_suresi_gun  INTEGER,
    gerekce             TEXT
);

CREATE TABLE SILINEN_GUN (
    gun       TEXT PRIMARY KEY,               -- YYYY-MM-DD
    islem_id  INTEGER NOT NULL REFERENCES SILME_ISLEMI (islem_id),
    ilk_seq   INTEGER NOT NULL,
    son_seq   INTEGER NOT NULL CHECK (son_seq >= ilk_seq),
    son_hash  TEXT NOT NULL
);

-- Lawful requests (the only data that leaves the system).
CREATE TABLE KURUM (
    kurum_id    INTEGER PRIMARY KEY,
    kurum_adi   TEXT NOT NULL UNIQUE,
    kurum_turu  TEXT                          -- e.g. Emniyet, Jandarma, Savcılık
);

CREATE TABLE EMNIYET_TALEBI (
    talep_id   INTEGER PRIMARY KEY,
    kart_uid   TEXT NOT NULL REFERENCES KART (kart_uid),
    kurum_id   INTEGER REFERENCES KURUM (kurum_id),
    evrak_no   TEXT,
    olusturma  TEXT NOT NULL,
    baslangic  TEXT NOT NULL,
    bitis      TEXT NOT NULL,
    gerekce    TEXT,
    CHECK (baslangic <= bitis)
);

CREATE TABLE TALEP_KAYDI (
    talep_id  INTEGER NOT NULL REFERENCES EMNIYET_TALEBI (talep_id),
    seq       INTEGER NOT NULL REFERENCES GECIS_KAYDI (seq),
    PRIMARY KEY (talep_id, seq)
);

-- Joined view of a passage: card from OKUTMA, threshold from MODEL, total time calculated.
CREATE VIEW v_gecis AS
SELECT g.seq, g.zaman, g.istasyon, o.kart_uid, g.karar, g.benzerlik_puani, m.esik,
       round(coalesce(g.kart_okuma_ms, 0) + coalesce(g.usb_ms_tahmini, 0) + coalesce(g.laptop_ms, 0), 1) AS toplam_ms,
       CASE WHEN g.imza LIKE 'UNSIGNED%' THEN 'imzasız' ELSE 'imzalı' END AS imza_durumu
FROM GECIS_KAYDI g
JOIN OKUTMA o ON o.istasyon = g.istasyon AND o.boot_no = g.boot_no AND o.tap_no = g.tap_no
LEFT JOIN MODEL m ON m.model_id = g.model_id;
