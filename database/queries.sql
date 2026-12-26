-- SafeTap: example queries on the local database (data/safetap.db).
-- In DB Browser for SQLite: Execute SQL tab, paste one query, press Ctrl+Enter.
-- Change the card number and the dates to your own values.

-- 1. Lawful request: one card, one period, with similarity percentage (FR-12, UC-04)
SELECT g.seq,
       substr(g.zaman, 1, 19)                          AS tarih_saat,
       g.istasyon,
       o.kart_uid,
       g.karar,
       round(g.benzerlik_puani * 100, 1)               AS benzerlik_yuzde,
       m.esik,
       CASE WHEN g.imza LIKE 'UNSIGNED%' THEN 'imzasız' ELSE 'imzalı' END AS imza_durumu
FROM GECIS_KAYDI g
JOIN OKUTMA o ON o.istasyon = g.istasyon AND o.boot_no = g.boot_no AND o.tap_no = g.tap_no
LEFT JOIN MODEL m ON m.model_id = g.model_id
WHERE o.kart_uid = 'A3F09C12'
  AND date(substr(g.zaman, 1, 10)) BETWEEN '2026-11-24' AND '2026-11-30'
ORDER BY g.seq;

-- 2. Decisions per card
SELECT kart_uid, karar, count(*) AS adet
FROM v_gecis
GROUP BY kart_uid, karar
ORDER BY kart_uid, adet DESC;

-- 3. Alerts per day (refused or invalid cards)
SELECT substr(zaman, 1, 10) AS gun, karar, count(*) AS adet
FROM v_gecis
WHERE karar IN ('DENY_ALERT', 'CARD_INVALID')
GROUP BY gun, karar
ORDER BY gun;

-- 4. Decision time of the card holder (OPEN): average, fastest, slowest
SELECT count(*) AS okutma, round(avg(toplam_ms), 1) AS ortalama_ms,
       min(toplam_ms) AS en_hizli_ms, max(toplam_ms) AS en_yavas_ms
FROM v_gecis
WHERE karar = 'OPEN';

-- 5. Similarity: card holder (OPEN) vs another person (RETRY, DENY_ALERT)
SELECT CASE WHEN karar = 'OPEN' THEN 'kart sahibi' ELSE 'başka kişi' END AS grup,
       count(*) AS adet, round(min(benzerlik_puani), 3) AS en_dusuk, round(max(benzerlik_puani), 3) AS en_yuksek
FROM v_gecis
WHERE karar IN ('OPEN', 'RETRY', 'DENY_ALERT')
GROUP BY grup;

-- 6. Request register with the authority (3NF join)
SELECT t.talep_id, t.olusturma, k.kurum_adi, t.evrak_no, t.kart_uid, t.baslangic, t.bitis,
       (SELECT count(*) FROM TALEP_KAYDI tk WHERE tk.talep_id = t.talep_id) AS kayit_sayisi
FROM EMNIYET_TALEBI t
LEFT JOIN KURUM k ON k.kurum_id = t.kurum_id
ORDER BY t.talep_id;

-- 7. Cards that were read but never enrolled
SELECT k.kart_uid, count(o.tap_no) AS okutma
FROM KART k JOIN OKUTMA o ON o.kart_uid = k.kart_uid
WHERE k.kayit_tarihi IS NULL
GROUP BY k.kart_uid;

-- 8. Privacy check: there is no table for faces or names
SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name;
