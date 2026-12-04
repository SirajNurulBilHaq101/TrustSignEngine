# SPEC — Encoding Kanonis TrustSign (versi 1)

Spesifikasi byte untuk semua data yang di-hash atau ditandatangani. Implementasi acuan:
`crates/ts-types`. Siapa pun yang mengikuti dokumen ini harus bisa memverifikasi ledger
TrustSign **tanpa** engine TrustSign.

## 1. Aturan umum

| Aturan | Keterangan |
|---|---|
| Integer | Lebar tetap, **little-endian** (`u8`, `u16`, `u32`, `u64`) |
| Byte tetap | Ditulis apa adanya, tanpa panjang |
| Byte variabel | `u32` panjang, lalu isinya (maks 16 MiB) |
| Waktu | `u64` milidetik UNIX UTC |
| Dilarang | float, map, string bebas, JSON |
| Ketat | Decoder menolak tag/versi tak dikenal, data terpotong, **sisa byte**, dan nilai yang punya lebih dari satu encoding |

Sifat yang dijamin dan diuji: `decode(encode(x)) == x` dan `encode(decode(b)) == b`.

## 2. Primitif

| Nama | Definisi |
|---|---|
| `H(x)` | SHA3-256 |
| ML-DSA | ML-DSA-65 (FIPS 204), *pure* (bukan HashML-DSA), mode hedged. pk 1952 B, sig 3309 B |
| `DocId`, `SlotId`, `Pseudonym` | 16 byte acak. Teks: base32 Crockford 26 karakter (2 bit nol pengisi di depan) |
| `KeyId` | `H(public_key)`, 32 byte. Teks: hex |
| `Pseudonym::PLATFORM` | `FF × 16` (pemilik kunci validator) |

## 3. Context string (pemisah domain)

| Penggunaan | Nilai |
|---|---|
| Tanda tangan dokumen | `TS/doc/v1` |
| Segel blok | `TS/block/v1` |
| Checkpoint | `TS/checkpoint/v1` |
| Awalan commitment | `TS/commit/v1` |
| Daun / simpul Merkle | byte `0x00` / `0x01` |

## 4. Commitment dokumen

```
file_hash  = H(byte PDF terkunci)
commitment = H("TS/commit/v1" ∥ salt[32] ∥ file_hash[32])
```

`salt` (32 byte acak) disimpan di indeks privat dan diberikan ke pemilik dokumen.

## 5. Pesan yang ditandatangani pengguna (`SignMessage`, 128 byte)

| Offset | Ukuran | Field |
|---|---|---|
| 0 | 7 | `"TS-SIGN"` (ASCII) |
| 7 | 1 | versi = `0x01` |
| 8 | 16 | DocId |
| 24 | 32 | commitment |
| 56 | 16 | SlotId |
| 72 | 32 | KeyId |
| 104 | 16 | Pseudonym penanda tangan (pemilik kunci) |
| 120 | 8 | approved_at |

Ditandatangani dengan ML-DSA-65, context `TS/doc/v1`.

## 6. Record

Semua record diawali `tag: u8` dan `version: u8 = 1`.

### 6.1 `KeyRegistered` — tag `0x01` (2.011 byte)
| Field | Ukuran |
|---|---|
| key_id | 32 |
| algorithm | 1 (`0x01` = ML-DSA-65) |
| public_key | 1952 (panjang ditentukan algorithm) |
| owner (Pseudonym) | 16 |
| registered_at | 8 |

### 6.2 `DocumentLocked` — tag `0x02` (95 + 48·n byte)
| Field | Ukuran |
|---|---|
| doc_id | 16 |
| commitment | 32 |
| owner (Pseudonym) | 16 |
| locked_at | 8 |
| supersedes_flag | 1 (`0` = tidak ada, `1` = ada) |
| supersedes | 16 (wajib nol jika flag `0`) |
| slot_count | 4 (1–64) |
| slots | n × (SlotId 16 ∥ KeyId 32) |

### 6.3 `SlotSigned` — tag `0x03` (3.383 byte)
| Field | Ukuran |
|---|---|
| slot_id | 16 |
| doc_id | 16 |
| key_id | 32 |
| approved_at | 8 |
| signature | 3309 |

### 6.4 `StatusChanged` — tag `0x04` (46 byte)
| Field | Ukuran |
|---|---|
| target_kind | 1 (`1` = dokumen, `2` = kunci) |
| target_id | 32 (DocId + 16 byte nol, atau KeyId) |
| new_status | 1 (`1` = DOC_REVOKED, hanya untuk dokumen; `2` = KEY_DISABLED, hanya untuk kunci) |
| reason | 2 |
| effective_at | 8 |

**Vektor uji** (juga di `ts-types/src/record.rs`, `vektor_uji_status_changed`):
dokumen `AB×16`, DOC_REVOKED, reason `0x0102`, effective_at `0x0000019AE0F12C00` →

```
0401 01 abababababababababababababababab00000000000000000000000000000000 01 0201 002cf1e09a010000
```

Penggantian dokumen dinyatakan lewat `DocumentLocked.supersedes` (bukan `StatusChanged`).

## 7. Blok

### 7.1 Header (118 byte)
| Field | Ukuran |
|---|---|
| version | 2 (`1`) |
| height | 8 |
| prev_hash | 32 (genesis: nol semua) |
| timestamp | 8 |
| records_root | 32 |
| record_count | 4 |
| proposer (KeyId) | 32 |

`BlockHash = H(header)`. Setiap segel = ML-DSA-65 atas 32 byte `BlockHash`, context `TS/block/v1`.

### 7.2 Blok utuh
```
header[118] ∥ u32 seal_count ∥ (KeyId[32] ∥ sig[3309]) × seal_count
            ∥ u32 record_count ∥ (u32 len ∥ record) × record_count
```
Segel pertama wajib milik `proposer`. Genesis hanya berisi `KeyRegistered` dengan owner `PLATFORM`;
kunci-kunci itu menjadi validator.

### 7.3 Merkle (RFC 6962)
```
leaf = H(0x00 ∥ record terenkode)
node = H(0x01 ∥ kiri ∥ kanan)
MTH(n>1) = node(MTH(D[0:k]), MTH(D[k:n])), k = pangkat dua terbesar < n
```
Bukti inklusi diverifikasi dengan algoritma RFC 9162 §2.1.3.2. Ukuran pohon selalu diambil dari
`record_count` di header yang disegel.

## 8. Checkpoint (90 byte + 3309 byte tanda tangan)
| Field | Ukuran |
|---|---|
| version | 2 (`1`) |
| height | 8 |
| block_hash | 32 |
| total_records | 8 |
| created_at | 8 |
| signer (KeyId) | 32 |

Ditandatangani ML-DSA-65, context `TS/checkpoint/v1`. Encoding bertanda tangan = checkpoint ∥ signature.

## 9. Mengubah format

Perubahan apa pun pada byte di atas **wajib** menaikkan nomor versi record/blok/checkpoint yang
bersangkutan dan menambahkan vektor uji baru. Versi lama tetap harus bisa dibaca.
