# trustsignengine

Engine TrustSign: **tanda tangan ML-DSA-65 (FIPS 204) + ledger blok bersegel** untuk menjaga
keaslian tanda tangan *dan* dokumen. Rancangan: `../docs/08-desain-engine-ledger.md`.

```
trustsignengine run            Jalankan engine (API internal + publik)
trustsignengine audit          Audit penuh: semua tanda tangan, segel blok, checkpoint
trustsignengine checkpoint     Buat checkpoint sekarang (salinan JSON di <data>/checkpoints/)
trustsignengine keygen-master  Cetak master key acak baru
trustsignengine help           Tampilkan bantuan ini
```

## Konfigurasi (variabel lingkungan atau berkas `.env`)

Salin `.env.example` menjadi `.env` di folder `trustsignengine`, lalu isi. Engine memuat `.env`
dari folder kerja saat start. Variabel yang sudah diatur di sistem selalu menang atas isi `.env`.
`.env` tidak di-commit (lihat `.gitignore`).

| Variabel | Wajib | Bawaan | Keterangan |
|---|---|---|---|
| `TRUSTSIGN_MASTER_KEY` | ✅ | — | 64 hex. Membuka keystore. **Cadangkan offline**; jika hilang, kunci pengguna tidak bisa dipakai |
| `TRUSTSIGN_INTERNAL_TOKEN` | ✅ (run) | — | ≥32 karakter acak. Token `Authorization: Bearer` untuk API internal |
| `TRUSTSIGN_DATA_DIR` | | `./data` | Berisi `ledger.redb`, `keystore.redb`, `private_index.redb`, `checkpoints/` |
| `TRUSTSIGN_VERIFY_BASE` | | `https://verify.trustsign.id` | Isi QR = `<base>/s/<SlotId>` |
| `TRUSTSIGN_INTERNAL_ADDR` | | `127.0.0.1:7700` | API internal — **jangan diekspos ke internet** |
| `TRUSTSIGN_PUBLIC_ADDR` | | `127.0.0.1:7701` | API publik — taruh di belakang reverse proxy TLS hybrid X25519MLKEM768 |
| `TRUSTSIGN_BLOCK_INTERVAL_MS` | | `200` | Waktu tunggu pengumpulan record per blok |
| `TRUSTSIGN_CHECKPOINT_HOURS` | | `24` | Interval checkpoint otomatis |

Contoh PowerShell (Windows):

```powershell
$env:TRUSTSIGN_MASTER_KEY = (cargo run --release -q -- keygen-master)
# PowerShell 7+: token acak kriptografis 32 byte
$env:TRUSTSIGN_INTERNAL_TOKEN = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
cargo run --release -- run
```

## Struktur workspace

| Crate | Isi |
|---|---|
| `crates/ts-crypto` | ML-DSA-65 (crate `ml-dsa` =0.1.2, dipin), SHA3-256, AES-256-GCM, CSPRNG |
| `crates/ts-types` | ID (base32 Crockford), record, blok, Merkle (RFC 6962), checkpoint, **encoding kanonis** |
| `crates/ts-ledger` | Aturan validasi (state machine), rantai blok, `ledger.redb` + antrean WAL, replay, audit, laporan verifikasi, indeks privat |
| `crates/ts-keystore` | Seed 32 byte terenkripsi AES-256-GCM (AAD = KeyId), deteksi master key salah |
| `crates/ts-docs` | QR slot, tempel QR ke PDF (Mode A), deteksi QR di PDF termasuk JPEG hasil Word (Mode B) |
| `crates/ts-api` | `Engine` (alur lengkap + block builder satu thread) dan router HTTP internal/publik |
| `crates/ts-kat` | Uji silang byte-per-byte dengan kode C resmi di `../refrence/code/dilithium/ref` (dibaca saja) |
| `src/main.rs` | Program `trustsignengine` |

Spesifikasi byte: [`SPEC-encoding.md`](SPEC-encoding.md).

## Build & uji

```bash
cargo build --release
cargo test                 # semua crate kecuali ts-kat
cargo test -p ts-kat       # uji silang dengan C referensi (butuh compiler C: MSVC Build Tools di Windows)
cargo clippy --workspace --all-targets
```

Status saat ditulis: **98 uji lolos**, clippy bersih. Termasuk:
- Kunci & tanda tangan Rust **identik byte per byte** dengan C referensi pq-crystals (ML-DSA-65).
- 8 skenario matriks keabsahan (`docs/03` §5) ujung-ke-ujung, Mode A & Mode B (QR JPEG kualitas 60).
- Manipulasi database (ubah tanda tangan / isi blok / header) **terdeteksi**.
- Restart engine, antrean WAL bertahan saat crash, replay menghasilkan state identik, master key salah ditolak.

## API

Konvensi JSON: ID 16 byte = base32 26 karakter; hash & KeyId = hex; data biner = base64; waktu = ms UNIX UTC.

### Internal (backend aplikasi, wajib `Authorization: Bearer <token>`)

| Metode & path | Body | Fungsi |
|---|---|---|
| `POST /internal/v1/keys` | `{pseudonym}` | Buat kunci ML-DSA-65 kustodian + catat `KeyRegistered` |
| `POST /internal/v1/keys/{key_id}/disable` | `{reason}` | Nonaktifkan kunci (tanda tangan lama tetap sah) |
| `POST /internal/v1/slots` | `{count}` | Slot baru + PNG QR (Mode B: ditempel di Word/Excel) |
| `POST /internal/v1/documents/stamp` | `{pdf_base64, stamps:[{slot_id,page,x,y,size,label[]}]}` | Mode A: tempel QR ke PDF (koordinat point, kiri-bawah) |
| `POST /internal/v1/documents/lock` | `{pdf_base64, owner, slots:[{slot_id,key_id}], supersedes?}` | Kunci dokumen. Semua QR slot **wajib terbaca** di PDF; QR TrustSign asing/tiruan ditolak |
| `POST /internal/v1/slots/{slot_id}/sign` | `{key_id}` | Tanda tangani slot. **Panggil hanya setelah aplikasi memverifikasi OTP** |
| `POST /internal/v1/documents/{doc_id}/revoke` | `{reason}` | Cabut dokumen |
| `POST /internal/v1/checkpoints` | — | Buat checkpoint |
| `GET /internal/v1/audit` | — | Audit penuh |

### Publik (baca-saja)

| Metode & path | Fungsi |
|---|---|
| `GET /v1/verify/slot/{slot_id}` | Verifikasi dari QR |
| `GET /s/{slot_id}` | Sama dengan di atas; alamat yang tertulis di QR (berguna saat pengembangan) |
| `POST /v1/verify/file` (body = byte PDF) | Verifikasi berkas. Berkas tidak disimpan |
| `GET /v1/blocks/tip`, `GET /v1/blocks/{height}` | Blok lengkap (termasuk byte kanonis record) |
| `GET /v1/receipts/{height}/{index}` | Tanda terima + bukti Merkle |
| `GET /v1/checkpoints` | Daftar checkpoint |

Hasil verifikasi (`result`): `SAH`, `BELUM_LENGKAP`, `DICABUT`, `DIGANTIKAN`, `TIDAK_DIKENAL`, `TIDAK_SAH`.

### Alur aplikasi

**Mode A (unggah & tempel):** `keys` (sekali per pengguna) → `slots{count}` → `documents/stamp` →
`documents/lock` (PDF hasil stamp, **tanpa diubah lagi**) → tiap penanda tangan lolos OTP → `slots/{id}/sign`.

**Mode B (QR dulu):** `slots{count}` → pengguna menempel PNG QR di Word/Excel → ekspor PDF →
`documents/lock` dengan PDF itu → `slots/{id}/sign`.

PDF yang diberikan ke pengguna = **byte persis** yang dikunci.

## Keamanan operasional

- Master key **tidak pernah** disimpan bersama database. Simpan di secret manager + cadangan offline.
- Seed kunci hanya tersimpan terenkripsi; seed dihapus dari memori setelah dipakai.
- API internal hanya untuk jaringan internal; API publik di belakang reverse proxy dengan TLS 1.3
  hybrid **X25519MLKEM768** (`docs/04` §2A).
- Publikasikan `data/checkpoints/*.json` ke repositori Git publik setiap hari (mis. lewat tugas
  terjadwal) agar riwayat ledger bisa diaudit pihak luar.
- Jalankan `trustsignengine audit` secara berkala.

## Batasan MVP (belum dikerjakan)

- Vektor uji resmi **ACVP** NIST belum diimpor (saat ini: KAT silang dengan C referensi).
- Satu node; multi-validator BFT dan verifier WASM menyusul (`docs/08` §14).
- Rate limiting & OTP ada di aplikasi, bukan di engine.
- Belum ada audit keamanan independen. **Jangan dipakai produksi sebelum diaudit.**
