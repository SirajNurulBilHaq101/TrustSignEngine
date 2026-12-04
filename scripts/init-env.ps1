# ============================================================
# Membuat berkas .env untuk PENGEMBANGAN LOKAL dari .env.example,
# dengan master key dan token internal acak yang dibuat di komputer ini.
#
# Jalankan dari folder trustsignengine:
#     powershell -ExecutionPolicy Bypass -File scripts\init-env.ps1
#
# Untuk server produksi: jalankan skrip ini (atau keygen-master) DI SERVER
# itu sendiri, jangan menyalin .env dari laptop.
# ============================================================
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$example = Join-Path $root '.env.example'
$target = Join-Path $root '.env'

if (Test-Path $target) {
    Write-Host ".env sudah ada di $target - tidak ditimpa." -ForegroundColor Yellow
    Write-Host "Hapus dulu jika memang ingin membuat ulang. PERINGATAN: master key baru"
    Write-Host "tidak bisa membuka keystore lama di folder data/."
    exit 1
}
if (-not (Test-Path $example)) { throw ".env.example tidak ditemukan di $root" }

function New-Hex32 {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

$content = [System.IO.File]::ReadAllText($example, [System.Text.Encoding]::UTF8)
$content = $content -replace '(?m)^TRUSTSIGN_MASTER_KEY=[ \t\r]*$', ("TRUSTSIGN_MASTER_KEY=" + (New-Hex32))
$content = $content -replace '(?m)^TRUSTSIGN_INTERNAL_TOKEN=[ \t\r]*$', ("TRUSTSIGN_INTERNAL_TOKEN=" + (New-Hex32))
# Saat pengembangan, QR mengarah ke API publik lokal (rute /s/<ID>).
$content = $content -replace '(?m)^TRUSTSIGN_VERIFY_BASE=[^\r\n]*', 'TRUSTSIGN_VERIFY_BASE=http://localhost:7701'

# UTF-8 tanpa BOM (BOM bisa membuat baris pertama .env tidak terbaca).
[System.IO.File]::WriteAllText($target, $content, (New-Object System.Text.UTF8Encoding $false))

Write-Host ".env dibuat: $target" -ForegroundColor Green
Write-Host "Langkah berikutnya:"
Write-Host "  1. Cadangkan nilai TRUSTSIGN_MASTER_KEY di tempat aman (password manager)."
Write-Host "  2. Jalankan engine:  cargo run --release -- run"
