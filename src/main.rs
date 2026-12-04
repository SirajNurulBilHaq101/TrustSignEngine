//! `trustsignengine` — node TrustSign (engine tanda tangan ML-DSA + ledger).
//!
//! Perintah:
//!   trustsignengine run            Jalankan engine (API internal + publik)
//!   trustsignengine audit          Audit penuh ledger (semua tanda tangan & checkpoint)
//!   trustsignengine checkpoint     Buat checkpoint sekarang
//!   trustsignengine keygen-master  Cetak master key acak baru (simpan di secret manager!)
//!
//! Konfigurasi lewat variabel lingkungan atau berkas `.env` di folder kerja
//! (lihat `.env.example` dan README engine). Variabel yang sudah diatur di
//! sistem selalu menang atas isi `.env`.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use ts_api::http::{internal_router, public_router};
use ts_api::{Config, Engine};
use ts_keystore::MasterKey;

const DEFAULT_VERIFY_BASE: &str = "https://verify.trustsign.id";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_or(name: &str, default: &str) -> String {
    env(name).unwrap_or_else(|| default.to_string())
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("galat: {msg}");
    ExitCode::FAILURE
}

fn config() -> Result<Config, String> {
    let mut c = Config::new(
        env_or("TRUSTSIGN_DATA_DIR", "./data"),
        env_or("TRUSTSIGN_VERIFY_BASE", DEFAULT_VERIFY_BASE),
    );
    if let Some(ms) = env("TRUSTSIGN_BLOCK_INTERVAL_MS") {
        c.block_interval = Duration::from_millis(
            ms.parse()
                .map_err(|_| "TRUSTSIGN_BLOCK_INTERVAL_MS bukan angka")?,
        );
    }
    Ok(c)
}

fn master_key() -> Result<MasterKey, String> {
    let hex = env("TRUSTSIGN_MASTER_KEY")
        .ok_or("TRUSTSIGN_MASTER_KEY belum diatur (buat dengan: trustsignengine keygen-master)")?;
    MasterKey::from_hex(&hex).map_err(|e| e.to_string())
}

fn start_engine() -> Result<Arc<Engine>, String> {
    Engine::start(config()?, master_key()?).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    // Muat `.env` jika ada. Tidak menimpa variabel yang sudah diatur di sistem.
    match dotenvy::dotenv() {
        Ok(path) => eprintln!("[trustsign] konfigurasi dimuat dari {}", path.display()),
        Err(e) if e.not_found() => {}
        Err(e) => return fail(format!("berkas .env tidak valid: {e}")),
    }
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    match cmd.as_str() {
        "run" => run().await,
        "audit" => match start_engine().and_then(|e| e.audit().map_err(|e| e.to_string())) {
            Ok(r) => {
                println!(
                    "AUDIT OK — {} blok, {} record, {} checkpoint terverifikasi",
                    r.blocks, r.records, r.checkpoints_verified
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("AUDIT GAGAL — {e}")),
        },
        "checkpoint" => {
            match start_engine().and_then(|e| e.checkpoint().map_err(|e| e.to_string())) {
                Ok(cp) => {
                    println!(
                        "checkpoint tinggi {} hash {} (salinan JSON di <data>/checkpoints/)",
                        cp.checkpoint.height, cp.checkpoint.block_hash
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "keygen-master" => {
            println!("{}", MasterKey::generate_hex().as_str());
            eprintln!(
                "Simpan nilai ini di secret manager sebagai TRUSTSIGN_MASTER_KEY dan buat cadangan offline."
            );
            eprintln!("Jika hilang, kunci pengguna tidak bisa dipakai lagi.");
            ExitCode::SUCCESS
        }
        "help" | "-h" | "--help" => {
            println!(
                "{}",
                include_str!("../README.md")
                    .lines()
                    .take(60)
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            ExitCode::SUCCESS
        }
        other => fail(format!(
            "perintah tidak dikenal: {other} (lihat: trustsignengine help)"
        )),
    }
}

async fn run() -> ExitCode {
    let token = match env("TRUSTSIGN_INTERNAL_TOKEN") {
        Some(t) if t.len() >= 32 => t,
        _ => return fail("TRUSTSIGN_INTERNAL_TOKEN wajib diisi (minimal 32 karakter acak)"),
    };
    let parse_addr = |name: &str, default: &str| -> Result<SocketAddr, String> {
        env_or(name, default)
            .parse()
            .map_err(|_| format!("{name} bukan alamat host:port yang valid"))
    };
    let (internal_addr, public_addr) = match (
        parse_addr("TRUSTSIGN_INTERNAL_ADDR", "127.0.0.1:7700"),
        parse_addr("TRUSTSIGN_PUBLIC_ADDR", "127.0.0.1:7701"),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return fail(e),
    };
    let checkpoint_hours: u64 = env_or("TRUSTSIGN_CHECKPOINT_HOURS", "24")
        .parse()
        .unwrap_or(24)
        .max(1);

    let engine = match start_engine() {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let tip = engine.with_ledger(|l| l.tip());
    println!("TrustSign engine siap");
    println!("  data       : {}", engine.config().data_dir.display());
    println!("  verifikasi : {}/s/<ID>", engine.config().verify_base);
    println!("  kunci platform (validator): {}", engine.platform_key());
    if let Some(t) = tip {
        println!("  ujung rantai: blok {} ({})", t.height, t.hash);
    }
    println!("  API internal: http://{internal_addr}  (JANGAN diekspos ke internet)");
    println!(
        "  API publik  : http://{public_addr}  (pasang di belakang reverse proxy TLS hybrid ML-KEM)"
    );

    // Checkpoint berkala.
    let cp_engine = engine.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(checkpoint_hours * 3600));
        tick.tick().await; // lewati tick pertama (langsung)
        loop {
            tick.tick().await;
            let e = cp_engine.clone();
            match tokio::task::spawn_blocking(move || e.checkpoint()).await {
                Ok(Ok(cp)) => println!(
                    "[trustsign] checkpoint tinggi {} dibuat",
                    cp.checkpoint.height
                ),
                Ok(Err(err)) => eprintln!("[trustsign] checkpoint gagal: {err}"),
                Err(err) => eprintln!("[trustsign] checkpoint gagal: {err}"),
            }
        }
    });

    let internal = match tokio::net::TcpListener::bind(internal_addr).await {
        Ok(l) => l,
        Err(e) => return fail(format!("tidak bisa membuka {internal_addr}: {e}")),
    };
    let public = match tokio::net::TcpListener::bind(public_addr).await {
        Ok(l) => l,
        Err(e) => return fail(format!("tidak bisa membuka {public_addr}: {e}")),
    };
    let shutdown = || async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let a = axum::serve(internal, internal_router(engine.clone(), token))
        .with_graceful_shutdown(shutdown());
    let b = axum::serve(public, public_router(engine.clone())).with_graceful_shutdown(shutdown());
    match tokio::try_join!(a, b) {
        Ok(_) => {
            println!(
                "TrustSign engine berhenti. Record yang belum masuk blok tetap aman di antrean."
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}
