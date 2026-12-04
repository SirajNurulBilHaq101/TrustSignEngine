//! Bilangan acak dari generator acak sistem operasi (CSPRNG).

/// Isi `buf` dengan byte acak dari OS. Panik jika OS gagal menyediakan
/// keacakan, karena melanjutkan tanpa keacakan berbahaya.
pub fn fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("generator acak sistem operasi gagal");
}

/// Array `N` byte acak.
pub fn array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill(&mut b);
    b
}
