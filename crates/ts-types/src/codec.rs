//! Penulis/pembaca byte kanonis: integer little-endian lebar tetap,
//! byte tetap ditulis apa adanya, byte variabel diawali panjang u32.

/// Batas atas panjang data variabel (16 MiB) agar decoder tidak bisa
/// dipaksa mengalokasikan memori berlebihan.
pub const MAX_VAR_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("data berakhir sebelum waktunya")]
    UnexpectedEnd,
    #[error("ada byte sisa setelah data selesai dibaca")]
    TrailingBytes,
    #[error("tag record tidak dikenal: 0x{0:02x}")]
    UnknownTag(u8),
    #[error("versi tidak didukung: {0}")]
    UnsupportedVersion(u16),
    #[error("data tidak valid: {0}")]
    Invalid(&'static str),
}

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    /// Byte berukuran tetap (panjang tidak ditulis).
    pub fn fixed(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    /// Byte berukuran variabel: panjang u32 lalu isinya.
    pub fn var(&mut self, b: &[u8]) -> &mut Self {
        assert!(b.len() <= MAX_VAR_LEN, "data variabel terlalu besar");
        self.u32(b.len() as u32);
        self.fixed(b)
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::UnexpectedEnd)?;
        if end > self.buf.len() {
            return Err(DecodeError::UnexpectedEnd);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn var(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        if n > MAX_VAR_LEN {
            return Err(DecodeError::Invalid("data variabel terlalu besar"));
        }
        self.bytes(n)
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    /// Pastikan seluruh data sudah dibaca.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn little_endian_dan_bolak_balik() {
        let mut w = Writer::new();
        w.u8(1)
            .u16(0x0203)
            .u32(0x04050607)
            .u64(1)
            .var(b"ab")
            .fixed(b"z");
        let b = w.finish();
        assert_eq!(b[..3], [1, 0x03, 0x02]);
        let mut r = Reader::new(&b);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u32().unwrap(), 0x04050607);
        assert_eq!(r.u64().unwrap(), 1);
        assert_eq!(r.var().unwrap(), b"ab");
        assert_eq!(r.bytes(1).unwrap(), b"z");
        r.finish().unwrap();
    }

    #[test]
    fn data_pendek_dan_sisa_ditolak() {
        assert_eq!(Reader::new(&[1]).u16(), Err(DecodeError::UnexpectedEnd));
        let mut r = Reader::new(&[1, 2]);
        r.u8().unwrap();
        assert_eq!(r.finish(), Err(DecodeError::TrailingBytes));
        // panjang var melebihi data
        assert_eq!(
            Reader::new(&[9, 0, 0, 0, 1]).var(),
            Err(DecodeError::UnexpectedEnd)
        );
    }
}
