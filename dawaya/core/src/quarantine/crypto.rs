//! تشفير وفك تشفير متدفقان بـ AES-256-GCM.
//!
//! صيغة الملف:
//! - الترويسة: `DWQ1` (4 بايت) + بادئة عشوائية للـ nonce (7 بايت)
//! - كل قطعة: طول (u32 big-endian) + نص مشفر مع وسم المصادقة (16 بايت)
//! - الـ nonce لكل قطعة = البادئة (7) + عداد القطعة (4) + علم «الأخيرة» (1)
//!
//! علم «الأخيرة» داخل الـ nonce يمنع حذف قطع من النهاية أو إضافتها: أي تلاعب يفشل فك التشفير.

use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aead::consts::U12;
use aes_gcm::{Aes256Gcm, Nonce};

use sha2::{Digest, Sha256};

use super::key::{VaultKey, random_fill};
use crate::error::{DawayaError, Result};

pub const MAGIC: &[u8; 4] = b"DWQ1";
pub const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = 7;

fn make_nonce(prefix: &[u8; PREFIX_LEN], counter: u32, last: bool) -> Nonce<U12> {
    let mut nonce = [0u8; 12];
    nonce[..PREFIX_LEN].copy_from_slice(prefix);
    nonce[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(last);
    Nonce::from(nonce)
}

/// يقرأ حتى تمتلئ القطعة أو يصل إلى نهاية الملف.
fn read_chunk<R: Read>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut filled = 0usize;
    while filled < CHUNK_SIZE {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// يشفّر ملف `src` إلى `dst` (يجب ألا يكون `dst` موجوداً). يعيد (SHA-256 للنص الصريح، حجمه).
pub fn encrypt_file(src: &Path, dst: &Path, key: &VaultKey) -> Result<(String, u64)> {
    let mut input = BufReader::new(File::open(src).map_err(|e| DawayaError::io(src, e))?);
    let out_file = File::create_new(dst).map_err(|e| DawayaError::io(dst, e))?;
    let mut output = BufWriter::new(out_file);

    let mut prefix = [0u8; PREFIX_LEN];
    random_fill(&mut prefix)?;
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let mut hasher = Sha256::new();
    let mut size = 0u64;

    let io_err = |e: std::io::Error| DawayaError::io(dst, e);
    output.write_all(MAGIC).map_err(io_err)?;
    output.write_all(&prefix).map_err(io_err)?;

    let mut current = read_chunk(&mut input).map_err(|e| DawayaError::io(src, e))?;
    hasher.update(&current);
    size += current.len() as u64;
    let mut counter: u32 = 0;

    loop {
        let next = read_chunk(&mut input).map_err(|e| DawayaError::io(src, e))?;
        let last = next.is_empty();
        let nonce = make_nonce(&prefix, counter, last);
        let ciphertext = cipher
            .encrypt(&nonce, current.as_slice())
            .map_err(|_| DawayaError::Crypto("فشل تشفير قطعة".into()))?;
        output.write_all(&(ciphertext.len() as u32).to_be_bytes()).map_err(io_err)?;
        output.write_all(&ciphertext).map_err(io_err)?;
        if last {
            break;
        }
        hasher.update(&next);
        size += next.len() as u64;
        current = next;
        counter = counter
            .checked_add(1)
            .ok_or_else(|| DawayaError::Crypto("ملف أكبر من الحد المسموح للتشفير".into()))?;
    }

    output.flush().map_err(io_err)?;
    output.get_ref().sync_all().map_err(io_err)?;
    Ok((hex::encode(hasher.finalize()), size))
}

fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_bytes = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut len_bytes[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(DawayaError::Integrity("الخزنة مقطوعة".into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(DawayaError::Integrity(format!("قراءة الخزنة فشلت: {e}"))),
        }
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if !(TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&len) {
        return Err(DawayaError::Integrity("حجم قطعة غير صالح في الخزنة".into()));
    }
    let mut frame = vec![0u8; len];
    reader
        .read_exact(&mut frame)
        .map_err(|_| DawayaError::Integrity("الخزنة مقطوعة".into()))?;
    Ok(Some(frame))
}

/// يفك تشفير `src` ويكتب النص الصريح إلى `writer`. يعيد (SHA-256، الحجم).
pub fn decrypt_to<W: Write>(src: &Path, writer: &mut W, key: &VaultKey) -> Result<(String, u64)> {
    let mut input = BufReader::new(File::open(src).map_err(|e| DawayaError::io(src, e))?);

    let mut header = [0u8; 4 + PREFIX_LEN];
    input
        .read_exact(&mut header)
        .map_err(|_| DawayaError::Integrity("ترويسة الخزنة غير صالحة".into()))?;
    if &header[..4] != MAGIC {
        return Err(DawayaError::Integrity("ملف ليس من خزنة الدوايا".into()));
    }
    let mut prefix = [0u8; PREFIX_LEN];
    prefix.copy_from_slice(&header[4..]);

    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut counter: u32 = 0;

    let mut current = read_frame(&mut input)?
        .ok_or_else(|| DawayaError::Integrity("الخزنة فارغة من القطع".into()))?;
    loop {
        let next = read_frame(&mut input)?;
        let last = next.is_none();
        let nonce = make_nonce(&prefix, counter, last);
        let plaintext = cipher
            .decrypt(&nonce, current.as_slice())
            .map_err(|_| DawayaError::Integrity("فشل فك التشفير: المفتاح غير صحيح أو الخزنة تالفة".into()))?;
        writer
            .write_all(&plaintext)
            .map_err(|e| DawayaError::Other(format!("تعذّر الكتابة: {e}")))?;
        hasher.update(&plaintext);
        size += plaintext.len() as u64;
        match next {
            None => break,
            Some(frame) => {
                current = frame;
                counter = counter
                    .checked_add(1)
                    .ok_or_else(|| DawayaError::Integrity("عدد القطع يتجاوز الحد".into()))?;
            }
        }
    }
    Ok((hex::encode(hasher.finalize()), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> VaultKey {
        VaultKey::from_bytes([42u8; 32])
    }

    fn roundtrip(bytes: &[u8]) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("enc.dwq");
        std::fs::write(&src, bytes).unwrap();
        let (sha_enc, size_enc) = encrypt_file(&src, &dst, &key()).unwrap();
        assert_eq!(size_enc, bytes.len() as u64);

        let mut out = Vec::new();
        let (sha_dec, size_dec) = decrypt_to(&dst, &mut out, &key()).unwrap();
        assert_eq!(out, bytes);
        assert_eq!(size_dec, bytes.len() as u64);
        assert_eq!(sha_enc, sha_dec);
    }

    #[test]
    fn empty_file_roundtrip() {
        roundtrip(&[]);
    }

    #[test]
    fn small_file_roundtrip() {
        roundtrip(b"hello dawaya");
    }

    #[test]
    fn exact_chunk_boundary_roundtrip() {
        roundtrip(&vec![7u8; CHUNK_SIZE]);
    }

    #[test]
    fn multi_chunk_roundtrip() {
        let data: Vec<u8> = (0..(CHUNK_SIZE * 2 + 12345)).map(|i| (i % 251) as u8).collect();
        roundtrip(&data);
    }

    #[test]
    fn wrong_key_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        let dst = dir.path().join("d");
        std::fs::write(&src, b"secret").unwrap();
        encrypt_file(&src, &dst, &key()).unwrap();
        let wrong = VaultKey::from_bytes([1u8; 32]);
        let err = decrypt_to(&dst, &mut Vec::new(), &wrong).unwrap_err();
        assert!(matches!(err, DawayaError::Integrity(_)));
    }

    #[test]
    fn truncated_vault_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        let dst = dir.path().join("d");
        let data: Vec<u8> = (0..(CHUNK_SIZE + 10)).map(|i| (i % 13) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        encrypt_file(&src, &dst, &key()).unwrap();
        // نقطع آخر قطعة كاملة: يجب أن يفشل التحقق لأن القطعة السابقة أصبحت «الأخيرة».
        let bytes = std::fs::read(&dst).unwrap();
        let first_frame_len = u32::from_be_bytes(bytes[11..15].try_into().unwrap()) as usize;
        let cut = 11 + 4 + first_frame_len;
        std::fs::write(&dst, &bytes[..cut]).unwrap();
        let err = decrypt_to(&dst, &mut Vec::new(), &key()).unwrap_err();
        assert!(matches!(err, DawayaError::Integrity(_)));
    }

    #[test]
    fn tampered_byte_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        let dst = dir.path().join("d");
        std::fs::write(&src, b"integrity matters").unwrap();
        encrypt_file(&src, &dst, &key()).unwrap();
        let mut bytes = std::fs::read(&dst).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&dst, &bytes).unwrap();
        assert!(decrypt_to(&dst, &mut Vec::new(), &key()).is_err());
    }
}
