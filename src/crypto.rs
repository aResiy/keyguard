use sha2::{Digest, Sha256};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_CHARS: usize = 64;

fn random(buf: &mut [u8]) {
    let st = unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    assert_eq!(st, 0, "системний генератор випадкових чисел недоступний");
}

fn apply_keystream(key: &[u8; 32], nonce: &[u8; 16], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut block: [u8; 32] = Sha256::new()
            .chain_update(key).chain_update(nonce)
            .chain_update((i as u64).to_be_bytes()).finalize().into();
        chunk.iter_mut().zip(block.iter()).for_each(|(b, k)| *b ^= k);
        block.zeroize();
    }
}

pub struct SecureBuffer {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 16],
    enc: Vec<u8>,
    chars: usize,
}

impl SecureBuffer {
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        random(&mut key[..]);
        Self { key, nonce: [0; 16], enc: Vec::with_capacity(MAX_CHARS * 4), chars: 0 }
    }

    pub fn reveal(&self) -> Zeroizing<String> {
        let mut plain = Zeroizing::new(Vec::with_capacity(MAX_CHARS * 4));
        plain.extend_from_slice(&self.enc);
        apply_keystream(&self.key, &self.nonce, &mut plain);
        let mut s = String::with_capacity(MAX_CHARS * 4);
        s.push_str(std::str::from_utf8(&plain).unwrap_or(""));
        Zeroizing::new(s)
    }

    fn store(&mut self, text: &str) {
        random(&mut self.nonce);
        self.enc.zeroize();
        self.enc.extend_from_slice(text.as_bytes());
        apply_keystream(&self.key, &self.nonce, &mut self.enc);
        self.chars = text.chars().count();
    }

    pub fn push(&mut self, c: char) -> bool {
        if self.chars >= MAX_CHARS { return false; }
        let mut t = self.reveal();
        t.push(c);
        self.store(&t);
        true
    }

    pub fn backspace(&mut self) {
        let mut t = self.reveal();
        t.pop();
        self.store(&t);
    }

    pub fn clear(&mut self) { self.enc.zeroize(); self.chars = 0; }
    pub fn len(&self) -> usize { self.chars }
    pub fn cipher_hex(&self, max_bytes: usize) -> String {
        self.enc.iter().take(max_bytes).map(|b| format!("{b:02x}")).collect()
    }
}

pub fn strength(p: &str) -> usize {
    let n = p.chars().count();
    let lower = p.chars().any(char::is_lowercase);
    let upper = p.chars().any(char::is_uppercase);
    let digit = p.chars().any(|c| c.is_ascii_digit());
    let other = p.chars().any(|c| !c.is_alphanumeric());
    ((n >= 8) as usize + (n >= 12) as usize + (lower && upper) as usize
        + digit as usize + other as usize).min(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_cyrillic_and_backspace() {
        let mut b = SecureBuffer::new();
        for c in "Nexus6Roy!їx".chars() { b.push(c); }
        b.backspace();
        assert_eq!(b.reveal().as_str(), "Nexus6Roy!ї");
        assert_eq!(b.len(), 11);
    }

    #[test]
    fn ciphertext_is_not_plaintext_and_nonce_changes() {
        let mut b = SecureBuffer::new();
        for c in "Deckard".chars() { b.push(c); }
        assert_ne!(&b.enc, b"Deckard");
        let first = b.enc.clone();
        b.push('!'); b.backspace();
        assert_ne!(b.enc, first, "повторне шифрування має давати іншу гаму");
    }

    #[test]
    fn length_limit_holds() {
        let mut b = SecureBuffer::new();
        for _ in 0..MAX_CHARS + 5 { b.push('я'); }
        assert_eq!(b.len(), MAX_CHARS);
    }

    #[test]
    fn strength_scale() {
        assert_eq!(strength(""), 0);
        assert_eq!(strength("tyrell"), 0);
        assert_eq!(strength("Nexus6Roy!"), 4);
    }
}
