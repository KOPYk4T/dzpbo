use num_bigint::BigUint;
use std::path::Path;

const SHA1_DER: [u8; 15] = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];
const PUBLIC_BLOB: [u8; 12] = *b"\x06\x02\0\0\0\x24\0\0RSA1";
const PRIVATE_BLOB: [u8; 12] = *b"\x07\x02\0\0\0\x24\0\0RSA2";
const SIGNATURE_VERSION: u32 = 3;

pub struct Key {
    pub authority: String,
    size: usize,
    exponent: BigUint,
    modulus: BigUint,
    secret: Option<BigUint>,
    public_blob: Vec<u8>,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn number(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn block(&mut self) -> Option<&'a [u8]> {
        let n = self.number()? as usize;
        self.take(n)
    }

    fn text(&mut self) -> Option<String> {
        let end = self.0.iter().position(|c| *c == 0)?;
        let text = String::from_utf8(self.take(end)?.to_vec()).ok()?;
        self.take(1)?;
        Some(text)
    }
}

impl Key {
    pub fn load(path: &Path) -> Result<Key, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("cannot open the key {}: {e}", path.display()))?;
        Key::parse(&bytes).ok_or(format!("{} is not a .bikey or .biprivatekey", path.display()))
    }

    fn parse(bytes: &[u8]) -> Option<Key> {
        let mut file = Bytes(bytes);
        let authority = file.text()?;
        if authority.is_empty() || authority.contains(['\\', '/', ':']) {
            return None;
        }
        let mut blob = Bytes(file.block()?);
        let kind = blob.take(12)?;
        if kind != PUBLIC_BLOB && kind != PRIVATE_BLOB {
            return None;
        }
        let bits = blob.number()?;
        let exponent = blob.take(4)?;
        let size = bits.div_ceil(8) as usize;
        let modulus = blob.take(size)?;
        if size < 64 || modulus.iter().all(|b| *b == 0) {
            return None;
        }
        let secret = if kind == PRIVATE_BLOB {
            blob.take(5 * bits.div_ceil(16) as usize)?;
            Some(BigUint::from_bytes_le(blob.take(size)?))
        } else {
            None
        };
        Some(Key {
            authority,
            size,
            public_blob: [&PUBLIC_BLOB[..], &bits.to_le_bytes(), exponent, modulus].concat(),
            exponent: BigUint::from_bytes_le(exponent),
            modulus: BigUint::from_bytes_le(modulus),
            secret,
        })
    }

    pub fn is_private(&self) -> bool {
        self.secret.is_some()
    }

    fn padded(&self, hash: &[u8; 20]) -> BigUint {
        let filler = vec![0xff; self.size - 3 - SHA1_DER.len() - hash.len()];
        BigUint::from_bytes_be(&[&[0, 1][..], &filler, &[0], &SHA1_DER, hash].concat())
    }

    pub fn sign(&self, hashes: &[[u8; 20]; 3]) -> Result<Vec<u8>, String> {
        let secret = self.secret.as_ref().ok_or("signing needs a .biprivatekey, this key is public")?;
        let mut out = [self.authority.as_bytes(), &[0], &(self.public_blob.len() as u32).to_le_bytes()].concat();
        out.extend_from_slice(&self.public_blob);
        for (i, hash) in hashes.iter().enumerate() {
            if i == 1 {
                out.extend_from_slice(&SIGNATURE_VERSION.to_le_bytes());
            }
            let mut signature = self.padded(hash).modpow(secret, &self.modulus).to_bytes_le();
            signature.resize(self.size, 0);
            out.extend_from_slice(&(self.size as u32).to_le_bytes());
            out.extend_from_slice(&signature);
        }
        Ok(out)
    }

    pub fn verify(&self, hashes: &[[u8; 20]; 3], bisign: &[u8]) -> Result<(), String> {
        let (blob, version, signatures) = split_bisign(bisign).ok_or("the .bisign is damaged")?;
        if blob != self.public_blob {
            return Err("the .bisign was made with another key".into());
        }
        if version != SIGNATURE_VERSION {
            return Err(format!("the .bisign is version {version}, only version 3 is supported"));
        }
        let valid = signatures.iter().zip(hashes).all(|(signature, hash)| {
            BigUint::from_bytes_le(signature).modpow(&self.exponent, &self.modulus) == self.padded(hash)
        });
        if valid { Ok(()) } else { Err("the signature does not match the PBO".into()) }
    }
}

fn split_bisign(bytes: &[u8]) -> Option<(&[u8], u32, [&[u8]; 3])> {
    let mut file = Bytes(bytes);
    file.text()?;
    let blob = file.block()?;
    let first = file.block()?;
    let version = file.number()?;
    let signatures = [first, file.block()?, file.block()?];
    file.0.is_empty().then_some((blob, version, signatures))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn key_pair(authority: &str) -> (Vec<u8>, Vec<u8>) {
        let one = BigUint::from(1u32);
        let (p, q) = ((&one << 521u32) - &one, (&one << 607u32) - &one);
        let (n, phi) = (&p * &q, (&p - &one) * (&q - &one));
        let e = BigUint::from(65537u32);
        let d = e.modinv(&phi).unwrap();
        let bits = 1128u32;
        let field = |v: &BigUint| {
            let mut bytes = v.to_bytes_le();
            bytes.resize(141, 0);
            bytes
        };
        let file = |kind: [u8; 12], rest: Vec<u8>| {
            let blob = [&kind[..], &bits.to_le_bytes(), &65537u32.to_le_bytes(), &field(&n), &rest].concat();
            [authority.as_bytes(), &[0], &(blob.len() as u32).to_le_bytes(), &blob].concat()
        };
        (file(PRIVATE_BLOB, [vec![0; 5 * 71], field(&d)].concat()), file(PUBLIC_BLOB, vec![]))
    }

    #[test]
    fn signature_verifies_only_with_its_key_and_hashes() {
        let (private, public) = key_pair("test");
        let (private, public) = (Key::parse(&private).unwrap(), Key::parse(&public).unwrap());
        let hashes = [[1; 20], [2; 20], [3; 20]];
        let bisign = private.sign(&hashes).unwrap();
        assert!(public.verify(&hashes, &bisign).is_ok());
        assert!(public.sign(&hashes).is_err());
        for i in 0..3 {
            let mut other = hashes;
            other[i][0] ^= 1;
            assert!(public.verify(&other, &bisign).is_err());
        }
        assert!(public.verify(&hashes, &bisign[..bisign.len() - 1]).is_err());
        let mut stranger = Key::parse(&key_pair("test").1).unwrap();
        stranger.public_blob[30] ^= 1;
        assert!(stranger.verify(&hashes, &bisign).unwrap_err().contains("another key"));
    }

    #[test]
    fn broken_keys_are_refused() {
        let (private, _) = key_pair("test");
        assert!(Key::parse(&private[..private.len() - 1]).is_none());
        assert!(Key::parse(&key_pair("..\\evil").0).is_none());
        assert!(Key::parse(b"").is_none());
    }
}
