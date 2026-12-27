use sha1::{Digest as _, Sha1};
use std::collections::BTreeSet;
use std::io::{BufRead, Read, Write};

const VERSION_MIME: u32 = 0x5665_7273;
const HASHED_CODE: [&[u8]; 7] = [b"c", b"h", b"hpp", b"ext", b"inc", b"bikb", b"cfg"];

pub struct Layout {
    pub prefix: Vec<u8>,
    pub entries: Vec<(Vec<u8>, usize)>,
    pub head: Vec<u8>,
}

pub struct Digest {
    pub trailer: [u8; 20],
    pub names: [u8; 20],
    pub code: [u8; 20],
}

fn put_entry(head: &mut Vec<u8>, name: &[u8], mime: u32, size: u32) {
    head.extend_from_slice(name);
    head.push(0);
    for field in [mime, 0, 0, 0, size] {
        head.extend_from_slice(&field.to_le_bytes());
    }
}

impl Layout {
    pub fn new(prefix: &str, entries: Vec<(Vec<u8>, usize)>) -> Result<Layout, String> {
        let mut head = Vec::new();
        put_entry(&mut head, b"", VERSION_MIME, 0);
        for text in ["product", "dayz ugc", "prefix", prefix, ""] {
            head.extend_from_slice(text.as_bytes());
            head.push(0);
        }
        for (name, size) in &entries {
            let size = u32::try_from(*size)
                .map_err(|_| format!("{} is over the 4 GB a PBO entry can hold", String::from_utf8_lossy(name)))?;
            put_entry(&mut head, name, 0, size);
        }
        put_entry(&mut head, b"", 0, 0);
        Ok(Layout { prefix: prefix.into(), entries, head })
    }

    pub fn read(from: &mut impl BufRead) -> Result<Layout, String> {
        let mut layout = Layout { prefix: Vec::new(), entries: Vec::new(), head: Vec::new() };
        loop {
            let name = layout.text(from)?;
            let start = layout.head.len();
            layout.head.resize(start + 20, 0);
            from.read_exact(&mut layout.head[start..]).map_err(not_a_pbo)?;
            let field = |i: usize| u32::from_le_bytes(layout.head[start + i * 4..][..4].try_into().unwrap());
            let (mime, size) = (field(0), field(4) as usize);
            if mime == VERSION_MIME {
                loop {
                    let key = layout.text(from)?;
                    if key.is_empty() {
                        break;
                    }
                    let value = layout.text(from)?;
                    if key.eq_ignore_ascii_case(b"prefix") {
                        layout.prefix = value;
                    }
                }
            } else if name.is_empty() {
                return Ok(layout);
            } else {
                layout.entries.push((name, size));
            }
        }
    }

    fn text(&mut self, from: &mut impl BufRead) -> Result<Vec<u8>, String> {
        let start = self.head.len();
        from.read_until(0, &mut self.head).map_err(not_a_pbo)?;
        match self.head[start..].split_last() {
            Some((0, text)) => Ok(text.to_vec()),
            _ => Err("not a PBO, or its header is cut short".into()),
        }
    }

    pub fn file_size(&self) -> u64 {
        (self.head.len() + 21) as u64 + self.entries.iter().map(|(_, size)| *size as u64).sum::<u64>()
    }

    pub fn digest(
        &self,
        mut data: impl FnMut(usize) -> Result<Vec<u8>, String>,
        out: &mut impl Write,
    ) -> Result<Digest, String> {
        let mut names = BTreeSet::new();
        let (mut all, mut code, mut has_code) = (Sha1::new(), Sha1::new(), false);
        all.update(&self.head);
        out.write_all(&self.head).map_err(cannot_write)?;
        for (i, (name, size)) in self.entries.iter().enumerate() {
            let bytes = data(i)?;
            let shown = String::from_utf8_lossy(name);
            if bytes.len() != *size {
                return Err(format!("{shown}: expected {size} bytes, read {}", bytes.len()));
            }
            if *size == 0 {
                continue;
            }
            all.update(&bytes);
            out.write_all(&bytes).map_err(cannot_write)?;
            let key: Vec<u8> =
                name.iter().map(|c| if *c == b'/' { b'\\' } else { c.to_ascii_lowercase() }).collect();
            if HASHED_CODE.contains(&key.rsplit(|c| *c == b'.').next().unwrap_or_default()) {
                code.update(&bytes);
                has_code = true;
            }
            if !names.insert(key) {
                return Err(format!("{shown} is in the PBO twice"));
            }
        }
        if !has_code {
            code.update(b"gnihton");
        }
        let trailer: [u8; 20] = all.finalize().into();
        out.write_all(&[0]).and_then(|()| out.write_all(&trailer)).map_err(cannot_write)?;
        let names = names.iter().fold(Sha1::new(), |hash, name| hash.chain_update(name));
        Ok(Digest { trailer, names: names.finalize().into(), code: code.finalize().into() })
    }

    pub fn signed_hashes(&self, digest: &Digest) -> [[u8; 20]; 3] {
        let combined = |first: &[u8; 20]| {
            let hash = Sha1::new().chain_update(first).chain_update(digest.names).chain_update(&self.prefix);
            let separator: &[u8] = if self.prefix.is_empty() { b"" } else { b"\\" };
            hash.chain_update(separator).finalize().into()
        };
        [digest.trailer, combined(&digest.trailer), combined(&digest.code)]
    }
}

fn not_a_pbo(_: std::io::Error) -> String {
    "not a PBO, or its header is cut short".into()
}

fn cannot_write(e: std::io::Error) -> String {
    format!("cannot write: {e}")
}

pub fn check(from: &mut impl BufRead) -> Result<(Layout, Digest), String> {
    let layout = Layout::read(from)?;
    if layout.entries.is_empty() {
        return Err("the PBO has no files".into());
    }
    let body = |i: usize| {
        let mut bytes = Vec::new();
        from.take(layout.entries[i].1 as u64).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        Ok(bytes)
    };
    let digest = layout.digest(body, &mut std::io::sink())?;
    let mut end = Vec::new();
    from.take(22).read_to_end(&mut end).map_err(|e| e.to_string())?;
    if end.len() != 21 || end[0] != 0 || end[1..] != digest.trailer {
        return Err("its SHA1 trailer does not match the content".into());
    }
    Ok((layout, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn official_sample() -> Vec<u8> {
        let files: [(&str, &str); 5] =
            [("scripts\\B.c", "BBB"), ("config.cpp", "CC"), ("a\\z.sqf", "SQF"), ("a\\b.hpp", "HPP"), ("empty.txt", "")];
        let mut pbo = vec![0];
        for field in [VERSION_MIME, 0, 0, 0, 0] {
            pbo.extend(field.to_le_bytes());
        }
        pbo.extend(b"prefix\0x\\y\0\0");
        for (name, data) in files {
            pbo.extend(name.bytes().chain([0]));
            for field in [0, data.len() as u32, 0, 5, data.len() as u32] {
                pbo.extend(field.to_le_bytes());
            }
        }
        pbo.extend([0; 21]);
        pbo.extend(files.iter().flat_map(|(_, data)| data.bytes()));
        let trailer = Sha1::digest(&pbo);
        pbo.push(0);
        pbo.extend(trailer);
        pbo
    }

    #[test]
    fn hashes_equal_the_ones_dssignfile_signed() {
        let (layout, digest) = check(&mut &official_sample()[..]).unwrap();
        let expected = [
            "27305ede02f7b70c6116e67c862ccc24c3bd31ce",
            "e79ecd181d025f0955cbefed45fa67238b2c29fe",
            "09174c1a8d7fc732d2890b0e633e079fa0ff94a1",
        ];
        for (hash, expected) in layout.signed_hashes(&digest).iter().zip(expected) {
            assert_eq!(hash[..], hex(expected));
        }
    }

    #[test]
    fn written_pbo_reads_back() {
        let files: [&[u8]; 3] = [b"class A{}", b"", b"\0PAA"];
        let names = ["config.cpp", "empty.txt", "data\\a.paa"];
        let entries = names.iter().zip(files).map(|(n, d)| (n.as_bytes().to_vec(), d.len())).collect();
        let layout = Layout::new("my\\mod", entries).unwrap();
        let mut out = Vec::new();
        let digest = layout.digest(|i| Ok(files[i].to_vec()), &mut out).unwrap();
        assert_eq!(out.len() as u64, layout.file_size());
        assert_eq!(out[out.len() - 20..], Sha1::digest(&out[..out.len() - 21])[..]);
        let (read, again) = check(&mut &out[..]).unwrap();
        assert_eq!((read.prefix, read.entries), (layout.prefix, layout.entries));
        assert_eq!(again.trailer, digest.trailer);
    }

    #[test]
    fn damage_is_found() {
        let good = official_sample();
        let mut flipped = good.clone();
        flipped[good.len() - 30] ^= 1;
        for bad in [flipped, good[..good.len() - 25].to_vec(), good[..40].to_vec(), [&good[..], b"x"].concat()] {
            assert!(check(&mut &bad[..]).is_err());
        }
    }

    #[test]
    fn a_name_twice_is_refused() {
        let layout = Layout::new("p", vec![(b"a/b.c".to_vec(), 1), (b"A\\B.c".to_vec(), 1)]).unwrap();
        assert!(layout.digest(|_| Ok(vec![1]), &mut std::io::sink()).is_err());
    }
}
