//! Minimal ZIP writer for hostile and ordinary fixtures.
#![allow(dead_code)]
use miniz_oxide::deflate::compress_to_vec;

struct Item {
    name: Vec<u8>,
    method: u16,
    crc: u32,
    packed: usize,
    size: u32,
    offset: u32,
    attributes: u32,
    flags: u16,
}

#[derive(Default)]
pub struct ZipBuilder {
    out: Vec<u8>,
    items: Vec<Item>,
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

impl ZipBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    fn add(mut self, name: &str, method: u16, data: &[u8], packed: &[u8], size: u32) -> Self {
        let offset = self.out.len() as u32;
        let crc = crc32(data);
        self.out.extend(0x0403_4b50u32.to_le_bytes());
        for v in [20u16, 0, method, 0, 0] {
            self.out.extend(v.to_le_bytes());
        }
        for v in [crc, packed.len() as u32, size] {
            self.out.extend(v.to_le_bytes());
        }
        self.out.extend((name.len() as u16).to_le_bytes());
        self.out.extend(0u16.to_le_bytes());
        self.out.extend(name.as_bytes());
        self.out.extend(packed);
        self.items.push(Item { name: name.into(), method, crc, packed: packed.len(), size, offset, attributes: 0, flags: 0 });
        self
    }
    pub fn stored(self, name: &str, data: &[u8]) -> Self {
        self.add(name, 0, data, data, data.len() as u32)
    }
    pub fn deflated(self, name: &str, data: &[u8]) -> Self {
        self.add(name, 8, data, &compress_to_vec(data, 9), data.len() as u32)
    }
    pub fn deflated_claiming(self, name: &str, data: &[u8], size: u32) -> Self {
        self.add(name, 8, data, &compress_to_vec(data, 9), size)
    }
    /// A directory record that points at another entry's data.
    pub fn alias(mut self, name: &str, target: usize) -> Self {
        let t = &self.items[target];
        let item = Item {
            name: name.into(),
            method: t.method,
            crc: t.crc,
            packed: t.packed,
            size: t.size,
            offset: t.offset,
            attributes: 0,
            flags: 0,
        };
        self.items.push(item);
        self
    }
    pub fn symlink(self, name: &str, to: &[u8]) -> Self {
        let mut s = self.stored(name, to);
        s.items.last_mut().unwrap().attributes = 0o120_777 << 16;
        s
    }
    pub fn encrypted(self, name: &str, data: &[u8]) -> Self {
        let mut s = self.stored(name, data);
        s.items.last_mut().unwrap().flags = 1;
        s
    }
    pub fn build(self) -> Vec<u8> {
        let mut out = self.out;
        let start = out.len() as u32;
        for i in &self.items {
            out.extend(0x0201_4b50u32.to_le_bytes());
            for v in [0x0314u16, 20, i.flags, i.method, 0, 0] {
                out.extend(v.to_le_bytes());
            }
            for v in [i.crc, i.packed as u32, i.size] {
                out.extend(v.to_le_bytes());
            }
            for v in [i.name.len() as u16, 0, 0, 0, 0] {
                out.extend(v.to_le_bytes());
            }
            out.extend(i.attributes.to_le_bytes());
            out.extend(i.offset.to_le_bytes());
            out.extend(&i.name);
        }
        let size = out.len() as u32 - start;
        out.extend(0x0605_4b50u32.to_le_bytes());
        for v in [0u16, 0, self.items.len() as u16, self.items.len() as u16] {
            out.extend(v.to_le_bytes());
        }
        out.extend(size.to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }
}

pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    files.iter().fold(ZipBuilder::new(), |z, (n, d)| z.stored(n, d)).build()
}
