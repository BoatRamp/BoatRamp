//! `id` — sortable unique identifiers (UUIDv7: a 48-bit Unix-millisecond timestamp, then random
//! bits; lexicographic order is creation order).

fn random_bytes() -> [u8; 10] {
    let mut out = [0u8; 10];
    #[cfg(target_arch = "wasm32")]
    {
        let r = crate::raw::wasi::random::random::get_random_bytes(10);
        out.copy_from_slice(&r[..10]);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::getrandom(&mut out).expect("OS randomness");
    }
    out
}

/// A new UUIDv7 as raw bytes.
#[must_use]
pub fn uuid_v7_bytes() -> [u8; 16] {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let r = random_bytes();
    let mut b = [0u8; 16];
    // 48-bit big-endian millisecond timestamp.
    b[..6].copy_from_slice(&(ms as u64).to_be_bytes()[2..]);
    b[6..].copy_from_slice(&r);
    b[6] = (b[6] & 0x0f) | 0x70; // version 7
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    b
}

/// A new UUIDv7, hyphenated lowercase hex (`xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx`).
#[must_use]
pub fn new_v7() -> String {
    let b = uuid_v7_bytes();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn v7_shape_and_order() {
        let a = super::new_v7();
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "7");
        assert!(matches!(&a[19..20], "8" | "9" | "a" | "b"));
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = super::new_v7();
        assert!(b > a, "later ids sort after earlier ones");
    }
}
