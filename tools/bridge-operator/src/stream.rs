//! The witness stream file (`*.stream`) and the size a stream takes in the Ziren guest's input region.
//!
//! File format, as contracts/sp1/pool-s/bls-host/src/main.rs (`stdin_of`), contracts/ziren/pool-s/host/src/main.rs (`stdin_of`),
//! contracts/ziren/pool-s/sp1-exec/src/main.rs and tools/bridge-gen2/exec_dump.rs all decode it, and as
//! contracts/ziren/pool-s/tools/emit_streams_test.rs (`emit_items`) writes it: per item one tag byte, then the value.
//!
//!   0  Vec<u8>   u32 little-endian length, then the bytes
//!   1  u64       8 bytes little-endian
//!   2  u32       4 bytes little-endian
//!   3  u8        1 byte
//!
//! Each item becomes one `stdin.write(&value)` of that type on the host.

use cxfer_core::gate_stream::Item;

/// The Ziren guest's input region: `0x1000_0000 - 0x1_0000` bytes (`ZIREN_INPUT_REGION_BYTES` in
/// contracts/ziren/pool-s/host/src/main.rs).
pub const ZIREN_INPUT_REGION_BYTES: u64 = 0x1000_0000 - 0x1_0000;

pub fn encode(items: &[Item]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(items.iter().map(|i| if let Item::Bytes(b) = i { b.len() + 5 } else { 9 }).sum());
    for it in items {
        match it {
            Item::Bytes(b) => {
                let len = u32::try_from(b.len()).map_err(|_| format!("a stream item of {} bytes does not fit the format's u32 length", b.len()))?;
                out.push(0u8);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(b);
            }
            Item::U64(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Item::U32(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Item::U8(v) => {
                out.push(3);
                out.push(*v);
            }
        }
    }
    Ok(out)
}

/// The inverse of [`encode`]. A file the hosts' decoders would panic on (an unknown tag, a value cut short) is an error.
pub fn decode(stream: &[u8]) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    let mut i = 0usize;
    let take = |i: &mut usize, k: usize| -> Result<&[u8], String> {
        let end = i.checked_add(k).filter(|e| *e <= stream.len()).ok_or_else(|| format!("stream cut short at byte {} (wanted {k} more)", *i))?;
        let b = &stream[*i..end];
        *i = end;
        Ok(b)
    };
    while i < stream.len() {
        let at = i;
        let tag = take(&mut i, 1)?[0];
        items.push(match tag {
            0 => {
                let len = u32::from_le_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
                Item::Bytes(take(&mut i, len)?.to_vec())
            }
            1 => Item::U64(u64::from_le_bytes(take(&mut i, 8)?.try_into().unwrap())),
            2 => Item::U32(u32::from_le_bytes(take(&mut i, 4)?.try_into().unwrap())),
            3 => Item::U8(take(&mut i, 1)?[0]),
            t => return Err(format!("bad stream tag {t} at byte {at}")),
        });
    }
    Ok(items)
}

/// Bytes one item takes in the Ziren guest's input region: the item as the host writes it (its bincode form: a `Vec<u8>` is
/// a u64 length then the bytes, an integer is its own width), rounded up to a multiple of 4. This is the counting of
/// `stdin_of` in contracts/ziren/pool-s/host/src/main.rs (`item.len().next_multiple_of(4)` over `ZKMStdin.buffer`); that
/// file's test `the_region_use_is_the_items_as_written_each_rounded_up_to_four` fixes the four widths (13 -> 16, 8, 4, 1 -> 4).
pub fn ziren_item_bytes(it: &Item) -> u64 {
    match it {
        Item::Bytes(b) => (8 + b.len() as u64).next_multiple_of(4),
        Item::U64(_) => 8,
        Item::U32(_) => 4,
        Item::U8(_) => 4,
    }
}

/// What a whole stream takes in the Ziren guest's input region. The guest can read it iff this is at most
/// [`ZIREN_INPUT_REGION_BYTES`].
pub fn ziren_input_bytes(items: &[Item]) -> u64 {
    items.iter().map(ziren_item_bytes).sum()
}

/// The same count for a byte string held as one `Vec<u8>` item, without building the item.
pub fn ziren_bytes_item(len: usize) -> u64 {
    (8 + len as u64).next_multiple_of(4)
}
