use super::stream::WriteGroupPayloadReader;
use contracts::files::WriteSlice;
use std::io::Read;

#[test]
fn write_group_payload_reader_streams_borrowed_slices_across_chunk_boundaries() {
    let first = b"hello ";
    let empty = b"";
    let second = b"zero-copy ";
    let third = b"world!";
    let ops = [
        WriteSlice {
            inode: 1,
            offset: 0,
            data: first,
            precondition: None,
        },
        WriteSlice {
            inode: 1,
            offset: 6,
            data: empty,
            precondition: None,
        },
        WriteSlice {
            inode: 2,
            offset: 0,
            data: second,
            precondition: None,
        },
        WriteSlice {
            inode: 3,
            offset: 10,
            data: third,
            precondition: None,
        },
    ];

    // Read in odd 5-byte chunks to span slice boundaries and empty entries.
    let mut reader = WriteGroupPayloadReader {
        ops: &ops,
        index: 0,
        offset: 0,
    };
    let mut out = Vec::new();
    let mut chunk = [0u8; 5];
    loop {
        let n = reader.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(out, b"hello zero-copy world!");
}
