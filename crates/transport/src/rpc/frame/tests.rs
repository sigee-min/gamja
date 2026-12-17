use super::*;
use hyper::HeaderMap;

#[test]
fn gjrpc01_header_and_heads_roundtrip_and_tamper_rejection() {
    for qos in [QosTier::P0, QosTier::P1, QosTier::P2] {
        let hdr = FrameHeader::new(
            qos,
            FLAG_RESPONSE | FLAG_ERROR | FLAG_FIN,
            opcode::QUORUM_FENCE,
            42,
            1024,
            512,
        )
        .unwrap();
        let raw = hdr.encode();
        assert_eq!(
            (&raw[0..4], FrameHeader::decode(&raw).unwrap()),
            (&b"GJR1"[..], hdr)
        );
    }
    let cr = FrameHeader::credit(256).encode();
    assert_eq!(FrameHeader::decode(&cr).unwrap(), FrameHeader::credit(256));

    let base = FrameHeader::new(QosTier::P1, 0, opcode::OBJECTS, 1, 10, 0)
        .unwrap()
        .encode();
    let bad_frames = [
        {
            let mut b = cr;
            b[0] = b'X';
            b
        },
        {
            let mut b = base;
            b[4] |= 0b11;
            b
        },
        {
            let mut b = base;
            b[4] |= 0x80;
            b
        },
        {
            let mut b = base;
            b[10..14].copy_from_slice(&((MAX_FRAME_BODY as u32) + 1).to_be_bytes());
            b
        },
        {
            let mut b = base;
            b[6..10].copy_from_slice(&0u32.to_be_bytes());
            b
        },
        {
            let mut b = cr;
            b[10..14].copy_from_slice(&4u32.to_be_bytes());
            b
        },
    ];
    for bad in bad_frames {
        assert!(matches!(
            FrameHeader::decode(&bad),
            Err(Error::Corruption(_))
        ));
    }

    let mut h = HeaderMap::new();
    h.insert("authorization", "Bearer secret".parse().unwrap());
    h.insert(contracts::headers::OWNER_EPOCH, "7".parse().unwrap());
    let enc = RequestHead::encode_parts("/v1/objects/write", Some(12345), &h).unwrap();
    let (req, consumed) = RequestHead::decode(&enc).unwrap();
    assert_eq!(consumed, enc.len());
    assert_eq!(req.encode().unwrap(), enc.as_ref());
    let mut bad_req = req;
    bad_req.path = "/v1/objects?bad=1".into();
    assert!(bad_req.encode().is_err());

    let mut rh = HeaderMap::new();
    rh.insert("x-gamja-trace-id", "99".parse().unwrap());
    let er = ResponseHead::encode_parts(200, &rh).unwrap();
    let (resp, consumed) = ResponseHead::decode(&er).unwrap();
    assert_eq!(consumed, er.len());
    assert_eq!(resp.encode().unwrap(), er.as_ref());
}
