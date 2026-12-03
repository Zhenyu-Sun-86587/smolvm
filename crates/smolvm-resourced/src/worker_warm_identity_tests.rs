use super::{Digest, Sha256, Worker};
use serde_json::json;

const HEADS: &str = r#"[{"volume_id":"root","head_resource_id":"sealed","next_resource_id":"source-next"}]"#;

fn frame(size: usize, header: &[u8; 8]) -> Vec<u8> {
    let mut frame = vec![7u8; size];
    frame[..8].copy_from_slice(header);
    frame[112] = 5;
    frame[113..118].copy_from_slice(b"child");
    frame
}

#[test]
fn warm_identity_projects_guest_fields_only_from_committed_sgi1_and_sgi2_frames() {
    for (size, header) in [(192, b"SGI1\x01\0\0\0"), (256, b"SGI2\x02\0\0\0")] {
        let mut frame = frame(size, header);
        let digest = hex::encode(Sha256::digest(&frame));
        let encoded = hex::encode(&frame);
        assert_eq!(
            Worker::warm_identity(&encoded, Some(&digest), HEADS).unwrap(),
            json!({"machine_id":"07".repeat(16),"hostname":"child","source_volume_id":"root",
                   "source_head":"sealed","next_source_head":"source-next"})
        );
        assert!(Worker::warm_identity(&encoded, None, HEADS).is_err());
        assert!(Worker::warm_identity(&encoded, Some(&digest), "[]").is_err());
        // For SGI2 this byte is in the network extension.
        *frame.last_mut().unwrap() ^= 1;
        assert!(Worker::warm_identity(&hex::encode(frame), Some(&digest), HEADS).is_err());
    }
}

#[test]
fn warm_identity_rejects_invalid_size_or_header_even_with_a_matching_digest() {
    for (size, header) in [
        (191, b"SGI1\x01\0\0\0"),
        (192, b"SGI2\x02\0\0\0"),
        (256, b"SGI1\x01\0\0\0"),
        (256, b"SGI2\x02\0\0\x01"),
    ] {
        let frame = frame(size, header);
        let digest = hex::encode(Sha256::digest(&frame));
        assert!(Worker::warm_identity(&hex::encode(frame), Some(&digest), HEADS).is_err());
    }
}
