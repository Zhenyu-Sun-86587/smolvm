use super::{Sha256, Digest, Worker};
use serde_json::json;

#[test]
fn warm_identity_rejects_rebound_authority_and_projects_only_guest_visible_fields() {
    let mut frame = [7u8; crate::activation_authority::FRAME_SIZE];
    frame[112] = 5;
    frame[113..118].copy_from_slice(b"child");
    let heads = r#"[{"volume_id":"root","head_resource_id":"sealed","next_resource_id":"source-next"}]"#;
    let digest = hex::encode(Sha256::digest(frame));
    let encoded = hex::encode(frame);
    assert_eq!(Worker::warm_identity(&encoded, Some(&digest), heads).unwrap(),
        json!({"machine_id":"07".repeat(16),"hostname":"child","source_volume_id":"root",
               "source_head":"sealed","next_source_head":"source-next"}));
    assert!(Worker::warm_identity(&encoded, None, heads).is_err());
    assert!(Worker::warm_identity(&encoded, Some(&digest), "[]").is_err());
    frame[24] ^= 1;
    assert!(Worker::warm_identity(&hex::encode(frame), Some(&digest), heads).is_err());
}
