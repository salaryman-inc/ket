//! Known Answer Tests (KAT) for RFC 8554 Appendix F and NIST SP 800-208 / RFC 9858 Appendix A,
//! plus multi-level HSS subtree rotation, exhaustion, trust-root lifecycle, and secret-redaction checks.

mod vectors;

use ket_crypto::{
    verify_hss_signature, verify_lms_release_against_pinned_roots, verify_lms_release_attestation,
    verify_release_rotation_attestation, HssLevelParam, HssParams, LmotsAlgorithm, LmsAlgorithm,
    LmsHashAlgorithm, LmsReleaseKeyPair, LmsTree, ParsedHssPublicKey, ReleaseManifest,
    ReleaseRotationPayload, ReleaseTrustRoot, ReleaseTrustRootStatus,
};
use std::fs;

fn sample_manifest(tag: &str) -> ReleaseManifest {
    ReleaseManifest {
        release_tag: tag.to_string(),
        frontier_id: format!("prod@{tag}"),
        graph_sha512: "a".repeat(128),
        log_tip_sha512: "b".repeat(128),
        issued_at_unix: 1_766_650_000,
        sha512_sums_sha512: None,
    }
}

#[test]
fn verifies_official_rfc8554_appendix_f_test_case_1_l2_hss() {
    let pk = hex::decode(vectors::RFC8554_TC1_PK).unwrap();
    let msg = hex::decode(vectors::RFC8554_TC1_MSG).unwrap();
    let sig = hex::decode(vectors::RFC8554_TC1_SIG).unwrap();

    assert!(verify_hss_signature(&pk, &msg, &sig));

    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 0x01;
    assert!(!verify_hss_signature(&pk, &bad_msg, &sig));

    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 0x80;
    assert!(!verify_hss_signature(&pk, &msg, &bad_sig));

    let mut trailing = sig;
    trailing.push(0x00);
    assert!(!verify_hss_signature(&pk, &msg, &trailing));
}

#[test]
fn verifies_and_reproduces_official_rfc8554_appendix_f_test_case_2_l2_hss() {
    let expected_pk = hex::decode(vectors::RFC8554_TC2_PK).unwrap();
    let msg = hex::decode(vectors::RFC8554_TC2_MSG).unwrap();
    let expected_sig = hex::decode(vectors::RFC8554_TC2_SIG).unwrap();

    assert!(verify_hss_signature(&expected_pk, &msg, &expected_sig));

    let seed0 =
        hex::decode("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439").unwrap();
    let id0: [u8; 16] = hex::decode("d08fabd4a2091ff0a8cb4ed834e74534")
        .unwrap()
        .try_into()
        .unwrap();
    let seed1 =
        hex::decode("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547").unwrap();
    let id1: [u8; 16] = hex::decode("215f83b7ccb9acbcd08db97b0d04dc2b")
        .unwrap()
        .try_into()
        .unwrap();

    let tree0 = LmsTree::from_seed(
        HssLevelParam::new(
            LmsAlgorithm::LmsSha256M32H10,
            LmotsAlgorithm::LmotsSha256N32W4,
        )
        .unwrap(),
        &seed0,
        id0,
    )
    .unwrap();
    let hss_pk = ParsedHssPublicKey {
        levels: 2,
        top: tree0.public_key(),
    };
    assert_eq!(hss_pk.to_wire(), expected_pk);

    let tree1 = LmsTree::from_seed(
        HssLevelParam::new(
            LmsAlgorithm::LmsSha256M32H5,
            LmotsAlgorithm::LmotsSha256N32W8,
        )
        .unwrap(),
        &seed1,
        id1,
    )
    .unwrap();
    let pub1_wire = tree1.public_key().to_wire();

    let c0 =
        hex::decode("3d46bee8660f8f215d3f96408a7a64cf1c4da02b63a55f62c666ef5707a914ce").unwrap();
    let c1 =
        hex::decode("0eb1ed54a2460d512388cad533138d240534e97b1e82d33bd927d201dfc24ebb").unwrap();

    let sig0 = tree0.sign_with_c(3, &pub1_wire, &c0).unwrap();
    let sig1 = tree1.sign_with_c(4, &msg, &c1).unwrap();

    let mut reproduced_sig = Vec::new();
    reproduced_sig.extend_from_slice(&1u32.to_be_bytes());
    reproduced_sig.extend_from_slice(&sig0);
    reproduced_sig.extend_from_slice(&pub1_wire);
    reproduced_sig.extend_from_slice(&sig1);

    assert_eq!(reproduced_sig, expected_sig);
    assert!(verify_hss_signature(&expected_pk, &msg, &reproduced_sig));
}

#[test]
fn verifies_and_reproduces_official_rfc9858_sp800_208_kat_vectors() {
    let cases = [
        (
            "A.1 SHA-256/192 H5 W8",
            vectors::RFC9858_A1_PK,
            vectors::RFC9858_A1_MSG,
            vectors::RFC9858_A1_SIG,
            Some((
                LmsAlgorithm::LmsSha256M24H5,
                LmotsAlgorithm::LmotsSha256N24W8,
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "202122232425262728292a2b2c2d2e2f",
                5u32,
                "0b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3da",
            )),
        ),
        (
            "A.2 SHAKE256/192 H5 W8",
            vectors::RFC9858_A2_PK,
            vectors::RFC9858_A2_MSG,
            vectors::RFC9858_A2_SIG,
            Some((
                LmsAlgorithm::LmsShakeM24H5,
                LmotsAlgorithm::LmotsShakeN24W8,
                "303132333435363738393a3b3c3d3e3f4041424344454647",
                "505152535455565758595a5b5c5d5e5f",
                6u32,
                "84219da9ce9fffb16edb94527c6d10565587db28062deac4",
            )),
        ),
        (
            "A.3 SHAKE256/256 H5 W8",
            vectors::RFC9858_A3_PK,
            vectors::RFC9858_A3_MSG,
            vectors::RFC9858_A3_SIG,
            Some((
                LmsAlgorithm::LmsShakeM32H5,
                LmotsAlgorithm::LmotsShakeN32W8,
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
                "808182838485868788898a8b8c8d8e8f",
                7u32,
                "b82709f0f00e83759190996233d1ee4f4ec50534473c02ffa145e8ca2874e32b",
            )),
        ),
        (
            "A.4 SHA-256/192 H20 W4",
            vectors::RFC9858_A4_PK,
            vectors::RFC9858_A4_MSG,
            vectors::RFC9858_A4_SIG,
            None,
        ),
    ];

    for (label, pk_hex, msg_hex, sig_hex, repro) in cases {
        let pk = hex::decode(pk_hex).unwrap();
        let msg = hex::decode(msg_hex).unwrap();
        let sig = hex::decode(sig_hex).unwrap();
        assert!(verify_hss_signature(&pk, &msg, &sig), "KAT failed: {label}");

        let mut tampered = sig.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(
            !verify_hss_signature(&pk, &msg, &tampered),
            "Tamper check failed: {label}"
        );

        if let Some((lms, lmots, seed_hex, id_hex, q, c_hex)) = repro {
            let seed = hex::decode(seed_hex).unwrap();
            let id: [u8; 16] = hex::decode(id_hex).unwrap().try_into().unwrap();
            let c = hex::decode(c_hex).unwrap();
            let tree = LmsTree::from_seed(HssLevelParam::new(lms, lmots).unwrap(), &seed, id)
                .unwrap();
            let hss_pk = ParsedHssPublicKey {
                levels: 1,
                top: tree.public_key(),
            };
            assert_eq!(hss_pk.to_wire(), pk, "PK mismatch: {label}");

            let lms_sig = tree.sign_with_c(q, &msg, &c).unwrap();
            let mut hss_sig = Vec::with_capacity(4 + lms_sig.len());
            hss_sig.extend_from_slice(&0u32.to_be_bytes());
            hss_sig.extend_from_slice(&lms_sig);
            assert_eq!(hss_sig, sig, "SIG mismatch: {label}");
        }
    }
}

#[test]
fn multilevel_hss_rotates_lower_trees_across_boundary_with_constant_root() {
    let dir = tempfile::tempdir().unwrap();
    for (idx, hash) in [LmsHashAlgorithm::Sha256M32, LmsHashAlgorithm::Shake256M32]
        .into_iter()
        .enumerate()
    {
        let params = HssParams::from_spec(hash, &[5, 5], 4).unwrap();
        assert_eq!(params.total_capacity(), 1024);
        let state_path = dir.path().join(format!("rot-{idx}.json"));
        let mut kp =
            LmsReleaseKeyPair::create_persisted(&state_path, "rot-test", params, false).unwrap();
        let root_pub = kp.public.clone();

        let mut leaf_31_sig = Vec::new();
        let mut leaf_32_sig = Vec::new();

        for i in 0..35u64 {
            let att = kp
                .sign_release_persisted(&state_path, sample_manifest(&format!("v0.1.{i}")))
                .unwrap();
            assert_eq!(att.leaf_index, i);
            assert_eq!(kp.public, root_pub);
            assert!(verify_lms_release_attestation(&root_pub, &att));
            if i == 31 {
                leaf_31_sig = hex::decode(&att.hss_signature_hex).unwrap();
            } else if i == 32 {
                leaf_32_sig = hex::decode(&att.hss_signature_hex).unwrap();
            }
        }

        let top_sig_len = 4 + (4 + 32 + 67 * 32) + 4 + 5 * 32;
        let pub1_leaf31 = &leaf_31_sig[4 + top_sig_len..4 + top_sig_len + 56];
        let pub1_leaf32 = &leaf_32_sig[4 + top_sig_len..4 + top_sig_len + 56];
        assert_ne!(
            pub1_leaf31, pub1_leaf32,
            "Lower-level HSS tree must rotate at leaf 2^5 = 32"
        );
    }

    let l3_params = HssParams::from_spec(LmsHashAlgorithm::Sha256M32, &[5, 5, 5], 2).unwrap();
    assert_eq!(l3_params.total_capacity(), 32_768);
    let l3_path = dir.path().join("l3-key.json");
    let mut l3 =
        LmsReleaseKeyPair::create_persisted(&l3_path, "l3-key", l3_params, false).unwrap();
    let att0 = l3
        .sign_release_persisted(&l3_path, sample_manifest("v3.0.0"))
        .unwrap();
    assert!(verify_lms_release_attestation(&l3.public, &att0));
}

#[test]
fn enforces_exhaustion_low_leaf_warnings_pinned_roots_and_redacts_debug() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("h5-key.json");
    let params = HssParams::from_spec(LmsHashAlgorithm::Sha256M32, &[5], 4).unwrap();
    let mut kp = LmsReleaseKeyPair::create_persisted(&state_path, "h5-root", params, false).unwrap();

    let raw_state = fs::read_to_string(&state_path).unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&raw_state).unwrap();
    let secret_seed = parsed_json["masterSeedHex"].as_str().unwrap();
    assert_eq!(secret_seed.len(), 64);
    let debug_str = format!("{kp:?}");
    assert!(
        !debug_str.contains(secret_seed),
        "Debug output must never leak masterSeedHex"
    );
    assert!(debug_str.contains("[REDACTED]"));

    assert!(kp.low_leaf_warning(Some(16), Some(10)).is_none());
    let mut first_att = None;
    for i in 0..32u64 {
        let att = kp
            .sign_release_persisted(&state_path, sample_manifest(&format!("v1.0.{i}")))
            .unwrap();
        assert_eq!(att.leaf_index, i);
        assert!(verify_lms_release_attestation(&kp.public, &att));
        if i == 0 {
            first_att = Some(att);
        }
        if kp.remaining_leaves() <= 16 {
            assert!(kp.low_leaf_warning(Some(16), Some(10)).is_some());
        }
    }
    assert!(kp.is_exhausted());
    assert_eq!(kp.remaining_leaves(), 0);
    let err = kp
        .sign_release_persisted(&state_path, sample_manifest("v1.0.32"))
        .unwrap_err();
    assert!(err.contains("exhausted"), "{err}");

    let first_att = first_att.unwrap();
    let mut root = ReleaseTrustRoot::active_from_public(&kp.public, 1_766_650_000, None).unwrap();
    assert!(verify_lms_release_against_pinned_roots(std::slice::from_ref(&root), &first_att).is_ok());

    root.status = ReleaseTrustRootStatus::Archived;
    assert!(verify_lms_release_against_pinned_roots(std::slice::from_ref(&root), &first_att).is_ok());

    root.status = ReleaseTrustRootStatus::Revoked;
    let rev_err = verify_lms_release_against_pinned_roots(&[root], &first_att).unwrap_err();
    assert!(rev_err.contains("REVOKED"), "{rev_err}");

    let old_path = dir.path().join("old.json");
    let mut old_kp = LmsReleaseKeyPair::create_persisted(
        &old_path,
        "old-key",
        HssParams::compact_l2(),
        false,
    )
    .unwrap();
    let new_kp =
        LmsReleaseKeyPair::generate_with_params("new-key", HssParams::compact_l2()).unwrap();
    let rot_att = old_kp
        .sign_rotation_persisted(
            &old_path,
            ReleaseRotationPayload {
                previous_key_id: old_kp.public.key_id.clone(),
                previous_hss_public_key_hex: old_kp.public.hss_public_key_hex.clone(),
                new_key_id: new_kp.public.key_id.clone(),
                new_hss_public_key_hex: new_kp.public.hss_public_key_hex.clone(),
                rotated_at_unix: 1_766_650_100,
            },
        )
        .unwrap();
    assert!(verify_release_rotation_attestation(
        &old_kp.public.hss_public_key_hex,
        &rot_att
    ));
    assert!(!verify_release_rotation_attestation(
        &new_kp.public.hss_public_key_hex,
        &rot_att
    ));
}
