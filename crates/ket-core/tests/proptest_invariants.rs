//! Property-based invariant suites for `ket-core` algebraic merging, Merkle hashing,
//! cross-platform path safety, and preview URL validation.

use ket_core::{
    apply_patch_set, classify_op_pair, validate_path_component, validate_preview_url,
    validate_relative_path, Assumption, CausalPatch, Contract, Edge, EdgeKind, GraphOp, KetRepo,
    NodeKind, NodeProjection, QueryKind, SemanticGraph, SemanticNode,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn make_fn(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.to_string(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "ts".to_string(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}()"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: body.to_string(),
        edges: vec![],
        external_imports: vec![],
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
    }
}

fn make_patch(id: &str, author: &str, base_frontier: &str, mutates: Vec<GraphOp>) -> CausalPatch {
    CausalPatch {
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: base_frontier.to_string(),
        parents: vec![],
        assumes: vec![],
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn arb_node_id() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("n0".to_string()),
        Just("n1".to_string()),
        Just("n2".to_string()),
    ]
}

fn arb_module() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("mod_a".to_string()),
        Just("mod_b".to_string()),
        Just("mod_c".to_string()),
    ]
}

fn arb_ident() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("alpha".to_string()),
        Just("beta".to_string()),
        Just("gamma".to_string()),
        Just("delta".to_string()),
    ]
}

fn arb_body() -> impl Strategy<Value = String> {
    (0u8..8).prop_map(|v| format!("export function @{{self}}() {{ return {v}; }}"))
}

fn arb_graph_op() -> impl Strategy<Value = GraphOp> {
    prop_oneof![
        (arb_node_id(), arb_module(), arb_ident(), arb_body()).prop_map(
            |(id, module, name, body)| GraphOp::AddNode {
                node: make_fn(&id, &module, &name, &body),
            }
        ),
        arb_node_id().prop_map(|node_id| GraphOp::RemoveNode { node_id }),
        (arb_node_id(), arb_body()).prop_map(|(node_id, new_body)| GraphOp::MutateBody {
            node_id,
            new_body,
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }),
        (arb_node_id(), arb_ident(), arb_body()).prop_map(|(node_id, sig, new_body)| {
            GraphOp::ChangeContract {
                node_id,
                new_contract: Contract {
                    signature: format!("export function {sig}()"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                new_body,
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }
        }),
        (arb_node_id(), arb_ident()).prop_map(|(node_id, new_name)| GraphOp::RenameSymbol {
            node_id,
            new_name,
        }),
        (arb_node_id(), arb_module(), prop::option::of(Just("src/out.ts".to_string()))).prop_map(
            |(node_id, target_module, target_file_path)| GraphOp::MoveNode {
                node_id,
                target_module,
                target_file_path,
            }
        ),
        (arb_node_id(), any::<bool>(), prop::option::of(-5i64..5)).prop_map(
            |(node_id, exported, order_rank)| GraphOp::SetProjection {
                node_id,
                projection: NodeProjection {
                    exported,
                    order_rank,
                    ..NodeProjection::default()
                },
            }
        ),
        (arb_node_id(), arb_ident(), arb_body()).prop_map(|(node_id, sig, unified_body)| {
            GraphOp::ResolveSuperposition {
                node_id,
                supersedes: vec!["p_old".to_string()],
                unified_contract: Contract {
                    signature: format!("export function {sig}()"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                unified_body,
                unified_edges: vec![],
                unified_symbol_spans: None,
                unified_blob_ref: None,
            }
        }),
    ]
}

fn arb_base_graph() -> SemanticGraph {
    SemanticGraph::new([
        make_fn("n0", "mod_a", "fn0", "export function @{self}() { return 0; }"),
        make_fn("n1", "mod_a", "fn1", "export function @{self}() { return 1; }"),
        make_fn("n2", "mod_b", "fn2", "export function @{self}() { return 2; }"),
    ])
}

fn arb_commuting_op_for_existing() -> impl Strategy<Value = GraphOp> {
    prop_oneof![
        (arb_node_id(), arb_body()).prop_map(|(node_id, new_body)| GraphOp::MutateBody {
            node_id,
            new_body,
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }),
        (arb_node_id(), arb_ident()).prop_map(|(node_id, new_name)| GraphOp::RenameSymbol {
            node_id,
            new_name,
        }),
        (arb_node_id(), arb_module()).prop_map(|(node_id, target_module)| GraphOp::MoveNode {
            node_id,
            target_module,
            target_file_path: None,
        }),
        (arb_node_id(), any::<bool>(), prop::option::of(-3i64..3)).prop_map(
            |(node_id, exported, order_rank)| GraphOp::SetProjection {
                node_id,
                projection: NodeProjection {
                    exported,
                    order_rank,
                    ..NodeProjection::default()
                },
            }
        ),
    ]
}

fn arb_safe_component() -> impl Strategy<Value = String> {
    "[a-z]{3,8}[0-9]{0,2}".prop_filter("must not be windows device or short name", |s| {
        validate_path_component(s).is_ok()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn classify_op_pair_is_symmetric(op1 in arb_graph_op(), op2 in arb_graph_op()) {
        prop_assert_eq!(classify_op_pair(&op1, &op2), classify_op_pair(&op2, &op1));
    }

    #[test]
    fn apply_patch_set_commuting_pairs_are_order_independent(
        op1 in arb_commuting_op_for_existing(),
        op2 in arb_commuting_op_for_existing(),
    ) {
        let base = arb_base_graph();
        let p1 = make_patch("p1", "alice", "F0", vec![op1.clone()]);
        let p2 = make_patch("p2", "bob", "F0", vec![op2.clone()]);

        let ab = apply_patch_set(&base, &[p1.clone(), p2.clone()]);
        let ba = apply_patch_set(&base, &[p2, p1]);

        prop_assert_eq!(
            ab.structural_conflicts.is_empty(),
            ba.structural_conflicts.is_empty(),
            "structural conflict presence must not depend on patch order for ({:?}, {:?})",
            op1,
            op2
        );
        prop_assert_eq!(
            ab.superpositions.iter().map(|s| s.node_id.clone()).collect::<BTreeSet<_>>(),
            ba.superpositions.iter().map(|s| s.node_id.clone()).collect::<BTreeSet<_>>(),
            "superposed node set must not depend on patch order"
        );
        if ab.structural_conflicts.is_empty() && ab.superpositions.is_empty() {
            prop_assert_eq!(&ab.graph, &ba.graph, "clean commuting patches must produce identical graphs");
            prop_assert_eq!(
                ab.graph.merkle_root_hex(),
                ba.graph.merkle_root_hex(),
                "clean commuting patches must produce identical Merkle roots"
            );
        }
    }

    #[test]
    fn apply_patch_set_three_commuting_patches_converge_across_permutations(
        op1 in arb_commuting_op_for_existing(),
        op2 in arb_commuting_op_for_existing(),
        op3 in arb_commuting_op_for_existing(),
    ) {
        let base = arb_base_graph();
        let p1 = make_patch("p1", "a", "F0", vec![op1]);
        let p2 = make_patch("p2", "b", "F0", vec![op2]);
        let p3 = make_patch("p3", "c", "F0", vec![op3]);

        let perms = [
            vec![p1.clone(), p2.clone(), p3.clone()],
            vec![p1.clone(), p3.clone(), p2.clone()],
            vec![p2.clone(), p1.clone(), p3.clone()],
            vec![p2.clone(), p3.clone(), p1.clone()],
            vec![p3.clone(), p1.clone(), p2.clone()],
            vec![p3, p2, p1],
        ];

        let first = apply_patch_set(&base, &perms[0]);
        let first_clean = first.structural_conflicts.is_empty()
            && first.superpositions.is_empty()
            && first.causal_conflicts.is_empty();

        for perm in &perms[1..] {
            let res = apply_patch_set(&base, perm);
            let res_clean = res.structural_conflicts.is_empty()
                && res.superpositions.is_empty()
                && res.causal_conflicts.is_empty();
            prop_assert_eq!(first_clean, res_clean);
            if first_clean {
                prop_assert_eq!(&first.graph, &res.graph);
                prop_assert_eq!(first.graph.merkle_root_hex(), res.graph.merkle_root_hex());
            }
        }
    }

    #[test]
    fn ket_repo_solve_matches_apply_patch_set_for_clean_single_patches(
        op in arb_commuting_op_for_existing(),
    ) {
        let base = arb_base_graph();
        let patch = make_patch("p1", "alice", "F0", vec![op]);

        let expected = apply_patch_set(&base, std::slice::from_ref(&patch));
        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(patch);
        let report = repo.solve(None);

        if expected.structural_conflicts.is_empty()
            && expected.superpositions.is_empty()
            && expected.causal_conflicts.is_empty()
        {
            prop_assert_eq!(report.advanced_patch_ids, vec!["p1".to_string()]);
            prop_assert_eq!(&repo.graph, &expected.graph);
            prop_assert_eq!(repo.graph.merkle_root_hex(), expected.graph.merkle_root_hex());
        } else {
            prop_assert!(report.advanced_patch_ids.is_empty());
        }
    }

    #[test]
    fn merkle_root_is_insertion_order_independent_and_matches_deferred_rehash(
        bodies in prop::collection::vec(arb_body(), 4),
        perm_flip in any::<bool>(),
    ) {
        let nodes = vec![
            make_fn("n0", "m0", "f0", &bodies[0]),
            make_fn("n1", "m0", "f1", &bodies[1]),
            make_fn("n2", "m1", "f2", &bodies[2]),
            make_fn("n3", "m1", "f3", &bodies[3]),
        ];
        let mut rev = nodes.clone();
        if perm_flip {
            rev.reverse();
        } else {
            rev.rotate_left(2);
        }

        let g1 = SemanticGraph::new(nodes);
        let g2 = SemanticGraph::new(rev);
        prop_assert_eq!(g1.merkle_root_hex(), g2.merkle_root_hex());

        let p1 = make_patch(
            "p_mut",
            "a",
            "F0",
            vec![GraphOp::MutateBody {
                node_id: "n0".to_string(),
                new_body: bodies[3].clone(),
                new_edges: vec![Edge {
                    to: "n1".to_string(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let p2 = make_patch(
            "p_ren",
            "b",
            "F0",
            vec![GraphOp::RenameSymbol {
                node_id: "n2".to_string(),
                new_name: "renamed_f2".to_string(),
            }],
        );

        let batch = apply_patch_set(&g1, &[p1.clone(), p2.clone()]);
        let step1 = apply_patch_set(&g1, &[p1]);
        let step2 = apply_patch_set(&step1.graph, &[p2]);
        prop_assert_eq!(batch.graph.merkle_root_hex(), step2.graph.merkle_root_hex());
    }

    #[test]
    fn validate_relative_path_never_panics_and_enforces_structural_invariants(path in ".*") {
        if validate_relative_path(&path).is_ok() {
            prop_assert!(!path.is_empty());
            prop_assert!(!path.starts_with('/'));
            prop_assert!(!path.ends_with('/'));
            prop_assert!(!path.contains('\\'));
            prop_assert!(!path.contains(':'));
            prop_assert!(!path.bytes().any(|b| b < 0x20 || b == 0x7f));
            for seg in path.split('/') {
                prop_assert!(!seg.is_empty());
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
                prop_assert!(!seg.ends_with('.'));
                prop_assert!(!seg.ends_with(' '));
            }
        }
    }

    #[test]
    fn validate_relative_path_rejects_all_protected_and_windows_bypass_variants(
        prefix in arb_safe_component(),
        suffix in arb_safe_component(),
        protected in prop_oneof![
            Just(".git"),
            Just(".GIT"),
            Just(".Git"),
            Just(".ket"),
            Just(".KET"),
            Just(".ket-lens"),
            Just(".KET-LENS"),
            Just("CON"),
            Just("con"),
            Just("NUL"),
            Just("nul.txt"),
            Just("COM1"),
            Just("com9.rs"),
            Just("LPT1"),
            Just("lpt9.json"),
            Just("GIT~1"),
            Just("ket~2"),
            Just("KETLE~1"),
            Just(".."),
            Just("."),
        ],
        trailer in prop_oneof![Just(""), Just("."), Just(" "), Just(". "), Just(" .")],
    ) {
        let joined = format!("{prefix}/{protected}{trailer}/{suffix}");
        prop_assert!(
            validate_relative_path(&joined).is_err(),
            "expected unsafe path '{}' to be rejected",
            joined
        );
    }

    #[test]
    fn validate_relative_path_composition_matches_component_validation(
        a in "[^/]{0,16}",
        b in "[^/]{0,16}",
    ) {
        let joined = format!("{a}/{b}");
        let joined_ok = validate_relative_path(&joined).is_ok();
        let parts_ok = validate_path_component(&a).is_ok() && validate_path_component(&b).is_ok();
        prop_assert_eq!(joined_ok, parts_ok, "mismatch for joined path '{}'", joined);
    }

    #[test]
    fn validate_preview_url_enforces_scheme_sanitization_and_idempotence(raw in ".*") {
        if let Ok(normalized) = validate_preview_url(&raw) {
            prop_assert!(
                normalized.starts_with("http://") || normalized.starts_with("https://"),
                "normalized URL must start with lowercase http(s)://"
            );
            prop_assert!(normalized.len() <= 2048);
            let has_disallowed_char = normalized.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\' | '{' | '}' | '|')
            });
            prop_assert!(!has_disallowed_char);
            prop_assert_eq!(
                validate_preview_url(&normalized),
                Ok(normalized),
                "validate_preview_url must be idempotent"
            );
        }
    }

    #[test]
    fn validate_preview_url_accepts_well_formed_urls(
        scheme in prop_oneof![Just("http"), Just("https"), Just("HTTP"), Just("HTTPS")],
        host in "[a-z0-9]{1,8}(\\.[a-z0-9]{1,6}){0,2}",
        port in prop::option::of(1u16..=65535),
        path in "/[a-zA-Z0-9._~/-]{0,20}",
    ) {
        let port_part = port.map_or_else(String::new, |p| format!(":{p}"));
        let url = format!("{scheme}://{host}{port_part}{path}");
        let res = validate_preview_url(&url);
        prop_assert!(res.is_ok(), "expected valid URL '{}' to pass, got {:?}", url, res);
    }

    #[test]
    fn ket_repo_multi_patch_solve_matches_apply_patch_set_when_clean(
        op1 in arb_commuting_op_for_existing(),
        op2 in arb_commuting_op_for_existing(),
        op3 in arb_commuting_op_for_existing(),
        add_n3 in any::<bool>(),
        add_query_assumption in any::<bool>(),
    ) {
        let base = arb_base_graph();
        let mut p1 = make_patch("p1", "alice", "F0", vec![op1]);
        let p2 = make_patch("p2", "bob", "F0", vec![op2]);
        let mut p3 = make_patch("p3", "carol", "F0", vec![op3]);
        if add_n3 {
            p3.mutates.push(GraphOp::AddNode {
                node: make_fn(
                    "n3",
                    "mod_c",
                    "fn3",
                    "export function @{self}() { return @{n0}(); }",
                ),
            });
        }
        if add_query_assumption {
            p1.assumes.push(Assumption::Query {
                query: QueryKind::ModuleNodes,
                target: "mod_a".to_string(),
                expected_node_ids: vec!["n0".to_string(), "n1".to_string()],
            });
        }

        let batch = vec![p1, p2, p3];
        let direct = apply_patch_set(&base, &batch);
        let direct_clean = direct.structural_conflicts.is_empty()
            && direct.superpositions.is_empty()
            && direct.causal_conflicts.is_empty();

        let mut repo = KetRepo::new(base, vec![]);
        for p in &batch {
            repo.submit_patch(p.clone());
        }
        let report = repo.solve(None);

        if direct_clean {
            prop_assert!(
                report.still_pending_patch_ids.is_empty(),
                "clean batch should have no pending patches, got {:?}",
                report.still_pending_patch_ids
            );
            prop_assert_eq!(&repo.graph, &direct.graph);
            prop_assert_eq!(repo.graph.merkle_root_hex(), direct.graph.merkle_root_hex());
        } else {
            prop_assert!(
                !report.still_pending_patch_ids.is_empty()
                    || !report.active_superpositions.is_empty()
                    || !report.active_causal_conflicts.is_empty(),
                "conflicting batch must not silently land all patches cleanly"
            );
        }
    }

    #[test]
    fn apply_patch_set_with_remove_and_add_never_leaves_dangling_refs_when_clean(
        remove_target in arb_node_id(),
        add_calls_removed in any::<bool>(),
        order_flip in any::<bool>(),
    ) {
        let base = arb_base_graph();
        let p_remove = make_patch(
            "p_rem",
            "alice",
            "F0",
            vec![GraphOp::RemoveNode {
                node_id: remove_target.clone(),
            }],
        );
        let mut new_node = make_fn(
            "n_new",
            "mod_c",
            "freshFn",
            if add_calls_removed {
                "export function @{self}() { return 1; }"
            } else {
                "export function @{self}() { return 2; }"
            },
        );
        if add_calls_removed {
            new_node.edges.push(Edge {
                to: remove_target.clone(),
                kind: EdgeKind::Calls,
            });
        }
        let p_add = make_patch("p_add", "bob", "F0", vec![GraphOp::AddNode { node: new_node }]);

        let patches = if order_flip {
            vec![p_add, p_remove]
        } else {
            vec![p_remove, p_add]
        };
        let res = apply_patch_set(&base, &patches);
        if add_calls_removed {
            prop_assert!(
                !res.structural_conflicts.is_empty(),
                "adding a node with an edge to a concurrently removed node must produce a structural conflict"
            );
        } else {
            prop_assert!(res.structural_conflicts.is_empty());
            prop_assert!(res.graph.get_node("n_new").is_some());
            prop_assert!(res.graph.get_node(&remove_target).is_none());
        }
    }
}
