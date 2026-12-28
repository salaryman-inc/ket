use super::vcs::{checked, History, Repo};
use super::{body, micros, node, patch, Report, Result, Track};
use ket_core::{CausalPatch, Edge, EdgeKind, EnvironmentManager, GraphOp, KetRepo, SemanticGraph};
use ket_crypto::partition_for_excision;
use ket_daemon::{ContentObjectStore, KetWorkspaceServer, McpProfile};
use ket_lang::{LanguageAdapter, RustLanguageAdapter};
use serde_json::json;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum System {
    Ket,
    Git,
    Jj,
}

impl System {
    const fn label(self) -> &'static str {
        match self {
            Self::Ket => "ket",
            Self::Git => "Git",
            Self::Jj => "jj + Mergiraf",
        }
    }
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let mut systems = vec![System::Ket, System::Git];
    if report.options.jj {
        systems.push(System::Jj);
    }
    for size in [5, 20, 50] {
        for system in &systems {
            swarm(report, size, *system)?;
        }
    }
    for system in &systems {
        silent(report, *system)?;
    }
    for system in &systems {
        excision(report, *system)?;
    }
    for system in systems {
        proposals(report, system)?;
    }
    Ok(())
}

fn base(size: usize) -> SemanticGraph {
    SemanticGraph::new(
        (0..size)
            .map(|i| node(i, "main"))
            .chain([node(10_000, "helpers")]),
    )
}

fn mutation(i: usize) -> CausalPatch {
    patch(
        i,
        GraphOp::MutateBody {
            node_id: format!("f{i}"),
            new_body: body(1000 + i),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        },
    )
}

fn revision(
    history: &mut History,
    name: &str,
    mark: usize,
    parent: Option<usize>,
    graph: &SemanticGraph,
) -> Result<()> {
    let modules = RustLanguageAdapter.project(graph)?;
    let files = modules
        .iter()
        .map(|m| (m.file_name.as_str(), m.code.as_str()))
        .collect::<Vec<_>>();
    history.commit(name, mark, parent, &files);
    Ok(())
}

fn siblings(base: &SemanticGraph, patches: &[CausalPatch], system: System) -> Result<Repo> {
    let mut history = History::default();
    revision(&mut history, "base", 1, None, base)?;
    for (i, p) in patches.iter().enumerate() {
        let mut side = base.clone();
        side.apply_op(&p.mutates[0])?;
        revision(&mut history, &p.id, i + 2, Some(1), &side)?;
    }
    Repo::new(&history, &patches[0].id, system == System::Jj)
}

fn project(graph: &SemanticGraph, path: &Path) -> Result<()> {
    for module in RustLanguageAdapter.project(graph)? {
        fs::write(path.join(module.file_name), module.code)?;
    }
    Ok(())
}

fn check_projection(expected: &SemanticGraph, path: &Path) -> Result<()> {
    fn lines(text: &str) -> Vec<&str> {
        let mut result = text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        result.sort_unstable();
        result
    }
    for module in RustLanguageAdapter.project(expected)? {
        let actual = fs::read_to_string(path.join(&module.file_name))?;
        if lines(&actual) != lines(&module.code) {
            return Err(format!("wrong merged definitions in {}", module.file_name).into());
        }
    }
    Ok(())
}

/// Compile the actual two merged modules. Only the stale-caller fixture may fail,
/// and only with the arity diagnostic from rustc.
fn compile(path: &Path, tests: Option<&str>) -> Result<bool> {
    let out = tempfile::tempdir()?;
    let mut source = String::new();
    for module in ["main", "helpers"] {
        let file = format!("{module}.rs");
        fs::copy(path.join(&file), out.path().join(&file))?;
        writeln!(source, "mod {module};")?;
    }
    source.push_str(tests.unwrap_or_default());
    fs::write(out.path().join("check.rs"), source)?;
    let exe = out
        .path()
        .join(format!("verify{}", std::env::consts::EXE_SUFFIX));
    let mut cmd = Command::new("rustc");
    cmd.current_dir(out.path())
        .args(["--edition=2021", "-Awarnings", "check.rs"]);
    if tests.is_some() {
        cmd.arg("--test").arg("-o").arg(&exe);
    } else {
        cmd.args(["--crate-type=lib", "--emit=metadata"]);
    }
    let result = cmd.output()?;
    if tests.is_none()
        && !result.status.success()
        && String::from_utf8_lossy(&result.stderr).contains("error[E0061]")
    {
        return Ok(false);
    }
    checked("rustc", &result)?;
    if tests.is_some() {
        checked(
            "targeted witnesses",
            &Command::new(exe).arg("--test-threads=1").output()?,
        )?;
    }
    Ok(true)
}

fn swarm(report: &mut Report<'_>, n: usize, system: System) -> Result<()> {
    let graph = base(n);
    let mut blocked = 0;
    let mut interventions = 0;
    let mut reapplied = 0usize;
    let mut elapsed = 0.0;
    let batches = [true, false];
    for mixed in batches {
        let start = Instant::now();
        let mut patches = vec![];
        let mut tests = String::new();
        for i in 0..n {
            let (op, target, value) = match if mixed { i % 4 } else { 3 } {
                0 => (
                    GraphOp::AddNode {
                        node: node(n + i, "main"),
                    },
                    format!("main::f{}", n + i),
                    n + i,
                ),
                1 => (
                    GraphOp::RenameSymbol {
                        node_id: format!("f{i}"),
                        new_name: format!("renamed{i}"),
                    },
                    format!("main::renamed{i}"),
                    i,
                ),
                2 => (
                    GraphOp::MoveNode {
                        node_id: format!("f{i}"),
                        target_module: "helpers".into(),
                        target_file_path: None,
                    },
                    format!("helpers::f{i}"),
                    i,
                ),
                _ => (
                    mutation(i).mutates.remove(0),
                    format!("main::f{i}"),
                    1000 + i,
                ),
            };
            patches.push(patch(i, op));
            writeln!(
                tests,
                "#[test] fn w{i}() {{ assert_eq!({target}(), {value}); }}"
            )?;
        }
        let mut expected = graph.clone();
        let before = interventions;
        elapsed += if system == System::Ket {
            let dir = tempfile::tempdir()?;
            ContentObjectStore::open(dir.path())?
                .write_named_checkpoint("genesis", "F0", 0, 0, &graph)?;
            let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)?;
            let candidate = &mut ws.repo;
            for p in &patches {
                expected.apply_op(&p.mutates[0])?;
                candidate.submit_patch(p.clone());
            }
            let result = candidate.solve(None);
            for held in &result.still_pending_patch_ids {
                interventions += 1;
                let p = patches
                    .iter()
                    .find(|p| p.id == *held)
                    .ok_or("unknown held patch")?;
                candidate.withdraw_patch(held);
                candidate.replay_committed_patch(p.clone())?;
                reapplied += 1;
            }
            project(&candidate.graph, dir.path())?;
            check_projection(&expected, dir.path())?;
            compile(dir.path(), Some(&tests))?;
            if candidate.landed_patches.len() != n {
                return Err("incomplete ket batch".into());
            }
            for p in &candidate.landed_patches {
                ws.log.stage(p.clone())?;
            }
            ws.persist_all()?;
            micros(start)
        } else {
            let repo = siblings(&graph, &patches, system)?;
            expected.apply_op(&patches[0].mutates[0])?;
            for (i, p) in patches.iter().enumerate().skip(1) {
                expected.apply_op(&p.mutates[0])?;
                reapplied += 1;
                if repo.reapply(&p.id)? {
                    interventions += 1;
                    project(&expected, &repo.path())?;
                }
                if i + 1 == n {
                    check_projection(&expected, &repo.path())?;
                    compile(&repo.path(), Some(&tests))?;
                }
                repo.commit()?;
            }
            micros(start)
        };
        blocked += usize::from(interventions > before);
    }
    report.row(
        Track::A,
        "Concurrent agents",
        n,
        system.label(),
        json!({
            "batches": batches.len(),
            "blocked_batches": blocked,
            "false_conflict_pct": 100.0 * blocked as f64 / batches.len() as f64,
            "manual_interventions": interventions,
            "reapplications": reapplied,
            "rebase_amplification": reapplied as f64 / (batches.len() * n) as f64,
            "mean_verified_land_us": elapsed / batches.len() as f64
        }),
    );
    Ok(())
}

fn silent(report: &mut Report<'_>, system: System) -> Result<()> {
    let graph = base(1);
    let mut contract = graph.get_node("f0").ok_or("missing f0")?.contract.clone();
    contract.signature = "pub fn f0(x: usize) -> usize".into();
    let change = patch(
        0,
        GraphOp::ChangeContract {
            node_id: "f0".into(),
            new_contract: contract,
            new_body: "pub fn @{self}(x: usize) -> usize { x }".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        },
    );
    let mut caller = node(1, "helpers");
    caller.body = "pub fn @{self}() -> usize { @{f0}() }".into();
    caller.edges.push(Edge {
        to: "f0".into(),
        kind: EdgeKind::Calls,
    });
    let mut stale = patch(1, GraphOp::AddNode { node: caller });
    stale.assumes.push(graph.assume_contract("f0")?);
    let (escaped, catch) = if system == System::Ket {
        let dir = tempfile::tempdir()?;
        let mut broken = graph.clone();
        broken.apply_op(&change.mutates[0])?;
        broken.apply_op(&stale.mutates[0])?;
        project(&broken, dir.path())?;
        if compile(dir.path(), None)? {
            return Err("stale caller unexpectedly compiled".into());
        }
        let mut repo = KetRepo::new(graph, vec![]);
        repo.submit_patch(change);
        repo.submit_patch(stale);
        let result = repo.solve(None);
        project(&repo.graph, dir.path())?;
        let caught = result
            .active_causal_conflicts
            .iter()
            .any(|c| c.patch_id == "p1" && result.still_pending_patch_ids.contains(&c.patch_id));
        (
            !compile(dir.path(), None)? && result.still_pending_patch_ids.is_empty(),
            Some(100 * usize::from(caught)),
        )
    } else {
        let repo = siblings(&graph, &[change, stale], system)?;
        let clean = !repo.merge("p1")?;
        (clean && !compile(&repo.path(), None)?, None)
    };
    report.row(
        Track::A,
        "Stale caller",
        2,
        system.label(),
        json!({
            "broken_cases": 1,
            "escape_pct": 100 * usize::from(escaped),
            "causal_catch_pct": catch
        }),
    );
    Ok(())
}

fn excision(report: &mut Report<'_>, system: System) -> Result<()> {
    let graph = base(56);
    let mut history = History::default();
    revision(&mut history, "base", 1, None, &graph)?;
    let mut expected = graph.clone();
    let mut tip = graph.clone();
    let mut log = vec![];
    for i in 0..56 {
        let mut p = mutation(i);
        if (1..6).contains(&i) {
            p.read_deps.push(format!("f{}", i - 1));
        }
        if i >= 6 {
            expected.apply_op(&p.mutates[0])?;
        }
        tip.apply_op(&p.mutates[0])?;
        revision(&mut history, &p.id, i + 2, Some(i + 1), &tip)?;
        log.push(p);
    }
    let (us, conflicts) = if system == System::Ket {
        let start = Instant::now();
        let part = partition_for_excision(&log, "agent0");
        let mut repo = KetRepo::new(graph, vec![]);
        for p in log.iter().filter(|p| part.clean.contains(&p.id)) {
            repo.replay_committed_patch(p.clone())?;
        }
        let us = micros(start);
        if part.malicious.len() != 1 || part.tainted.len() != 5 || repo.graph != expected {
            return Err("incorrect taint partition or clean replay".into());
        }
        (us, repo.pending_patches.len())
    } else {
        let repo = Repo::new(&history, "p55", system == System::Jj)?;
        let start = Instant::now();
        let conflict = repo.excise("base..p5")?;
        if conflict {
            project(&expected, &repo.path())?;
            repo.commit()?;
        }
        let us = micros(start);
        check_projection(&expected, &repo.path())?;
        (us, usize::from(conflict))
    };
    report.row(
        Track::A,
        "Actor excision",
        56,
        system.label(),
        json!({
            "excision_us": us,
            "manual_conflicts": conflicts,
            "preserved": expected.diff_node_ids(&base(56)).len()
        }),
    );
    Ok(())
}

fn proposals(report: &mut Report<'_>, system: System) -> Result<()> {
    let graph = base(30);
    let mut expected = graph.clone();
    for i in 0..30 {
        expected.apply_op(&mutation(i).mutates[0])?;
    }
    let mut conflicts = 0;
    let mut refreshes = 0;
    let mut us = 0.0;
    let combined_us;
    if system == System::Ket {
        let mut manager = EnvironmentManager::new(graph);
        let mut ids = vec![];
        for i in 0..10 {
            let p = mutation(i);
            ids.push(p.id.clone());
            manager.record_patch(p.clone());
            manager.create_proposal(&p.id, "agent", "prod", vec![p.id.clone()])?;
        }
        for i in 10..30 {
            let mut p = mutation(i);
            p.co_signed = true;
            let start = Instant::now();
            manager.land_in_env("prod", p)?;
            us += micros(start);
            conflicts += manager
                .proposals
                .values()
                .map(|prop| prop.conflict_count)
                .sum::<usize>();
        }
        refreshes = manager
            .proposals
            .values()
            .map(|prop| prop.rebase_count as usize)
            .sum();
        let start = Instant::now();
        let combined = manager.create_proposal("combined", "agent", "prod", ids)?;
        combined_us = micros(start);
        let mut all = manager.environments["prod"].patch_ids.clone();
        all.extend(combined.patch_ids);
        if !combined.clean || manager.materialize_graph(&all)? != expected {
            return Err("incorrect combined ket proposal".into());
        }
    } else {
        let mut history = History::default();
        revision(&mut history, "base", 1, None, &graph)?;
        let mut prod = graph.clone();
        for i in 0..30 {
            let mut g = if i < 10 { graph.clone() } else { prod.clone() };
            g.apply_op(&mutation(i).mutates[0])?;
            revision(
                &mut history,
                &format!("p{i}"),
                i + 2,
                Some(if i <= 10 { 1 } else { i + 1 }),
                &g,
            )?;
            if i >= 10 {
                prod = g;
            }
        }
        let repo = Repo::new(&history, "p29", system == System::Jj)?;
        let branches = (0..10).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let revset = branches.join(" | ");
        for i in 10..30 {
            let prod = format!("p{i}");
            let start = Instant::now();
            if repo.jj {
                repo.jj(&["rebase", "-s", &revset, "-d", &prod])?;
                let statuses = repo.jj(&[
                    "log",
                    "--no-graph",
                    "-r",
                    &format!("({revset}) & children({prod})"),
                    "-T",
                    r#"if(conflict, "X", ".")"#,
                ])?;
                refreshes += statuses.len();
                conflicts += statuses.matches('X').count();
            } else {
                for branch in &branches {
                    conflicts += usize::from(repo.proposal(&prod, branch)?);
                    refreshes += 1;
                }
            }
            us += micros(start);
        }
        let start = Instant::now();
        for branch in &branches {
            if repo.merge(branch)? {
                return Err("combined proposal conflict".into());
            }
            repo.commit()?;
        }
        combined_us = micros(start);
        check_projection(&expected, &repo.path())?;
    }
    if refreshes != 200 {
        return Err(format!("expected 200 refreshes, got {refreshes}").into());
    }
    report.row(
        Track::A,
        "Proposal drift",
        10,
        system.label(),
        json!({
            "prod_updates": 20,
            "refreshes": refreshes,
            "conflicts": conflicts,
            "mean_update_us": us / 20.0,
            "combined_us": combined_us
        }),
    );
    Ok(())
}
