//! Scenario 40, a chosen path (design/mesh.md section 8.6, ADR 0038, design/prototype.md section 6): a
//! and b are on the direct path when their desired states choose the relay r2. a moves to it without
//! interrupting traffic and stays although direct is better; when r2 fails, a takes another path, and
//! returns once r2 works again; a restarted daemon starts on it; without the choice the pair is back
//! on direct.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_mesh::status::CandidateStateDoc;
use serde_json::Value;

use super::{
    LabNode, Report, count, diagnose, nett_status, start, start_workload, switches_since, wait_for,
    write_report,
};
use crate::cmd::run;
use crate::material;
use crate::measure::{probe_stats, tcp_stats};
use crate::net::Underlay;
use crate::topology::Topology;

/// A relay candidate that was never used is measured within a quarter of a minute while there is
/// traffic.
const MOVE_LIMIT: Duration = Duration::from_secs(30);
const STAY: Duration = Duration::from_secs(60);
/// About 3 seconds to leave, as in scenario 1.
const LEAVE_LIMIT: Duration = Duration::from_secs(10);
const RETURN_LIMIT: Duration = Duration::from_secs(60);

/// Writes `choice` for the pair into both ends' desired states and has them read it.
fn choose(lab: &super::Lab, ends: [&LabNode; 2], choice: Option<Value>) -> anyhow::Result<()> {
    for (me, peer) in [(ends[0], ends[1]), (ends[1], ends[0])] {
        let file = me.dir.join(nett_mesh::config::DESIRED_FILE);
        let text = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        let mut doc: Value = serde_json::from_slice(&text)?;
        let path = doc["paths"]
            .as_array_mut()
            .and_then(|paths| {
                paths
                    .iter_mut()
                    .find(|p| p["peer"] == peer.node_id.as_str())
            })
            .and_then(Value::as_object_mut)
            .with_context(|| format!("{}'s path to {}", me.name, peer.name))?;
        match &choice {
            Some(choice) => path.insert("choice".to_owned(), choice.clone()),
            None => path.remove("choice"),
        };
        std::fs::write(&file, serde_json::to_vec_pretty(&doc)?)
            .with_context(|| format!("writing {}", file.display()))?;
        let pid = lab.pid(&me.name).context("the node's process")?;
        run("kill", ["-HUP", &pid.to_string()])?;
    }
    Ok(())
}

/// The first switch since `from_ms` to a path `want` matches, with its reason and how long it took.
fn wait_switch(
    node: &LabNode,
    from_ms: u64,
    limit: Duration,
    want: impl Fn(&str) -> bool,
) -> Option<(Duration, String)> {
    let started = Instant::now();
    while started.elapsed() < limit {
        let switches = switches_since(node, from_ms);
        if let Some((_, reason)) = switches.into_iter().find(|(to, _)| want(to)) {
            return Some((started.elapsed(), reason));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

pub fn chosen_path(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let mut lab = start(&topo, &generated, underlay, nett)?;
    let mut report = Report::new("40-chosen-path");
    for node in &generated.nodes {
        wait_for(node, "peers_applied", |ev| count(ev, "peers_applied") > 0)?;
    }
    let node = |name: &str| {
        generated
            .nodes
            .iter()
            .find(|n| n.name == name)
            .with_context(|| format!("node {name}"))
    };
    let (a, b, r2) = (node("a")?, node("b")?, node("r2")?);
    let r2_ip = lab.underlay.public_ipv4("r2").context("r2's address")?;
    let through_r2 = |to: &str| to.starts_with(&format!("relay {r2_ip}:"));
    let (probe_file, tcp_file) = start_workload(&mut lab, "a", "b", b.mesh_ipv4.into(), out)?;
    std::thread::sleep(Duration::from_secs(10));
    let before = switches_since(a, 0);
    report.check(
        "start:direct",
        before.last().is_none_or(|(to, _)| to.starts_with("direct")),
        format!("{before:?}"),
    );

    let chosen_at = now_ms();
    let choice = serde_json::json!({"way": {"relay": r2.node_id}});
    choose(&lab, [a, b], Some(choice))?;
    let moved = wait_switch(a, chosen_at, MOVE_LIMIT, through_r2);
    report.check(
        "chosen:moves-to-the-relay",
        moved.as_ref().is_some_and(|(_, reason)| reason == "chosen"),
        format!("{moved:?}: {:?}", switches_since(a, chosen_at)),
    );
    let on_relay = now_ms();
    std::thread::sleep(STAY);
    let later = switches_since(a, on_relay);
    report.check(
        "chosen:stays-although-direct-works",
        later.is_empty(),
        format!("{later:?}"),
    );
    let gaps = probe_stats(&probe_file, chosen_at, now_ms())?;
    report.check(
        "chosen:no-interruption",
        gaps.max_gap_ms < 1000,
        format!("longest gap {} ms", gaps.max_gap_ms),
    );
    let status = nett_status(nett, a)?;
    let marked: Vec<_> = status
        .peers
        .iter()
        .flat_map(|p| &p.candidates)
        .filter(|c| c.chosen)
        .collect();
    report.check(
        "chosen:status-marks-it",
        marked.len() == 1 && marked[0].state == CandidateStateDoc::Current,
        format!("{marked:?}"),
    );

    let cut_at = now_ms();
    crate::fault::set_link(&lab.underlay, "r2", &crate::fault::Netem::loss(100.0))?;
    let left = wait_switch(a, cut_at, LEAVE_LIMIT, |to| !through_r2(to));
    std::thread::sleep(Duration::from_secs(5));
    let gaps = probe_stats(&probe_file, cut_at, now_ms())?;
    report.check(
        "relay-fails:takes-another-path",
        left.is_some() && gaps.max_gap_ms < 5000,
        format!(
            "{left:?}, longest gap {} ms: {:?}",
            gaps.max_gap_ms,
            switches_since(a, cut_at)
        ),
    );
    let restored_at = now_ms();
    crate::fault::clear_link(&lab.underlay, "r2")?;
    let back = wait_switch(a, restored_at, RETURN_LIMIT, through_r2);
    report.check(
        "relay-works-again:returns-to-it",
        back.as_ref().is_some_and(|(_, reason)| reason == "chosen"),
        format!("{back:?}: {:?}", switches_since(a, restored_at)),
    );
    let tcp = tcp_stats(&tcp_file, chosen_at, now_ms())?;
    report.check(
        "long-connection-never-reset",
        tcp.ended.is_none(),
        format!("{tcp:?}"),
    );

    let restarted_at = now_ms();
    lab.stop("a")?;
    lab.spawn(a, nett)?;
    std::thread::sleep(Duration::from_secs(10));
    let status = nett_status(nett, a)?;
    let path = status
        .peers
        .iter()
        .find(|p| p.id == b.node_id)
        .and_then(|p| p.path.as_ref());
    report.check(
        "restart:starts-on-the-chosen-path",
        path.and_then(|p| p.relay.as_ref())
            .is_some_and(|r| r.id == r2.node_id)
            && !switches_since(a, restarted_at)
                .iter()
                .any(|(to, _)| to.starts_with("direct")),
        format!("{path:?}: {:?}", switches_since(a, restarted_at)),
    );

    let auto_at = now_ms();
    choose(&lab, [a, b], None)?;
    let back = wait_switch(a, auto_at, RETURN_LIMIT, |to| to.starts_with("direct"));
    report.check(
        "auto:returns-to-direct",
        back.as_ref()
            .is_some_and(|(_, reason)| reason == "better_type"),
        format!("{back:?}: {:?}", switches_since(a, auto_at)),
    );
    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}
