//! Manual smoke test against the real system: `cargo run -p orvex-core --example smoke`
use orvex_core::{Engine, inspect};
use std::path::Path;

fn main() -> orvex_core::Result<()> {
    for f in [
        r"C:\Windows\System32\notepad.exe", // usually catalog-signed
        r"C:\Windows\System32\kernel32.dll",
        r"C:\Windows\explorer.exe",
        r"C:\Program Files\Git\cmd\git.exe", // third-party signed (if present)
    ] {
        if !Path::new(f).exists() {
            continue;
        }
        let r = inspect::inspect_file(Path::new(f));
        println!(
            "{:<45} {:?} signer={:?} level={:?} score={}",
            f, r.signature.status, r.signature.signer, r.assessment.level, r.assessment.score
        );
    }

    let dir = std::env::temp_dir().join("orvex-smoke");
    let _ = std::fs::remove_dir_all(&dir);
    let engine = Engine::new(&dir)?;

    let t = std::time::Instant::now();
    let (entries, s) = engine.startup_scan()?;
    println!(
        "\nstartup: {} entries in {:?} -> clean {} low {} medium {} high {} critical {}",
        s.total,
        t.elapsed(),
        s.clean,
        s.low,
        s.medium,
        s.high,
        s.critical
    );
    let mut by_source = std::collections::BTreeMap::new();
    for e in &entries {
        *by_source
            .entry(format!("{:?}", e.entry.source))
            .or_insert(0) += 1;
    }
    println!("by source: {by_source:?}");
    for e in entries.iter().filter(|e| e.assessment.score >= 15).take(15) {
        println!(
            "  [{:?} {}] {:?} {} -> {:?}",
            e.assessment.level,
            e.assessment.score,
            e.entry.source,
            e.entry.name,
            e.entry.image_path
        );
        for i in e.assessment.indicators.iter().filter(|i| i.weight > 0) {
            println!("       +{} {}", i.weight, i.title);
        }
    }

    let t = std::time::Instant::now();
    let procs = engine.processes();
    println!(
        "\nprocesses: {} in {:?}; with exe: {}",
        procs.len(),
        t.elapsed(),
        procs.iter().filter(|p| p.exe.is_some()).count()
    );
    let t = std::time::Instant::now();
    let procs2 = engine.processes();
    println!("processes (cached): {} in {:?}", procs2.len(), t.elapsed());
    for p in procs.iter().filter(|p| p.assessment.score >= 15).take(10) {
        println!(
            "  [{:?} {}] {} {:?} :: {}",
            p.assessment.level, p.assessment.score, p.name, p.exe, p.assessment.summary
        );
    }

    let conns = engine.connections();
    println!(
        "\nconnections: {} (established {}, listen {})",
        conns.len(),
        conns.iter().filter(|c| c.state == "ESTABLISHED").count(),
        conns.iter().filter(|c| c.state == "LISTEN").count()
    );
    if let Some(c) = conns.iter().find(|c| c.state == "ESTABLISHED") {
        println!(
            "  sample: {} {}:{} -> {}:{} pid {} {:?}",
            c.protocol,
            c.local_address,
            c.local_port,
            c.remote_address,
            c.remote_port,
            c.pid,
            c.process_name
        );
    }

    let dl = engine.downloads(20);
    println!("\ndownloads inspected: {}", dl.len());
    for r in dl.iter().take(8) {
        println!(
            "  [{:?} {}] {} sig={:?} zone={:?}",
            r.assessment.level,
            r.assessment.score,
            r.file_name,
            r.signature.status,
            r.origin.as_ref().and_then(|o| o.zone_id)
        );
    }

    println!(
        "\nstartup changes on 2nd check: {}",
        engine.check_startup_changes()?.len()
    );
    println!(
        "overview events: {}",
        engine.overview()?.recent_events.len()
    );
    Ok(())
}
