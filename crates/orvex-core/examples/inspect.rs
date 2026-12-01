//! Inspect files from the command line and print the full explanation.
//!
//! `cargo run -p orvex-core --example inspect -- <file> [<file> ...]`
use std::path::Path;

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: inspect <file> [<file> ...]");
        std::process::exit(2);
    }
    for p in paths {
        let r = orvex_core::inspect::inspect_file(Path::new(&p));
        println!("{}", r.path);
        println!(
            "  type={:?} size={} sha256={}",
            r.file_type,
            r.size,
            r.sha256.as_deref().unwrap_or("-")
        );
        println!(
            "  signature={:?} signer={:?} ({})",
            r.signature.status, r.signature.signer, r.signature.detail
        );
        if let Some(o) = &r.origin {
            println!("  origin zone={:?} host={:?}", o.zone_id, o.host_url);
        }
        println!(
            "  => {:?} (score {}): {}",
            r.assessment.level, r.assessment.score, r.assessment.summary
        );
        for i in &r.assessment.indicators {
            println!("     {:+4}  {}", i.weight, i.title);
        }
        println!();
    }
}
