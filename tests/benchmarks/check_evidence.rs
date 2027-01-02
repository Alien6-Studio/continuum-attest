//! Cost of `attest check` by number of candidate receipts, split into
//! selecting receipts, verifying them and recomputing the workspace.
//!
//! ```text
//! cargo bench --bench check_evidence
//! ```
//!
//! Prints one Markdown row per scenario, median of 15 runs, and asserts the
//! decision of each but no duration: timings describe the machine they were
//! taken on.

#[path = "../support/check_evidence.rs"]
mod check_evidence;

use std::time::{Duration, Instant};

use attest::check::{Measures, Reason};
use check_evidence::Evidence;

const SOURCES: usize = 500;
const RUNS: usize = 15;

fn main() {
    println!("{SOURCES} source files, median of {RUNS} runs, in milliseconds\n");
    println!("| Scenario | Receipts | Selection | Verification | Recomputation | Total | Signatures | Files hashed |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for receipts in [1, 10, 100, 1000] {
        let evidence = Evidence::new(SOURCES);
        evidence.publish("build", 0..receipts);
        let key_of_nobody = "0".repeat(32);

        row("unchanged", receipts, Reason::EvidenceMatches, || {
            evidence.check(&["build"])
        });
        row("no key allowed", receipts, Reason::KeyNotAllowed, || {
            evidence.check_allowing(&["build"], &key_of_nobody)
        });
        let artifact = std::fs::read(evidence.artifact()).unwrap();
        std::fs::remove_file(evidence.artifact()).unwrap();
        row("missing output", receipts, Reason::OutputMissing, || {
            evidence.check(&["build"])
        });
        std::fs::write(evidence.artifact(), artifact).unwrap();
        let source = evidence.workspace().join("src/1.txt");
        std::fs::write(source, "changed").unwrap();
        row("modified input", receipts, Reason::InputModified, || {
            evidence.check(&["build"])
        });

        let evidence = Evidence::new(SOURCES);
        evidence.publish("test", 0..receipts);
        row("no output", receipts, Reason::EvidenceMatches, || {
            evidence.check(&["test"])
        });
    }

    let steps = ["build", "test", "lint", "docs", "audit"];
    let evidence = Evidence::new(SOURCES);
    for step in steps {
        evidence.publish(step, 0..20);
    }
    row("5 steps, same inputs", 100, Reason::EvidenceMatches, || {
        evidence.check(&steps)
    });
}

fn row(
    scenario: &str,
    receipts: u64,
    expected: Reason,
    check: impl Fn() -> (attest::check::Report, Measures),
) {
    let mut samples = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let started = Instant::now();
        let (report, measures) = check();
        let total = started.elapsed();
        assert!(report.steps.iter().all(|step| step.reason == expected));
        samples.push((total, measures));
    }
    let median = |phase: fn(&(Duration, Measures)) -> Duration| {
        let mut durations: Vec<_> = samples.iter().map(phase).collect();
        durations.sort();
        durations[RUNS / 2].as_secs_f64() * 1000.0
    };
    let counts = &samples[0].1;
    println!(
        "| {scenario} | {receipts} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {} |",
        median(|(_, measures)| measures.selection),
        median(|(_, measures)| measures.verification),
        median(|(_, measures)| measures.recomputation),
        median(|(total, _)| *total),
        counts.receipts_verified,
        counts.workspace_files_read,
    );
}
