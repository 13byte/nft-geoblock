//! Contract: reconcile tiers, policy changes, expiry, drift drills, dataset change, a
//! kernel that refuses the apply, what a full apply compiles the table from (the country index file, or the
//! ranges when the file is missing, damaged or cannot stand for them), that the SSH
//! pre-check judges live sessions by the table in the kernel, and that a deep repair is not
//! held back by one, driven through the public `geoblock-ops` API in a private namespace.
//! Invariants: every step leaves the foreign view byte-identical; verdicts are proven with
//! real TCP connections from the peer namespace; full applies are counted from the operation log,
//! and no `nft` process ever writes (`nft` calls are logged by the shim).

use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::SetName;
use geoblock_core::country::{CountryCode, ProtectedCountries};
use geoblock_core::duration::DurationSpec;
use geoblock_dataset::error::Code as DatasetCode;
use geoblock_kernel::foreign::ForeignView;
use geoblock_kernel::nft;
use geoblock_kernel::sessions::SshSession;
use geoblock_kernel::sessions::fixture::write_live;
use geoblock_kernel::verify::KernelState;
use geoblock_ops::Code;
use geoblock_ops::{
    ApplyMode, Ctx, ErrorClass, OpsError, PolicyRequest, ReconcileOptions, ReconcileReport,
    VerifyTier, apply_request, doctor, foreign_view, list, reconcile, status,
};
use geoblock_state::oplog::OpEvent;
use geoblock_state::runtime::{FIREWALL_DETAIL, FIREWALL_STATUS, LAST_ERROR};
use geoblock_state::{Store, clock};

use crate::support::{Env, HOST4, HOST6, at, enabled, listen, reachable, repo, sh};

pub const DATASET_A: [(&str, &[&str]); 6] = [
    ("AU", &["203.0.113.0/24", "2001:db8:60::/48"]),
    (
        "CN",
        &["198.18.96.0/24", "198.18.97.0/24", "2001:db8:50::/48"],
    ),
    ("DE", &["198.18.80.0/24", "2001:db8:40::/48"]),
    ("JP", &["198.18.64.0/24", "2001:db8:30::/48"]),
    ("KR", &["198.18.16.0/21", "2001:db8:10::/48"]),
    (
        "US",
        &["198.18.32.0/20", "198.18.48.0/24", "2001:db8:20::/48"],
    ),
];

fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap()
}

fn run(env: &Env, options: ReconcileOptions, now: i64) -> ReconcileReport {
    let mut log = env.oplog("reconcile");
    let report = reconcile(&env.ctx, &mut log, options, at(now)).unwrap();
    log.finish(true, None);
    report
}

fn request(
    env: &Env,
    req: PolicyRequest,
    now: i64,
) -> Result<geoblock_ops::MutationReport, OpsError> {
    let mut log = env.oplog("request");
    let result = apply_request(&env.ctx, &mut log, &req, false, at(now));
    log.finish(result.is_ok(), None);
    result
}

/// Full applies since the last call; none of them ran an `nft` that writes.
fn writes(env: &Env) -> usize {
    let calls = env.take_nft_calls();
    let writing = calls.iter().filter(|c| c.split(' ').any(|a| a == "-f"));
    assert_eq!(writing.count(), 0, "{calls:?}");
    env.take_applies()
}

fn fingerprint(ctx: &Ctx) -> Sha256Hex {
    nft::list_owned(&ctx.programs).unwrap().unwrap().fingerprint
}

fn assert_tier(report: &ReconcileReport, tier: VerifyTier, mode: ApplyMode) {
    assert_eq!(
        (report.apply.tier, report.apply.mode),
        (tier, mode),
        "{report:#?}"
    );
}

fn healthy(env: &Env, now: i64) {
    let report = status(&env.ctx, at(now)).unwrap();
    assert!(report.healthy, "{report:#?}");
}

fn same_foreign(ctx: &Ctx, before: &ForeignView) {
    assert_eq!(
        &foreign_view(ctx, false).unwrap(),
        before,
        "the foreign view changed"
    );
}

fn allow(code: &str, duration: Option<u64>) -> PolicyRequest {
    PolicyRequest::Allow {
        country: cc(code),
        duration: duration.map(|seconds| DurationSpec { seconds }),
        reason: "netns".to_owned(),
    }
}

fn forced_deep() -> ReconcileOptions {
    ReconcileOptions {
        deep: true,
        ..ReconcileOptions::default()
    }
}

fn owned(command: &str) {
    sh(&format!("nft {command}"));
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn tiers_drills_and_failures() {
    if !enabled() {
        return;
    }
    let env = Env::new("reconcile");
    let ctx = &env.ctx;
    listen();
    let t0 = clock::now().unix();
    env.publish(&DATASET_A, "a", at(t0));
    let foreign = foreign_view(ctx, false).unwrap();

    // Policy: JP allowed through the store (no apply yet).
    let mut store = Store::open(&ctx.settings).unwrap();
    store
        .apply(&[geoblock_state::Mutation::SetAllow(cc("JP"))], None)
        .unwrap();
    drop(store);

    // First reconcile: full apply, then the first deep check.
    let first = run(&env, ReconcileOptions::default(), t0);
    assert_tier(&first, VerifyTier::None, ApplyMode::Full);
    assert_eq!(
        (first.deep.ran, first.deep.matches),
        (true, Some(true)),
        "{first:#?}"
    );
    assert_eq!(writes(&env), 1);
    healthy(&env, t0);
    same_foreign(ctx, &foreign);
    let open = [
        "198.18.16.10",
        "198.18.64.10",
        "2001:db8:10::10",
        "2001:db8:30::10",
        "10.9.9.9",
    ];
    let closed = [
        "198.18.32.10",
        "198.18.80.10",
        "203.0.113.10",
        "2001:db8:20::10",
        "198.19.1.1",
    ];
    for src in open {
        assert!(reachable(src), "{src} should be reachable");
    }
    for src in closed {
        assert!(!reachable(src), "{src} should be dropped");
    }

    // Second reconcile: quick tier, no nft call at all.
    let _ = writes(&env);
    let quick = run(&env, ReconcileOptions::default(), t0);
    assert_tier(&quick, VerifyTier::Quick, ApplyMode::None);
    assert!(!quick.deep.ran);
    assert!(
        env.take_nft_calls().is_empty(),
        "the quick tier must not run nft"
    );

    // Policy change: the sets hold other ranges, so the table is replaced; verdict flips.
    let changed = request(&env, allow("US", None), t0).unwrap();
    assert!(changed.changed);
    assert_eq!(
        (changed.apply.tier, changed.apply.mode),
        (VerifyTier::None, ApplyMode::Full)
    );
    assert_eq!(writes(&env), 1);
    assert!(reachable("198.18.32.10") && reachable("2001:db8:20::10"));
    healthy(&env, t0);
    same_foreign(ctx, &foreign);

    // Temporary allow of DE, then expiry flips it back on the next reconcile.
    let temporary = request(&env, allow("DE", Some(60)), t0).unwrap();
    assert_eq!(temporary.apply.mode, ApplyMode::Full);
    assert_eq!(temporary.expires_at, Some(at(t0 + 60)));
    assert!(reachable("198.18.80.10"));
    let expired = run(&env, ReconcileOptions::default(), t0 + 120);
    assert_eq!(expired.expired_overrides, 1);
    assert_tier(&expired, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.80.10"));
    let t = t0 + 120;
    same_foreign(ctx, &foreign);
    let _ = writes(&env);

    // Drift drills (allowed now: KR, JP, US; the default is drop).
    let handle = sh(
        "nft -a -s list chain inet geoblock allow4 | sed -n 's/.* accept # handle \\([0-9]*\\)$/\\1/p'",
    );
    owned(&format!(
        "delete rule inet geoblock allow4 handle {}",
        handle.trim()
    ));
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    owned("flush chain inet geoblock allow4");
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    owned("delete table inet geoblock");
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    owned("delete element inet geoblock src4 '{ 198.18.64.0/24 }'");
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    healthy(&env, t);
    same_foreign(ctx, &foreign);
    let _ = run(&env, ReconcileOptions::default(), t); // deep stamp of the last full apply
    let _ = writes(&env);

    // Element swapped keeping the count (JP's range out; in comes one of DE, which is blocked and
    // shares its /16 with KR, or `near4` would keep the exact lookup from finding it): invisible
    // to the shallow tier, found by --deep.
    owned("delete element inet geoblock src4 '{ 198.18.64.0/24 }'");
    owned("add element inet geoblock src4 '{ 198.18.80.0/24 }'");
    assert!(reachable("198.18.80.10"));
    let blind = run(&env, ReconcileOptions::default(), t);
    assert_tier(&blind, VerifyTier::Shallow, ApplyMode::None);
    assert_eq!(writes(&env), 0);
    let deep = run(&env, forced_deep(), t);
    assert_eq!(deep.deep.matches, Some(false));
    assert!(
        deep.deep.repaired && deep.deep.mismatched.contains(&SetName::Src4),
        "{deep:#?}"
    );
    assert_eq!(writes(&env), 1);
    assert!(!reachable("198.18.80.10"));
    healthy(&env, t);
    let rechecked = status(&env.ctx, at(t)).unwrap();
    assert!(
        rechecked.kernel.deep_at.is_some(),
        "the repair is dumped again in the same run: {rechecked:#?}"
    );

    // The same in `near4`, which holds nothing of its own: without the network of KR and JP their
    // packets get the default verdict. The network put in its place keeps the count.
    owned("delete element inet geoblock near4 '{ 198.18.0.0 }'");
    owned("add element inet geoblock near4 '{ 203.0.0.0 }'");
    assert!(!reachable("198.18.16.10"));
    let blind = run(&env, ReconcileOptions::default(), t);
    assert_tier(&blind, VerifyTier::Shallow, ApplyMode::None);
    let deep = run(&env, forced_deep(), t);
    assert!(deep.deep.repaired, "{deep:#?}");
    assert_eq!(deep.deep.mismatched, [SetName::Near4]);
    assert!(reachable("198.18.16.10"));
    healthy(&env, t);

    // And in `full4`: the network of KR and JP, in place of a private one, accepts blocked DE.
    owned("delete element inet geoblock full4 '{ 10.5.0.0 }'");
    owned("add element inet geoblock full4 '{ 198.18.0.0 }'");
    assert!(reachable("198.18.80.10"));
    let blind = run(&env, ReconcileOptions::default(), t);
    assert_tier(&blind, VerifyTier::Shallow, ApplyMode::None);
    let deep = run(&env, forced_deep(), t);
    assert!(deep.deep.repaired, "{deep:#?}");
    assert_eq!(deep.deep.mismatched, [SetName::Full4]);
    assert!(!reachable("198.18.80.10"));
    healthy(&env, t);

    // The same mismatch with a failing repair: the drift record stays, status is not healthy.
    owned("delete element inet geoblock src4 '{ 198.18.64.0/24 }'");
    owned("add element inet geoblock src4 '{ 198.18.80.0/24 }'");
    env.refuse_applies(true);
    let unrepaired = run(&env, forced_deep(), t);
    env.refuse_applies(false);
    assert_eq!(unrepaired.deep.matches, Some(false), "{unrepaired:#?}");
    assert!(!unrepaired.deep.repaired, "{unrepaired:#?}");
    assert!(unrepaired.deep.error_code.is_some(), "{unrepaired:#?}");
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store.runtime_get(FIREWALL_STATUS).unwrap(),
        Some(serde_json::json!("drift"))
    );
    assert_eq!(
        store.runtime_get(FIREWALL_DETAIL).unwrap(),
        Some(serde_json::json!("deep check: set elements differ: src4"))
    );
    let last_error = store.runtime_get(LAST_ERROR).unwrap();
    assert!(
        last_error
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .is_some_and(|text| text.contains("(chain early) failed: errno 7")),
        "{last_error:?}"
    );
    drop(store);
    let unproven = status(&env.ctx, at(t)).unwrap();
    assert!(!unproven.healthy, "{unproven:#?}");
    assert_eq!(unproven.kernel.state, KernelState::Unknown, "{unproven:#?}");
    let _ = writes(&env);
    let healed = run(&env, ReconcileOptions::default(), t);
    assert_tier(&healed, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.80.10"));
    healthy(&env, t);

    // A repair that does not hold (something swaps the element again whenever the applied table
    // is listed; before the apply there is nothing left to swap): drift is recorded and the run
    // fails as unhealthy instead of reporting success.
    let swap = format!(
        "{nft} -f - <<'X'\ndelete element inet geoblock src4 {{ 198.18.64.0/24 }}\nadd element inet geoblock src4 {{ 198.18.80.0/24 }}\nX\n",
        nft = env.real_nft
    );
    sh(&swap);
    env.hook(&swap);
    let mut log = env.oplog("reconcile");
    let unverified = reconcile(&env.ctx, &mut log, forced_deep(), at(t));
    log.finish(unverified.is_ok(), None);
    env.unhook();
    let error = unverified.unwrap_err();
    assert_eq!(error.code(), Code::DeepRepairUnverified, "{error}");
    assert_eq!(error.code().class(), ErrorClass::Unhealthy);
    assert!(error.to_string().contains("src4"), "{error}");
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store.runtime_get(FIREWALL_STATUS).unwrap(),
        Some(serde_json::json!("drift"))
    );
    assert_eq!(
        store.runtime_get(FIREWALL_DETAIL).unwrap(),
        Some(serde_json::json!(
            "deep check after the repair: set elements differ: src4"
        ))
    );
    assert_eq!(
        store.runtime_get("nft_proof").unwrap(),
        Some(serde_json::Value::Null)
    );
    drop(store);
    assert!(!status(&env.ctx, at(t)).unwrap().healthy);
    let _ = writes(&env);
    let restored = run(&env, ReconcileOptions::default(), t);
    assert_tier(&restored, VerifyTier::None, ApplyMode::Full);
    assert_eq!(restored.deep.matches, Some(true), "{restored:#?}");
    assert!(!reachable("198.18.80.10"));
    healthy(&env, t);

    // A foreign generation change (table added and removed): shallow, no write.
    sh("nft add table ip ngbt_tmp && nft delete table ip ngbt_tmp");
    let _ = writes(&env);
    let moved = run(&env, ReconcileOptions::default(), t);
    assert_tier(&moved, VerifyTier::Shallow, ApplyMode::None);
    assert_eq!(writes(&env), 0);
    same_foreign(ctx, &foreign);

    // Doctor is read-only and sees a healthy kernel (deep included).
    let proof_before = Store::open(&ctx.settings)
        .unwrap()
        .runtime_get::<serde_json::Value>("nft_proof")
        .unwrap();
    let report = doctor(ctx, true, at(t));
    assert_eq!(
        report.kernel.state,
        KernelState::Healthy,
        "{:#?}",
        report.kernel
    );
    assert_eq!(
        report.kernel.deep.as_ref().and_then(|d| d.matches),
        Some(true)
    );
    assert_eq!(report.hooks.owned_priority, Some(-5));
    assert!(
        report
            .problems
            .iter()
            .all(|p| !p.code.starts_with("kernel_")),
        "{:#?}",
        report.problems
    );
    let proof_after = Store::open(&ctx.settings)
        .unwrap()
        .runtime_get("nft_proof")
        .unwrap();
    assert_eq!(proof_before, proof_after);

    // Digests that are not the kernel's are a mismatch, unless they are those of another table
    // layout (a table 4.2.0 applied, before the first reconcile of this version).
    let proof = proof_before.unwrap();
    let deep_problems = |proof: &serde_json::Value| -> Vec<String> {
        Store::open(&ctx.settings)
            .unwrap()
            .runtime_set("nft_proof", proof, at(t))
            .unwrap();
        doctor(ctx, true, at(t))
            .problems
            .into_iter()
            .map(|problem| problem.code)
            .filter(|code| code.starts_with("kernel_deep_"))
            .collect()
    };
    let mut other = proof.clone();
    other["elements"]["src4"]["sha256"] = "e".repeat(64).into();
    assert_eq!(deep_problems(&other), ["kernel_deep_mismatch"]);
    other["layout"] = 2.into();
    assert_eq!(deep_problems(&other), ["kernel_deep_unavailable"]);
    assert!(deep_problems(&proof).is_empty());

    // Dataset change: full apply.
    let mut dataset_b = DATASET_A.to_vec();
    dataset_b.push(("FR", &["198.18.112.0/24", "2001:db8:70::/48"]));
    env.publish(&dataset_b, "b", at(t));
    let switched = run(&env, ReconcileOptions::default(), t);
    assert_tier(&switched, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.112.10"));
    healthy(&env, t);
    same_foreign(ctx, &foreign);

    // A refused apply: saved, not applied; the previous table stays; last_error is recorded.
    let before = fingerprint(ctx);
    env.refuse_applies(true);
    let block = PolicyRequest::Block {
        country: cc("US"),
        duration: None,
        reason: String::new(),
    };
    let error = request(&env, block, t).unwrap_err();
    assert_eq!(error.code().class(), ErrorClass::SavedNotApplied, "{error}");
    assert_eq!(fingerprint(ctx), before);
    assert!(
        reachable("198.18.32.10"),
        "the previous table must still allow US"
    );
    let failed = status(&env.ctx, at(t)).unwrap();
    assert!(
        !failed.healthy && failed.last_error.is_some(),
        "{failed:#?}"
    );
    let recorded = Store::open(&ctx.settings)
        .unwrap()
        .runtime_get(FIREWALL_STATUS)
        .unwrap();
    assert_eq!(recorded, Some(serde_json::json!("drift")));
    env.refuse_applies(false);
    let healed = run(&env, ReconcileOptions::default(), t);
    assert_tier(&healed, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.32.10"));
    let fine = status(&env.ctx, at(t)).unwrap();
    assert!(fine.healthy && fine.last_error.is_none(), "{fine:#?}");
    same_foreign(ctx, &foreign);

    // An independent reader (stdlib sqlite3, the documented schema) computes the same effective
    // rules from the database this tool wrote.
    let rust: Vec<String> = list(ctx, at(t))
        .unwrap()
        .iter()
        .map(|row| format!("{}={}", row.code, row.action.as_str()))
        .collect();
    let python = sh(&format!(
        "python3 {repo}/tests/netns/ops/state_reader.py {db} {now}",
        repo = repo().display(),
        db = ctx.settings.db_path.display(),
        now = at(t).format_iso(),
    ));
    let mut rust_sorted = rust;
    rust_sorted.sort();
    assert_eq!(python.trim(), rust_sorted.join(","));
    eprintln!("ok: tiers, drills, expiry, dataset change, refused apply, independent readback");
    let _ = std::fs::remove_dir_all(&env.dir);
}

fn reconcile_result(
    env: &Env,
    options: ReconcileOptions,
    now: i64,
) -> Result<ReconcileReport, OpsError> {
    let mut log = env.oplog("reconcile");
    let result = reconcile(&env.ctx, &mut log, options, at(now));
    log.finish(result.is_ok(), None);
    result
}

fn proof(ctx: &Ctx) -> Option<serde_json::Value> {
    Store::open(&ctx.settings)
        .unwrap()
        .runtime_get("nft_proof")
        .unwrap()
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn interleaved_commits() {
    if !enabled() {
        return;
    }
    let env = Env::new("interleaved");
    let ctx = &env.ctx;
    let t = clock::now().unix();
    env.publish(&DATASET_A, "a", at(t));
    let foreign = foreign_view(ctx, false).unwrap();
    let first = run(&env, ReconcileOptions::default(), t);
    assert_tier(&first, VerifyTier::None, ApplyMode::Full);
    let _ = writes(&env);
    let commit = |name: &str| {
        format!(
            "{nft} add table ip {name}\n{nft} delete table ip {name}\n",
            nft = env.real_nft
        )
    };

    // A foreign commit BEFORE the run moves the generation away from the proof; a policy
    // change replaces the table whatever the generation.
    sh(&commit("ngbt_before"));
    let policy = request(&env, allow("US", None), t).unwrap();
    assert_eq!(
        (policy.apply.tier, policy.apply.mode),
        (VerifyTier::None, ApplyMode::Full),
        "{policy:#?}"
    );
    assert_eq!(writes(&env), 1);

    // Another commit lands right before the apply (the shim commits to a foreign table, once,
    // at the version check that precedes the transaction): the replace is one transaction of its own,
    // verified by its read-back.
    env.hook(&format!("{}rm -f \"$0\"\n", commit("ngbt_interleaved")));
    let interleaved = request(&env, allow("DE", None), t).unwrap();
    assert_eq!(
        (interleaved.apply.tier, interleaved.apply.mode),
        (VerifyTier::None, ApplyMode::Full),
        "{interleaved:#?}"
    );
    assert_eq!(writes(&env), 1);
    healthy(&env, t);
    same_foreign(ctx, &foreign);

    // The generation keeps moving while the applied table is read back: no proof is written.
    let before = proof(ctx);
    env.hook(&commit("ngbt_listing"));
    let force = ReconcileOptions {
        force_full: true,
        ..ReconcileOptions::default()
    };
    let error = reconcile_result(&env, force, t).unwrap_err();
    env.unhook();
    assert_eq!(error.code(), Code::KernelUnhealthy, "{error}");
    assert!(error.to_string().contains("generation moved"), "{error}");
    assert_eq!(
        proof(ctx),
        before,
        "a moving generation must not leave a proof"
    );

    // It moves once, at the listing after the apply (the first hook runs before it): the
    // read-back is repeated and the proof holds the stable generation, so the next run trusts
    // the quick tier.
    let seen = env.dir.join("listed");
    env.hook(&format!(
        "if [[ -e {seen} ]]; then\n{commit}rm -f \"$0\"\nelse touch {seen}; fi\n",
        seen = seen.display(),
        commit = commit("ngbt_listing"),
    ));
    let settled = reconcile_result(&env, force, t).unwrap();
    assert_tier(&settled, VerifyTier::None, ApplyMode::Full);
    let quick = run(&env, ReconcileOptions::default(), t);
    assert_tier(&quick, VerifyTier::Quick, ApplyMode::None);
    healthy(&env, t);
    same_foreign(ctx, &foreign);
    eprintln!("ok: interleaved commits");
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// The `source` of the last `load_dataset` event of the operation log.
fn last_source(env: &Env) -> String {
    let text = std::fs::read_to_string(&env.ctx.settings.ops_log_file).unwrap();
    let event = text
        .lines()
        .map(|line| serde_json::from_str::<OpEvent>(line).unwrap())
        .rfind(|event| event.step == "load_dataset")
        .unwrap();
    assert!(event.ok, "{event:?}");
    event.detail["source"].as_str().unwrap().to_owned()
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_full_apply_reads_the_index_or_the_ranges() {
    if !enabled() {
        return;
    }
    let env = Env::new("source");
    let ctx = &env.ctx;
    listen();
    let t = clock::now().unix();
    let force = ReconcileOptions {
        force_full: true,
        ..ReconcileOptions::default()
    };
    // One forced full apply: where it read the dataset, and its steps from there on.
    let apply = || {
        let report = run(&env, force, t);
        assert_tier(&report, VerifyTier::None, ApplyMode::Full);
        let steps: Vec<String> = report.apply.steps.into_iter().map(|s| s.name).collect();
        let first = steps.iter().position(|s| s == "load_dataset").unwrap();
        (last_source(&env), steps[first..].join(" "))
    };
    let from_index = (
        "index".to_owned(),
        "load_dataset compile render nft_apply verify record".to_owned(),
    );
    let from_ranges = (
        "ranges".to_owned(),
        "load_dataset index compile render nft_apply verify record".to_owned(),
    );
    let bundle = |file: &str| {
        std::fs::canonicalize(&ctx.settings.dataset_current)
            .unwrap()
            .join(file)
    };

    // The publication left the index: the ranges are not read, damaged or not.
    env.publish(&DATASET_A, "a", at(t));
    let foreign = foreign_view(ctx, false).unwrap();
    assert_eq!(apply(), from_index);
    let table = fingerprint(ctx);
    let (index, ranges) = (bundle("country-index.bin"), bundle("country-ranges.json"));
    let (good_index, good_ranges) = (
        std::fs::read(&index).unwrap(),
        std::fs::read(&ranges).unwrap(),
    );
    std::fs::write(&ranges, b"{\"countries\":").unwrap();
    assert_eq!(apply(), from_index);
    assert_eq!(fingerprint(ctx), table);
    assert!(reachable("198.18.16.10") && !reachable("198.18.32.10"));
    healthy(&env, t);

    // Neither can be used: the apply fails before the kernel is asked and the table stays.
    std::fs::write(&index, b"damaged").unwrap();
    let _ = writes(&env);
    let error = reconcile_result(&env, force, t).unwrap_err();
    assert_eq!(
        error.code(),
        Code::Dataset(DatasetCode::InvalidBundle),
        "{error}"
    );
    assert_eq!(writes(&env), 0);
    assert_eq!(fingerprint(ctx), table);
    assert!(reachable("198.18.16.10") && !reachable("198.18.32.10"));
    std::fs::write(&ranges, &good_ranges).unwrap();

    // Without a usable index the ranges give the same table and the index is written again,
    // for the next apply.
    for damage in ["damaged", "missing"] {
        if damage == "missing" {
            std::fs::remove_file(&index).unwrap();
        }
        assert_eq!(apply(), from_ranges, "{damage}");
        assert_eq!(fingerprint(ctx), table, "{damage}");
        assert_eq!(std::fs::read(&index).unwrap(), good_index, "{damage}");
        assert_eq!(apply(), from_index, "{damage}");
        assert_eq!(fingerprint(ctx), table, "{damage}");
    }

    // CN, blocked, lists a network of KR too: the index names CN for it, the policy accepts
    // it. Every apply of this dataset reads the ranges.
    let mut overlapping = DATASET_A.to_vec();
    overlapping[1] = (
        "CN",
        &["198.18.16.0/24", "198.18.96.0/24", "2001:db8:50::/48"],
    );
    env.publish(&overlapping, "overlap", at(t));
    for _ in 0..2 {
        assert_eq!(apply(), from_ranges);
        assert!(reachable("198.18.16.10") && !reachable("198.18.96.10"));
    }
    healthy(&env, t);
    same_foreign(ctx, &foreign);
    eprintln!("ok: a full apply from the index, from the ranges, from neither");
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// `status` and `doctor` take no lock: a policy change may replace the table, and its proof,
/// after they read the proof and before they look at the kernel. That table is healthy; one
/// that somebody edits right after the change is not.
#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_report_taken_during_an_apply_shows_drift_only_when_there_is_one() {
    type Seen = (KernelState, String);
    if !enabled() {
        return;
    }
    let env = Env::new("report-race");
    let ctx = &env.ctx;
    let t = clock::now().unix();
    env.publish(&DATASET_A, "a", at(t));
    run(&env, ReconcileOptions::default(), t);
    healthy(&env, t);
    let (inside, go) = (env.dir.join("inside"), env.dir.join("go"));
    sh(&format!("mkfifo {}", go.display()));
    // Runs `change` while `report`, which has read the proof, waits for its first listing of the
    // owned table.
    let during = |report: &(dyn Fn() -> Seen + Sync), change: &dyn Fn()| -> Seen {
        env.hook(&format!(
            "rm -f \"$0\"; touch {}; cat {}\n",
            inside.display(),
            go.display()
        ));
        std::thread::scope(|scope| {
            let report = scope.spawn(report);
            crate::support::eventually("the listing of the report", || inside.exists());
            change();
            // The hook ends when the pipe it reads was opened and closed.
            std::fs::write(&go, b"").unwrap();
            std::fs::remove_file(&inside).unwrap();
            report.join().unwrap()
        })
    };
    let change = |code: &str| {
        let changed = request(&env, allow(code, None), t).unwrap();
        assert_eq!(changed.apply.mode, ApplyMode::Full);
    };
    let edit = || owned("add rule inet geoblock input counter");
    let status = || {
        let kernel = status(ctx, at(t)).unwrap().kernel;
        (kernel.state, kernel.detail)
    };
    let doctor = || {
        let report = doctor(ctx, true, at(t));
        let deep = report.kernel.deep.unwrap();
        assert_eq!(deep.matches, Some(true), "{deep:?}");
        (report.kernel.state, report.kernel.detail)
    };

    let changed = [
        during(&status, &|| change("JP")),
        during(&doctor, &|| change("US")),
    ];
    healthy(&env, t);
    let edited = [
        during(&status, &|| {
            change("DE");
            edit();
        }),
        during(&doctor, &|| {
            change("AU");
            edit();
        }),
        // Nothing but the edit: the proof is the one the report has read.
        during(&status, &edit),
    ];
    let _ = std::fs::remove_dir_all(&env.dir);
    for (state, detail) in changed {
        assert_eq!(state, KernelState::Healthy, "{detail}");
    }
    for (state, detail) in edited {
        assert_eq!(state, KernelState::Drift, "{detail}");
        assert!(detail.contains("fingerprint"), "{detail}");
        assert!(!detail.contains("marker"), "an older proof: {detail}");
    }
}

/// The addresses an `ssh_lockout` refusal names.
fn locked_out(error: &OpsError) -> Vec<&str> {
    let OpsError::SshLockout { sessions, .. } = error else {
        panic!("{error}");
    };
    sessions.iter().map(|s| s.address.as_str()).collect()
}

/// The stored policy no longer allows US, the table still does, in both families: an unrelated
/// command would be the one that shuts the sessions out. A table that cannot be judged counts as
/// accepting them, which never keeps a run without sessions from replacing it.
#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_session_is_judged_by_the_table_in_the_kernel() {
    if !enabled() {
        return;
    }
    let env = Env::new("in-force");
    listen();
    let t = clock::now().unix();
    env.publish(&DATASET_A, "a", at(t));
    request(&env, allow("US", Some(60)), t).unwrap();
    let sources = ["198.18.32.5", "2001:db8:20::5", "198.18.80.5"];
    let session = |client: &str| SshSession {
        client: client.parse().unwrap(),
        client_port: 50_000,
        server: if client.contains(':') { HOST6 } else { HOST4 }
            .parse()
            .unwrap(),
        server_port: 22,
    };
    write_live(&env.ctx.settings.proc_dir, &sources.map(session)).unwrap();
    let before = fingerprint(&env.ctx);
    let error = request(&env, allow("JP", None), t + 120).unwrap_err();
    // DE is dropped by the table in force already.
    assert_eq!(locked_out(&error), sources[..2]);
    assert_eq!(fingerprint(&env.ctx), before);
    assert!(reachable("198.18.32.10") && reachable("2001:db8:20::10"));

    // The kernel is asked only when the new table would drop a session.
    std::fs::remove_dir_all(&env.ctx.settings.proc_dir).unwrap();
    write_live(&env.ctx.settings.proc_dir, &[session("198.18.16.5")]).unwrap();
    let _ = env.take_nft_calls();
    request(&env, allow("JP", None), t + 120).unwrap();
    let calls = env.take_nft_calls();
    // An apply lists the table once; the check would have done so, too, and asked for the set
    // elements.
    assert_eq!(calls, ["--version", "-s -t list table inet geoblock"]);

    // A table of layout 3, as the first command after an upgrade from 5.0.1 finds it, is asked
    // like one of this version; the stored temporary rule for US has expired again.
    request(&env, allow("US", Some(60)), t + 120).unwrap();
    assert!(reachable("198.18.32.10"));
    sh(
        "{ echo 'delete table inet geoblock'; nft -s list table inet geoblock | sed 's/ layout=4\"/ layout=3\"/'; } | nft -f -",
    );
    let listing = nft::list_owned(&env.ctx.programs).unwrap().unwrap();
    assert_eq!(nft::markers(&listing.text).layout, Some(3));
    std::fs::remove_dir_all(&env.ctx.settings.proc_dir).unwrap();
    write_live(&env.ctx.settings.proc_dir, &sources.map(session)).unwrap();
    let error = request(&env, allow("AU", None), t + 240).unwrap_err();
    assert_eq!(locked_out(&error), sources[..2]);
    assert!(reachable("198.18.32.10") && !reachable("198.18.80.10"));

    // A table of a layout this version does not know may accept every one of them.
    sh(
        "{ echo 'delete table inet geoblock'; nft -s list table inet geoblock | sed 's/ layout=3\"/ layout=99\"/'; } | nft -f -",
    );
    let unknown = fingerprint(&env.ctx);
    let error = request(&env, allow("AU", None), t + 240).unwrap_err();
    let mut named = locked_out(&error);
    named.sort_unstable();
    assert_eq!(named, ["198.18.32.5", "198.18.80.5", "2001:db8:20::5"]);
    assert!(error.to_string().contains("layout 99"), "{error}");
    assert_eq!(fingerprint(&env.ctx), unknown);

    // Other protected countries make the check due in `reconcile` too. It holds back the
    // operator whose session comes from the country that loses its protection, and never the
    // timer, which sees no session.
    let mut ctx = env.ctx.clone();
    ctx.settings.protected = ProtectedCountries::new([cc("US")]).unwrap();
    std::fs::remove_dir_all(&ctx.settings.proc_dir).unwrap();
    write_live(&ctx.settings.proc_dir, &[session("198.18.16.5")]).unwrap();
    let mut log = env.oplog("reconcile");
    let options = ReconcileOptions::default();
    let error = reconcile(&ctx, &mut log, options, at(t + 240)).unwrap_err();
    assert_eq!(locked_out(&error), ["198.18.16.5"]);
    assert!(error.to_string().contains("layout 99"), "{error}");
    assert_eq!(fingerprint(&env.ctx), unknown);
    std::fs::remove_dir_all(&ctx.settings.proc_dir).unwrap();
    let applied = reconcile(&ctx, &mut log, options, at(t + 240)).unwrap();
    log.finish(true, None);
    assert_tier(&applied, VerifyTier::None, ApplyMode::Full);
    assert!(reachable("198.18.32.10") && !reachable("198.18.16.10"));
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// A repair replaces a table found to differ and drops the proof first, so the SSH pre-check
/// would be due: a session that only the damage lets in must not keep the damage.
#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_deep_repair_is_not_held_back_by_a_live_session() {
    if !enabled() {
        return;
    }
    let mut env = Env::new("repair-session");
    env.ctx.settings.protected = ProtectedCountries::new([cc("US")]).unwrap();
    listen();
    let t = clock::now().unix();
    env.publish(&DATASET_A, "a", at(t));
    let first = run(&env, ReconcileOptions::default(), t);
    assert_tier(&first, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.16.10"));

    // The same number of elements, KR's range in place of US's; an operator logs in there.
    owned("delete element inet geoblock src4 '{ 198.18.32.0-198.18.48.255 }'");
    owned("add element inet geoblock src4 '{ 198.18.16.0/21 }'");
    assert!(reachable("198.18.16.10"));
    let session = SshSession {
        client: "198.18.16.5".parse().unwrap(),
        client_port: 50_000,
        server: HOST4.parse().unwrap(),
        server_port: 22,
    };
    write_live(&env.ctx.settings.proc_dir, &[session]).unwrap();
    let repaired = run(&env, forced_deep(), t);
    assert!(repaired.deep.repaired, "{repaired:#?}");
    assert!(repaired.deep.error.is_none(), "{repaired:#?}");
    assert!(!reachable("198.18.16.10"));
    healthy(&env, t);
    let _ = std::fs::remove_dir_all(&env.dir);
}
