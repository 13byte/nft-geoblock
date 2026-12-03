//! Contract: reconcile tiers, policy changes, expiry, drift drills, dataset change and a
//! failing nft, driven through the public `geoblock-ops` API in a private namespace.
//! Invariants: every step leaves the foreign view byte-identical; verdicts are proven with
//! real TCP connections from the peer namespace; nft writes are counted through the shim.

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::{BlockableCountry, CountryCode};
use geoblock_core::duration::DurationSpec;
use geoblock_kernel::foreign::ForeignView;
use geoblock_kernel::nft;
use geoblock_kernel::verify::KernelState;
use geoblock_ops::Code;
use geoblock_ops::{
    ApplyMode, Ctx, ErrorClass, OpsError, PolicyRequest, ReconcileOptions, ReconcileReport,
    VerifyTier, apply_request, doctor, foreign_view, list, reconcile, status,
};
use geoblock_state::runtime::{FIREWALL_DETAIL, FIREWALL_STATUS, LAST_ERROR};
use geoblock_state::{Store, clock};

use crate::support::{Env, Hook, at, enabled, listen, reachable, repo, sh};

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
    let result = apply_request(&env.ctx, &mut log, &req, at(now));
    log.finish(result.is_ok(), None);
    result
}

fn writes(env: &Env) -> usize {
    env.take_nft_calls()
        .iter()
        .filter(|c| c.split(' ').any(|a| a == "-f"))
        .count()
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
        force_full: false,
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
        .apply(
            &[geoblock_state::Mutation::SetAllow(cc("JP"))],
            at(t0),
            None,
        )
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
    let _ = env.take_nft_calls();
    let quick = run(&env, ReconcileOptions::default(), t0);
    assert_tier(&quick, VerifyTier::Quick, ApplyMode::None);
    assert!(!quick.deep.ran);
    assert!(
        env.take_nft_calls().is_empty(),
        "the quick tier must not run nft"
    );

    // Policy change: policy apply, verdict flips.
    let changed = request(&env, allow("US", None), t0).unwrap();
    assert!(changed.changed);
    assert_eq!(
        (changed.apply.tier, changed.apply.mode),
        (VerifyTier::Shallow, ApplyMode::Policy)
    );
    assert_eq!(writes(&env), 1);
    assert!(reachable("198.18.32.10") && reachable("2001:db8:20::10"));
    healthy(&env, t0);
    same_foreign(ctx, &foreign);

    // Temporary allow of DE, then expiry flips it back on the next reconcile.
    let temporary = request(&env, allow("DE", Some(60)), t0).unwrap();
    assert_eq!(temporary.apply.mode, ApplyMode::Policy);
    assert_eq!(temporary.expires_at, Some(at(t0 + 60)));
    assert!(reachable("198.18.80.10"));
    let expired = run(&env, ReconcileOptions::default(), t0 + 120);
    assert_eq!(expired.expired_overrides, 1);
    assert_tier(&expired, VerifyTier::Shallow, ApplyMode::Policy);
    assert!(!reachable("198.18.80.10"));
    let t = t0 + 120;
    same_foreign(ctx, &foreign);
    let _ = env.take_nft_calls();

    // Drift drills.
    let handle = sh(
        "nft -a -s list chain inet geoblock c4_CN | sed -n 's/.* drop # handle \\([0-9]*\\)$/\\1/p'",
    );
    owned(&format!(
        "delete rule inet geoblock c4_CN handle {}",
        handle.trim()
    ));
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    owned("flush chain inet geoblock c4_CN");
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
    owned("delete element inet geoblock src4 '{ 203.0.113.0/24 }'");
    assert_tier(
        &run(&env, ReconcileOptions::default(), t),
        VerifyTier::Shallow,
        ApplyMode::Full,
    );
    healthy(&env, t);
    same_foreign(ctx, &foreign);
    let _ = run(&env, ReconcileOptions::default(), t); // deep stamp of the last full apply
    let _ = env.take_nft_calls();

    // Element swapped keeping the count: invisible to the shallow tier, found by --deep.
    owned("delete element inet geoblock src4 '{ 203.0.113.0/24 }'");
    owned("add element inet geoblock src4 '{ 203.0.113.0/24 : goto c4_JP }'");
    assert!(reachable("203.0.113.10"));
    let blind = run(&env, ReconcileOptions::default(), t);
    assert_tier(&blind, VerifyTier::Shallow, ApplyMode::None);
    assert_eq!(writes(&env), 0);
    let deep = run(&env, forced_deep(), t);
    assert_eq!(deep.deep.matches, Some(false));
    assert!(
        deep.deep.repaired
            && deep
                .deep
                .mismatched
                .contains(&geoblock_core::compile::plan::MapName::Src4),
        "{deep:#?}"
    );
    assert_eq!(writes(&env), 1);
    assert!(!reachable("203.0.113.10"));
    healthy(&env, t);
    let rechecked = status(&env.ctx, at(t)).unwrap();
    assert!(
        rechecked.kernel.deep_at.is_some(),
        "the repair is dumped again in the same run: {rechecked:#?}"
    );

    // The same mismatch with a failing repair: the drift record stays, status is not healthy.
    owned("delete element inet geoblock src4 '{ 203.0.113.0/24 }'");
    owned("add element inet geoblock src4 '{ 203.0.113.0/24 : goto c4_JP }'");
    env.set_nft_failing(true);
    let unrepaired = run(&env, forced_deep(), t);
    env.set_nft_failing(false);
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
        Some(serde_json::json!("deep check: map elements differ: src4"))
    );
    let last_error = store.runtime_get(LAST_ERROR).unwrap();
    assert!(
        last_error
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .is_some_and(|text| text.contains("shim: forced failure")),
        "{last_error:?}"
    );
    drop(store);
    let unproven = status(&env.ctx, at(t)).unwrap();
    assert!(!unproven.healthy, "{unproven:#?}");
    assert_eq!(unproven.kernel.state, KernelState::Unknown, "{unproven:#?}");
    let _ = env.take_nft_calls();
    let healed = run(&env, ReconcileOptions::default(), t);
    assert_tier(&healed, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("203.0.113.10"));
    healthy(&env, t);

    // A repair that does not hold (something swaps the element again after every apply):
    // drift is recorded and the run fails as unhealthy instead of reporting success.
    let swap = format!(
        "{nft} -f - <<'X'\ndelete element inet geoblock src4 {{ 203.0.113.0/24 }}\nadd element inet geoblock src4 {{ 203.0.113.0/24 : goto c4_JP }}\nX\n",
        nft = env.real_nft
    );
    sh(&swap);
    env.hook(Hook::AfterApply, &swap);
    let mut log = env.oplog("reconcile");
    let unverified = reconcile(&env.ctx, &mut log, forced_deep(), at(t));
    log.finish(unverified.is_ok(), None);
    env.unhook(Hook::AfterApply);
    let error = unverified.unwrap_err();
    assert_eq!(error.code(), Code::DeepRepairUnverified, "{error}");
    assert_eq!(error.class(), ErrorClass::Unhealthy);
    assert!(error.to_string().contains("src4"), "{error}");
    let store = Store::open(&ctx.settings).unwrap();
    assert_eq!(
        store.runtime_get(FIREWALL_STATUS).unwrap(),
        Some(serde_json::json!("drift"))
    );
    assert_eq!(
        store.runtime_get(FIREWALL_DETAIL).unwrap(),
        Some(serde_json::json!(
            "deep check after the repair: map elements differ: src4"
        ))
    );
    assert_eq!(
        store.runtime_get("nft_proof").unwrap(),
        Some(serde_json::Value::Null)
    );
    drop(store);
    assert!(!status(&env.ctx, at(t)).unwrap().healthy);
    let _ = env.take_nft_calls();
    let restored = run(&env, ReconcileOptions::default(), t);
    assert_tier(&restored, VerifyTier::None, ApplyMode::Full);
    assert_eq!(restored.deep.matches, Some(true), "{restored:#?}");
    assert!(!reachable("203.0.113.10"));
    healthy(&env, t);

    // A foreign generation change (table added and removed): shallow, no write.
    sh("nft add table ip ngbt_tmp && nft delete table ip ngbt_tmp");
    let _ = env.take_nft_calls();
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

    // Dataset change: full apply.
    let mut dataset_b = DATASET_A.to_vec();
    dataset_b.push(("FR", &["198.18.112.0/24", "2001:db8:70::/48"]));
    env.publish(&dataset_b, "b", at(t));
    let switched = run(&env, ReconcileOptions::default(), t);
    assert_tier(&switched, VerifyTier::None, ApplyMode::Full);
    assert!(!reachable("198.18.112.10"));
    healthy(&env, t);
    same_foreign(ctx, &foreign);

    // A failing nft: saved, not applied; the previous table stays; last_error is recorded.
    let before = fingerprint(ctx);
    env.set_nft_failing(true);
    let block = PolicyRequest::Block {
        country: BlockableCountry::new(cc("US")).unwrap(),
        duration: None,
        reason: String::new(),
    };
    let error = request(&env, block, t).unwrap_err();
    assert_eq!(error.class(), ErrorClass::SavedNotApplied, "{error}");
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
    env.set_nft_failing(false);
    let healed = run(&env, ReconcileOptions::default(), t);
    assert_tier(&healed, VerifyTier::Shallow, ApplyMode::Policy);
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
    eprintln!("ok: tiers, drills, expiry, dataset change, failing nft, independent readback");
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
    let _ = env.take_nft_calls();
    let commit = |name: &str| {
        format!(
            "{nft} add table ip {name}\n{nft} delete table ip {name}\n",
            nft = env.real_nft
        )
    };

    // A foreign commit BEFORE the run moves the generation away from the proof; the policy
    // apply is still the only commit after the generation read before the shallow check.
    sh(&commit("ngbt_before"));
    let policy = request(&env, allow("US", None), t).unwrap();
    assert_eq!(
        (policy.apply.tier, policy.apply.mode),
        (VerifyTier::Shallow, ApplyMode::Policy),
        "{policy:#?}"
    );
    assert_eq!(writes(&env), 1);

    // Another commit lands between the shallow check and the policy apply (the shim commits to
    // a foreign table first, once): the policy listing cannot be trusted, a full apply follows.
    env.hook(
        Hook::BeforeApply,
        &format!("{}rm -f \"$0\"\n", commit("ngbt_interleaved")),
    );
    let interleaved = request(&env, allow("DE", None), t).unwrap();
    assert_eq!(
        (interleaved.apply.tier, interleaved.apply.mode),
        (VerifyTier::Shallow, ApplyMode::Full),
        "{interleaved:#?}"
    );
    assert!(
        interleaved
            .apply
            .detail
            .contains("another commit during the policy apply"),
        "{}",
        interleaved.apply.detail
    );
    assert_eq!(writes(&env), 2);
    healthy(&env, t);
    same_foreign(ctx, &foreign);

    // The generation keeps moving while the applied table is read back: no proof is written.
    let before = proof(ctx);
    env.hook(Hook::OnOwnedList, &commit("ngbt_listing"));
    let force = ReconcileOptions {
        deep: false,
        force_full: true,
    };
    let error = reconcile_result(&env, force, t).unwrap_err();
    env.unhook(Hook::OnOwnedList);
    assert_eq!(error.code(), Code::KernelUnhealthy, "{error}");
    assert!(error.to_string().contains("generation moved"), "{error}");
    assert_eq!(
        proof(ctx),
        before,
        "a moving generation must not leave a proof"
    );

    // It moves once: the read-back is repeated and the proof holds the stable generation, so
    // the next run trusts the quick tier.
    env.hook(
        Hook::OnOwnedList,
        &format!("{}rm -f \"$0\"\n", commit("ngbt_listing")),
    );
    let settled = reconcile_result(&env, force, t).unwrap();
    assert_tier(&settled, VerifyTier::None, ApplyMode::Full);
    let quick = run(&env, ReconcileOptions::default(), t);
    assert_tier(&quick, VerifyTier::Quick, ApplyMode::None);
    healthy(&env, t);
    same_foreign(ctx, &foreign);
    eprintln!("ok: interleaved commits");
    let _ = std::fs::remove_dir_all(&env.dir);
}
