//! Contract: `docs/cli-schema.md` is exactly the text `nft-geoblock schema --markdown` generates
//! (the same check as `scripts/check-docs.sh`, run by `cargo test`).
//! Inputs: the committed file at the repository root. Must not: rewrite it.

#![allow(clippy::unwrap_used, clippy::panic)]

#[test]
fn committed_schema_document_is_current() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli-schema.md");
    let committed = std::fs::read_to_string(&path).unwrap();
    let generated = nft_geoblock::schema::markdown::render(&nft_geoblock::schema::document());
    assert!(
        committed == generated,
        "docs/cli-schema.md is stale; run scripts/check-docs.sh --write"
    );
}
