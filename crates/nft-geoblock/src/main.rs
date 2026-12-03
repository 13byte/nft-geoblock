//! Contract: process entry point of the `nft-geoblock` binary. Passes the arguments after the
//! program name and the environment to `nft_geoblock::run` and returns its exit code.
//! Must not: contain any logic of its own.

fn main() -> std::process::ExitCode {
    nft_geoblock::run(
        std::env::args_os().skip(1).collect(),
        std::env::vars_os().collect(),
    )
}
