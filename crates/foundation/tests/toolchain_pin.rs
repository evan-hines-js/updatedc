//! One Rust version, declared once.
//!
//! `rust-toolchain.toml` is the declaration: `rustup` reads it for every local `cargo` invocation,
//! and the container builds and the workflows install their toolchain through `rustup` precisely so
//! they track it rather than naming a version of their own.
//!
//! Drift is not loud: a workflow pinned a minor version behind still passes, because its version is
//! installed and then `cargo` silently downloads and uses the one the toolchain file asks for. CI
//! goes on being green while testing on a toolchain nobody chose, and paying for a second toolchain
//! download on every job. So a copy is refused here.
//!
//! This lives in `foundation` because it is a property of the workspace, not of any one crate — the
//! same reason the lexical digest rules live here.

/// Whether a workflow line gives a toolchain a version: `toolchain: 1.95.0`, in a `with:` block or
/// inline as `with: {toolchain: 1.95.0}`. A nightly named through a variable is not a copy.
fn names_a_rust_version(line: &str) -> bool {
    line.split("toolchain:").nth(1).is_some_and(|rest| {
        rest.trim_start_matches([' ', '"', '\''])
            .starts_with(|c: char| c.is_ascii_digit())
    })
}

/// No workflow names a Rust version of its own.
#[test]
fn no_workflow_names_a_rust_version() {
    for copy in [
        "          toolchain: 1.95.0",
        "        with: {toolchain: 1.95.0}",
        "toolchain: \"1.95\"",
    ] {
        assert!(names_a_rust_version(copy), "{copy}");
    }
    assert!(!names_a_rust_version(
        "toolchain: ${{ env.RUST_COVERAGE_TOOLCHAIN }}"
    ));

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("the workflows directory is readable") {
        let path = entry.expect("a readable workflow entry").path();
        let body = std::fs::read_to_string(&path).expect("a readable workflow");
        checked += 1;
        for line in body.lines() {
            assert!(
                !names_a_rust_version(line),
                "{} names a Rust version; run `rustup toolchain install` so rust-toolchain.toml \
                 stays the only declaration:\n  {line}",
                path.display()
            );
        }
    }
    assert!(checked > 0, "found no workflows to check");
}

/// No container build names a Rust version of its own.
///
/// The images install their toolchain with `rustup`, inside the workspace, so `rust-toolchain.toml`
/// selects it. Reintroducing a `FROM rust:<version>` base would restore the copy this removed —
/// and a stale one builds and ships perfectly happily.
#[test]
fn no_dockerfile_names_a_rust_version() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut checked = 0;
    for entry in std::fs::read_dir(&crates).expect("the crates directory is readable") {
        let dir = entry.expect("a readable crate entry").path();
        for file in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = file.path();
            if !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("Dockerfile"))
            {
                continue;
            }
            checked += 1;
            let body = std::fs::read_to_string(&path).expect("a readable Dockerfile");
            for line in body.lines() {
                let trimmed = line.trim_start();
                if trimmed.starts_with('#') {
                    continue; // prose may name the version it replaced
                }
                assert!(
                    !trimmed.contains("FROM rust:"),
                    "{} pins a Rust version in its base image; install the toolchain with rustup \
                     so rust-toolchain.toml stays the only declaration:\n  {line}",
                    path.display()
                );
            }
        }
    }
    assert!(checked > 0, "found no Dockerfiles to check");
}
