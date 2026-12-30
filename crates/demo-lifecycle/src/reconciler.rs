//! Signed lifecycle-provider fixture for the operator demo.
//!
//! It intentionally models an over-engineered Java-era deployment, but implements
//! that process as one typed, idempotent state machine rather than a pile of shell
//! entrypoints. The agent downloads this executable as a reconciler artifact.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// The provider execution timeout the demo signs into its provider set, owned by this crate's
/// library so the fixture's budget and the value the demo publishes are one constant.
use demo_lifecycle::PROVIDER_TIMEOUT_MS;
use foundation::durable;
/// The reconciler protocol vocabulary is defined once, in the contracts crate; this fixture
/// answers exactly the operations the agent invokes.
use updated_contracts::reconciler::{attempt, HostAction, Operation, Reason, ResultDocument};

type Error = Box<dyn std::error::Error>;

/// Wall time an update `converge` spends outside its two dwells: one second each in `preflight`,
/// `prepare`, `drain` and `start`, two seconds for the filesystem work of the remaining steps,
/// and the budget `start` spends stopping the running workload and proving the payload's own
/// entrypoint serves ([`WORKLOAD_START_BUDGET_MS`]).
const CONVERGE_FIXED_WORK_MS: u64 = 6_000 + WORKLOAD_START_BUDGET_MS;

/// How long `start` waits for the payload's workload to answer on [`WORKLOAD_PORT`] before
/// failing the activation. A release whose entrypoint cannot serve fails its own converge here,
/// rather than leaving the agent to infer it from a health observation.
const WORKLOAD_START_BUDGET_MS: u64 = 5_000;

/// The port this product's workload serves the fleet on — what the pod, its peers, and this
/// reconciler's own health observation all reach it at. Both spellings below derive from it, so
/// the workload cannot be started on one port and observed on another.
const WORKLOAD_PORT: u16 = 8080;

/// What the workload binds: every interface on [`WORKLOAD_PORT`], because the fleet reaches it
/// from outside the pod.
fn workload_address() -> String {
    format!("0.0.0.0:{WORKLOAD_PORT}")
}

/// Where this reconciler observes the workload it started: the same port, over loopback.
fn workload_version_url() -> String {
    format!("http://127.0.0.1:{WORKLOAD_PORT}/version")
}

/// Headroom the dwell band leaves the timeout for everything wall time this fixture does not
/// control: process spawn, artifact staging, and a demo cluster under load.
const CONVERGE_MARGIN_MS: u64 = 3_000;

/// Shortest representative pause for a dwelling phase.
const DWELL_FLOOR_MS: u64 = 1_000;

/// The live files an update replaces, and therefore exactly what `prepare` copies aside and
/// `rollback` restores.
const ROLLBACK_SET: [&str; 3] = ["application.war", "content.repository", "server.xml"];

/// Longest one dwell may be: a `converge` performs two of them, and what is left of the provider
/// timeout after the fixed work and the margin has to cover both.
const DWELL_CEILING_MS: u64 =
    (PROVIDER_TIMEOUT_MS - CONVERGE_FIXED_WORK_MS - CONVERGE_MARGIN_MS) / 2;

/// Where one deployment TRANSACTION's rollback backup lives — keyed by transaction, not by
/// attempt. The agent drives candidate `rollback` and predecessor `converge` under the forward
/// attempt's id with an `r` appended
/// (`rollback_attempt_id`); attempt ids are dashless hex, so a trailing `r` can only be that
/// marker. Keying per attempt was a poison path: predecessor converge's `prepare` ran with the
/// crashed forward attempt's payload bytes already live, captured THAT as "the predecessor's
/// state", and a later rollback under the same compensating id faithfully restored the
/// contamination — the node then failed its boot converge forever, on a state no release ever
/// shipped. One backup per transaction means it is only ever captured by the forward `prepare` —
/// the one moment the live files are genuinely the predecessor's — and both directions restore
/// that same truth.
fn transaction_backup(state: &Path, attempt: &str) -> PathBuf {
    let transaction = attempt.strip_suffix('r').unwrap_or(attempt);
    state.join("backups").join(transaction)
}

#[derive(Clone)]
struct Deployment {
    phase: Operation,
    attempt: String,
    payload: String,
    payload_root: PathBuf,
    reason: Reason,
    state: PathBuf,
    effects: PathBuf,
    live: PathBuf,
    backup: PathBuf,
    /// Private per-invocation files supplied by the dataflow graph.
    input_dir: PathBuf,
    /// Empty per-invocation directory where this reconciler advertises named output files.
    output_dir: PathBuf,
    /// Agent-owned structured result channel for state-changing operations.
    result_file: PathBuf,
}

impl Deployment {
    fn load() -> Result<Self, Error> {
        let env = |name: &str| -> Result<String, Error> { Ok(std::env::var(name)?) };
        let state = PathBuf::from(env("UPDATED_STATE_DIR")?);
        let attempt = env("UPDATED_ATTEMPT_ID")?;
        Ok(Self {
            phase: env("UPDATED_OPERATION")?.parse()?,
            effects: state.join("attempts").join(&attempt),
            live: state.join("legacy-java-home"),
            backup: transaction_backup(&state, &attempt),
            state,
            attempt,
            payload: env("UPDATED_PAYLOAD_VERSION")?,
            payload_root: env("UPDATED_PAYLOAD_ROOT")?.into(),
            reason: env("UPDATED_REASON")?.parse()?,
            input_dir: env("UPDATED_INPUT_DIR")?.into(),
            output_dir: env("UPDATED_OUTPUT_DIR")?.into(),
            result_file: env("UPDATED_RESULT_FILE")?.into(),
        })
    }

    fn run(&self) -> Result<(), Error> {
        fs::create_dir_all(&self.effects)?;
        fs::create_dir_all(&self.live)?;
        fs::create_dir_all(self.state.join("audit"))?;
        // Completion markers make ONE update attempt idempotent, so a crash mid-converge resumes
        // without repeating finished work. A per-boot hook is not an attempt: the agent
        // invokes it under a constant id on every launch, so honouring a marker there would turn
        // "run this before every start" into "run this once, ever".
        if self.phase.mutation().is_some() && !self.is_per_boot() && self.completed(self.phase) {
            // Idempotence skips side effects, never declarations. Every invocation receives a
            // fresh output directory and the agent atomically replaces the durable snapshot with
            // what this invocation emits, so a replay must re-advertise the complete output set.
            if self.phase.publishes_outputs() {
                self.publish_outputs()?;
            }
            self.publish_result(false)?;
            return Ok(());
        }
        self.audit("started")?;
        match self.phase {
            Operation::Converge => self.converge()?,
            Operation::Healthcheck => self.periodic()?,
            Operation::Rollback => self.rollback()?,
            Operation::Inspect => self.fingerprint()?,
        }
        // Reached only on success. The contract owns which operations publish; observations get a
        // disposable output directory but must never replace the durable snapshot.
        if self.phase.publishes_outputs() {
            self.publish_outputs()?;
        }
        if self.phase.mutation().is_some() && !self.is_per_boot() {
            self.write(
                self.effects.join(format!("{}.done", self.phase.as_str())),
                b"done\n",
            )?;
        }
        self.audit("completed")?;
        if self.phase.publishes_outputs() {
            self.publish_result(true)?;
        }
        Ok(())
    }

    fn publish_result(&self, changed: bool) -> Result<(), Error> {
        let result = ResultDocument::succeeded(changed, HostAction::None, None)
            .map_err(std::io::Error::other)?;
        durable::atomic_write(
            &self.result_file,
            ".result-",
            &result.to_bounded_json().map_err(std::io::Error::other)?,
        )?;
        Ok(())
    }

    /// Converge onto this invocation's payload. A restart moves no bytes: it re-establishes the
    /// live state and brings the workload back up rather than running update steps.
    fn converge(&self) -> Result<(), Error> {
        if self.reason == Reason::Restart {
            self.pre_start()?;
            return self.start();
        }
        self.preflight()?;
        self.write(self.effects.join("preflight.done"), b"done\n")?;
        self.prepare()?;
        self.write(self.effects.join("prepare.done"), b"done\n")?;
        self.pre_drain()?;
        self.write(self.effects.join("pre-drain.done"), b"done\n")?;
        self.drain()?;
        self.write(self.effects.join("drain.done"), b"done\n")?;
        self.stop()?;
        self.write(self.effects.join("stop.done"), b"done\n")?;
        self.pre_start()?;
        self.activate()?;
        self.write(self.effects.join("activate.done"), b"done\n")?;
        self.start()?;
        self.write(self.effects.join("start.done"), b"done\n")?;
        self.verify()?;
        self.write(self.effects.join("verify.done"), b"done\n")?;
        self.finalize()
    }

    fn preflight(&self) -> Result<(), Error> {
        executable(&self.payload_root.join("bin/app"))?;
        required_file(&self.payload_root.join("config/release.toml"))?;
        thread::sleep(Duration::from_secs(1));
        Ok(())
    }

    fn prepare(&self) -> Result<(), Error> {
        self.require("preflight")?;
        // Existing machine state, not protocol history, is the source of truth. The legacy demo
        // starts at its documented baseline only when no prior reconciler state exists.
        self.initialize_legacy_file("application.war", "1.0.0")?;
        self.initialize_legacy_file("content.repository", "schema=1 owner=legacy")?;
        self.initialize_legacy_file(
            "server.xml",
            r#"<Server port="8005"><Service name="Catalina"/></Server>"#,
        )?;
        self.capture_rollback_backup()?;
        self.write(
            self.effects.join("generated-install.properties"),
            format!("payload={} attempt={}\n", self.payload, self.attempt).as_bytes(),
        )?;
        thread::sleep(Duration::from_secs(1));
        Ok(())
    }

    /// Copy the predecessor's live state aside, exactly once per TRANSACTION.
    ///
    /// `converge` is replayed — after a crash mid-converge under the same attempt id, and by the
    /// agent's recovery activation under the transaction's compensating id (payload and
    /// predecessor swapped). By then `activate` may already have written the payload into
    /// `live`, so a later copy would overwrite the predecessor bytes that this transaction's
    /// `rollback` restores; the shared transaction-keyed `backup` dir (see [`Deployment::load`])
    /// plus this marker is what makes every replay and both directions skip it. The window is
    /// closed by ordering, not luck: the `ROLLBACK_SET` files are only ever mutated by `activate`
    /// and `finalize`, both of which require a completed `prepare` — so a missing marker proves
    /// the live files are still the predecessor's. The marker is written last, so a copy
    /// interrupted halfway is retaken rather than trusted.
    fn capture_rollback_backup(&self) -> Result<(), Error> {
        let marker = self.backup.join("captured");
        if marker.is_file() {
            return Ok(());
        }
        fs::create_dir_all(&self.backup)?;
        for name in ROLLBACK_SET {
            self.copy(&self.live.join(name), &self.backup.join(name))?;
        }
        for name in ["workload.path", "workload.release"] {
            let path = self.workload_record(name);
            if path.is_file() {
                self.copy(&path, &self.backup.join(name))?;
            }
        }
        self.write(marker, b"captured\n")
    }

    fn pre_drain(&self) -> Result<(), Error> {
        self.require("prepare")?;
        // Runs BEFORE the launcher withdraws readiness, while the app is still serving.
        // A real integration signals workers to stop accepting new sessions and lets
        // in-flight work wind down — meaningful wall-clock time in an enterprise app.
        self.write(
            self.live.join("pre-drain-signalled"),
            self.attempt.as_bytes(),
        )?;
        thread::sleep(self.dwell("pre-drain"));
        Ok(())
    }

    fn pre_start(&self) -> Result<(), Error> {
        // Runs BEFORE the process launches, on *every* launch — first install, plain
        // restart, and update — so unlike the update-only phases it requires no prior
        // step (there is no `stop` on a cold boot). `--reason` says which.
        // Per-boot environment prep lives here: seed a JBoss home, warm a mount, run
        // schema pre-checks. Minutes in real life; a representative pause here.
        fs::create_dir_all(&self.live)?;
        self.write(
            self.live.join("pre-start-prepared"),
            self.payload.as_bytes(),
        )?;
        thread::sleep(self.dwell("pre-start"));
        Ok(())
    }

    /// A representative amount of operator work for one dwelling step, in the
    /// [`DWELL_FLOOR_MS`]–[`DWELL_CEILING_MS`] band. It is derived from the attempt id, the
    /// operation and the step, so it is stable across a step's crash-recovery retries (the work
    /// "takes as long as it takes") yet varies across agents and across the two dwelling steps of
    /// one `converge` — the fleet looks alive. The band is sized so that both dwells plus every fixed
    /// step still fit the provider's execution timeout with margin, for *every* attempt id.
    fn dwell(&self, step: &str) -> Duration {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in self
            .attempt
            .bytes()
            .chain(self.phase.as_str().bytes())
            .chain(step.bytes())
        {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Duration::from_millis(DWELL_FLOOR_MS + hash % (DWELL_CEILING_MS - DWELL_FLOOR_MS + 1))
    }

    fn drain(&self) -> Result<(), Error> {
        self.require("prepare")?;
        self.write(
            self.live.join("removed-from-load-balancer"),
            self.attempt.as_bytes(),
        )?;
        self.write(self.live.join("inflight-requests"), b"0\n")?;
        thread::sleep(Duration::from_secs(1));
        expect(&self.live.join("inflight-requests"), "0")
    }

    fn stop(&self) -> Result<(), Error> {
        self.require("drain")?;
        expect(&self.live.join("removed-from-load-balancer"), &self.attempt)?;
        // The drained workload is this hook's to stop; `start` brings the payload's own
        // entrypoint up in its place.
        self.stop_workload()
    }

    fn activate(&self) -> Result<(), Error> {
        self.require("stop")?;
        self.write(self.live.join("application.war"), self.payload.as_bytes())?;
        self.write(
            self.live.join("migration.plan"),
            format!("pending schema=2 version={}\n", self.payload).as_bytes(),
        )?;
        self.copy(
            &self.effects.join("generated-install.properties"),
            &self.live.join("install.properties"),
        )?;
        Ok(())
    }

    /// Materialize the release's durable state, then converge the process onto it. This hook owns
    /// the workload — the agent starts none — so starting it is what `start` means. Convergence,
    /// not restart: a workload already running these bytes is left alone, so its pid is stable
    /// across agent boots and restarts.
    fn start(&self) -> Result<(), Error> {
        self.publish_release()?;
        self.converge_workload()
    }

    /// The durable half of `start`: everything the release must have on disk before its process
    /// may run.
    fn publish_release(&self) -> Result<(), Error> {
        if attempt::is_reserved(&self.attempt) {
            // Cold install, ordinary restart and the agent's recurring converge have no update
            // transaction. Materialize any
            // provider-owned steady state that an update's activate/finalize phases would have
            // produced, without overwriting an existing deployment on restart.
            self.initialize_legacy_file("application.war", &self.payload)?;
            self.initialize_legacy_file(
                "content.repository",
                &format!("schema=2 version={} migrated=true", self.payload),
            )?;
            self.initialize_legacy_file(
                "change-ticket.receipt",
                &format!("green release {} established on boot", self.payload),
            )?;
        } else {
            self.require("activate")?;
        }
        expect(&self.live.join("application.war"), &self.payload)?;
        self.write(
            self.live.join("cache-warmup"),
            format!("warming caches for {}\n", self.payload).as_bytes(),
        )?;
        thread::sleep(Duration::from_secs(1));
        Ok(())
    }

    /// Prove the activation from durable live state.
    ///
    /// This hook, not the agent, owns the workload lifecycle, so the activation is proved from the
    /// durable live files it wrote rather than from a process it may not have started yet. The
    /// running application is evidence `periodic` collects, once there is a process to collect it
    /// from.
    fn verify(&self) -> Result<(), Error> {
        self.require("start")?;
        expect(&self.live.join("application.war"), &self.payload)?;
        expect(
            &self.live.join("install.properties"),
            &format!("payload={} attempt={}", self.payload, self.attempt),
        )?;
        required_file(&self.live.join("migration.plan"))
    }

    fn validate_running_version(&self, observed: &str) -> Result<(), Error> {
        if observed.trim() != self.payload {
            return Err(format!("expected {}, observed {observed:?}", self.payload).into());
        }
        Ok(())
    }

    fn periodic(&self) -> Result<(), Error> {
        // Perform one observation. Cadence, retry, timeout, and failure policy belong to the
        // hardened agent; the provider defines the application-specific evidence. Periodic is
        // deliberately independent of rollout-attempt markers: those belong to a completed
        // transaction and are not steady-state health.
        self.validate_running_version(&self.observed_version()?)?;
        // Finalization consumes the transient migration plan. Steady health proves the durable
        // post-finalize state instead of requiring transaction-temporary evidence.
        expect(
            &self.live.join("content.repository"),
            &format!("schema=2 version={} migrated=true", self.payload),
        )?;
        required_file(&self.live.join("change-ticket.receipt"))
    }

    fn fingerprint(&self) -> Result<(), Error> {
        // The provider chooses the measured state; the agent hashes these exact bytes and
        // never logs them. Keep the representation explicit and stable across filesystem order.
        self.periodic()?;
        let application = fs::read_to_string(self.live.join("application.war"))?;
        let repository = fs::read_to_string(self.live.join("content.repository"))?;
        let server = fs::read_to_string(self.live.join("server.xml"))?;
        print!(
            "application.war={application:?}\ncontent.repository={repository:?}\nserver.xml={server:?}\n"
        );
        Ok(())
    }

    fn finalize(&self) -> Result<(), Error> {
        self.require("verify")?;
        self.write(
            self.live.join("content.repository"),
            format!("schema=2 version={} migrated=true\n", self.payload).as_bytes(),
        )?;
        remove_if_present(&self.live.join("migration.plan"))?;
        remove_if_present(&self.live.join("removed-from-load-balancer"))?;
        self.write(
            self.live.join("change-ticket.receipt"),
            format!(
                "green release {} published by attempt {}\n",
                self.payload, self.attempt
            )
            .as_bytes(),
        )
    }

    /// Compensate the failed payload's durable changes. The predecessor's own reconciler performs
    /// the subsequent convergence, so rollback never guesses or starts another payload.
    fn rollback(&self) -> Result<(), Error> {
        self.restore_release()?;
        if let Ok(path) = fs::read_to_string(self.backup.join("workload.path")) {
            let mut previous = self.clone();
            previous.payload_root = PathBuf::from(path.trim());
            previous.payload = fs::read_to_string(self.backup.join("workload.release"))?
                .trim()
                .into();
            previous.converge_workload()?;
        }
        Ok(())
    }

    /// The durable half of `rollback`.
    fn restore_release(&self) -> Result<(), Error> {
        for name in ROLLBACK_SET {
            let source = self.backup.join(name);
            if source.is_file() {
                self.copy(&source, &self.live.join(name))?;
            }
        }
        remove_if_present(&self.live.join("migration.plan"))?;
        remove_if_present(&self.live.join("removed-from-load-balancer"))?;
        Ok(())
    }

    /// Publish this release's file-native dataflow output. The one output is its own version, under
    /// `release.version`: deterministic, joinable by a dependent group's configuration, and the
    /// value the dataflow e2e asserts travels producer → signed report → control plane →
    /// consumer assignment → consumer `--input-dir`.
    fn publish_outputs(&self) -> Result<(), Error> {
        fs::create_dir_all(&self.output_dir)?;
        durable::atomic_write(
            &self.output_dir.join("release.version"),
            ".demo-outputs",
            self.payload.as_bytes(),
        )?;
        // The fixture's dataflow scenario wires this PUBLIC release version into a consumer. Echo
        // that one named value as an advertised output so the cluster test can prove the hook read
        // the ephemeral input file without weakening the production rule by retaining input
        // directories. Arbitrary configuration (and therefore arbitrary secrets) is never copied.
        match fs::read(self.input_dir.join("upstream_release")) {
            Ok(value) => durable::atomic_write(
                &self.output_dir.join("observed.upstream_release"),
                ".demo-outputs",
                &value,
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn require(&self, phase: &str) -> Result<(), Error> {
        if self.effects.join(format!("{phase}.done")).is_file() {
            Ok(())
        } else {
            Err(format!("{} requires completed {phase}", self.phase.as_str()).into())
        }
    }

    /// Whether this invocation is the agent's per-boot environment hook (`install`/`restart`
    /// reasons, run on every launch under a constant attempt id) rather than one update attempt.
    fn is_per_boot(&self) -> bool {
        matches!(self.reason, Reason::Install | Reason::Restart)
    }

    fn completed(&self, phase: Operation) -> bool {
        self.effects
            .join(format!("{}.done", phase.as_str()))
            .is_file()
    }

    fn initialize_legacy_file(&self, name: &str, value: &str) -> Result<(), Error> {
        let path = self.live.join(name);
        if !path.exists() {
            self.write(path, value.as_bytes())?;
        }
        Ok(())
    }

    fn write(&self, path: PathBuf, bytes: &[u8]) -> Result<(), Error> {
        durable::atomic_write(&path, ".demo-lifecycle", bytes)?;
        Ok(())
    }

    fn copy(&self, source: &Path, destination: &Path) -> Result<(), Error> {
        self.write(destination.to_path_buf(), &fs::read(source)?)
    }

    fn audit(&self, event: &str) -> Result<(), Error> {
        let mut log = foundation::file::open_append_file(&self.state.join("audit/lifecycle.tsv"))?;
        writeln!(log, "{}\t{}\t{event}", self.phase.as_str(), self.attempt)?;
        log.sync_all()?;
        Ok(())
    }
}

/// Workload ownership: starting, stopping, and observing the release's own entrypoint.
///
/// The agent runs packages and never starts, stops, or holds a pid of a workload, so the release's
/// reconciler is the only thing that can. The record of what is running is deliberately *not*
/// per-provider: a node's next release may ship a different reconciler, and that reconciler has to
/// be able to stop the process its predecessor started. It therefore lives beside the per-provider
/// state directories, at the same path the base fleet's reconciler derives from its own
/// `--state-dir` (`crates/updatec/e2e/release-server.sh`).
impl Deployment {
    fn workload_record(&self, name: &str) -> PathBuf {
        self.state
            .parent()
            .unwrap_or(self.state.as_path())
            .join(name)
    }

    fn workload_pid(&self) -> Option<i32> {
        fs::read_to_string(self.workload_record("workload.pid"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Whether the recorded workload is still serving: `Some(true)` it is, `Some(false)` it is
    /// observably gone, `None` when this platform cannot tell.
    ///
    /// The record outlives a container restart, which gives its pid to another process, so a live
    /// pid alone proves nothing: every reconciler starts the workload with the record's own path
    /// among its arguments (`--await-record`), and only a process carrying that is the workload.
    /// A crashed one lingers as a zombie, since whatever runs as pid 1 reaps its own children and
    /// nothing else, and a zombie has no arguments left. They are read from `/proc`, which the
    /// Linux nodes this demo deploys to have — the crate is gated `cfg(unix)` so the rest of the
    /// workspace still builds and tests elsewhere, not because owning a workload through `/proc`
    /// is portable. Everywhere else the answer is "unknown", and each caller below says what it
    /// does with that rather than letting it silently mean "gone": read as "gone", it let
    /// `stop_workload` skip its `SIGKILL` escalation and return while the old workload still held
    /// the port.
    fn workload_liveness(&self) -> Option<bool> {
        let Some(pid) = self.workload_pid() else {
            return Some(false);
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let record = self.workload_record("workload.pid");
            Some(
                fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|arguments| {
                    arguments
                        .split(|byte| *byte == 0)
                        .any(|argument| argument == record.as_os_str().as_bytes())
                }),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            None
        }
    }

    /// Stop the running workload, whichever release's reconciler started it, and forget it.
    fn stop_workload(&self) -> Result<(), Error> {
        let recorded = self.workload_pid();
        if let Some(pid) = recorded.filter(|_| self.workload_liveness() != Some(false)) {
            signal(pid, libc::SIGTERM);
            for _ in 0..5 {
                if self.workload_liveness() == Some(false) {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            // Escalate unless the process was OBSERVED to be gone. "Cannot tell" must not end the
            // stop: the replacement is started the moment this returns, and it cannot bind a port
            // the old workload still holds.
            if self.workload_liveness() != Some(false) {
                signal(pid, libc::SIGKILL);
                thread::sleep(Duration::from_millis(200));
            }
        }
        remove_if_present(&self.workload_record("workload.pid"))?;
        remove_if_present(&self.workload_record("workload.release"))
    }

    /// Converge the workload onto the payload: leave one already running these bytes alone,
    /// otherwise stop what is running and start the payload's own entrypoint, detached into its
    /// own session so it belongs to the release rather than to this bounded invocation (the agent
    /// tears the hook's process tree down the moment the hook returns).
    ///
    /// Only a process observed to be running is left alone: "cannot tell" restarts it, which
    /// costs a restart and never leaves the release believing in a workload nobody can see.
    fn converge_workload(&self) -> Result<(), Error> {
        let release =
            fs::read_to_string(self.workload_record("workload.release")).unwrap_or_default();
        if self.workload_liveness() == Some(true) && release.trim() == self.payload {
            return Ok(());
        }
        self.stop_workload()?;
        let log = foundation::file::open_append_file(&self.workload_record("workload.log"))?;
        let pidfile = self.workload_record("workload.pid");
        let address = workload_address();
        let mut command = std::process::Command::new(self.payload_root.join("bin/app"));
        command
            .current_dir(&self.payload_root)
            .args(["--addr", &address, "--await-record"])
            .arg(&pidfile)
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        detach(&mut command);
        let child = command.spawn()?;
        // The entrypoint refuses to serve until this record names it: a workload nothing can name
        // is a workload nothing can stop.
        self.write(pidfile, format!("{}\n", child.id()).as_bytes())?;
        self.await_workload()?;
        self.write(
            self.workload_record("workload.path"),
            self.payload_root.to_string_lossy().as_bytes(),
        )?;
        self.write(
            self.workload_record("workload.release"),
            format!("{}\n", self.payload).as_bytes(),
        )
    }

    /// Wait for the started workload to serve its own version, within the budget `converge`'s dwell
    /// arithmetic reserves for it. A release whose entrypoint cannot run at all fails its own
    /// activation here.
    fn await_workload(&self) -> Result<(), Error> {
        let deadline = std::time::Instant::now() + Duration::from_millis(WORKLOAD_START_BUDGET_MS);
        let mut last = String::from("no response");
        while std::time::Instant::now() < deadline {
            match self.observed_version() {
                Ok(observed) if observed.trim() == self.payload => return Ok(()),
                Ok(observed) => last = format!("serving {observed:?}"),
                Err(error) => last = error.to_string(),
            }
            thread::sleep(Duration::from_millis(200));
        }
        Err(format!(
            "the workload from {} never served {} ({last})",
            self.payload_root.display(),
            self.payload
        )
        .into())
    }

    /// Ask the running application which release it is serving — the one probe of the live
    /// socket, used both while `start` waits for the payload to come up and by the steady-state
    /// `periodic` observation. The running application exists only outside the activation
    /// transaction (`periodic` runs after the agent has relaunched the process, and after agent or
    /// pod restarts), which is why in-transaction `verify` proves the activation from durable live
    /// state instead.
    fn observed_version(&self) -> Result<String, Error> {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(2)))
            .build()
            .new_agent();
        let mut response = agent.get(&workload_version_url()).call()?;
        Ok(response.body_mut().read_to_string()?)
    }
}

/// Move the workload into its own session, out of the hook invocation's contained tree.
#[cfg(unix)]
fn detach(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // Safety: `setsid` is async-signal-safe and touches no allocator or lock the forked child
    // could have inherited mid-update.
    unsafe {
        command.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

#[cfg(unix)]
fn signal(pid: i32, signal: libc::c_int) {
    // Safety: `kill` on a pid that has exited fails with ESRCH; nothing here is unsound.
    unsafe {
        libc::kill(pid, signal);
    }
}

fn required_file(path: &Path) -> Result<(), Error> {
    if path.is_file() {
        Ok(())
    } else {
        Err(format!("missing required file {}", path.display()).into())
    }
}

fn executable(path: &Path) -> Result<(), Error> {
    required_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o111 == 0 {
            return Err(format!("{} is not executable", path.display()).into());
        }
    }
    Ok(())
}

fn expect(path: &Path, expected: &str) -> Result<(), Error> {
    let actual = fs::read_to_string(path)?;
    if actual.trim() == expected {
        Ok(())
    } else {
        Err(format!(
            "{} contains {actual:?}, expected {expected:?}",
            path.display()
        )
        .into())
    }
}

fn remove_if_present(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn run() {
    if let Err(error) = Deployment::load().and_then(|deployment| deployment.run()) {
        eprintln!("demo lifecycle failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// The `--reason` vocabulary is the published one, not literals of this fixture's own: the
    /// restart short-path and the per-boot marker rule both hinge on it, and a hook spelling the
    /// words itself would compile clean through a renamed spelling while silently running a full
    /// update converge on every boot.
    #[test]
    fn every_reason_the_agent_emits_selects_this_hooks_matching_path() {
        for reason in [Reason::Install, Reason::Restart, Reason::Update] {
            assert_eq!(reason.as_str().parse::<Reason>().unwrap(), reason);
        }
        assert!(
            "reinstall".parse::<Reason>().is_err(),
            "a reason outside the grammar is refused, not silently treated as an update"
        );

        let mut deployment = deployment(PathBuf::from("/nonexistent"), Operation::Converge, "a1");
        for (reason, per_boot) in [
            (Reason::Install, true),
            (Reason::Restart, true),
            (Reason::Update, false),
        ] {
            deployment.reason = reason;
            assert_eq!(
                deployment.is_per_boot(),
                per_boot,
                "{} is the per-boot hook: {per_boot}",
                reason.as_str()
            );
        }
    }

    /// The workload is started on one port and observed on the same one. Those were independent
    /// literals, so moving the port would have left both probes talking to nothing while the
    /// address constant claimed to be what the health observation reaches.
    #[test]
    fn the_workload_is_observed_on_the_port_it_is_started_on() {
        let port = workload_address().rsplit_once(':').unwrap().1.to_string();
        assert!(
            workload_version_url().contains(&format!(":{port}/")),
            "{} does not observe the workload on {port}",
            workload_version_url()
        );
    }

    /// "Cannot tell" is not "gone". `stop_workload` escalates to `SIGKILL` on anything but an
    /// observed exit and `converge_workload` adopts only an observed live process, so the liveness
    /// question must never claim a workload is running when nothing stands behind its pid, and
    /// must never claim it exited where the platform cannot look.
    #[test]
    fn an_unobservable_workload_is_never_reported_running() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("provider");
        fs::create_dir_all(&root).unwrap();
        let deployment = deployment(root, Operation::Converge, "a1");

        assert_eq!(
            deployment.workload_liveness(),
            Some(false),
            "no workload record at all is a stopped workload"
        );
        fs::write(deployment.workload_record("workload.pid"), b"2147483646\n").unwrap();
        assert_ne!(
            deployment.workload_liveness(),
            Some(true),
            "a pid with no process behind it is not a running workload"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            deployment.workload_liveness(),
            Some(false),
            "on Linux the absent /proc entry is an observed exit"
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            deployment.workload_liveness(),
            None,
            "without /proc the answer is unknown, never a claimed exit"
        );
    }

    /// The record outlives a container restart, which gives its pid to another process. Adopting
    /// that one left the node with no workload for good, and stopping it would kill a stranger.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_recycled_pid_is_not_the_workload() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("provider");
        fs::create_dir_all(&root).unwrap();
        let deployment = deployment(root, Operation::Converge, attempt::BOOT);
        let record = deployment.workload_record("workload.pid");
        // Linux can return from a spawn before the new process's arguments are readable, so each
        // one says it is running before it is looked at.
        let started = |args: &[&std::ffi::OsStr]| {
            let mut child = std::process::Command::new("sh")
                .args(["-c", "echo; read line", "sh"])
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let running = child.stdout.as_mut().unwrap();
            std::io::Read::read_exact(running, &mut [0]).unwrap();
            child
        };

        let mut stranger = started(&[]);
        fs::write(&record, format!("{}\n", stranger.id())).unwrap();
        assert_eq!(deployment.workload_liveness(), Some(false));
        deployment.stop_workload().unwrap();
        assert!(!record.exists(), "the stale record is forgotten");
        assert!(
            stranger.try_wait().unwrap().is_none(),
            "a process that is not the workload is never signalled"
        );
        stranger.kill().unwrap();
        stranger.wait().unwrap();

        let mut workload = started(&["--await-record".as_ref(), record.as_os_str()]);
        fs::write(&record, format!("{}\n", workload.id())).unwrap();
        assert_eq!(deployment.workload_liveness(), Some(true));
        deployment.stop_workload().unwrap();
        assert!(
            !workload.wait().unwrap().success(),
            "the workload is stopped"
        );
    }

    fn deployment(root: PathBuf, phase: Operation, attempt: &str) -> Deployment {
        deployment_between(root, phase, attempt, "22.0.0", "1.0.0")
    }

    fn deployment_between(
        root: PathBuf,
        phase: Operation,
        attempt: &str,
        payload: &str,
        _predecessor: &str,
    ) -> Deployment {
        Deployment {
            phase,
            attempt: attempt.into(),
            payload: payload.into(),
            payload_root: root.join("payload"),
            reason: Reason::Update,
            state: root.clone(),
            effects: root.join("attempts").join(attempt),
            live: root.join("legacy-java-home"),
            backup: transaction_backup(&root, attempt),
            input_dir: root.join("inputs"),
            output_dir: root.join("outputs"),
            result_file: root.join("result.json"),
        }
    }

    /// Both fixture halves of the dataflow contract: a producer advertises its release, and a
    /// consumer proves it observed that public value by advertising it again. The input directory
    /// itself remains ephemeral and is never the assertion surface.
    #[test]
    fn a_successful_operation_publishes_its_release_version_as_a_file_output() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let deployment = deployment(root.clone(), Operation::Healthcheck, "healthcheck");
        fs::create_dir_all(&deployment.input_dir).unwrap();
        fs::write(deployment.input_dir.join("upstream_release"), b"21.0.0").unwrap();
        deployment.publish_outputs().unwrap();
        assert_eq!(
            fs::read(root.join("outputs/release.version")).unwrap(),
            b"22.0.0"
        );
        assert_eq!(
            fs::read(root.join("outputs/observed.upstream_release")).unwrap(),
            b"21.0.0"
        );
    }

    /// A completion marker suppresses repeated machine effects, not output declarations. The
    /// agent gives a replay a fresh directory and replaces the prior snapshot with its contents;
    /// returning without re-emitting used to turn a crash replay into an empty dataflow value.
    #[test]
    fn a_completed_replay_reemits_the_complete_output_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let deployment = deployment(root.clone(), Operation::Converge, "replayed");
        fs::create_dir_all(&deployment.effects).unwrap();
        fs::write(deployment.effects.join("converge.done"), b"done\n").unwrap();
        fs::create_dir_all(&deployment.input_dir).unwrap();
        fs::write(deployment.input_dir.join("upstream_release"), b"21.0.0").unwrap();

        deployment.run().unwrap();

        assert_eq!(
            fs::read(root.join("outputs/release.version")).unwrap(),
            b"22.0.0"
        );
        assert_eq!(
            fs::read(root.join("outputs/observed.upstream_release")).unwrap(),
            b"21.0.0"
        );
    }

    /// The double-crash lifecycle that wedged real fleet nodes: a forward update captured the
    /// true predecessor, crashed after `activate` had put the payload live, and the agent then
    /// drove the compensating direction under `<id>r`. Both compensating operations must act on
    /// the FORWARD attempt's capture — treating `<id>r` as a fresh attempt captured the
    /// crash-contaminated live files as "the predecessor", and a rollback under that id then
    /// restored the very bytes it existed to remove, failing the node's boot converge forever.
    #[test]
    fn the_compensating_direction_restores_the_forward_captures_predecessor() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();

        // Steady predecessor state, then the forward attempt's capture — the one taken while the
        // live files are genuinely the predecessor's.
        let forward = deployment_between(
            root.clone(),
            Operation::Converge,
            "abc123",
            "23.0.0",
            "22.0.0",
        );
        fs::create_dir_all(&forward.live).unwrap();
        for name in ROLLBACK_SET {
            forward.write(forward.live.join(name), b"22.0.0").unwrap();
        }
        forward.capture_rollback_backup().unwrap();

        // The crash: `activate` already published the payload into live when the node died.
        forward
            .write(forward.live.join("application.war"), b"23.0.0")
            .unwrap();

        // The compensating converge's `prepare` must not recapture over the transaction's backup.
        let compensating = deployment_between(
            root.clone(),
            Operation::Converge,
            "abc123r",
            "22.0.0",
            "23.0.0",
        );
        assert_eq!(
            compensating.backup, forward.backup,
            "both directions of one transaction share one backup"
        );
        compensating.capture_rollback_backup().unwrap();
        assert_eq!(
            fs::read_to_string(forward.backup.join("application.war")).unwrap(),
            "22.0.0",
            "the capture still holds the true predecessor"
        );

        // A rollback under the compensating id restores the true predecessor, not the crash.
        let rollback = deployment_between(root, Operation::Rollback, "abc123r", "22.0.0", "23.0.0");
        rollback.restore_release().unwrap();
        assert_eq!(
            fs::read_to_string(rollback.live.join("application.war")).unwrap(),
            "22.0.0",
            "live state is the predecessor's again; the boot converge can succeed"
        );
    }

    #[test]
    fn an_update_converge_fits_the_signed_provider_timeout_for_every_attempt_id() {
        // The agent bounds the whole hook invocation by the provider timeout the demo signs
        // in, so the WORST case over attempt ids — fixed work plus both dwells — has to fit it
        // with margin. Otherwise a healthy payload is killed mid-converge and the cohort rolls
        // back, deterministically for that attempt id (the retry re-runs the same steps).
        let root = PathBuf::from("/nonexistent");
        let mut worst = Duration::ZERO;
        for id in 0..5_000u32 {
            let deployment =
                deployment(root.clone(), Operation::Converge, &format!("attempt-{id}"));
            let pre_drain = deployment.dwell("pre-drain");
            let pre_start = deployment.dwell("pre-start");
            for dwell in [pre_drain, pre_start] {
                assert!(
                    (Duration::from_millis(DWELL_FLOOR_MS)
                        ..=Duration::from_millis(DWELL_CEILING_MS))
                        .contains(&dwell),
                    "dwell {dwell:?} outside the band for attempt-{id}"
                );
            }
            worst = worst.max(pre_drain + pre_start);
        }
        let converge = Duration::from_millis(CONVERGE_FIXED_WORK_MS) + worst;
        assert!(
            converge + Duration::from_millis(CONVERGE_MARGIN_MS)
                <= Duration::from_millis(PROVIDER_TIMEOUT_MS),
            "worst-case converge {converge:?} leaves less than the margin under the provider timeout"
        );
    }

    #[test]
    fn the_two_dwells_of_one_converge_differ() {
        // Both dwells run under Operation::Converge in one process. Keying only on attempt+operation
        // made them identical, doubling the longest dwell into the timeout; the step must vary it.
        let root = PathBuf::from("/nonexistent");
        let mut distinct = 0;
        for id in 0..1_000u32 {
            let deployment =
                deployment(root.clone(), Operation::Converge, &format!("attempt-{id}"));
            if deployment.dwell("pre-drain") != deployment.dwell("pre-start") {
                distinct += 1;
            }
        }
        assert!(
            distinct > 900,
            "dwells barely vary across steps: {distinct}"
        );
    }

    #[test]
    fn a_dwell_is_stable_across_crash_recovery_retries_of_its_step() {
        let root = PathBuf::from("/nonexistent");
        let first = deployment(root.clone(), Operation::Converge, "attempt-7").dwell("pre-drain");
        let retry = deployment(root, Operation::Converge, "attempt-7").dwell("pre-drain");
        assert_eq!(first, retry);
    }

    #[test]
    fn a_start_outside_a_transaction_does_not_require_an_update_activation() {
        for (attempt, reason) in [
            (attempt::BOOT, Reason::Install),
            (attempt::BOOT, Reason::Restart),
            (attempt::CONVERGE, Reason::Restart),
        ] {
            start_outside_a_transaction(attempt, reason);
        }
    }

    fn start_outside_a_transaction(attempt: &str, reason: Reason) {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().to_path_buf();
        let mut deployment = deployment(root.clone(), Operation::Converge, attempt);
        deployment.reason = reason;
        fs::create_dir_all(&deployment.live).unwrap();

        assert!(!deployment.effects.join("activate.done").exists());
        deployment.publish_release().unwrap();
        expect(&deployment.live.join("application.war"), "22.0.0").unwrap();
        expect(
            &deployment.live.join("content.repository"),
            "schema=2 version=22.0.0 migrated=true",
        )
        .unwrap();
        required_file(&deployment.live.join("change-ticket.receipt")).unwrap();
    }

    #[test]
    fn in_transaction_verification_does_not_probe_the_stopped_application() {
        // The agent stops the managed process before it invokes the activation hook and only
        // relaunches it afterwards, so nothing is listening while `verify` runs. Verification must
        // come from durable live state, or every update fails and rolls back.
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().to_path_buf();
        let deployment = deployment(root.clone(), Operation::Converge, "T");
        fs::create_dir_all(&deployment.effects).unwrap();
        fs::create_dir_all(&deployment.live).unwrap();
        fs::write(deployment.effects.join("start.done"), b"done\n").unwrap();
        fs::write(deployment.live.join("application.war"), b"22.0.0\n").unwrap();
        fs::write(
            deployment.live.join("install.properties"),
            b"payload=22.0.0 attempt=T\n",
        )
        .unwrap();
        fs::write(
            deployment.live.join("migration.plan"),
            b"pending schema=2 version=22.0.0\n",
        )
        .unwrap();

        deployment.verify().unwrap();
    }

    #[test]
    fn a_replayed_converge_keeps_the_attempts_original_rollback_backup() {
        // A crash after `activate` but before `converge.done` — or the agent's recovery
        // activation, which re-invokes `converge` under the same attempt id — replays `prepare` with
        // the payload already in `live`. Re-copying then would leave `rollback` restoring the
        // payload's bytes as if they were the predecessor's.
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().to_path_buf();
        let deployment = deployment(root.clone(), Operation::Converge, "T");
        fs::create_dir_all(&deployment.effects).unwrap();
        fs::create_dir_all(&deployment.live).unwrap();
        fs::write(deployment.effects.join("preflight.done"), b"done\n").unwrap();

        deployment.prepare().unwrap();
        expect(&deployment.backup.join("application.war"), "1.0.0").unwrap();

        fs::write(deployment.live.join("application.war"), b"22.0.0\n").unwrap();
        deployment.prepare().unwrap();
        expect(&deployment.backup.join("application.war"), "1.0.0").unwrap();

        deployment.restore_release().unwrap();
        expect(&deployment.live.join("application.war"), "1.0.0").unwrap();
    }

    #[test]
    fn steady_state_verification_does_not_require_transaction_markers() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().to_path_buf();
        let live = root.join("legacy-java-home");
        fs::create_dir_all(&live).unwrap();
        fs::write(
            live.join("content.repository"),
            b"schema=2 version=22.0.0 migrated=true\n",
        )
        .unwrap();
        fs::write(live.join("change-ticket.receipt"), b"complete\n").unwrap();
        let deployment = deployment(root.clone(), Operation::Healthcheck, "healthcheck");

        assert!(!deployment.effects.join("start.done").exists());
        assert!(!deployment.live.join("migration.plan").exists());
        deployment.validate_running_version("22.0.0\n").unwrap();
        expect(
            &deployment.live.join("content.repository"),
            "schema=2 version=22.0.0 migrated=true",
        )
        .unwrap();
        required_file(&deployment.live.join("change-ticket.receipt")).unwrap();
    }
}
