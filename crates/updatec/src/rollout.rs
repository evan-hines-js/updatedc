//! Rollout throttling across an [`UpdateGroupSet`](crate::UpdateGroupSet).
//!
//! A set caps how many of its member groups roll at once. The control plane can never
//! reach a node, so "rolling" and "settled" are decided entirely from node telemetry the
//! agents write to shared storage: a member group is *settled* once every agent it
//! selects reports the deployment identity the operator most recently published for that
//! group, healthy. Held-back members keep their last-admitted deployment — the admitted
//! set is persisted durably in-cluster by the operator (see `runtime`), not on node-local
//! disk — so the signed generation pins them until a slot frees, and a leader change or a
//! cold PVC can never re-seed a fresh baseline and mass-admit an entire set at once.
//!
//! Every deployment planned here reports: a [`DesiredDeployment`] enters this crate only as the
//! output of `TryFrom<DeploymentSpec>`. There is no
//! telemetry-less rollout path, and nothing below branches as though there were one.
//!
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::evidence::ObservationLog;
use crate::{DesiredDeployment, ResolvedGroup, UpdateGroupSet};
use serde::{Deserialize, Serialize};
use updated_contracts::key::P256PublicKey;
use updated_contracts::telemetry::{Envelope, NodeReport};

/// Durable group rollout state: the deployment this group is rolling TOWARD, and every deployment
/// its nodes may still be held ON.
///
/// `previous` is a list, most recent first, because a group's nodes are not always spread across
/// only two deployments. Retargeting a rollout that is half-way through leaves nodes on the
/// abandoned `current` as well as on the deployment it was staging away from, and a state that can
/// name only one of them has no way to say "leave that node where it is": every node not on
/// `current` or `previous` got assigned `previous`, so a single retarget reverted every advanced
/// node in one signed generation, `maxUnavailable` and all. Each entry is retired by
/// [`finish_staged_rollouts`] the moment no node is on it, down to the single most recent one that
/// is kept solely to mean "a rollout is still staged", so the list holds the deployments the group
/// is actually running and never accumulates.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedDeployment {
    pub current: DesiredDeployment,
    pub previous: Vec<DesiredDeployment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloutPlan {
    pub sets: Vec<SetStatus>,
    pub node_deployments: BTreeMap<String, DesiredDeployment>,
    /// Every planned group's verdict for this pass, computed once by [`classify`]. The
    /// `UpdateGroupSet` status lists and each `UpdateGroup`'s own status are both projections of
    /// this map — no consumer re-derives "rolling" or "held" from a name comparison of its own.
    pub groups: BTreeMap<String, GroupProgress>,
    /// Per-group node accounting as the admission logic counts it — one derivation, projected into
    /// both the metrics exposition and the alert conditions, never re-derived by a consumer.
    pub node_counts: BTreeMap<String, GroupNodes>,
    /// Cohorts bound by the fleet-wide regression verdict, with the halted deployment each is bound
    /// by — whether the halt stops the cohort's ADMITTED current from taking further nodes or stops
    /// its DESIRED body from being admitted at all, both of which freeze it. Projected onto each
    /// cohort's own status, so a halt is never an invisible freeze.
    ///
    /// Keyed by `UpdateGroup` name, PLUS the reserved [`crate::DEFAULT_GROUP`] key for the
    /// repository default cohort — the unmatched machines, which have no group and no set to carry
    /// a status. `default` is a name no real `UpdateGroup` can hold (one that claims it is
    /// quarantined on sight and dropped from the planned set), so the two can never collide.
    ///
    /// What the runtime must do with it, in the status writer that owns the projection surface:
    /// each `UpdateGroup` takes its own entry as today, and the `default` entry — if present —
    /// belongs on the `UpdateRepository`, as a `DeploymentHalted` condition built by the one
    /// builder every other halt uses (`crate::alerts::deployment_halted`, which takes a
    /// `&[HaltedDeployment]`). Without it, a halted `defaultDeployment` reports the repository
    /// `Ready`/`Published` while the fleet-wide switch is frozen and nothing anywhere names the
    /// body or the evidence — the exact invisible freeze the per-group projection was added to end.
    pub halted_groups: BTreeMap<String, crate::HaltedDeployment>,
    /// Every deployment identity movement is refused onto this pass: the external compliance
    /// blocks this plan was given plus the identities the fleet-wide regression verdict halted or
    /// vetoed. The ONE movement verdict, published so the cohorts planned outside `plan_rollouts`
    /// — the repository default (`domain::plan_reconcile`) — are withheld on a proven-bad body
    /// exactly as a group's nodes are, rather than reaching it through a second door.
    pub blocked: BTreeSet<String>,
}

/// One planned group's node accounting for this pass, from the same observations admission reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupNodes {
    /// Nodes this group selects.
    pub total: usize,
    /// Nodes already handed the admitted deployment (`Observations::advanced`).
    pub on_target: usize,
    /// Nodes with an authentic report inside `REPORT_FRESHNESS` — the one staleness definition —
    /// among the nodes admission judges: cordoned nodes are absent, as they are from every other
    /// availability accounting.
    pub fresh: usize,
    /// Nodes whose silence would be news: they have a pinned public key AND have already uploaded
    /// a report envelope at least once ([`ObservationLog::has_reported`]), cordoned nodes excluded
    /// the same way. A freshly enrolled node that has never reported is UNOBSERVED, not stale —
    /// it is keyed generations before it can fetch an assignment and upload anything. Remembered
    /// across passes rather than re-read, so an unreadable store lowers `fresh` (which raises the
    /// alert) instead of lowering this too (which would clear it).
    pub observable: usize,
    /// Nodes this group selects that the operator has frozen (`UpdateAgent.spec.hold`), projected
    /// onto the group's own status. Counted from the group this pass's LABELS select, exactly like
    /// every other count here — never from the published routing, which for a held node still names
    /// the group it was last published under: relabelling a held node made the group whose rollout
    /// the hold is actually wedging report zero held agents while an unrelated group reported one.
    pub held: usize,
    /// The admitted deployment identity `on_target` counts toward, when the group has one.
    pub target: Option<String>,
}

/// What the control plane can say about ONE group relative to what the operator asked for.
///
/// The single answer to "is my change live?", produced by exactly one function ([`classify`]) and
/// read by every consumer: the set status, the group's own Kubernetes status, and the tests.
/// Deciding it independently anywhere else is what let a group whose deployment body changed
/// without a rename report `Ready` while the change was not admitted at all.
///
/// It is also what telemetry alone can say ([`Observations::progress`]) — one enum, not a second
/// one translated into this: a verdict that has to be added in two places and wired through a map
/// is a verdict two readers can come to disagree about. Only `Held` is outside telemetry's reach,
/// because only the desired-vs-admitted comparison produces it.
///
/// The telemetry states are kept apart deliberately. Collapsing "cannot be observed" into "still
/// rolling" made a group that can NEVER produce evidence — one that selects no node, or whose
/// nodes have no pinned key — hold its set's concurrency slot
/// forever and refuse every retarget, with no operator-visible cause.
/// Declare [`GroupProgress`] and the list of every one of its verdicts from a single set of
/// variants.
///
/// The list is not a second place to maintain: it is generated from the variants themselves, so a
/// verdict cannot exist without appearing in [`GroupProgress::ALL`]. That was the last gap in this
/// type. `ALL` began as a bare array in `metrics`, whose own comment conceded "what the compiler
/// does not catch is a variant left out of this array"; moving it beside the enum and guarding it
/// with an exhaustive match and a constant assertion caught a misordered or short list, but still
/// could not catch a variant simply never added — stable Rust cannot count an enum's variants. A
/// macro can, because it is holding the list while it writes both.
///
/// The cost is that `GroupProgress` is declared inside a macro invocation. That is worth it here:
/// a state missing from `ALL` renders no hot column, and a dashboard reads all-zero columns as
/// "no groups in any state" rather than as a bug.
macro_rules! group_progress {
    (
        $(#[$enum_meta:meta])*
        pub enum $name:ident {
            $( $(#[$variant_meta:meta])* $variant:ident, )*
        }
    ) => {
        $(#[$enum_meta])*
        pub enum $name {
            $( $(#[$variant_meta])* $variant, )*
        }

        impl $name {
            /// Every verdict, in the order dashboards column them. Complete by construction.
            pub const ALL: [Self; Self::COUNT] = [ $(Self::$variant),* ];

            /// How many verdicts there are, counted from the same list.
            pub const COUNT: usize = [ $(stringify!($variant)),* ].len();
        }
    };
}

group_progress! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum GroupProgress {
        /// The desired deployment is not the admitted one: it is waiting for a slot, a schedule
        /// window, resolved inputs, or a prerequisite. Whatever is published for this group is NOT
        /// what the operator most recently asked for.
        Held,
        /// The desired deployment is admitted and still arriving: some node has not been handed it, or
        /// some observable node does not yet report it healthy.
        Rolling,
        /// The desired deployment is admitted, but no node may move onto it: the fleet-wide regression
        /// verdict halted its identity, or an external compliance block refused it. Nothing is in
        /// flight and nothing here proved the body bad — a halt another group's nodes proved, or a
        /// block that can lift on any pass.
        ///
        /// Its own state rather than a shade of [`GroupProgress::Rolling`]. Reporting a frozen group as
        /// rolling is the invisible freeze this planner exists to prevent: an operator watching a group
        /// "roll" for an hour has no way to learn from the verdict alone that nothing will ever move.
        /// The cause is on the group's `DeploymentHalted` condition, and it holds no concurrency slot.
        Blocked,
        /// The desired deployment is admitted, has been handed to every node, and every node that can
        /// be observed reports it healthy. Blind nodes are excluded rather than assumed healthy — the
        /// status carries them separately, so the claim stays "as far as anything can be observed".
        Settled,
        /// The desired deployment is admitted and its rollout is OVER, having failed: at least one node
        /// durably rejected it — attempted it and rolled itself back, as the plane's standing regression
        /// evidence proves — and no node is still moving toward it or able to. Terminal, and never
        /// [`GroupProgress::Settled`]: nothing gated on this group settling opens, and no progress
        /// metric counts it. It releases its set's concurrency slot, because there is nothing in flight
        /// to protect and holding the slot for a rollout that can never end deadlocks every sibling.
        Failed,
        /// The desired deployment is admitted and fully handed out, but no evidence can ever arrive —
        /// the group selects no agent, every agent it selects lacks a pinned key, or the deployment
        /// cannot be encoded so it has no identity to report. Never
        /// `Settled`, because settlement is evidence, and never `Rolling`, because nothing is in
        /// flight.
        Unobservable,
    }
}

impl GroupProgress {
    /// Whether a dependent group may start: only a rollout that actually landed opens a gate.
    ///
    /// The one answer to "has this prerequisite finished?", so a state added later cannot silently
    /// start satisfying `dependsOn` by looking enough like success at one call site.
    pub fn satisfies_dependency(self) -> bool {
        matches!(self, Self::Settled)
    }

    /// Whether this group is actively advancing toward its admitted deployment.
    ///
    /// What "is it stuck?" is asked of: a group frozen by a halt is not advancing and must not also
    /// raise `RolloutStuck`, because the `DeploymentHalted` condition beside it already says why
    /// nothing is moving and a second alert for one cause is noise an operator learns to ignore.
    pub fn is_advancing(self) -> bool {
        matches!(self, Self::Rolling)
    }
}

/// What one walk of a group's nodes saw, before it is collapsed into a verdict.
///
/// The planner asks two different questions of the same walk — what to REPORT, and whether the
/// group occupies one of its set's concurrency slots — and they are not the same function. A group
/// whose identity is halted can still have nodes converging on bytes they were already handed: it
/// is honestly `Rolling`, and it must still release its slot, because nothing will move onto it and
/// a rollout that cannot finish must not starve its siblings.
///
/// Both answers come from this one value. They used to come from two walks: `progress` collapsed
/// the facts and threw them away, then `is_rolling` re-derived the halt from
/// `deployment_identity` + `movement.blocked` and re-ran the whole walk to compare against
/// `Rolling`. Two derivations of one fact, and the second could not see the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GroupObservation {
    /// Some node is still moving, or can still be moved, toward the admitted deployment.
    moving: bool,
    /// Some node durably rejected the admitted deployment.
    failed: bool,
    /// Some node has not been handed the deployment and never will be while the halt stands.
    blocked: bool,
    /// Some node can produce evidence at all.
    observable: bool,
    /// The admitted deployment's identity is refused movement this pass.
    halted: bool,
}

impl GroupObservation {
    /// The verdict an operator reads.
    ///
    /// Precedence is deliberate and total: anything still moving outranks everything, because a
    /// group with one rejected node and one still converging has not decided its outcome yet.
    fn verdict(self) -> GroupProgress {
        match (self.moving, self.failed, self.blocked, self.observable) {
            (true, _, _, _) => GroupProgress::Rolling,
            (false, true, _, _) => GroupProgress::Failed,
            (false, false, true, _) => GroupProgress::Blocked,
            (false, false, false, true) => GroupProgress::Settled,
            (false, false, false, false) => GroupProgress::Unobservable,
        }
    }

    /// Whether this group occupies one of its set's concurrency slots.
    ///
    /// Not a property of the verdict alone, which is exactly why it lives here. A halted group
    /// releases its slot however much is still converging inside it, and a group with no admitted
    /// deployment at all never had one.
    fn holds_slot(self) -> bool {
        !self.halted && matches!(self.verdict(), GroupProgress::Rolling)
    }
}

/// Per-set observation the operator publishes as `UpdateGroupSet` status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetStatus {
    pub name: String,
    pub member_count: usize,
    pub max_concurrent: usize,
    /// Members occupying one of this set's concurrency slots: a rollout of theirs is in flight.
    /// That includes a member the operator has since RETARGETED — its own verdict is
    /// [`GroupProgress::Held`], but the rollout it was admitted to is still running and still holds
    /// the slot, so it belongs to the count that explains why a sibling is being refused.
    pub rolling: Vec<String>,
    pub settled: Vec<String>,
    /// Members whose rollout ENDED IN FAILURE: their nodes durably rejected the admitted deployment
    /// and nothing is still moving toward it ([`GroupProgress::Failed`]). Listed separately from
    /// both `rolling` and `settled` in the only way that is truthful — they hold no concurrency slot
    /// (there is nothing in flight) and they are not settled (the operator's change is not live and
    /// never will be), so folding them into either list would misreport the fleet in exactly the
    /// direction an operator acts on.
    pub failed: Vec<String>,
    /// Members no evidence can ever come from — they select no agent, or EVERY agent they select
    /// lacks a pinned public key. They are neither rolling nor settled:
    /// they hold no concurrency slot, and nothing gated on their settling will ever open. A member
    /// with only SOME blind agents is not here: it has a real rollout, staged and throttled like
    /// any other, judged on the agents that can be observed.
    pub unobservable: Vec<String>,
    /// Members also claimed by another set — rolled up safely (admitted only when every
    /// governing set has a slot). The UI shows these as spanning sets, not plain members.
    pub shared: Vec<String>,
    /// Members whose spec declares `emergencyCorrection`: the operator has stated that their
    /// desired deployment is an emergency correction, so it is admitted without waiting for this
    /// set's schedule. Surfaced for as long as the flag is set — an override an operator forgets to
    /// clear must not be invisible.
    pub emergency: Vec<String>,
    /// True when the set is outside its rollout schedule: no new rollout is admitted this pass
    /// (members already rolling keep settling, and a member the operator declared an EMERGENCY
    /// CORRECTION is still admitted — see `admit_pending`). Always false for a set with neither
    /// windows nor a calendar.
    pub frozen: bool,
    /// True when the set's dated calendar has run out — every approved window is in the past, so the
    /// calendar has stopped gating and the set is now ungated at any hour (`window::calendar_open`
    /// fails open). Surfaced so an operator can distinguish "actively inside an approved window"
    /// from "silently expired, now rolling at any time." False for a set with no calendar or one
    /// still active/pending.
    pub calendar_exhausted: bool,
    /// Deployments the regression verdict has HALTED for this set: at least `maxRegressions`
    /// distinct nodes proved each one bad — attempted it and rolled themselves back, as their
    /// signed reports show. Recomputed from evidence every pass, never stored: it clears only when
    /// the staged deployment's identity changes, because the rejecting nodes' evidence stands for
    /// as long as they are assigned the proven-bad body.
    pub halted: Vec<crate::HaltedDeployment>,
}

/// Everything `plan_rollouts` needs about the current generation, kept separate from
/// Kubernetes types so the core admission logic is pure and unit-testable.
pub struct RolloutInputs<'a> {
    /// Desired member groups by name. Admission never rewrites desired state; its exact result is
    /// returned through `RolloutPlan::node_deployments`.
    pub groups: &'a BTreeMap<String, ResolvedGroup>,
    /// Each group's Kubernetes metadata labels — what a set's selector matches on.
    pub group_labels: &'a BTreeMap<String, BTreeMap<String, String>>,
    /// Node → selected group name, from the publication plan's routing.
    pub node_groups: &'a BTreeMap<String, String>,
    /// Node → its latest self-reported running state.
    pub reports: &'a HashMap<String, Envelope>,
    /// Node → its pinned public key (raw EC point), set at enrollment from the node's CSR. A report
    /// is trusted only if its signature verifies against this key, so rollout decisions act on
    /// end-to-end evidence (node → planner), not gateway write-hop authentication. A node with no
    /// pinned key is [`NodeEvidence::Blind`]: nothing it writes is evidence, now or ever.
    pub public_keys: &'a HashMap<String, P256PublicKey>,
    /// Node → the deployment identity the LAST signed generation published for it, from the durable
    /// rollout state. A node that has already been handed `current` is never demoted back to the
    /// predecessor because it went quiet (rebooting to apply the very update it was handed is the
    /// ordinary case), so a node's assignment only ever moves forward within a rollout. It is also
    /// the only way a blind node can be staged at all: it produces no telemetry, so "has it been
    /// moved yet" can only be answered by what was published to it.
    pub published: &'a BTreeMap<String, String>,
    /// Groups quarantined by validation this pass that have a durable pin, with the deployment each
    /// is still pinned to. Which agents belong to a quarantined group is answered elsewhere, from
    /// the full quarantined set (see [`crate::domain::DesiredState::quarantined`]) — a group
    /// quarantined before its first admission has no pin at all and so is absent here.
    ///
    /// They are deliberately NOT planned here — a quarantined group has no usable spec to plan
    /// from — but the control plane is still holding their nodes on these deployments, so the
    /// deployments are running in the fleet. `assign_nodes` needs them for exactly that: a node
    /// relabelled OUT of a quarantined group (the documented remediation) arrives in its new group
    /// running one of them, and a group that cannot recognize where that node is hands it a
    /// backward move no `maxUnavailable` budget is checked against.
    pub held: &'a BTreeMap<String, AdmittedDeployment>,
    /// Nodes the operator froze (`UpdateAgent.spec.hold`). A held node keeps its group membership
    /// for accounting but is excluded from admission: `assign_nodes` never moves it, so its
    /// recorded body is carried forward verbatim by `domain::plan_reconcile` — failing the
    /// generation closed if that body cannot be resolved, exactly as the quarantine carry-forward
    /// does. It does not release a rollout slot: a rollout staging past a held node stays
    /// `Rolling`, which is the honest verdict — the operator's change is not done.
    pub holds: &'a BTreeSet<String>,
    /// Nodes the operator benched from load-balancer rotation (`UpdateAgent.spec.cordon`).
    /// Rollout accounting treats them as ABSENT, the way a departed node already is: they neither
    /// spend the group's `maxUnavailable` budget nor gate its settlement, and they are handed the
    /// admitted deployment freely — draining traffic must not stop the update from landing, and
    /// moving a machine that is deliberately out of rotation disrupts nothing.
    pub cordons: &'a BTreeSet<String>,
    /// Exact deployment identities movement may not enter this pass. Runtime supplies external
    /// compliance blocks; the planner unions them with evidence-derived regression halts and every
    /// admission, slot, and node-placement path reads that one set.
    pub blocked_deployments: &'a BTreeSet<String>,
    /// The repository's `defaultDeployment` — what every node matching no `UpdateGroup` receives.
    ///
    /// That cohort is planned by `domain::plan_reconcile`, not here, and deliberately unthrottled:
    /// it has no group and no set, so there is nothing to stage. It is NOT exempt from the
    /// fleet-wide regression verdict, though — its machines' rejections are counted like any
    /// other's ([`ObservationLog::provers`]) and `plan_reconcile` withholds the default while its
    /// identity is in [`RolloutPlan::blocked`]. The body is passed in for the one thing that
    /// verdict still owes the operator: the halt's PROJECTION, which this planner is the single
    /// home of. It is read for nothing else — no group is planned, admitted, classified, or
    /// assigned nodes from it here.
    pub default_deployment: &'a DesiredDeployment,
}

/// What is known about ONE node's state relative to one deployment identity.
///
/// This is the single per-node verdict every gate reads. The distinction that matters is between
/// "no evidence right now" and "no evidence ever": a node that has a pinned key but is silent is
/// mid-something and holds a rollout back, while an inventory object with no pinned key can never
/// produce evidence at all. Reading the second as the first is what
/// let one such node wedge its whole group — permanently rolling, permanently un-updatable, and
/// permanently holding its set's concurrency slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeEvidence {
    /// A verified, fresh report says this node is acting on this exact assignment and is healthy.
    Healthy,
    /// A verified, fresh report says this node is acting on this exact assignment and is NOT
    /// healthy. It is already disrupted, which is what makes it the node a staged rollout moves
    /// FIRST: moving something that is already down cannot spend more availability.
    Broken,
    /// This node's reports can be verified and none of them places it on this assignment — it is
    /// elsewhere, its report is stale, or it is not reporting at all. Unknown, so it is counted
    /// unavailable and never moved out of turn.
    Silent,
    /// No report of this node is evidence of anything: it has no pinned key. It is never counted
    /// healthy and never counted unavailable — treating an absence of possible evidence as a
    /// failure spends a group's whole availability budget on a node that can never release it.
    Blind,
}

impl NodeEvidence {
    /// Whether this node counts against the group's `maxUnavailable` budget. Only positively
    /// observed health clears it, and only impossible-to-observe clears it for free: silence is
    /// unavailable (the conservative reading), health is available, and a blind node is neither.
    fn unavailable(self) -> bool {
        matches!(self, Self::Broken | Self::Silent)
    }
}

struct Observations<'a> {
    node_groups: &'a BTreeMap<String, String>,
    reports: &'a HashMap<String, Envelope>,
    public_keys: &'a HashMap<String, P256PublicKey>,
    /// Node → the deployment identity the last signed generation handed it.
    published: &'a BTreeMap<String, String>,
    /// Cordoned nodes ([`RolloutInputs::cordons`]): absent from every availability and settlement
    /// judgement, exactly as a departed node is, while still receiving what is published.
    cordons: &'a BTreeSet<String>,
    now_ms: u64,
    /// One AUTHENTICITY verdict per node per planning pass: the ECDSA verification of that node's
    /// report envelope, memoized. `progress` walks every node of a group and is itself called from
    /// admission, set planning, and status building, so an uncached gate costs a full P-256 verify
    /// per node per call — work an untrusted writer chooses the size of.
    ///
    /// ONE memo, not one per question. [`Self::report`] and [`Self::claim`] ask different questions
    /// of the SAME verified report — one bounded by freshness, one not — and freshness is a clock
    /// comparison, never part of the crypto, so a second memo for the fresh reading bought nothing
    /// but a second full verify of identical bytes for every node, on every pass.
    ///
    /// Verification stays the only door: nothing reads `reports` except through this memo, and an
    /// unverifiable envelope memoizes as `None` — never as a value a caller might use before
    /// checking it.
    ///
    /// It is borrowed rather than owned because it outlives the pass; see [`VerifiedReports`].
    verified: &'a crate::evidence::VerifiedReports,
}

impl<'a> Observations<'a> {
    fn new(
        node_groups: &'a BTreeMap<String, String>,
        reports: &'a HashMap<String, Envelope>,
        public_keys: &'a HashMap<String, P256PublicKey>,
        published: &'a BTreeMap<String, String>,
        cordons: &'a BTreeSet<String>,
        now_ms: u64,
        verified: &'a crate::evidence::VerifiedReports,
    ) -> Self {
        Self {
            node_groups,
            reports,
            public_keys,
            published,
            cordons,
            now_ms,
            verified,
        }
    }

    /// This node's report, or `None` when there is nothing trustworthy to read RIGHT NOW. The gate
    /// returns the report itself, so an unverified envelope yields no value to inspect rather than
    /// a value a caller might use before checking it.
    ///
    /// The authentic report is memoized ([`Self::verified`]); the freshness bound is a comparison
    /// against this pass's clock re-applied on every read, which is what the trust gate is made of
    /// — `AuthenticReport::fresh` is the single authentication verdict filtered by
    /// [`NodeReport::is_fresh`]. Freshness is deliberately NOT folded into the memo: it is the one
    /// part of the verdict that is a fact about the clock rather than about the bytes, and a memo
    /// of it would be the thing that goes stale.
    fn report(&self, node: &str) -> Option<NodeReport> {
        self.reports
            .get(node)
            .zip(self.public_keys.get(node))
            .and_then(|(envelope, key)| self.verified.fresh(node, envelope, key, self.now_ms))
    }

    /// What is known about `node` relative to the exact assignment `identity` names — the digest of
    /// the published configuration document, not the deployment's name. A name says nothing about
    /// which revision of that deployment the node actually has.
    ///
    /// The ONE place a node's evidence is classified. Settlement, the availability budget, and the
    /// status all read this, so "unverifiable", "silent", and "unhealthy" cannot mean three
    /// different things in three places.
    fn evidence(&self, node: &str, identity: &str) -> NodeEvidence {
        if !self.public_keys.contains_key(node) {
            return NodeEvidence::Blind;
        }
        match self.report(node) {
            Some(report) if report.assignment_sha256 == identity => {
                if report.healthy {
                    NodeEvidence::Healthy
                } else {
                    NodeEvidence::Broken
                }
            }
            _ => NodeEvidence::Silent,
        }
    }

    /// The nodes this group selects, in a stable order.
    fn nodes(&self, group: &str) -> Vec<&'a String> {
        self.node_groups
            .iter()
            .filter_map(|(node, selected)| (selected.as_str() == group).then_some(node))
            .collect()
    }

    /// Whether any node this group selects is already published — running hardware the last signed
    /// generation handed a deployment to, under another group or under `default`. It is what makes a
    /// group's FIRST admission a change to production rather than a greenfield one, so the schedule
    /// and concurrency gates apply to it exactly as they do to a retarget.
    fn any_node_published(&self, group: &str) -> bool {
        self.nodes(group)
            .into_iter()
            .any(|node| self.published.contains_key(node))
    }

    /// The deployment this node is actually running: what the last signed generation handed it, or
    /// failing that what it reports acting on. `None` for a node nothing is known about — never
    /// published, never reported — which is the only case with no "where it is" to hold it on.
    ///
    /// What was PUBLISHED is preferred over what is REPORTED for the same reason [`advanced`] takes
    /// either: a node that reboots into the update it was just handed goes quiet for longer than
    /// telemetry lives, and republishing what it already has must stay a no-op while it does.
    fn placement(&self, node: &str) -> Option<String> {
        self.published
            .get(node)
            .cloned()
            .or_else(|| self.report(node).map(|report| report.assignment_sha256))
    }

    /// Whether the last signed generation already handed `identity` to this node, or the node
    /// itself reports acting on it. Either one means the node has moved: absence of telemetry is
    /// not evidence of NOT having moved, and it is the only signal a blind node ever has.
    fn advanced(&self, node: &str, identity: &str) -> bool {
        self.published
            .get(node)
            .is_some_and(|last| last == identity)
            || self
                .report(node)
                .is_some_and(|report| report.assignment_sha256 == identity)
    }

    /// Whether this node proves that the exact assignment, application, and provider desired by
    /// `deployment` have converged. The shared report predicate owns that definition; this wrapper
    /// only supplies the control plane's expected identities.
    fn converged(&self, node: &str, identity: &str, deployment: &DesiredDeployment) -> bool {
        self.report(node).is_some_and(|report| {
            report.is_converged_to(
                identity,
                &deployment
                    .application
                    .target_reference()
                    .expect("validated release graph")
                    .sha256,
            )
        })
    }

    /// How far this group has progressed toward the deployment it is admitted to.
    ///
    /// The verdict alone, for the callers that only report it; [`Self::observe`] is the walk behind
    /// it and the single classifier every gate reads, so "settled", "still rolling", "frozen", "the
    /// rollout failed", and "no evidence is possible" cannot be decided differently in five places.
    fn progress(
        &self,
        group: &str,
        state: &AdmittedDeployment,
        movement: &MovementVerdict<'_>,
    ) -> GroupProgress {
        self.observe(group, state, movement).verdict()
    }

    /// Walk this group's nodes once and record what was seen.
    ///
    /// The single walk behind both the reported verdict and the concurrency-slot question; see
    /// [`GroupObservation`] for why those are not the same function.
    ///
    /// Every node the group selects is placed in exactly one of four buckets against the admitted
    /// `current`, and both answers are a function of the buckets alone:
    ///
    /// * **rejected** — the plane holds standing evidence ([`Regressions::proofs`]) that this node
    ///   attempted `current` and rolled itself back. Terminal for that node: the agent's rejection
    ///   is recorded by content hash and never retried, so it will never report `current` and no
    ///   number of further passes changes anything.
    /// * **committed** — healthy on `current`'s assignment AND executing what `current` installs.
    /// * **in flight** — handed `current` and not yet either of the above.
    /// * **pending** — not handed `current` yet, so the rollout is still staging. Unless the
    ///   movement verdict has stopped this rollout, in which case it will never be handed anything
    ///   and is `blocked` instead.
    fn observe(
        &self,
        group: &str,
        state: &AdmittedDeployment,
        movement: &MovementVerdict<'_>,
    ) -> GroupObservation {
        let Some(identity) = crate::deployment_identity(&state.current) else {
            // No identity to report, so nothing can ever be observed against it, and nothing can be
            // halted either: the default observation says exactly that.
            return GroupObservation::default();
        };
        // A rollout the movement verdict has stopped hands nobody else `current` (see
        // `assign_nodes`), so its un-advanced nodes are not pending — nothing will move them. Read
        // from the SAME set `assign_nodes` gates on, never from the regression halts alone: the
        // verdict is the union of those halts and external compliance blocks, and asking half of it
        // here reported a group whose every node the planner had stopped as still `Rolling`.
        let halted = movement.blocked.contains(&identity);
        let rejected = movement.proofs.get(&identity);
        let mut observable = false;
        // Whether anything is still moving or could still move: the staging question, which comes
        // first because a rollout is in flight whether or not anything can be observed. Judging on
        // telemetry alone reported a mixed group settled — releasing its set's concurrency slot and
        // claiming the rollout was over — as soon as its two observable nodes converged, while
        // fifty blind ones were still being moved.
        //
        // Asked of what was PUBLISHED, per node, and never as "is `previous` empty?". `previous`
        // answers a different question in both directions. It is non-empty for bodies retained
        // purely so a node that left this group mid-rollout can be held where it is, and reading
        // that as a rollout in flight held the set's concurrency slot for as long as the departed
        // node lived. And it is EMPTY for admissions that `assign_nodes` genuinely stages: a first
        // admission over nodes some other group already published (there is no prior admitted entry
        // to derive predecessors from), and a bulk relabel into a settled group. Both are moved one
        // `maxUnavailable` batch per generation — `assign_nodes` holds an unadvanced node on its own
        // placement whatever `previous` says — so skipping this for them reported Settled mid-roll:
        // the set's `maxConcurrent` was breached by creating N groups at once, and dependents opened
        // while a third of the fleet was still on the old deployment.
        let mut moving = false;
        let mut failed = false;
        let mut blocked = false;
        for node in self.nodes(group) {
            // A cordoned node is ABSENT from the verdict, the way a departed node is: the operator
            // deliberately benched it, so it must neither hold the rollout open nor count toward
            // its settlement. A group whose every node is cordoned is Unobservable, like one that
            // selects no agent at all.
            if self.cordons.contains(node) {
                continue;
            }
            // DURABLY REJECTED, and therefore done. The proof is the same standing evidence the
            // fleet-wide halt counts, read here per node and WITHOUT a threshold: whether enough
            // nodes proved the bytes bad to halt the fleet is a different question from whether
            // THIS group's rollout can still make progress. Read from the evidence rather than from
            // this second's report for the same reason the halt is: a rollback restarts the app and
            // often reboots the host, and a rollout's outcome must not flip on whether the machine
            // answered during one 60-second window.
            if rejected.is_some_and(|nodes| nodes.contains(node)) {
                observable = true;
                failed = true;
                continue;
            }
            if !self.advanced(node, &identity) {
                if halted {
                    blocked = true;
                } else {
                    moving = true;
                }
                continue;
            }
            match self.evidence(node, &identity) {
                // Healthy on the right assignment is not the same as RUNNING what it installs.
                // The agent stamps the assignment it RESOLVED, so a node that fetched the
                // assignment and installed nothing — and, exactly, a node that attempted it and
                // rolled itself back — reports settled and healthy on the target while executing
                // its old archive. Counting that as settled made a canary that REJECTED a release
                // release its set's concurrency slot and satisfy `dependsOn`, green-lighting the
                // same bytes across every dependent group. It is the positive of the clause
                // `regressed_nodes` already applies, asked here of the deployment's own
                // application digest, so "settled" cannot mean two things.
                //
                // Without a rejection proof such a node is still IN FLIGHT, not failed: the same
                // report shape is what a node that merely fetched the assignment and could not yet
                // fetch its archive writes, and that one converges on its next tick.
                NodeEvidence::Healthy if self.converged(node, &identity, &state.current) => {
                    observable = true
                }
                NodeEvidence::Healthy | NodeEvidence::Broken | NodeEvidence::Silent => {
                    observable = true;
                    moving = true;
                }
                // Excluded from the health verdict entirely, in BOTH directions: a blind node is
                // never counted healthy (it is reported separately so the claim stays honest) and
                // never counted as holding the group back (it can never stop). It is still STAGED
                // like any other node, above, because publication is what staging is made of. A
                // group nobody can observe at all — no nodes, or every node blind — is Unobservable.
                NodeEvidence::Blind => {}
            }
        }
        GroupObservation {
            moving,
            failed,
            blocked,
            observable,
            halted,
        }
    }

    /// Whether every node of this group has already been handed `deployment` — the staging question,
    /// answered from what was PUBLISHED rather than from telemetry. A group whose nodes can never be
    /// observed still has a staged rollout, and it still finishes.
    fn fully_handed(&self, group: &str, deployment: &DesiredDeployment) -> bool {
        let Some(identity) = crate::deployment_identity(deployment) else {
            return false;
        };
        // A cordoned node cannot wedge staging: it is treated as absent, exactly as in `progress`,
        // so an in-flight rollout finishes around a machine the operator deliberately benched.
        // `assign_nodes` still hands it the admitted deployment, so the update lands regardless.
        self.nodes(group)
            .into_iter()
            .filter(|node| !self.cordons.contains(*node))
            .all(|node| self.advanced(node, &identity))
    }

    /// Whether this node's own signed report says it has DURABLY REJECTED the deployment `identity`
    /// names: it attempted those exact bytes and refused them for good. Read once per pass and
    /// remembered by [`ObservationLog::note_rejection`], because a rejection is a standing fact and
    /// a report the store failed to serve for one second must not un-halt a proven-bad release.
    ///
    /// The node is the only party that knows. A rejection is recorded by content hash for a
    /// candidate that failed its ACTIVATION as well as for one that failed its confirmation
    /// window, and the first — a release that cannot start at all — runs no update transaction, so
    /// it leaves no report SEQUENCE for the control plane to infer anything from. Inferring it from
    /// a sequence also meant catching a transient as it went past: a plane that was restarting, had
    /// just changed leader, or was merely slow that second never saw it again, because the node
    /// never retries rejected bytes.
    fn claims_rejection(&self, node: &str) -> Option<String> {
        self.reports
            .get(node)
            .zip(self.public_keys.get(node))
            .and_then(|(envelope, key)| self.verified.rejected_assignment(node, envelope, key))
    }

    /// Whether ANY node in the fleet is still placed on `deployment`, whatever group it is in now.
    ///
    /// The single retention rule for deployment BODIES. A node's group is a label, so the machine
    /// running a deployment routinely outlives the group that handed it out: the group is deleted,
    /// or the node is relabelled away mid-rollout. Once the body is gone the control plane cannot
    /// say where that node is, and every fallback for an unaccountable node ends in handing it the
    /// new group's `current` with no `maxUnavailable` staging and no health gate. So a body is
    /// retired on exactly one question — is anyone still on it? — asked of the whole fleet.
    fn placed_anywhere(&self, deployment: &DesiredDeployment) -> bool {
        let Some(identity) = crate::deployment_identity(deployment) else {
            return false;
        };
        self.node_groups
            .keys()
            .any(|node| self.advanced(node, &identity))
    }
}

/// The ONE place a group's verdict is decided, for every consumer. `Held` is the operator-facing
/// question — is the deployment I asked for the admitted one? — answered on the whole
/// `DesiredDeployment`, never on its name: a corrected digest, a changed argument, or a dependency
/// input the control plane itself resolved is a real change nodes must receive, and comparing names
/// reported those groups `Ready` while they were still holding the old configuration.
fn classify(
    name: &str,
    desired: &BTreeMap<String, DesiredDeployment>,
    admitted: &BTreeMap<String, AdmittedDeployment>,
    observations: &Observations<'_>,
    movement: &MovementVerdict<'_>,
) -> GroupProgress {
    match admitted.get(name) {
        Some(state) if desired.get(name) == Some(&state.current) => {
            observations.progress(name, state, movement)
        }
        _ => GroupProgress::Held,
    }
}

/// The two independent admission gates a set imposes, each expressed exactly once.
struct SetPlan {
    members: Vec<String>,
    max_concurrent: usize,
    /// Free CONCURRENCY slots: `max_concurrent` minus the members currently rolling. Never
    /// encodes the schedule — see `frozen`.
    slots: usize,
    /// Whether the set is outside its rollout schedule. The single representation of that
    /// condition; every gate that consults the schedule reads this field, so the emergency
    /// waiver in `admit_pending` cannot lift one instance of it and be caught by another.
    frozen: bool,
}

/// Plan group-set admission and exact node assignments. Desired inventory remains immutable;
/// admission changes are written only to `admitted` and the returned node map.
///
/// `admitted` is the durable admitted-set map: group name → the deployment that group is
/// currently pinned to. It is loaded from the in-cluster store before this call and written
/// back after (see `runtime::{load,store}_admitted_state`). Passing state in and out rather
/// than reading node-local disk is the fix for HA leader failover: the admitted baseline is
/// seeded exactly once in a group's lifetime and then survives every leader change and PVC
/// loss, so a fresh leader can never re-baseline every member to the current desired and
/// admit them all at once — the breach of `max_concurrent` that node-local state allowed.
///
/// A group's FIRST admission runs through the same gates as every later one (`admit_pending`):
/// resolved inputs and settled prerequisites. It is exempt from a set's concurrency slots and
/// schedule ONLY when every node its selector picks has never been published anything — a
/// greenfield group, with no predecessor to stage away from and nothing running to protect. A new
/// `UpdateGroup` over machines the fleet already published to is a change to running production and
/// takes both gates like any retarget (see `admit_pending`). A group that
/// has not been admitted at all publishes nothing for its nodes, and `domain::plan_reconcile` leaves
/// them out of the generation entirely.
pub(crate) fn plan_rollouts(
    sets: &[UpdateGroupSet],
    inputs: RolloutInputs<'_>,
    admitted: &mut BTreeMap<String, AdmittedDeployment>,
    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
    observed: &mut ObservationLog,
    verified: &mut crate::evidence::VerifiedReports,
    now: chrono::DateTime<chrono::Utc>,
) -> RolloutPlan {
    let RolloutInputs {
        groups,
        group_labels,
        node_groups,
        reports,
        public_keys,
        published,
        held,
        holds,
        cordons,
        blocked_deployments,
        default_deployment,
    } = inputs;

    let desired: BTreeMap<String, DesiredDeployment> = groups
        .iter()
        .map(|(name, group)| (name.clone(), group.deployment.clone()))
        .collect();
    // The one verification of this pass, for the whole fleet at once and across every core. It
    // happens HERE, before anything reads a report, so the planner below is a pure reader: it has
    // no way to verify, and therefore no way to reach a verdict by some other route.
    verified.verify_fleet(reports, public_keys);
    let observations = Observations::new(
        node_groups,
        reports,
        public_keys,
        published,
        cordons,
        now.timestamp_millis().max(0) as u64,
        verified,
    );
    // Only pruning happens outside admission. A group is never *seeded* here: first admission runs
    // through `admit_pending` like every later one, so a group's very first published deployment is
    // gated on the same things a retarget is — resolved inputs and settled prerequisites. Seeding
    // here instead would publish a cold cluster's consumer group with empty `runtime.inputs`.
    retire_deleted_groups(admitted, &desired, &observations);
    finish_staged_rollouts(admitted, &desired, &observations);
    // Which nodes have ever been HEARD FROM is remembered across passes, off the raw store read: it
    // is the baseline `ReportsStale` measures freshness against, and re-deriving it from the
    // objects readable this pass made an unreadable store clear the alert instead of raising it.
    observed.note_reported(reports.keys());
    // The regression verdict, from the durable rejections the reports themselves carry, BEFORE the
    // set plans and BEFORE admission: a halted deployment must be refused admission, and a group
    // the halt has frozen must not be counted as occupying one of its set's concurrency slots (see
    // [`is_rolling`]), which is what the plans record. Evidence concerns deployments staged in
    // earlier generations, so pre-admission state is the honest baseline.
    // Each node's own standing claim, folded into the pass's memory before any verdict reads it.
    for node in node_groups.keys() {
        if let Some(identity) = observations.claims_rejection(node) {
            observed.note_rejection(node, &identity);
        }
    }
    // Bounded to the deployments some generation still names: corrected bytes have a new identity,
    // and the claims about the old one leave with it. The NODE half of the bound is
    // `reconcile_once`'s, because the planned nodes exclude quarantined agents and a quarantined
    // node has not departed.
    let live_identities: std::collections::HashSet<String> = admitted
        .values()
        .flat_map(|state| std::iter::once(&state.current).chain(state.previous.iter()))
        .chain(desired.values())
        .filter_map(crate::deployment_identity)
        .collect();
    observed.prune_identities(&live_identities);
    // A veto's lifetime is the identity's: once no group's desired or admitted deployments name
    // it, the proven-bad body cannot be admitted anywhere and the record has nothing left to
    // refuse — the same exit rule as the recomputed halt.
    vetoed.retain(|identity, _| live_identities.contains(identity));
    let regressions = regression_verdict(sets, &desired, group_labels, admitted, observed, vetoed);
    // The union every movement gate reads, built BEFORE the rollback response so that response
    // rebases onto a predecessor the same union permits. Reading `regressions.halts` alone there
    // rebased a group onto a body external compliance forbids — a `current` `assign_nodes` then
    // hands to nobody — and, worse, stopped at that body instead of walking on to a viable
    // predecessor behind it. The response only mutates `admitted`/`vetoed`, and every veto it
    // mints is for an identity already in `halts`, so the union is the same either side of it.
    let movement_blocks: BTreeSet<String> = blocked_deployments
        .iter()
        .cloned()
        .chain(regressions.halts.keys().cloned())
        .collect();
    rollback_response(
        RollbackResponse {
            sets,
            desired: &desired,
            group_labels,
            observations: &observations,
            regressions: &regressions,
            blocks: &movement_blocks,
        },
        admitted,
        vetoed,
    );
    let movement = MovementVerdict {
        proofs: &regressions.proofs,
        blocked: &movement_blocks,
    };
    let (mut plans, group_plans) = build_set_plans(
        sets,
        &desired,
        group_labels,
        admitted,
        &observations,
        &movement,
        now,
    );
    admit_pending(
        groups,
        &desired,
        &group_plans,
        &mut plans,
        admitted,
        &observations,
        &movement,
    );
    // Regression-specific status projections. Movement itself already reads `movement_blocks`,
    // the union of these halts and admission compliance blocks; this section retains only the
    // evidence detail the existing `DeploymentHalted` statuses expose.
    let (halted_groups, set_halts) = if regressions.halts.is_empty() {
        (BTreeMap::new(), vec![Vec::new(); plans.len()])
    } else {
        // Groups a halted identity BINDS, for the status projection: the routing gate above plus the
        // groups whose DESIRED body is halted, which `admit_pending` refuses to admit. That refusal
        // freezes the group as surely as the routing gate does, and a set-less group has no set status
        // to say so — projecting the current alone left exactly that group frozen forever under a
        // `Held` reason naming causes ("rollout capacity, a rollout window, its inputs, or a
        // prerequisite group") that are all false. Same identities `set_halts` projects from, so a set
        // member and a set-less group learn of a halt on the same terms.
        //
        // The repository default cohort is projected here too, under the reserved `DEFAULT_GROUP`
        // key. It is a cohort the halt freezes just as hard — the unmatched machines' own
        // rejections are counted fleet-wide, `domain::plan_reconcile` withholds `defaultDeployment`
        // from every one of them while its identity is halted, and no `UpdateGroup` or
        // `UpdateGroupSet` anywhere names that body — so without this entry the fleet-wide switch
        // freezes with nothing at all saying why.
        //
        // Judged on ONE body, the one the repository asks for now, because that is precisely what
        // `plan_reconcile` withholds on. The lineage recorded under the same reserved key is NOT
        // read: for a real group `admitted.current` is the body nodes are being moved onto, but for
        // this cohort it is a retention record, compacted by `retire_deleted_groups` down to the
        // bodies some node is still ON — so reading it would report the switch frozen on a proven-
        // bad body the operator had already replaced with corrected bytes.
        let halted_groups: BTreeMap<String, crate::HaltedDeployment> = desired
            .keys()
            .map(|name| (name.clone(), named_identities(name, &desired, admitted)))
            .chain(std::iter::once((
                crate::DEFAULT_GROUP.to_string(),
                crate::deployment_identity(default_deployment)
                    .into_iter()
                    .collect(),
            )))
            .filter_map(|(name, identities)| {
                let (identity, (deployment, evidence)) =
                    identities.into_iter().find_map(|identity| {
                        regressions
                            .halts
                            .get_key_value(&identity)
                            .map(|(key, value)| (key.clone(), value.clone()))
                    })?;
                Some((
                    name,
                    crate::HaltedDeployment {
                        deployment,
                        evidence: evidence as u32,
                        rolled_back: vetoed.contains_key(&identity),
                    },
                ))
            })
            .collect();
        // Each set's projection of the fleet-wide verdict: the halted identities its members name.
        // The verdict itself is global; the projection is what the set's own status reports.
        let set_halts: Vec<Vec<crate::HaltedDeployment>> = plans
            .iter()
            .map(|plan| {
                let named: BTreeSet<String> = plan
                    .members
                    .iter()
                    .flat_map(|member| named_identities(member, &desired, admitted))
                    .collect();
                regressions
                    .halts
                    .iter()
                    .filter(|(identity, _)| named.contains(identity.as_str()))
                    .map(|(identity, (name, count))| crate::HaltedDeployment {
                        deployment: name.clone(),
                        evidence: *count as u32,
                        rolled_back: vetoed.contains_key(identity),
                    })
                    .collect()
            })
            .collect();
        (halted_groups, set_halts)
    };
    // Computed once, after admission, and then only projected: the set status lists below and the
    // per-group Kubernetes status the runtime writes are the same verdicts, not two derivations.
    let group_progress: BTreeMap<String, GroupProgress> = desired
        .keys()
        .map(|name| {
            (
                name.clone(),
                classify(name, &desired, admitted, &observations, &movement),
            )
        })
        .collect();
    let emergency: BTreeSet<String> = groups
        .iter()
        .filter(|(_, group)| group.emergency_correction)
        .map(|(name, _)| name.clone())
        .collect();
    // The members actually occupying a concurrency slot, read from the SAME gate `build_set_plans`
    // counts them with. A member retargeted mid-roll is `Held` on the operator's question — what it
    // is running is not what was asked for — while the rollout it was ADMITTED to still holds the
    // slot, and reporting only the verdict left that member in no status list at all: the set
    // published `rollingCount: 0` while refusing every sibling, with nothing naming the holder.
    let slot_holders: BTreeSet<String> = desired
        .keys()
        .filter(|name| holds_slot(admitted, &observations, &movement, name))
        .cloned()
        .collect();
    let statuses = build_statuses(SetStatusContext {
        sets,
        plans: &plans,
        group_plans: &group_plans,
        group_progress: &group_progress,
        slot_holders: &slot_holders,
        emergency: &emergency,
        halts: &set_halts,
        now,
    });
    let node_deployments = assign_nodes(
        groups,
        admitted,
        held,
        &observations,
        holds,
        &movement_blocks,
    );
    // One entry per planned group PLUS the `default` pseudo-group, so fleet-wide sums (the
    // metrics' fresh/stale counts) are derived from this map alone rather than re-counted by a
    // consumer with a second definition of "fresh".
    let node_counts = desired
        .keys()
        .chain(std::iter::once(&crate::DEFAULT_GROUP.to_string()))
        .map(|name| {
            // Cordoned nodes are ABSENT from the freshness accounting exactly as they are absent
            // from `progress` and `fully_handed`: the `ReportsStale` quorum reads these counts,
            // and a deliberately benched machine must not spend the budget it alerts on. They
            // still count in `total`/`on_target` — they exist and they receive the deployment.
            let nodes = observations.nodes(name);
            let judged: Vec<&String> = nodes
                .iter()
                .copied()
                .filter(|node| !cordons.contains(*node))
                .collect();
            let target = admitted
                .get(name)
                .and_then(|state| crate::deployment_identity(&state.current));
            (
                name.clone(),
                GroupNodes {
                    total: nodes.len(),
                    on_target: target.as_ref().map_or(0, |identity| {
                        nodes
                            .iter()
                            .filter(|node| observations.advanced(node, identity))
                            .count()
                    }),
                    fresh: judged
                        .iter()
                        .filter(|node| observations.report(node).is_some())
                        .count(),
                    observable: judged
                        .iter()
                        .filter(|node| {
                            public_keys.contains_key(node.as_str()) && observed.has_reported(node)
                        })
                        .count(),
                    held: nodes
                        .iter()
                        .filter(|node| holds.contains(node.as_str()))
                        .count(),
                    target,
                },
            )
        })
        .collect();
    RolloutPlan {
        sets: statuses,
        node_deployments,
        groups: group_progress,
        node_counts,
        halted_groups,
        blocked: movement_blocks,
    }
}

/// Keep the admitted entry of a group the operator DELETED for exactly as long as some node is
/// still placed on one of its deployments, compacted to those deployments alone.
///
/// A deleted group stops being planned immediately, but its deployment is still what its former
/// nodes are RUNNING — they are relabelled into another group in the same commit, or fall to the
/// pseudo-group `default`. Dropping the entry outright dropped the only copy of that body, so the
/// group those nodes arrived in could not recognize where they were and handed them its own
/// `current` in one signed generation, `maxUnavailable` and health gate skipped. The entry survives
/// here as a BODY and nothing else: the group is absent from `desired`, so it is never planned,
/// admitted, classified, counted against a set's concurrency, or assigned nodes.
fn retire_deleted_groups(
    admitted: &mut BTreeMap<String, AdmittedDeployment>,
    desired: &BTreeMap<String, DesiredDeployment>,
    observations: &Observations<'_>,
) {
    admitted.retain(|name, state| {
        if desired.contains_key(name) {
            return true;
        }
        let mut live: Vec<DesiredDeployment> = std::iter::once(&state.current)
            .chain(state.previous.iter())
            .filter(|deployment| observations.placed_anywhere(deployment))
            .cloned()
            .collect();
        if live.is_empty() {
            return false;
        }
        state.current = live.remove(0);
        state.previous = live;
        true
    });
}

/// Retire the predecessors of every rollout whose staging is finished, and the individual ones no
/// node is left on.
///
/// A predecessor exists for exactly one purpose: to be the deployment that the nodes NOT YET handed
/// `current` keep running while the rollout moves them one `maxUnavailable` batch at a time. It is
/// therefore retired on the staging question — has every selected node been handed `current`? —
/// which is answered from what was published, not from telemetry.
///
/// Deciding this on telemetry instead was the wedge in both directions. Requiring evidence of
/// health held the predecessor forever for a group that can produce none. Retiring it whenever the
/// group stopped being observable did the opposite and worse: `assign_nodes` takes the
/// no-predecessor path when it is absent and hands `current` to EVERY node in one generation, so a
/// group that lost its pinned keys mid-rollout silently turned a throttled rollout into an
/// unthrottled fleet-wide swap. Staging is a property of publication, so it is decided on
/// publication and applies to every generation change, rollbacks included.
///
/// The list is never emptied while a rollout is still staging — see `truncate(1)` below: an empty
/// `previous` means "nothing is staged", and a group whose nodes sit on deployments it does not
/// name would otherwise have every one of them read as unplaced.
fn finish_staged_rollouts(
    admitted: &mut BTreeMap<String, AdmittedDeployment>,
    desired: &BTreeMap<String, DesiredDeployment>,
    observations: &Observations<'_>,
) {
    // The bodies some group's `current` already provides. A `current` is never retired, so a
    // predecessor holding the identical body is redundant — the fleet-wide index `assign_nodes`
    // builds is keyed by identity and answers from that `current` — and keeping it made a group
    // that merely shares a deployment with another one carry a predecessor it had finished staging
    // away from, for as long as the sibling ran it: permanently non-empty `previous`, on every
    // group of a fleet that deploys the same body to several groups.
    let provided: std::collections::HashSet<String> = admitted
        .values()
        .filter_map(|state| crate::deployment_identity(&state.current))
        .collect();
    let needed = |deployment: &DesiredDeployment| {
        observations.placed_anywhere(deployment)
            && !crate::deployment_identity(deployment).is_some_and(|id| provided.contains(&id))
    };
    for (name, state) in admitted.iter_mut() {
        // A deleted group's entry is a retained body, not a rollout: it selects no node, so every
        // staging question about it is vacuously true and answering them would discard the very
        // bodies `retire_deleted_groups` just kept.
        if !desired.contains_key(name) || state.previous.is_empty() {
            continue;
        }
        if observations.fully_handed(name, &state.current) {
            // Staging is over for the nodes this group selects NOW. A node relabelled away
            // mid-rollout is not one of them and is still running one of these bodies, so the ones
            // somebody is on are kept — as bodies only. `progress` asks `fully_handed` rather than
            // reading this list, so a retained body never reports the group as still rolling.
            state.previous.retain(|deployment| {
                let retained = needed(deployment);
                if retained {
                    tracing::debug!(
                        group = name,
                        deployment = deployment.deployment,
                        "predecessor retired for this group but kept as a body: a node elsewhere \
                         in the fleet is still placed on it"
                    );
                }
                retained
            });
            continue;
        }
        // The rollout is still staging, so retire only the individual predecessors no node is on
        // any more — what a retarget of an already-staging rollout accumulates, and what keeps the
        // list the size of the cohorts that actually exist.
        //
        // Never emptied here: a node that has been handed nothing at all (newly selected, never
        // published) is on no predecessor either, and an empty list means "nothing is staged",
        // which hands `current` to every node in one generation.
        let live: Vec<DesiredDeployment> = state
            .previous
            .iter()
            .filter(|deployment| needed(deployment))
            .cloned()
            .collect();
        if live.is_empty() {
            // No node is on ANY of them, so dropping all but the most recent strands no cohort —
            // and `assign_nodes` falls back to `previous[0]` and nothing else. Keeping the whole
            // list instead let a group that can never finish staging (its nodes sit on deployments
            // it does not name) accumulate one unretirable entry per retarget, growing the durable
            // ConfigMap until the apiserver refused the write and no generation published again.
            state.previous.truncate(1);
        } else {
            state.previous = live;
        }
    }
}

/// The planned groups a set governs, in a stable order. The ONE spelling of set membership, read
/// by the plan builder and by the regression verdict's threshold resolution — which runs before
/// the plans exist, because a halted member must not be counted as occupying a slot.
fn set_members(
    set: &UpdateGroupSet,
    desired: &BTreeMap<String, DesiredDeployment>,
    group_labels: &BTreeMap<String, BTreeMap<String, String>>,
) -> Vec<String> {
    let mut members: Vec<String> = desired
        .keys()
        .filter(|name| {
            group_labels.get(*name).is_some_and(|labels| {
                crate::selector_matches(&set.spec.selector.match_labels, labels)
            })
        })
        .cloned()
        .collect();
    members.sort();
    members
}

fn build_set_plans(
    sets: &[UpdateGroupSet],
    desired: &BTreeMap<String, DesiredDeployment>,
    group_labels: &BTreeMap<String, BTreeMap<String, String>>,
    admitted: &BTreeMap<String, AdmittedDeployment>,
    observations: &Observations<'_>,
    movement: &MovementVerdict<'_>,
    now: chrono::DateTime<chrono::Utc>,
) -> (Vec<SetPlan>, BTreeMap<String, Vec<usize>>) {
    let mut plans: Vec<SetPlan> = Vec::with_capacity(sets.len());
    let mut group_plans: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for set in sets {
        let members = set_members(set, desired, group_labels);
        let max_concurrent = if members.is_empty() {
            0
        } else {
            set.spec.effective_max_concurrent(members.len())
        };
        // A member with no admitted entry has never been published, so it is not occupying a slot.
        // Neither does an UNOBSERVABLE one: it is not settled (settlement is evidence and it has
        // none) but nothing is in flight either, and counting it as rolling let one pre-enrollment,
        // decommissioned, or offline-provisioned group hold its set's only concurrency slot forever
        // and starve every sibling. A group holding SOME blind agents is judged on the agents that
        // can be observed, so one offline-provisioned machine never wedges its healthy siblings.
        let rolling_now = members
            .iter()
            .filter(|name| holds_slot(admitted, observations, movement, name))
            .count();
        // A set is open only inside its schedule: both its recurring rollout windows and its
        // one-off dated calendar must admit `now` (each is "always open" when unset, so a set
        // using only one mechanism is gated by only that one). An exhausted calendar stops gating
        // (see `window::calendar_open`), so a stale one never wedges it.
        //
        // `frozen` is the ONLY representation of "this set is outside its schedule", and `slots`
        // counts ONLY concurrency. Folding the schedule into the slot count as well — freezing by
        // publishing zero free slots — expressed one condition twice, so `admit_pending`'s
        // emergency waiver lifted the `frozen` gate and was then refused by the slot gate for want
        // of a slot the freeze had taken away; the escape hatch worked only for a group that was
        // already mid-rollout (which bypasses slots for other reasons) and was inert for every
        // settled one. Two gates, two distinct conditions, one waiver that covers exactly one of
        // them.
        //
        // Deliberately not logged here: being frozen is a steady state that persists for days, and
        // this runs once per reconcile (one second), so an unconditional line here is ~600k lines a
        // week per set. It is reported on `SetStatus::frozen`, and `runtime` logs the TRANSITION.
        let open = crate::window::is_open(&set.spec.rollout_windows, now)
            && crate::window::calendar_open(&set.spec.calendar, now);
        let plan_idx = plans.len();
        for name in &members {
            group_plans.entry(name.clone()).or_default().push(plan_idx);
        }
        plans.push(SetPlan {
            members,
            max_concurrent,
            slots: max_concurrent.saturating_sub(rolling_now),
            frozen: !open,
        });
    }
    (plans, group_plans)
}

/// The deployment identities `group` currently names: its admitted current and its desired
/// deployment, in that order. The ONE spelling of that question, read by the threshold resolution
/// below, by each set's status projection of the halt verdict, and by the per-group projection.
fn named_identities(
    group: &str,
    desired: &BTreeMap<String, DesiredDeployment>,
    admitted: &BTreeMap<String, AdmittedDeployment>,
) -> Vec<String> {
    admitted
        .get(group)
        .map(|state| &state.current)
        .into_iter()
        .chain(desired.get(group))
        .filter_map(crate::deployment_identity)
        .collect()
}

/// What one pass's regression evidence says, in the two independent readings the planner needs.
///
/// One walk over the fleet's standing rollback proofs, two verdicts — never two derivations:
///
/// * [`Regressions::proofs`] is the raw per-node evidence, with NO threshold: which nodes have
///   durably rejected which deployment identity. It answers "can this group's rollout still make
///   progress?" ([`Observations::progress`]), a question about one group's own nodes that a
///   fleet-wide count cannot answer — a rejecting group deadlocks its set's siblings whether or not
///   enough nodes have rejected to halt the fleet.
/// * [`Regressions::halts`] is the fleet-wide verdict: the identities whose evidence reached their
///   threshold, which are refused admission everywhere.
#[derive(Default)]
struct Regressions {
    /// identity → the nodes whose evidence proves they attempted it and rolled themselves back.
    proofs: BTreeMap<String, BTreeSet<String>>,
    /// identity → (deployment name, distinct proving nodes), for identities at or over threshold.
    halts: BTreeMap<String, (String, usize)>,
}

/// The one movement verdict: detailed regression evidence plus the union of every deployment
/// identity that regression or external compliance forbids entering.
struct MovementVerdict<'a> {
    /// [`Regressions::proofs`] alone. The whole `Regressions` is deliberately NOT carried here:
    /// that would hand every consumer a second, narrower halt set (`halts`) sitting beside the
    /// authoritative `blocked` that supersedes it, which is exactly the mistake that reported a
    /// group the planner had stopped as still `Rolling` (see [`Observations::progress`]).
    proofs: &'a BTreeMap<String, BTreeSet<String>>,
    blocked: &'a BTreeSet<String>,
}

/// The fleet-wide regression verdict: deployment identity → (deployment name, distinct nodes whose
/// own signed reports say they durably rejected it), for every identity whose evidence reaches its
/// threshold, alongside the raw per-node proofs it was counted from.
///
/// ONE verdict per deployment identity, across the whole fleet. Evidence is counted per IDENTITY
/// and never per group: twelve nodes in three groups proving one body bad are twelve pieces of
/// evidence, and a halted identity is halted everywhere — a body proven bad in one set must not be
/// admitted to a sibling set, or to a group no set governs, through a second door.
///
/// The count therefore reads [`ObservationLog::provers`] directly rather than asking each planned
/// group for its members. Scoping it to the groups planned THIS pass withdrew standing evidence on
/// two independent paths, both of which are group-spec accidents and neither of which is a
/// statement that the refused bytes became good: a QUARANTINED group is absent from the planned
/// set and its nodes fall to the pseudo-group `default`, so one bad `dependsOn` edit re-opened a
/// proven-bad body to every sibling group; and the repository DEFAULT cohort's lineage is keyed
/// under the reserved `DEFAULT_GROUP` name, which is never a planned group at all, so the
/// unmatched machines' rejections were recorded, retained, and never once counted.
///
/// Candidate bodies are every deployment the fleet still names: each entry of the admitted map —
/// which by then holds the planned groups' currents, the durable pin of every quarantined group,
/// the retained bodies of deleted groups, and the default lineage — plus every desired deployment,
/// which closes the door on re-admitting a proven-bad body while the rejecting nodes' claims still
/// stand.
///
/// The threshold is the tightest `maxRegressions` among the sets whose members name the identity
/// (in their desired or admitted deployment); everything else takes the default of one. That
/// deliberately includes the two cohorts above: the unmatched cohort has no set to carry a
/// tolerance, and a group whose spec the plane could not even parse is not a group whose tolerance
/// it should honour — one proof is enough to hold the body while the operator fixes the spec.
///
/// Evidence is the node's own durable statement ([`Observations::claims_rejection`]), never an
/// inference from a report sequence: a rejection is recorded for a candidate that failed its
/// ACTIVATION as well as for one that failed its confirmation window, and the first runs no update
/// transaction to observe at all. The verdict is recomputed from the standing evidence every pass,
/// never stored: it clears only when the staged deployment changes, because republishing the
/// identical body leaves the rejecting nodes' claims standing — corrected bytes have a new digest,
/// which is the same rule each node's own rejection record enforces.
fn regression_verdict(
    sets: &[UpdateGroupSet],
    desired: &BTreeMap<String, DesiredDeployment>,
    group_labels: &BTreeMap<String, BTreeMap<String, String>>,
    admitted: &BTreeMap<String, AdmittedDeployment>,
    observed: &ObservationLog,
    vetoed: &BTreeMap<String, crate::VetoedDeployment>,
) -> Regressions {
    // identity → (name, distinct rejecting nodes).
    let mut evidence: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for target in admitted
        .values()
        .map(|state| &state.current)
        .chain(desired.values())
    {
        let Some(identity) = crate::deployment_identity(target) else {
            continue;
        };
        if evidence.contains_key(&identity) {
            continue;
        }
        let provers = observed.provers(&identity);
        if provers.is_empty() {
            continue;
        }
        evidence.insert(identity, (target.deployment.clone(), provers));
    }
    if evidence.is_empty() && vetoed.is_empty() {
        return Regressions::default();
    }
    // The tightest threshold any governing set imposes on each identity with evidence.
    let mut thresholds: BTreeMap<&str, usize> = BTreeMap::new();
    for set in sets {
        let threshold = set
            .spec
            .max_regressions
            .map(|n| n as usize)
            .unwrap_or(1)
            .max(1);
        for member in set_members(set, desired, group_labels) {
            for identity in named_identities(&member, desired, admitted) {
                if let Some((key, _)) = evidence.get_key_value(identity.as_str()) {
                    let entry = thresholds.entry(key.as_str()).or_insert(threshold);
                    *entry = (*entry).min(threshold);
                }
            }
        }
    }
    let mut halts: BTreeMap<String, (String, usize)> = evidence
        .iter()
        .filter(|(identity, (_, nodes))| {
            nodes.len() >= thresholds.get(identity.as_str()).copied().unwrap_or(1)
        })
        .map(|(identity, (name, nodes))| (identity.clone(), (name.clone(), nodes.len())))
        .collect();
    // A durable veto IS a halt, whatever the live reports say: the rollback response reassigned
    // the rejecting nodes to the predecessor, so their reports no longer name the proven-bad
    // assignment and the evidence above cannot re-derive it. Standing live evidence wins the
    // entry — its node count is current — but a veto with no evidence left still refuses the body.
    for (identity, veto) in vetoed {
        halts
            .entry(identity.clone())
            .or_insert_with(|| (veto.deployment.clone(), veto.evidence as usize));
    }
    Regressions {
        halts,
        proofs: evidence
            .into_iter()
            .map(|(identity, (_, nodes))| (identity, nodes))
            .collect(),
    }
}

/// The `onRegression: rollback` response: rebase every qualifying group whose ADMITTED current the
/// verdict halted onto the deployment its rollout was staging away from, and record a durable veto
/// of the halted identity.
///
/// A rebase is an ordinary retarget as far as the machinery downstream is concerned: the halted
/// body moves into `previous` (its nodes are still on it, and `assign_nodes` may only leave a node
/// where it is if the deployment it runs is still named there), the predecessor becomes `current`,
/// and the revert is staged under `maxUnavailable` exactly as the forward direction was. Movement
/// TO the halted body stays refused by the verdict, so the two directions cannot fight.
///
/// Three gates, each conservative:
///
/// * **Unanimity.** A group governed by several sets rebases only when every one of them says
///   `rollback`; a set-less group never does. A freeze needs no intent; automatic movement of
///   production machines does, and a split policy is not it.
/// * **A predecessor MOVEMENT is not blocked from exists.** The response rebases onto the first
///   entry of `previous` the movement verdict permits — the same union `assign_nodes` gates on, so
///   regression halts (a durable veto IS one) and external compliance blocks alike. A group whose
///   first-ever deployment regressed has nowhere to go, and neither has one whose every
///   predecessor is refused — a rollback whose own revert regressed is the ordinary way to reach
///   that. Rebasing onto a refused body would name, as the group's `current`, a deployment
///   `assign_nodes` then refuses to hand any node: the group would be frozen on something nothing
///   can converge onto, and the two bodies would swap places every pass. Reading the regression
///   halts alone here stopped the walk at a predecessor compliance had blocked — an older release
///   with a known CVE is the ordinary case — and turned a recoverable rollback, with a viable body
///   one entry further back, into that freeze.
/// * **Every rejecting node THIS REBASE MOVES has COMPLETED its own rollback.** The
///   response fires only when each such node shows an authentic, fresh report that is healthy and
///   still states the rejection of that exact assignment — the node attempted the body, restored
///   its predecessor, and is serving again. A rejecting node that is unhealthy or silent is a
///   machine in an unknown state, not proof that reverting its healthy peers is safe, so the
///   response waits (the halt already protects the fleet) and fires on the pass the node recovers.
///
///   Asked of THIS GROUP's own members, exactly as [`Observations::progress`] intersects the same
///   evidence with the group it is judging. [`Regressions::proofs`] is deliberately fleet-wide —
///   a relabelled, quarantined, or unmatched machine is still a prover, which is what keeps the
///   halt up — but a rebase moves one group's nodes and nothing else, so a prover this group does
///   not select is not a machine this response is about. Waiting on the whole fleet's provers let
///   one offline machine in another cohort (the ordinary aftermath of a release that will not
///   activate, and by then routed to the pseudo-group `default` if its own group was quarantined)
///   hold a `rollback` group frozen on the halted body indefinitely — the automatic revert lost to
///   a node no rebase of this group would ever touch.
///
///   A prover whose fresh report names a DIFFERENT assignment is not waited for: it has already
///   been moved off the body, which is the very outcome this gate exists to observe. Its claim
///   still stands — the bytes did not become good because the machine moved on — so it stays in
///   [`Regressions::proofs`] and keeps the halt up. Requiring it to still name the halted
///   assignment made the gate unsatisfiable for a group that qualifies LATER: an earlier rebase
///   had already reassigned the provers to the predecessor, so a set flipped to `rollback`
///   mid-incident stayed frozen on the halted body with nothing able to release it.
///
/// The veto is what makes the response durable: rebasing reassigns the rejecting nodes to the
/// predecessor, after which their reports no longer name the halted assignment, and a verdict
/// recomputed from reports alone would re-admit the proven-bad body on the next leader change.
struct RollbackResponse<'a> {
    sets: &'a [UpdateGroupSet],
    desired: &'a BTreeMap<String, DesiredDeployment>,
    group_labels: &'a BTreeMap<String, BTreeMap<String, String>>,
    observations: &'a Observations<'a>,
    regressions: &'a Regressions,
    blocks: &'a BTreeSet<String>,
}

/// Automatic return movement requires the same unanimous set policy at admission and response.
pub(crate) fn rollback_groups(
    sets: &[UpdateGroupSet],
    desired: &BTreeMap<String, DesiredDeployment>,
    group_labels: &BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeSet<String> {
    let mut policies: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for set in sets {
        for member in set_members(set, desired, group_labels) {
            let entry = policies.entry(member).or_default();
            entry.0 += 1;
            if set.spec.on_regression == crate::RegressionResponse::Rollback {
                entry.1 += 1;
            }
        }
    }
    policies
        .into_iter()
        .filter_map(|(group, (governing, rollback))| {
            (governing > 0 && governing == rollback).then_some(group)
        })
        .collect()
}

/// Select the newest permitted restoration under the same movement verdict for preflight and
/// the actual regression response. A blocked baseline must never hide an eligible older one.
pub(crate) fn rollback_target<'a>(
    current: &DesiredDeployment,
    previous: impl IntoIterator<Item = &'a DesiredDeployment>,
    blocks: &BTreeSet<String>,
) -> Option<(usize, DesiredDeployment)> {
    previous
        .into_iter()
        .enumerate()
        .find_map(|(index, deployment)| {
            let previous_identity = crate::deployment_identity(deployment)?;
            let restored = current.rollback_to(deployment).ok()?;
            let restored_identity = crate::deployment_identity(&restored)?;
            (!blocks.contains(&previous_identity) && !blocks.contains(&restored_identity))
                .then_some((index, restored))
        })
}

fn rollback_response(
    response: RollbackResponse<'_>,
    admitted: &mut BTreeMap<String, AdmittedDeployment>,
    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
) {
    let RollbackResponse {
        sets,
        desired,
        group_labels,
        observations,
        regressions,
        blocks,
    } = response;
    if regressions.halts.is_empty() {
        return;
    }
    let policies = rollback_groups(sets, desired, group_labels);
    let rebases: Vec<(String, String, usize, DesiredDeployment)> = admitted
        .iter()
        .filter(|(name, _)| desired.contains_key(*name))
        .filter(|(name, _)| policies.contains(*name))
        .filter_map(|(name, state)| {
            let identity = crate::deployment_identity(&state.current)?;
            if !regressions.halts.contains_key(&identity) {
                return None;
            }
            // The predecessor to restore is the most recent one MOVEMENT is not blocked from —
            // the same union `assign_nodes` gates on, never the regression halts alone. A body
            // with no identity is skipped for the same reason a blocked one is: it can never be
            // published, so it is no way back.
            let (index, restored) = rollback_target(&state.current, &state.previous, blocks)?;
            Some((name.clone(), identity, index, restored))
        })
        .filter(|(name, identity, _, _)| {
            // The provers this rebase actually moves: the group's own members. The fleet-wide set
            // is what the halt counts; this gate is about the machines whose `current` is about to
            // change under them.
            let members: BTreeSet<&str> = observations
                .nodes(name)
                .into_iter()
                .map(String::as_str)
                .collect();
            regressions.proofs.get(identity).is_none_or(|provers| {
                provers
                    .iter()
                    .filter(|node| members.contains(node.as_str()))
                    .all(|node| match observations.report(node) {
                        // Already moved off the halted body: what the gate is waiting to see, not a
                        // machine still to be waited for.
                        Some(report) if report.assignment_sha256 != *identity => true,
                        Some(report) => report.healthy && report.rejected,
                        // Silent: an unknown state on the body, so the response waits.
                        None => false,
                    })
            })
        })
        .collect();
    for (name, identity, index, restored) in rebases {
        let state = admitted
            .get_mut(&name)
            .expect("rebases were drawn from admitted");
        let predecessor = state.previous.remove(index);
        let halted = std::mem::replace(&mut state.current, restored);
        // A richer catalog changes the assignment identity. Retain the historical body while
        // baseline nodes still carry it, so staging can hold them on their exact prior assignment.
        if predecessor != state.current {
            state.previous.insert(0, predecessor);
        }
        let (deployment, evidence) = regressions.halts[&identity].clone();
        tracing::warn!(
            group = name,
            halted = halted.deployment,
            restored = state.current.deployment,
            evidence,
            "the regression response rolled the group back to its predecessor; the halted \
             deployment stays vetoed until a corrected body (a new digest) is published"
        );
        state.previous.insert(0, halted);
        vetoed.entry(identity).or_insert(crate::VetoedDeployment {
            deployment,
            evidence: evidence as u32,
        });
    }
}

/// Whether this group currently occupies a concurrency slot: it has been published at least once
/// and the rollout it is ADMITTED to is genuinely in flight. The single definition, read both when
/// counting a set's used slots and when deciding whether a retarget needs to claim a new one.
///
/// Deliberately asked about `admitted.current` rather than about the operator's desire: a group
/// whose desire changed mid-rollout is [`GroupProgress::Held`] — the new deployment is not live —
/// while the rollout it is actually performing still occupies the slot it claimed.
///
/// A group whose admitted current is HALTED is not in flight — the planner itself stopped it, and
/// `assign_nodes` publishes a hold for every node it has not moved. Its `progress` is therefore
/// pinned at `Rolling` for ever (no node can ever be handed `current`, so no node can ever converge
/// onto it), and reading that as a slot holder starved every sibling in the set indefinitely, the
/// operator's `emergencyCorrection` waiver included — that flag waives the schedule and not the slot
/// gate. It is the same rule [`GroupProgress::Unobservable`] and [`GroupProgress::Failed`] exist
/// for: nothing in flight and nothing that can settle, so no slot may be held. The freeze stays
/// visible on the group's own `halted_groups` entry and its `DeploymentHalted` condition.
///
/// A group whose OWN nodes rejected the body is [`GroupProgress::Failed`] and excluded by that alone,
/// whether or not the fleet-wide threshold was ever reached — the halt clause here covers the other
/// shape, a group frozen by a verdict another group's nodes proved.
fn holds_slot(
    admitted: &BTreeMap<String, AdmittedDeployment>,
    observations: &Observations<'_>,
    movement: &MovementVerdict<'_>,
    name: &str,
) -> bool {
    admitted
        .get(name)
        .is_some_and(|state| observations.observe(name, state, movement).holds_slot())
}

fn admit_pending(
    groups: &BTreeMap<String, ResolvedGroup>,
    desired: &BTreeMap<String, DesiredDeployment>,
    group_plans: &BTreeMap<String, Vec<usize>>,
    plans: &mut [SetPlan],
    admitted: &mut BTreeMap<String, AdmittedDeployment>,
    observations: &Observations<'_>,
    movement: &MovementVerdict<'_>,
) {
    // Pending is decided on the whole desired deployment, not its identity string. `assign_nodes`
    // publishes the stored `current`, so a body change that keeps the same `deployment` name —
    // a corrected digest, changed args, or dependency inputs that only resolved once the producer
    // came up — is a real change nodes must receive. Comparing names alone dropped those silently
    // and forever, and no operator can name-bump a change the control plane itself resolved.
    let mut pending: Vec<String> = desired
        .keys()
        .filter(|name| {
            admitted
                .get(*name)
                .is_none_or(|state| state.current != desired[*name])
        })
        .cloned()
        .collect();
    pending.sort_by(|a, b| {
        let count = |n: &String| group_plans.get(n).map_or(0, Vec::len);
        count(b).cmp(&count(a)).then_with(|| a.cmp(b))
    });
    for name in pending {
        if !groups[&name].inputs_ready() {
            continue;
        }
        // A prerequisite opens only once its desired deployment is admitted and every selected
        // node reports that exact deployment healthy. The graph itself is validated by the domain
        // planner before reaching this function. A dependency with no admitted entry at all has
        // not been published even once, so it cannot have settled.
        if !groups[&name].depends_on.iter().all(|dependency| {
            classify(dependency, desired, admitted, observations, movement).satisfies_dependency()
        }) {
            continue;
        }
        // A deployment the regression verdict has HALTED is refused admission outright — before
        // every other gate, the greenfield exemption included: a brand-new group over unpublished
        // machines is exactly the cohort a proven-bad release must not reach ungated. The verdict
        // is fleet-wide, so it binds groups in sibling sets and groups no set governs alike. Not
        // an emergency-waivable schedule: the evidence is nodes proving the bytes bad, and the
        // only exit is a deployment with a different identity. Checked here each pass, so the
        // moment the operator publishes corrected bytes (a new digest, hence no standing
        // evidence) admission proceeds normally.
        if crate::deployment_identity(&desired[&name])
            .is_some_and(|identity| movement.blocked.contains(&identity))
        {
            tracing::debug!(
                group = name,
                "desired deployment is blocked by the movement verdict; not admitting it"
            );
            continue;
        }
        // The predecessors a `maxUnavailable` batch stages away from are, in every case, the
        // deployments run by the nodes this admission has NOT yet moved: everything this group was
        // already admitted to, minus the deployment being admitted now. There is exactly one rule,
        // and it does not consult telemetry — staging is a property of what was published, so it
        // applies identically to a rollout, a rollback, and a group nothing can observe:
        //
        // * First admission — nothing has ever been published for this group, so there are none.
        // * An ordinary retarget — the deployment being replaced, which every node still runs.
        //   Note this stages EVERY change, including one that keeps the deployment's name:
        //   advancement is decided on the published configuration's digest, so a changed archive,
        //   argument, secret, or resolved input is as stageable as a rename.
        // * A retarget of a rollout that is still staging — the abandoned `current` AND the
        //   predecessor it was staging away from, because the group's nodes are spread across
        //   both. Dropping either one strands its cohort: `assign_nodes` can only leave a node
        //   where it is if the deployment it is on is still named here.
        // * A rollback onto the predecessor of a staging rollout — the target simply drops out of
        //   the list, leaving the half-rolled `current` the nodes that advanced are on. Keeping
        //   the (equal) predecessor instead made every node that had advanced revert in a single
        //   generation: `maxUnavailable` silently not applied to rollbacks.
        //
        // `finish_staged_rollouts` retires each entry as soon as no node is on it, and collapses
        // the list to one when no node is on any of them, so this grows only while cohorts
        // genuinely exist and a repeated retarget cannot accumulate entries.
        let rolling = holds_slot(admitted, observations, movement, &name);
        // An EMERGENCY CORRECTION waives the SCHEDULE, and nothing else. A schedule governs when
        // new change is introduced into a fleet; it is not a promise to leave the fleet on a
        // release that is failing until Sunday. The set's concurrency limit still applies, so an
        // emergency retarget of a settled group still waits for a free slot: an emergency is a
        // reason to move now, never a reason to change every group in the fleet at once. Every
        // other gate — resolved inputs, settled prerequisites, `maxUnavailable` staging — applies
        // unchanged too.
        //
        // Which retarget is a correction is not something the control plane can see — it is the
        // operator's intent, so the operator states it (`spec.emergencyCorrection`) rather than the
        // planner guessing from telemetry. Guessing failed in both directions: a group carrying one
        // chronically unhealthy node was permanently window-exempt for ordinary forward changes,
        // and a release that bricks the agent itself emits no telemetry at all, so the one
        // emergency an operator most needs the escape hatch for was the one it could not detect.
        let emergency = groups[&name].emergency_correction;
        let mut previous: Vec<DesiredDeployment> = Vec::new();
        if let Some(state) = admitted.get(&name) {
            for deployment in std::iter::once(&state.current).chain(&state.previous) {
                if deployment != &desired[&name] && !previous.contains(deployment) {
                    previous.push(deployment.clone());
                }
            }
        }
        let admit = |admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            admitted.insert(
                name.clone(),
                AdmittedDeployment {
                    current: desired[&name].clone(),
                    previous: previous.clone(),
                },
            );
        };
        // A group with nothing to protect skips the schedule and the slot gate — and "nothing to
        // protect" is a property of its NODES, not of its own admission record. A brand-new
        // `UpdateGroup` whose selector picks up machines that are already published (under
        // `default` or under another group) is a change to running production hardware: admitting it
        // ungated restarted live machines during a freeze and consumed no concurrency slot, so
        // creating N groups moved N cohorts at once past `max_concurrent`. Only a group every one of
        // whose nodes has never been published anything passes here; `spec.emergencyCorrection` is
        // the sole documented waiver of a schedule.
        if !admitted.contains_key(&name) && !observations.any_node_published(&name) {
            admit(admitted);
            continue;
        }
        match group_plans.get(&name) {
            None => {
                admit(admitted);
            }
            Some(indices) => {
                // The SCHEDULE binds every admission of an already-published group — a rollout
                // window is the operator's statement about *when* this fleet may change at all, not
                // merely about how many groups may change at once, so a GitOps-driven spec change
                // to an in-flight member still waits for the window. An operator-declared emergency
                // correction is the single exception, because a window that also traps a fleet on a
                // release the operator is trying to escape is not a safety control.
                let frozen = indices.iter().any(|&i| plans[i].frozen);
                if frozen && !emergency {
                    continue;
                }
                // CONCURRENCY SLOTS are the second, independent gate, and an emergency does NOT
                // waive it. Only an in-flight group bypasses it: a group that is already rolling
                // holds its slot whatever it is rolling toward, so a retarget of it neither frees
                // nor needs one — and demanding a free slot there is what made a rollout onto a
                // release that is unhealthy on its first node unrecoverable: it can never settle,
                // so it holds its own slot against the very correction that would end it.
                // `previous` keeps the staging honest across the preemption.
                let admitted_now = if rolling {
                    warn_preempt(&name);
                    admit(admitted);
                    true
                } else if indices.iter().all(|&i| plans[i].slots > 0) {
                    admit(admitted);
                    for &i in indices {
                        plans[i].slots -= 1;
                    }
                    true
                } else {
                    false
                };
                // Logged where the bypass actually happens — once, on the pass that admits — not
                // once per reconcile for as long as the flag is set. The steady state is on the
                // set's `status.emergency`.
                if admitted_now && frozen {
                    tracing::warn!(
                        group = name,
                        "admitting this group's deployment OUTSIDE its set's rollout schedule: the \
                         operator declared spec.emergencyCorrection. Clear the flag once the \
                         emergency is over — it exempts every later change to this group too."
                    );
                }
            }
        }
    }
}

fn warn_preempt(group: &str) {
    tracing::warn!(
        group,
        "admitting a new desired deployment over this group's in-flight rollout; nodes that have \
         not advanced stay on its predecessor"
    );
}

struct SetStatusContext<'a> {
    sets: &'a [UpdateGroupSet],
    plans: &'a [SetPlan],
    group_plans: &'a BTreeMap<String, Vec<usize>>,
    group_progress: &'a BTreeMap<String, GroupProgress>,
    slot_holders: &'a BTreeSet<String>,
    emergency: &'a BTreeSet<String>,
    halts: &'a [Vec<crate::HaltedDeployment>],
    now: chrono::DateTime<chrono::Utc>,
}

fn build_statuses(context: SetStatusContext<'_>) -> Vec<SetStatus> {
    let SetStatusContext {
        sets,
        plans,
        group_plans,
        group_progress,
        slot_holders,
        emergency,
        halts,
        now,
    } = context;
    let shared: BTreeSet<String> = group_plans
        .iter()
        .filter(|(_, plans)| plans.len() > 1)
        .map(|(name, _)| name.clone())
        .collect();
    sets.iter()
        .zip(plans.iter().zip(halts))
        .map(|(set, (plan, halted))| {
            let mut rolling = Vec::new();
            let mut settled_members = Vec::new();
            let mut failed_members = Vec::new();
            let mut shared_members = Vec::new();
            let mut unobservable_members = Vec::new();
            let mut emergency_members = Vec::new();
            for name in &plan.members {
                if shared.contains(name) {
                    shared_members.push(name.clone());
                }
                // Reported alongside, not instead of, the progress verdict: an emergency member is
                // still Rolling or Settled like any other. This list answers "which members are
                // currently exempt from my schedule", which is otherwise invisible.
                if emergency.contains(name) {
                    emergency_members.push(name.clone());
                }
                match group_progress.get(name) {
                    Some(GroupProgress::Settled) => settled_members.push(name.clone()),
                    // A rollout that is OVER and lost. Reported on its own for the same reason
                    // `unobservable` is: it holds no slot and can never settle, so an operator
                    // needs to see why its dependents are waiting and why the set has capacity it
                    // is not using.
                    Some(GroupProgress::Failed) => failed_members.push(name.clone()),
                    // Reported on its own, never as rolling: this member consumes no slot and can
                    // never settle, so an operator needs to see WHY its dependents are waiting —
                    // it selects no agent, or every agent it selects is blind.
                    Some(GroupProgress::Unobservable) => unobservable_members.push(name.clone()),
                    // The three remaining verdicts are listed as rolling exactly when they OCCUPY A
                    // SLOT, read from `slot_holders` — the very gate `build_set_plans` counts —
                    // rather than from the verdict, because the two deliberately disagree in both
                    // directions.
                    //
                    // A member retargeted mid-roll is `Held` on the operator's question while the
                    // rollout it was ADMITTED to is still in flight: reporting the verdict alone
                    // left it in no list at all, so `status.rollingCount` read 0 while the set
                    // refused every sibling for want of a slot, with no field naming the holder.
                    //
                    // `Blocked` is the mirror image: nothing will ever be handed its current, so it
                    // holds no slot precisely because the planner stopped it, and listing it would
                    // name a holder that is not one. Its freeze is on `halted` and on its own
                    // `DeploymentHalted` condition. `Rolling` without a slot is the same case one
                    // step earlier — halted while nodes already handed the body still converge.
                    Some(GroupProgress::Held | GroupProgress::Rolling | GroupProgress::Blocked)
                        if slot_holders.contains(name) =>
                    {
                        rolling.push(name.clone())
                    }
                    Some(GroupProgress::Held | GroupProgress::Rolling | GroupProgress::Blocked) => {
                    }
                    // Absent from the map: not planned this pass.
                    None => {}
                }
            }
            // Steady state, not an event: reported on the status and logged by `runtime` when it
            // CHANGES. Logged here it would emit one line per reconcile — a warn every second, for
            // as long as nobody adds a window, burying every real signal.
            let calendar_exhausted = crate::window::calendar_exhausted(&set.spec.calendar, now);
            SetStatus {
                name: set.metadata.name.clone().unwrap_or_default(),
                member_count: plan.members.len(),
                max_concurrent: plan.max_concurrent,
                rolling,
                settled: settled_members,
                failed: failed_members,
                unobservable: unobservable_members,
                shared: shared_members,
                emergency: emergency_members,
                frozen: plan.frozen,
                calendar_exhausted,
                halted: halted.clone(),
            }
        })
        .collect()
}

/// Every deployment body the control plane still has, keyed by identity. Group membership is a
/// label, so a node arrives in a group already running one of these; this is what lets the group it
/// arrived in republish that deployment verbatim instead of moving the node. The bodies of DELETED
/// groups and of retired predecessors somebody is still on are in here too: `retire_deleted_groups`
/// and `finish_staged_rollouts` keep a body for exactly as long as a node is placed on it, so
/// "where is this node?" has an answer whenever the control plane ever published one.
///
/// The ONE place that index is expressed: `assign_nodes` uses it to decide placements and
/// `domain::plan_reconcile` uses it to carry a node's last placement forward, and the two must
/// recognize exactly the same set of bodies or a carried node faults the whole generation with
/// `PlanError::UnknownPlacement`.
pub(crate) fn bodies_by_identity<'a>(
    states: impl Iterator<Item = &'a AdmittedDeployment>,
) -> HashMap<String, &'a DesiredDeployment> {
    states
        .flat_map(|state| std::iter::once(&state.current).chain(state.previous.iter()))
        .filter_map(|deployment| Some((crate::deployment_identity(deployment)?, deployment)))
        .collect()
}

fn assign_nodes(
    groups: &BTreeMap<String, ResolvedGroup>,
    admitted: &BTreeMap<String, AdmittedDeployment>,
    held: &BTreeMap<String, AdmittedDeployment>,
    observations: &Observations<'_>,
    holds: &BTreeSet<String>,
    movement_blocks: &BTreeSet<String>,
) -> BTreeMap<String, DesiredDeployment> {
    let mut node_deployments = BTreeMap::new();
    // Quarantined groups have to be indexed too. They were pruned out of `admitted` above (they
    // cannot be planned) and are restored by `domain::plan_reconcile` only after this runs, so
    // reading `admitted` alone made the one node relabelling is FOR — a node moved out of a
    // quarantined group — the one node whose placement could not be recognized.
    let running = bodies_by_identity(admitted.values().chain(held.values()));
    for (name, group) in groups.iter() {
        // A group awaiting its first admission publishes nothing. Its nodes are left out of the
        // generation entirely (see `domain::plan_reconcile`) so they hold their last known
        // assignment rather than being handed something ungated.
        let Some(state) = admitted.get(name) else {
            continue;
        };
        let mut nodes = observations.nodes(name);
        nodes.sort();
        // There is ONE path here whether or not the group is mid-rollout. An empty `previous` means
        // no DEPLOYMENT change is in flight; it does not mean every selected node is already on
        // `current`. A node relabelled INTO a settled group arrives running whatever its old group
        // handed it, and short-circuiting on `previous.is_empty()` handed `current` to all of them
        // in one generation — a bulk relabel restarted every machine at once with no
        // `maxUnavailable` and no health gate. For the machine a membership change is the same move
        // as a deployment change, so it is staged the same way.
        //
        // Advancement is judged on the exact configuration each node reports acting on, so a
        // change that keeps the deployment's name still stages one batch at a time.
        // A `current` with no identity cannot be published (`build_publication_plan` encodes the
        // same body) and nothing can be shown to have advanced onto it, so this group FAILS CLOSED:
        // it publishes nothing this pass and its nodes are left out of the generation, holding
        // whatever they already run. The arm this replaced republished `previous[0]` to every node
        // of the group in one signed generation — a second, unbudgeted assignment path, in the one
        // situation where the control plane understands the group least.
        let Some(current_id) = crate::deployment_identity(&state.current) else {
            tracing::warn!(
                group = name,
                deployment = state.current.deployment,
                "admitted deployment cannot be encoded, so this group publishes nothing this pass; \
                 its nodes keep the assignment they already have"
            );
            continue;
        };
        // The predecessors that still have an identity, paired with their bodies. One that cannot
        // be encoded is not a place a node can be recognized on or held on — it is absent from
        // `running` for the same reason — so it drops out here and the nodes on it take the same
        // budgeted turn as every other unrecognized placement. Abandoning the whole rule because
        // ONE stored body is unreadable is what turned a control-plane version skew into a
        // fleet-wide republish.
        let previous: Vec<(String, &DesiredDeployment)> = state
            .previous
            .iter()
            .filter_map(|deployment| Some((crate::deployment_identity(deployment)?, deployment)))
            .collect();
        // The regression verdict: no further node is moved TO a halted deployment. Nodes already
        // on it are left where they are — they contained themselves, and yanking them back is the
        // retarget-flap this engine already refuses.
        let blocked_now = movement_blocks.contains(&current_id);
        let mut unavailable = 0usize;
        // The nodes whose move is decided by the budget below, with the evidence that classified
        // each and the deployment to leave it on if it does not get a slot. Named apart from this
        // function's `held` parameter (the quarantined groups' admitted state) deliberately: it
        // used to be a second `held` shadowing the first half-way down the body, so which one a
        // line meant depended on where the line was.
        let mut staged = Vec::new();
        for node in nodes {
            // A HELD node is excluded from admission MOVEMENT: never handed the deployment, never
            // spending a movement slot. It is left out of this map so `domain::plan_reconcile`
            // republishes its recorded body verbatim — and fails the generation closed if that
            // body can no longer be resolved, so a hold can never silently become a move.
            //
            // Its UNAVAILABILITY still counts — unless it is ALSO cordoned. A held node that is
            // not cordoned is still in rotation and still serving, so one that is Broken or Silent
            // — the very node an operator holds while investigating — is a real hole in the
            // group's availability; exempting it let a healthy sibling be restarted on top of it,
            // past `maxUnavailable`. A node the operator both benched and pinned is out of
            // rotation, so it disrupts nothing and is absent from availability exactly as any
            // other cordoned node is (the two flags are orthogonal, see `UpdateAgentSpec::cordon`).
            // Charging it wedged the group permanently: held, it is never republished and so never
            // reports, so its Silent charge never clears and the movement budget stays at zero
            // while `progress` — which excludes cordoned nodes — reports `Rolling` for ever,
            // holding the set's concurrency slot against every sibling group.
            if holds.contains(node) {
                // Only a node with a PLACEMENT can be unavailable: a held node nothing was ever
                // published for is disrupting nothing, and counting it Silent re-created the
                // permanent deadlock the never-published exemption below exists to prevent.
                if !observations.cordons.contains(node) {
                    if let Some(identity) = observations.placement(node) {
                        if observations.evidence(node, &identity).unavailable() {
                            unavailable += 1;
                        }
                    }
                }
                continue;
            }
            // A CORDONED node is out of rotation, so moving it disrupts nothing: it is handed the
            // admitted deployment immediately, spending neither the availability budget nor a
            // movement slot — unless the deployment is halted, which no node may be moved to.
            if observations.cordons.contains(node) && !blocked_now {
                node_deployments.insert(node.clone(), state.current.clone());
                continue;
            }
            // A node has advanced once it either REPORTS `current` or was already PUBLISHED
            // `current` in the last generation. The published half is what makes a node's
            // assignment monotonic within a rollout: telemetry ages out after a minute, and a node
            // that reboots to apply the very update it was just handed is silent for longer than
            // that. Judging on live telemetry alone republished it under the PREDECESSOR — telling
            // the machine mid-update to go back — and then flipped it forward again on the next
            // report. Absence of evidence is not evidence of not having advanced; it still counts
            // against `maxUnavailable` below, which is what actually holds the rollout back.
            let on_current = observations.evidence(node, &current_id);
            if observations.advanced(node, &current_id) {
                if on_current.unavailable() {
                    unavailable += 1;
                }
                node_deployments.insert(node.clone(), state.current.clone());
                continue;
            }
            // WHERE this node actually is, among the deployments the group is still holding. A
            // retarget of a staging rollout leaves nodes on the abandoned `current`, and judging
            // them against one nominated predecessor read every one of them as Silent — so they
            // each spent a slot of `maxUnavailable` they were not using, collapsing the budget to
            // zero, and were then handed that predecessor anyway: a healthy node reverted for
            // being in the wrong place. A node is held where it is, and only its own deployment
            // decides whether it is available.
            //
            // "Where it is" reaches past this group's own deployments, because a node relabelled in
            // from another group — healthy or quarantined — mid-roll is on neither `current` nor
            // any of them (see `running`, which spans both). Falling through
            // to the predecessor handed that machine a backward move — and the ONE move no budget
            // was ever checked against, since only the forward move is gated below. It is held on
            // exactly what it is already running instead, which is a no-op for it, and its own
            // deployment decides whether it is available: a node healthy somewhere is not spending
            // this group's `maxUnavailable` on a rollout it has not joined.
            //
            // ONE rule for a node whose placement this group does not recognize: it is HELD on
            // whatever it is actually running, and if it moves at all the move is spent from the
            // budget below. The fallbacks this replaced each assumed the opposite — that an
            // unrecognized placement means "safe to hand out `current`" — and each turned a bulk
            // relabel into a fleet-wide restart in a single signed generation: `hold == current`
            // makes the `moved < budget` throttle a no-op, so every such node moved at once.
            let (evidence, hold) = match previous
                .iter()
                .position(|(identity, _)| observations.advanced(node, identity))
            {
                Some(position) => (
                    observations.evidence(node, &previous[position].0),
                    Some(previous[position].1),
                ),
                None => match observations.placement(node) {
                    // The node IS somewhere. `running` answers with the body whenever the control
                    // plane ever published it (bodies outlive their groups for exactly this). A
                    // `None` here means the body is genuinely gone, so there is nothing to hold it
                    // on — but moving it is still a move, so it waits for a budget slot like every
                    // other and is simply left out of the generation until it gets one.
                    Some(identity) => (
                        observations.evidence(node, &identity),
                        running.get(&identity).copied(),
                    ),
                    // Nothing has ever been published or reported for this node and this group has
                    // no rollout staged: this is its FIRST delivery, not a move. No machine is
                    // disrupted (none was ever handed anything) and there is no batch to take a
                    // turn in, so a freshly enrolled agent is published immediately rather than
                    // waiting a generation per sibling. It still counts against availability — it
                    // is not on the release yet — and it can discharge that by reporting, because
                    // it was published.
                    None if previous.is_empty() => {
                        // …unless the deployment is HALTED: a first delivery is still a move onto
                        // the proven-bad body, so the freshly enrolled node is left out of the
                        // generation (nothing was ever published for it, so nothing is lost) until
                        // the operator stages corrected bytes.
                        if blocked_now {
                            continue;
                        }
                        if observations.evidence(node, &current_id).unavailable() {
                            unavailable += 1;
                        }
                        node_deployments.insert(node.clone(), state.current.clone());
                        continue;
                    }
                    // The same node while a rollout IS staged is part of the cohort being moved one
                    // batch at a time, so it takes its turn like every other member — with nothing
                    // to hold it on meanwhile, so it is simply left out until it gets a slot, which
                    // costs it nothing because nothing was ever published for it. Handing it
                    // `current` here instead delivered the in-flight release, unstaged, to every
                    // node the control plane cannot account for while its siblings were still
                    // moving one at a time.
                    //
                    // It is the ONE held node that does not spend a `maxUnavailable` slot, and that
                    // exemption is what keeps the group from deadlocking. Counting it made the two
                    // halves self-reinforcing: with no placement it reads `Silent`, taking a slot,
                    // and with nothing to hold it on it is dropped from the generation whenever the
                    // budget is spent — so it is never published, so it can never report, so it
                    // stays Silent and holds that slot forever. One autoscaler-enrolled agent
                    // joining a group with the default `maxUnavailable: 1` mid-rollout was enough
                    // to freeze that group, and every group sequenced behind it, permanently.
                    // Nothing is running on this node for its absence to disrupt, so there is
                    // nothing for the availability budget to be protecting; it waits for a movement
                    // slot, which the other nodes' convergence always frees.
                    None => {
                        staged.push((node, NodeEvidence::Silent, None));
                        continue;
                    }
                },
            };
            if evidence.unavailable() {
                unavailable += 1;
            }
            staged.push((node, evidence, hold));
        }
        // A node that positively reports itself BROKEN where it is gets moved out of turn: it does
        // not need FREE capacity, because it is already unavailable and moving something that is
        // already down cannot spend more availability. Refusing to move it is what left a rollback
        // unable to rescue the node the rollout broke — that node's own unavailability consumed the
        // entire budget the rollback needed to reach it.
        //
        // The rescue is deliberately NOT conditioned on `current` being proven healthy on some
        // sibling. A rollback exists for the release that is bad on EVERY node, where nothing is
        // proven and nothing ever can be until a node moves: requiring a proven target made that
        // state a fixed point, so a fully-broken group never placed one node on the deployment the
        // operator reverted to, stayed `Rolling` for ever, and held its set's concurrency slot
        // against every sibling. A broken node has nothing left to lose, and the throttle that
        // matters is the batch size, not the provenance of the target.
        //
        // What a rescue is exempt from is the SHORTFALL, not the batch size: it draws on the full
        // `maxUnavailable` instead of what is left of it, and still spends from the same
        // per-generation movement budget as every other node. Exempting it from the budget
        // entirely turned an app-level health blip — a downstream dependency, an expired licence,
        // one bad config every node reports on — into an unthrottled fleet-wide move in a single
        // signed generation. Only a positively verified unhealthy report qualifies: silence must
        // not, or a telemetry outage would read as "everything is already down" and hand the whole
        // fleet a release nothing is known about, one batch per pass, with no health gate left.
        //
        // A HEALTHY or silent node is unaffected — it moves only into free `capacity`, so an
        // unproven `current` is never fed to the part of the fleet that is still working. And a
        // broken node can never be crowded out by its healthy siblings, because the loop below
        // spends the shared budget on the rescues FIRST. That ordering is what makes the guarantee
        // structural rather than arithmetic: it used to rest on `unavailable >= 1` implying
        // `capacity < rescue_budget`, which holds, but only ever left the rescue a slot — whether
        // it got one on THIS pass still came down to whether its hostname sorted ahead of its
        // healthy siblings'. At least one node always moves, so the rollback that has to reach a
        // broken node makes progress every pass.
        let capacity = group.max_unavailable.saturating_sub(unavailable);
        let rescue_budget = group.max_unavailable;
        let mut moved = 0usize;
        // Rescues are drawn from the shared per-generation budget BEFORE their healthy siblings,
        // which is the order [`NodeEvidence::Broken`] states: a node that is already down is the
        // one a staged rollout moves first. The order is load-bearing because the budget is shared
        // — walking `staged` in its natural (node-name) order let the alphabet decide how many nodes
        // moved, so two groups in identical fleet states rolled at different rates depending on
        // what their machines were called, and a rescue could be delayed a pass by a healthy
        // sibling that merely sorted ahead of it. Partitioning here is what makes the pass a
        // function of the fleet's state alone.
        //
        // Taking rescues first can only lower the healthy `capacity` actually spent, never raise
        // it, so this is strictly no less conservative than any other order.
        for rescue_pass in [true, false] {
            for &(node, evidence, hold) in &staged {
                if (evidence == NodeEvidence::Broken) != rescue_pass {
                    continue;
                }
                let budget = if rescue_pass { rescue_budget } else { capacity };
                // Out of budget means the node does not move — it is republished on exactly what it is
                // already running, which is a no-op for that machine. The alternative, publishing one
                // nominated predecessor to every held node, is a MOVE for anything not already on it,
                // and one that no budget was ever checked against.
                //
                // A HALTED deployment admits nobody, budget or not — the rescue arm included: a broken
                // node "rescued" onto the body the fleet just proved bad is not a rescue.
                let deployment = if blocked_now {
                    hold
                } else if moved < budget {
                    moved += 1;
                    Some(&state.current)
                } else {
                    hold
                };
                match deployment {
                    Some(deployment) => {
                        node_deployments.insert(node.clone(), deployment.clone());
                    }
                    // Out of budget AND nothing to hold this node on. It is left out of the generation
                    // rather than moved unbudgeted; `domain::plan_reconcile` republishes it under its
                    // last routing, and it moves as soon as a slot frees.
                    None => tracing::warn!(
                        node,
                        group = name,
                        "node has nothing to hold it on (never published, or its recorded body is \
                         gone) and no movement slot is free this pass; leaving it out of this \
                         generation rather than moving it unbudgeted"
                    ),
                }
            }
        }
    }
    node_deployments
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// The running archive digest the plain report fixtures stamp, and — deliberately — the
    /// application digest [`deployment_named`] installs. Settlement asks whether the node is
    /// EXECUTING what the deployment installs, so a fixture meaning "this node is settled on this
    /// deployment" has to report the deployment's own archive. Tests about rollbacks name the
    /// archive explicitly instead ([`deployment_with_app`] / [`report_running`]).
    const DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // A fixed instant for tests whose sets carry no rollout windows (always open, so the
    // exact value is irrelevant). Window behaviour is unit-tested in `crate::window`.
    fn test_now() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-07-20T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    /// A deployment as the planner only ever sees one: built from a `DeploymentSpec`, where
    /// The identity a report carries is derived from this same shape.
    fn deployment_named(id: &str) -> DesiredDeployment {
        DesiredDeployment {
            schema: updated_contracts::assignment::RepositoryAssignment::SCHEMA,
            deployment: id.into(),
            metadata_url: "https://cdn/m/".into(),
            targets_url: "https://cdn/t/".into(),
            application: updated_contracts::releases::testing::install(
                "1.0.0",
                updated_contracts::artifact::TargetReference {
                    path: "app".into(),
                    sha256: DIGEST.into(),
                },
            ),

            release_root: serde_json::json!({"signed": {}, "signatures": []}),
            runtime: runtime(),
        }
    }

    fn runtime() -> updated_contracts::assignment::ManagedRuntime {
        let minimal = updated_contracts::assignment::testing::minimal_runtime();
        updated_contracts::assignment::ManagedRuntime {
            // A one-byte target ceiling, so a test can trip the download bound deliberately.
            repository: updated_contracts::assignment::ManagedRepositoryLimits {
                target_limit: 1,
                ..minimal.repository
            },
            ..minimal
        }
    }

    fn group(name: &str, deployment: DesiredDeployment) -> ResolvedGroup {
        ResolvedGroup {
            name: name.into(),
            match_labels: BTreeMap::from([("group".into(), name.into())]),
            depends_on: vec![],
            inputs: BTreeMap::new(),
            input_snapshot: None,
            deployment,
            max_unavailable: 1,
            emergency_correction: false,
        }
    }

    fn admitted(deployment: DesiredDeployment) -> AdmittedDeployment {
        AdmittedDeployment {
            current: deployment,
            previous: Vec::new(),
        }
    }

    fn pair_set() -> UpdateGroupSet {
        UpdateGroupSet::new(
            "pair-00",
            crate::UpdateGroupSetSpec {
                repository_ref: crate::LocalObjectReference {
                    name: "default".into(),
                },
                selector: crate::LabelSelector {
                    match_labels: BTreeMap::from([("set".into(), "pair-00".into())]),
                },
                max_concurrent: None,
                rollout_windows: vec![],
                calendar: vec![],
                on_regression: crate::RegressionResponse::Halt,
                max_regressions: None,
                stuck_after_seconds: None,
            },
        )
    }

    /// One shared signing key for the throttle tests (identity binding is proven in `join`/
    /// `telemetry`; here we only need every report to carry a signature that verifies against the
    /// pinned key). `.0` is the PKCS#8 signing key, `.1` the pinned public point.
    static TEST_KEY: std::sync::LazyLock<(Vec<u8>, P256PublicKey)> =
        std::sync::LazyLock::new(|| {
            let key_pem = updated::csr::generate_key().unwrap();
            let pkcs8 = updated::csr::key_pem_to_pkcs8_der(&key_pem).unwrap();
            let csr = updated::csr::csr_for(&key_pem, "throttle-test").unwrap();
            let public = crate::join::csr_public_key(&csr).unwrap();
            (pkcs8, public)
        });

    /// The pinned-key map the throttle needs: every node routed by `node_groups`, mapped to the
    /// shared test public key (so signed reports verify).
    fn pubkeys(node_groups: &BTreeMap<String, String>) -> HashMap<String, P256PublicKey> {
        node_groups
            .keys()
            .map(|node| (node.clone(), TEST_KEY.1.clone()))
            .collect()
    }

    fn sign_test_report(
        report: &mut NodeReport,
        key: &[u8],
    ) -> updated_contracts::telemetry::Envelope {
        crate::test_support::sign_report(report, key)
    }

    /// A freshly-stamped report as of `now`. Throttling keys off (deployment, healthy); the running
    /// version is irrelevant here. Stamping against the same instant the pass is planned at is what
    /// a node reporting on every tick looks like — the freshness bound is exercised by its own
    /// tests (`a_stale_report_is_treated_as_not_settled` and the contract's gate tests) rather than
    /// by perturbing these.
    fn report_at(
        now: chrono::DateTime<chrono::Utc>,
        node: &str,
        deployment: &str,
        healthy: bool,
    ) -> (String, Envelope) {
        // A node reports the digest of the configuration it is acting on, so fixtures name the
        // deployment and derive the identity the planner will compare against.
        let desired = deployment_named(deployment);
        let identity = crate::deployment_identity(&desired).unwrap();
        let mut report = NodeReport::new(
            node,
            deployment,
            identity,
            "1.0.0",
            DIGEST,
            "f".repeat(64),
            healthy,
        )
        .unwrap();
        report.reported_at_ms = now.timestamp_millis() as u64;
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        (node.into(), envelope)
    }

    fn report(node: &str, deployment: &str, healthy: bool) -> (String, Envelope) {
        report_at(test_now(), node, deployment, healthy)
    }

    /// A deployment whose APPLICATION target genuinely differs per version — what a real release
    /// change looks like, and what the regression evidence requires (a change that keeps the
    /// application has no distinguishable rollback).
    fn deployment_with_app(id: &str, app_sha: &str) -> DesiredDeployment {
        let mut deployment = deployment_named(id);
        deployment
            .application
            .releases
            .get_mut(&deployment.application.target)
            .unwrap()
            .package
            .sha256 = app_sha.into();
        deployment
    }

    /// Model immutable versions with explicitly reversible fixture packages. All deployment
    /// snapshots share this catalog so policy tests can compare exact restored configurations.
    fn share_release_catalog(deployments: &mut [&mut DesiredDeployment]) {
        let versions: Vec<String> = (1..=deployments.len())
            .map(|v| format!("{v}.0.0"))
            .collect();
        let releases = deployments
            .iter()
            .enumerate()
            .map(|(index, deployment)| {
                (
                    versions[index].clone(),
                    updated_contracts::releases::Release {
                        package: deployment.application.target_reference().unwrap().clone(),
                        installable: true,
                        upgrade_from: versions[..index].iter().cloned().collect(),
                        rollback_from: versions[index + 1..].iter().cloned().collect(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        for (index, deployment) in deployments.iter_mut().enumerate() {
            deployment.application = updated_contracts::releases::ReleaseGraph {
                target: versions[index].clone(),
                releases: releases.clone(),
            };
        }
    }

    /// A report of a node acting on EXACTLY `deployment`'s assignment while RUNNING `archive` —
    /// the shape a rollback leaves behind when `archive` is the predecessor's.
    ///
    /// An unsettled report here is the one an update TRANSACTION produces (`updating`): committed,
    /// confirmation window still open. The other unsettled shape — a readiness failure with no
    /// update in flight — is [`report_unready`], and the two are not interchangeable evidence.
    fn report_running(
        node: &str,
        deployment: &DesiredDeployment,
        archive: &str,
        healthy: bool,
    ) -> (String, Envelope) {
        report_signed(node, deployment, archive, healthy, !healthy)
    }

    /// A node that has DURABLY REJECTED `deployment` — it attempted exactly those bytes, refused
    /// them for good (the rejection is recorded by content hash and never retried), and is settled
    /// healthy again on `archive`, the release it was running before.
    ///
    /// One report, not a sequence: the node states the fact itself, so there is no transient for a
    /// test — or a control plane — to have to catch as it goes past.
    fn report_rejected(
        node: &str,
        deployment: &DesiredDeployment,
        archive: &str,
    ) -> (String, Envelope) {
        let identity = crate::deployment_identity(deployment).unwrap();
        let mut report = NodeReport::new(
            node,
            &deployment.deployment,
            identity,
            "1.0.0",
            archive,
            "f".repeat(64),
            true,
        )
        .unwrap();
        report.rejected = true;
        report.reported_at_ms = test_now().timestamp_millis() as u64;
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        (node.into(), envelope)
    }

    /// A node whose running application is simply NOT READY — a failed probe, a restart, a reboot
    /// — with no update transaction anywhere near it. Unsettled, and no evidence of anything.
    fn report_unready(
        node: &str,
        deployment: &DesiredDeployment,
        archive: &str,
    ) -> (String, Envelope) {
        report_signed(node, deployment, archive, false, false)
    }

    fn report_signed(
        node: &str,
        deployment: &DesiredDeployment,
        archive: &str,
        healthy: bool,
        updating: bool,
    ) -> (String, Envelope) {
        let identity = crate::deployment_identity(deployment).unwrap();
        let mut report = NodeReport::new(
            node,
            &deployment.deployment,
            identity,
            "1.0.0",
            archive,
            "f".repeat(64),
            healthy,
        )
        .unwrap();
        report.updating = updating;
        report.reported_at_ms = test_now().timestamp_millis() as u64;
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        (node.into(), envelope)
    }

    /// A healthy report older than [`updated_contracts::telemetry::REPORT_FRESHNESS`], stamped relative to
    /// `test_now`.
    fn stale_report(node: &str, deployment: &str) -> (String, Envelope) {
        let desired = deployment_named(deployment);
        let identity = crate::deployment_identity(&desired).unwrap();
        let mut report = NodeReport::new(
            node,
            deployment,
            identity,
            "1.0.0",
            DIGEST,
            "f".repeat(64),
            true,
        )
        .unwrap();
        let stale_ms = updated_contracts::telemetry::REPORT_FRESHNESS.as_millis() as u64 + 60_000;
        report.reported_at_ms = (test_now().timestamp_millis() as u64).saturating_sub(stale_ms);
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        (node.into(), envelope)
    }

    /// A movement verdict that stops nothing: no regression evidence and no external block. The
    /// shape `Observations::progress` is asked about when the only question is what telemetry says.
    fn open_movement() -> MovementVerdict<'static> {
        static PROOFS: std::sync::LazyLock<BTreeMap<String, BTreeSet<String>>> =
            std::sync::LazyLock::new(BTreeMap::new);
        static BLOCKED: std::sync::LazyLock<BTreeSet<String>> =
            std::sync::LazyLock::new(BTreeSet::new);
        MovementVerdict {
            proofs: &PROOFS,
            blocked: &BLOCKED,
        }
    }

    /// An admitted state with nothing staging left — the shape `Observations::progress` is asked
    /// about when the only question is what telemetry says.
    fn admitted_now(deployment: &DesiredDeployment) -> AdmittedDeployment {
        AdmittedDeployment {
            current: deployment.clone(),
            previous: Vec::new(),
        }
    }

    /// Group labels for a plain two-member `pair-00` set.
    fn pair_labels() -> BTreeMap<String, BTreeMap<String, String>> {
        BTreeMap::from([
            (
                "a".to_string(),
                BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
            ),
            (
                "b".to_string(),
                BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
            ),
        ])
    }

    /// Node → group routing for a two-member pair, one agent each.
    fn pair_node_groups() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("n-a".to_string(), "a".to_string()),
            ("n-b".to_string(), "b".to_string()),
        ])
    }

    type GroupFixture = (
        BTreeMap<String, ResolvedGroup>,
        BTreeMap<String, String>,
        BTreeMap<String, BTreeMap<String, String>>,
    );

    fn three_node_group() -> GroupFixture {
        let groups = BTreeMap::from([("g".into(), group("g", deployment_named("v0")))]);
        let node_groups = ["n0", "n1", "n2"]
            .into_iter()
            .map(|node| (node.into(), "g".into()))
            .collect();
        (groups, node_groups, BTreeMap::new())
    }

    #[test]
    fn stages_one_node_at_a_time_within_a_group() {
        let (mut groups, node_groups, labels) = three_node_group();
        let mut admitted = BTreeMap::new();
        let baseline = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let first = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(first.node_deployments["n0"].deployment, "v1");
        assert_eq!(first.node_deployments["n1"].deployment, "v0");
        assert_eq!(first.node_deployments["n2"].deployment, "v0");

        let one_settled = HashMap::from([
            report("n0", "v1", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let second = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &one_settled,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(second.node_deployments["n0"].deployment, "v1");
        assert_eq!(second.node_deployments["n1"].deployment, "v1");
        assert_eq!(second.node_deployments["n2"].deployment, "v0");
    }

    #[test]
    fn external_block_refuses_even_greenfield_admission() {
        let groups = BTreeMap::from([("g".into(), group("g", deployment_named("v1")))]);
        let node_groups = BTreeMap::from([("n0".into(), "g".into())]);
        let blocked =
            BTreeSet::from([crate::deployment_identity(&groups["g"].deployment).unwrap()]);
        let mut admitted = BTreeMap::new();
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &HashMap::new(),
                public_keys: &HashMap::new(),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &blocked,
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(!admitted.contains_key("g"));
        assert!(!plan.node_deployments.contains_key("n0"));
    }

    #[test]
    fn external_block_freezes_an_in_progress_rollout_without_moving_nodes_back() {
        let (mut groups, node_groups, labels) = three_node_group();
        let baseline = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let first = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        let published: BTreeMap<String, String> = first
            .node_deployments
            .iter()
            .map(|(node, deployment)| {
                (
                    node.clone(),
                    crate::deployment_identity(deployment).unwrap(),
                )
            })
            .collect();
        let blocked =
            BTreeSet::from([crate::deployment_identity(&deployment_named("v1")).unwrap()]);
        let frozen = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &blocked,
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(frozen.node_deployments["n0"].deployment, "v1");
        assert_eq!(frozen.node_deployments["n1"].deployment, "v0");
        assert_eq!(frozen.node_deployments["n2"].deployment, "v0");
    }

    #[test]
    fn external_block_releases_the_sets_slot_for_a_safe_sibling() {
        let v0 = deployment_named("v0");
        let a1 = deployment_named("a1");
        let b1 = deployment_named("b1");
        let groups = BTreeMap::from([
            ("a".into(), group("a", a1.clone())),
            ("b".into(), group("b", b1.clone())),
        ]);
        let labels = pair_labels();
        let node_groups = pair_node_groups();
        let keys = pubkeys(&node_groups);
        let baseline = HashMap::from([report("n-a", "v0", true), report("n-b", "v0", true)]);
        let mut admitted = BTreeMap::from([
            ("a".into(), admitted(v0.clone())),
            ("b".into(), admitted(v0)),
        ]);
        let mut set = pair_set();
        set.spec.max_concurrent = Some(1);
        let sets = [set];

        let first = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["a"].current, a1);
        assert_eq!(admitted["b"].current, deployment_named("v0"));

        let blocked = BTreeSet::from([crate::deployment_identity(&a1).unwrap()]);
        let next = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &baseline,
                public_keys: &keys,
                published: &published_from(&first),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &blocked,
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        assert_eq!(admitted["a"].current, a1);
        assert_eq!(next.node_deployments["n-a"], a1);
        assert_eq!(admitted["b"].current, b1);
        assert_eq!(next.node_deployments["n-b"], b1);
        assert!(!next.sets[0].rolling.contains(&"a".to_string()));
    }

    #[test]
    fn thousand_node_rollout_never_exceeds_the_group_budget_and_converges() {
        let mut groups = BTreeMap::from([("g".into(), group("g", deployment_named("v0")))]);
        groups.get_mut("g").unwrap().max_unavailable = 100;
        let node_groups: BTreeMap<String, String> = (0..1_000)
            .map(|index| (format!("node-{index:04}"), "g".into()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut reports: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report(node, "v0", true))
            .collect();
        let mut admitted = BTreeMap::new();
        let labels = BTreeMap::new();

        plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");

        for batch in 0..10 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            let selected: Vec<_> = plan
                .node_deployments
                .iter()
                .filter(|(_, deployment)| deployment.deployment == "v1")
                .map(|(node, _)| node.clone())
                .collect();
            assert_eq!(selected.len(), (batch + 1) * 100);
            // Each admitted member now reports itself settled on v1. Re-signing unconditionally is
            // idempotent — the report's contents are what matter, not how many times it was written —
            // and the envelope keeps its payload opaque, so there is no field to peek at first.
            for advancing in selected {
                reports.insert(advancing.clone(), report(&advancing, "v1", true).1);
            }
        }

        let converged = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(converged
            .node_deployments
            .values()
            .all(|deployment| deployment.deployment == "v1"));
        assert!(admitted["g"].previous.is_empty());
    }

    #[test]
    fn a_degraded_held_node_consumes_the_unavailable_budget() {
        let (mut groups, node_groups, labels) = three_node_group();
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", false),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        // The one degraded node spends the whole budget, so neither HEALTHY node advances — that is
        // exactly what `maxUnavailable` is protecting. The degraded node is itself already down, so
        // it is the one node this pass moves: a rescue draws on the full budget rather than on
        // what is left of it.
        assert_eq!(outcome.node_deployments["n0"].deployment, "v0");
        assert_eq!(outcome.node_deployments["n1"].deployment, "v0");
        assert_eq!(outcome.node_deployments["n2"].deployment, "v1");
    }

    /// A rollout onto a release that is unhealthy on its very first node must stay correctable.
    /// It can never settle, so gating the next desired deployment on it settling made the group
    /// permanently un-updatable — the operator could not even fix forward. The retarget is
    /// admitted; the predecessor the un-advanced nodes are running is preserved, so staging is
    /// unchanged and nothing jumps the `maxUnavailable` budget.
    #[test]
    fn a_mid_roll_retarget_preempts_without_losing_the_predecessor() {
        let (mut groups, node_groups, labels) = three_node_group();
        groups.get_mut("g").unwrap().deployment = deployment_named("v2");
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let reports = HashMap::from([
            report("n0", "v1", false),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current.deployment, "v2");
        assert_eq!(
            admitted["g"]
                .previous
                .iter()
                .map(|deployment| deployment.deployment.as_str())
                .collect::<Vec<_>>(),
            vec!["v1", "v0"],
            "both cohorts survive the preemption: the abandoned v1 that n0 is on and the v0 the \
             other two never left"
        );
        // `n0` is unhealthy on the abandoned v1, so it counts against `maxUnavailable` and the two
        // HEALTHY nodes stay exactly where they are: the preemption changes what is admitted, never
        // the staging budget. `n0` itself is already down, so the correction reaches it out of turn
        // — the whole point of preempting a rollout that broke its first node.
        assert_eq!(outcome.node_deployments["n0"].deployment, "v2");
        assert_eq!(outcome.node_deployments["n1"].deployment, "v0");
        assert_eq!(outcome.node_deployments["n2"].deployment, "v0");
    }

    /// The same preemption with the advanced cohort HEALTHY, which is the case that showed the
    /// budget was not applied backwards at all: ten nodes at `maxUnavailable: 1`, five of them
    /// published and healthy on v1 after five staged generations, retargeted to v2. Holding one
    /// nominated predecessor meant all five read as Silent against it (so the budget collapsed to
    /// zero) and were then handed it anyway — five healthy nodes downgraded in one signed
    /// generation, which is exactly what `maxUnavailable` exists to prevent.
    #[test]
    fn a_retarget_never_yanks_a_healthy_advanced_node_backwards() {
        let nodes: Vec<String> = (0..10).map(|index| format!("n{index}")).collect();
        let groups = BTreeMap::from([("g".into(), group("g", deployment_named("v2")))]);
        let node_groups: BTreeMap<String, String> = nodes
            .iter()
            .map(|node| (node.clone(), "g".to_string()))
            .collect();
        // Five nodes were staged onto v1 one generation at a time; the rest never left v0.
        let advanced = |index: usize| index < 5;
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let published: BTreeMap<String, String> = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let deployment = if advanced(index) { "v1" } else { "v0" };
                (
                    node.clone(),
                    crate::deployment_identity(&deployment_named(deployment)).unwrap(),
                )
            })
            .collect();
        let reports: HashMap<String, Envelope> = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| report(node, if advanced(index) { "v1" } else { "v0" }, true))
            .collect();

        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        assert_eq!(admitted["g"].current.deployment, "v2");
        let moved: Vec<&String> = nodes
            .iter()
            .filter(|node| outcome.node_deployments[*node].deployment == "v2")
            .collect();
        assert_eq!(moved.len(), 1, "one node moves: maxUnavailable is 1");
        for (index, node) in nodes.iter().enumerate() {
            if moved.contains(&node) {
                continue;
            }
            assert_eq!(
                outcome.node_deployments[node].deployment,
                if advanced(index) { "v1" } else { "v0" },
                "{node} is healthy where it is and stays there until the budget reaches it"
            );
        }

        // And it converges: no cohort is stranded, and each pass moves exactly one node.
        let mut published = published_from(&outcome);
        let mut reports = reports;
        for node in outcome.node_deployments.keys() {
            let (node, envelope) = report(node, &outcome.node_deployments[node].deployment, true);
            reports.insert(node, envelope);
        }
        for _ in 0..12 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &pubkeys(&node_groups),
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            let on_v2 = plan
                .node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v2")
                .count();
            assert!(
                on_v2 <= previously_on_v2(&published) + 1,
                "one node per pass"
            );
            published = published_from(&plan);
            for (node, deployment) in &plan.node_deployments {
                let (node, envelope) = report(node, &deployment.deployment, true);
                reports.insert(node, envelope);
            }
        }
        let target = crate::deployment_identity(&deployment_named("v2")).unwrap();
        assert!(
            published.values().all(|identity| *identity == target),
            "every node converges on the retarget"
        );
        assert!(
            admitted["g"].previous.is_empty(),
            "and the staging finishes: no cohort is left behind"
        );
    }

    /// The same rule for a node that arrives from OUTSIDE the group. Group membership is a label,
    /// so a node can be relabelled into a group mid-roll while running a deployment that group has
    /// never held — on neither its `current` nor any of its predecessors. That node fell through to
    /// "hold it on the most recent predecessor", which for it is a backward MOVE, and the only one
    /// the per-generation budget was never checked against.
    #[test]
    fn a_node_relabelled_in_mid_roll_is_not_yanked_onto_a_deployment_it_never_ran() {
        let nodes = ["n0", "n1", "n2", "z-arrival"];
        let groups = BTreeMap::from([
            ("g".into(), group("g", deployment_named("v2"))),
            ("other".into(), group("other", deployment_named("w1"))),
        ]);
        // `z-arrival` sorts last, so the single-node movement budget is spent before it is reached:
        // whatever it is assigned this pass is what "held where it is" has to mean.
        let node_groups: BTreeMap<String, String> = nodes
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let mut admitted = BTreeMap::from([
            (
                "g".into(),
                AdmittedDeployment {
                    current: deployment_named("v2"),
                    previous: vec![deployment_named("v1")],
                },
            ),
            ("other".into(), admitted(deployment_named("w1"))),
        ]);
        let running = |node: &str| if node == "z-arrival" { "w1" } else { "v1" };
        let published: BTreeMap<String, String> = nodes
            .iter()
            .map(|node| {
                (
                    (*node).to_string(),
                    crate::deployment_identity(&deployment_named(running(node))).unwrap(),
                )
            })
            .collect();
        let reports: HashMap<String, Envelope> = nodes
            .iter()
            .map(|node| report(node, running(node), true))
            .collect();

        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        assert_eq!(
            outcome.node_deployments["z-arrival"].deployment, "w1",
            "a node healthy on a deployment this group does not hold is republished on exactly \
             that, not reverted onto a predecessor it has never run"
        );
        assert_eq!(
            outcome
                .node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v2")
                .count(),
            1,
            "and the group's own staging is still one node per generation"
        );
    }

    /// How many nodes the last published generation had on v2 — the baseline the next pass may
    /// exceed by at most one.
    fn previously_on_v2(published: &BTreeMap<String, String>) -> usize {
        let v2 = crate::deployment_identity(&deployment_named("v2")).unwrap();
        published.values().filter(|id| **id == v2).count()
    }

    /// The rollback shape of the same case: reverting to exactly the deployment the group still
    /// holds as its predecessor. The rollback is itself a staged generation change — the nodes left
    /// to move are the ones already handed the half-rolled `current`, so THAT becomes the
    /// predecessor — and the node the rollout broke is rescued onto the release its siblings are
    /// observed healthy on.
    #[test]
    fn reverting_to_the_predecessor_ends_the_rollout() {
        let (mut groups, node_groups, labels) = three_node_group();
        groups.get_mut("g").unwrap().deployment = deployment_named("v0");
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let reports = HashMap::from([
            report("n0", "v1", false),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current.deployment, "v0");
        assert_eq!(
            admitted["g"].previous[0].deployment, "v1",
            "a rollback stages away from the half-rolled deployment, so THAT is the predecessor"
        );
        assert!(outcome
            .node_deployments
            .values()
            .all(|deployment| deployment.deployment == "v0"));
    }

    #[test]
    fn membership_reordering_never_demotes_an_advanced_node() {
        let mut groups = BTreeMap::from([("g".into(), group("g", deployment_named("v1")))]);
        let node_groups = ["a-new", "m-advanced", "z-held"]
            .into_iter()
            .map(|node| (node.into(), "g".into()))
            .collect();
        let labels = BTreeMap::new();
        let reports = HashMap::from([
            report("a-new", "v0", true),
            report("m-advanced", "v1", false),
            report("z-held", "v0", true),
        ]);
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(outcome.node_deployments["m-advanced"].deployment, "v1");
        assert_eq!(outcome.node_deployments["a-new"].deployment, "v0");
        assert_eq!(outcome.node_deployments["z-held"].deployment, "v0");
    }

    #[test]
    fn a_stale_report_is_treated_as_not_settled() {
        // A node that reported healthy once and then went silent must NOT keep a group "settled"
        // forever (the fail-open direction). One pair-member with only a stale report never
        // settles, so it stays `rolling` and its sibling is held — same as a missing report.
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v1"))),
            ("b".to_string(), group("b", deployment_named("v1"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        // "a" is admitted v1 but its only report is stale; "b" holds a fresh v1.
        let reports = HashMap::from([stale_report("n-a", "v1"), report("n-b", "v1", true)]);
        let mut admitted = BTreeMap::new();
        let statuses = plan_rollouts(
            &[pair_set()],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(
            statuses.sets[0].rolling.contains(&"a".to_string()),
            "stale 'a' must be rolling, not settled"
        );
        assert!(
            statuses.sets[0].settled.contains(&"b".to_string()),
            "fresh 'b' is settled"
        );
    }

    #[test]
    fn holds_the_second_member_until_the_first_settles() {
        // Two members of a pair, both baseline "v0", one agent each.
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        // Seed baseline as admitted (first sight), both settled on v0.
        let reports_v0 = HashMap::from([report("n-a", "v0", true), report("n-b", "v0", true)]);
        let sets = [pair_set()];
        // The durable admitted set survives across passes just as the in-cluster ConfigMap does.
        let mut admitted = BTreeMap::new();
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        // Now both want v1. Only one may roll.
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0, // agents still on v0
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        // Exactly one member (the first by name, "a") is admitted to v1; "b" is held at v0.
        assert_eq!(admitted["a"].current.deployment, "v1");
        assert_eq!(admitted["b"].current.deployment, "v0");
        assert_eq!(statuses.sets[0].rolling, vec!["a".to_string()]);
        assert!(statuses.sets[0].settled.is_empty());
        assert_eq!(statuses.sets[0].max_concurrent, 1);

        // "a" settles on v1; the slot frees and "b" is admitted.
        let reports_a_done = HashMap::from([report("n-a", "v1", true), report("n-b", "v0", true)]);
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_a_done,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["a"].current.deployment, "v1");
        assert_eq!(admitted["b"].current.deployment, "v1");
        assert_eq!(statuses.sets[0].settled, vec!["a".to_string()]);
        assert_eq!(statuses.sets[0].rolling, vec!["b".to_string()]);
    }

    #[test]
    fn leader_failover_with_fresh_local_state_still_respects_max_concurrent() {
        // Regression for the node-local-admitted-state HA bug: a rescheduled/second leader that
        // lost its PVC must NOT re-baseline every member to the current desired and admit the whole
        // set at once. With the admitted set carried in durable in-cluster storage, the new leader
        // loads the SAME map even though its local disk is empty, so the throttle holds.
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        let reports_v0 = HashMap::from([report("n-a", "v0", true), report("n-b", "v0", true)]);
        let sets = [pair_set()];
        let all_v1 = || {
            BTreeMap::from([
                ("a".to_string(), group("a", deployment_named("v1"))),
                ("b".to_string(), group("b", deployment_named("v1"))),
            ])
        };

        // Leader 1: seed baseline v0, then admit exactly one of the pair toward v1.
        let mut admitted = BTreeMap::new();
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        let mut groups = all_v1();
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(statuses.sets[0].rolling, vec!["a".to_string()]);
        assert_eq!(admitted["a"].current.deployment, "v1");
        assert_eq!(admitted["b"].current.deployment, "v0");

        // Failover: the durable admitted set survives in-cluster, so the new leader loads the SAME
        // map. Neither member has settled on v1 yet (agents still report v0).
        let mut failover_admitted = admitted.clone();
        let mut failover_groups = all_v1();
        let failover_statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut failover_groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0,
            },
            &mut failover_admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            failover_admitted["a"].current.deployment, "v1",
            "the in-flight member keeps rolling"
        );
        assert_eq!(
            failover_admitted["b"].current.deployment, "v0",
            "the held member is NOT mass-admitted across failover"
        );
        assert_eq!(
            failover_statuses.sets[0].rolling,
            vec!["a".to_string()],
            "max_concurrent held across the leader change"
        );

        // Contrast: a leader that lost the durable state too (empty admitted map — the old cold-PVC
        // bug) would re-seed both baselines to the current desired and admit BOTH at once. This is
        // exactly the breach the durable in-cluster store prevents.
        let mut cold_admitted = BTreeMap::new();
        let mut cold_groups = all_v1();
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut cold_groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0,
            },
            &mut cold_admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(cold_admitted["a"].current.deployment, "v1");
        assert_eq!(
            cold_admitted["b"].current.deployment, "v1",
            "empty-state reseed mass-admits both members — the very breach durable admitted state prevents"
        );
    }

    fn set_named(name: &str, label_key: &str, label_value: &str) -> UpdateGroupSet {
        UpdateGroupSet::new(
            name,
            crate::UpdateGroupSetSpec {
                repository_ref: crate::LocalObjectReference {
                    name: "default".into(),
                },
                selector: crate::LabelSelector {
                    match_labels: BTreeMap::from([(label_key.into(), label_value.into())]),
                },
                max_concurrent: None,
                rollout_windows: vec![],
                calendar: vec![],
                on_regression: crate::RegressionResponse::Halt,
                max_regressions: None,
                stuck_after_seconds: None,
            },
        )
    }

    #[test]
    fn a_shared_group_is_held_until_every_governing_set_has_a_slot() {
        // set-X = {a, b}, roll = {b, c}; b is shared by both (N=1 each). Labels:
        //   a: {set: X}          b: {set: X, roll: r}          c: {set: Y, roll: r}
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
            ("c".to_string(), group("c", deployment_named("v0"))),
        ]);
        let group_labels = BTreeMap::from([
            (
                "a".to_string(),
                BTreeMap::from([("set".to_string(), "X".to_string())]),
            ),
            (
                "b".to_string(),
                BTreeMap::from([
                    ("set".to_string(), "X".to_string()),
                    ("roll".to_string(), "r".to_string()),
                ]),
            ),
            (
                "c".to_string(),
                BTreeMap::from([
                    ("set".to_string(), "Y".to_string()),
                    ("roll".to_string(), "r".to_string()),
                ]),
            ),
        ]);
        let node_groups = BTreeMap::from([
            ("n-a".to_string(), "a".to_string()),
            ("n-b".to_string(), "b".to_string()),
            ("n-c".to_string(), "c".to_string()),
        ]);
        let sets = [set_named("X", "set", "X"), set_named("roll", "roll", "r")];
        let all_v0 = HashMap::from([
            report("n-a", "v0", true),
            report("n-b", "v0", true),
            report("n-c", "v0", true),
        ]);
        // Seed baseline.
        let mut admitted = BTreeMap::new();
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &all_v0,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        // Everyone wants v1. In set X (N=1): a and b compete. In roll (N=1): b and c compete.
        // Most-constrained first admits the shared b, consuming X's and roll's only slot, so
        // a is held (X full) and c is held (roll full) — b rolls alone.
        for g in ["a", "b", "c"] {
            groups.get_mut(g).unwrap().deployment = deployment_named("v1");
        }
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &all_v0,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["b"].current.deployment, "v1",
            "shared group b rolls first"
        );
        assert_eq!(
            admitted["a"].current.deployment, "v0",
            "a held: set X's slot taken by b"
        );
        assert_eq!(
            admitted["c"].current.deployment, "v0",
            "c held: roll's slot taken by b"
        );
        // b is reported as shared by both sets.
        assert!(statuses
            .sets
            .iter()
            .all(|s| s.shared == vec!["b".to_string()]));
    }

    #[test]
    fn a_forged_report_never_settles_a_member() {
        // Group `a`'s node presents a healthy, fresh report signed by the WRONG key (a forgery);
        // group `b`'s node presents a genuine one. The throttle must verify against each node's
        // pinned key: `a` must NOT settle (so a forged report can never free a concurrency slot and
        // advance the rollout over a node that never actually settled), while `b` does.
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v1"))),
            ("b".to_string(), group("b", deployment_named("v1"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = BTreeMap::from([
            ("n-a".to_string(), "a".to_string()),
            ("n-b".to_string(), "b".to_string()),
        ]);
        let desired = deployment_named("v1");
        let identity = crate::deployment_identity(&desired).unwrap();
        let mut report_a =
            NodeReport::new("n-a", "v1", identity, "1.0.0", DIGEST, "f".repeat(64), true).unwrap();
        report_a.reported_at_ms = test_now().timestamp_millis() as u64;
        // Genuinely signed, but by a key the control plane never pinned for this node — the forgery a
        // bucket writer could mount without the node's own key.
        let wrong_key =
            updated::csr::key_pem_to_pkcs8_der(&updated::csr::generate_key().unwrap()).unwrap();
        let forged = sign_test_report(&mut report_a, &wrong_key);
        let reports = HashMap::from([("n-a".to_string(), forged), report("n-b", "v1", true)]);
        let mut admitted = BTreeMap::from([
            ("a".to_string(), admitted(deployment_named("v1"))),
            ("b".to_string(), admitted(deployment_named("v1"))),
        ]);
        let statuses = plan_rollouts(
            &[pair_set()],
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(
            !statuses.sets[0].settled.contains(&"a".to_string()),
            "a forged report must not settle its member"
        );
        assert!(
            statuses.sets[0].rolling.contains(&"a".to_string()),
            "the unverified member is still rolling, not settled"
        );
        assert!(
            statuses.sets[0].settled.contains(&"b".to_string()),
            "a genuine report settles its member"
        );
    }

    fn windowed_set(windows: Vec<crate::window::RolloutWindow>) -> UpdateGroupSet {
        UpdateGroupSet::new(
            "pair-00",
            crate::UpdateGroupSetSpec {
                repository_ref: crate::LocalObjectReference {
                    name: "default".into(),
                },
                selector: crate::LabelSelector {
                    match_labels: BTreeMap::from([("set".into(), "pair-00".into())]),
                },
                max_concurrent: None,
                rollout_windows: windows,
                calendar: vec![],
                on_regression: crate::RegressionResponse::Halt,
                max_regressions: None,
                stuck_after_seconds: None,
            },
        )
    }

    fn at(rfc3339: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(rfc3339)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn a_closed_window_freezes_new_rollouts_then_opens() {
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        // Reports are stamped against the instant each pass is planned at, so a member is settled
        // on v0 whichever day the pass runs.
        let reports_v0 = |now| {
            HashMap::from([
                report_at(now, "n-a", "v0", true),
                report_at(now, "n-b", "v0", true),
            ])
        };
        // "Every Sunday" — closed on a Monday, open on the Sunday.
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let mut admitted = BTreeMap::new();

        // Seed baseline at v0 while closed (Monday). Baseline is never a throttled rollout,
        // so both seed regardless of the window.
        let monday = at("2026-07-20T12:00:00Z");
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0(monday),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday, // closed
        );

        // Both want v1 while closed: nothing new is admitted — the set is frozen.
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0(monday),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday, // closed
        );
        assert_eq!(
            admitted["a"].current.deployment, "v0",
            "held: window closed"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v0",
            "held: window closed"
        );
        assert!(statuses.sets[0].frozen);
        assert!(statuses.sets[0].rolling.is_empty());

        // Sunday arrives: the window opens and the set admits up to max_concurrent (1 here).
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let sunday = at("2026-07-26T12:00:00Z");
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_v0(sunday),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            sunday, // open
        );
        assert_eq!(
            admitted["a"].current.deployment, "v1",
            "admitted: window open"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v0",
            "held by concurrency, not the window"
        );
        assert!(!statuses.sets[0].frozen);
        assert_eq!(statuses.sets[0].rolling, vec!["a".to_string()]);
    }

    /// Creating an `UpdateGroup` is not a waiver of its set's schedule. The group has no admitted
    /// entry, but its selector picked up a machine the last generation already published, so this
    /// first admission moves running production hardware — it waits for the window like any other
    /// change. Skipping the gates on "nothing yet published to protect" restarted a live machine
    /// mid-freeze, and took no concurrency slot while doing it.
    #[test]
    fn a_new_group_selecting_already_published_nodes_still_waits_for_the_window() {
        let monday = at("2026-07-20T12:00:00Z");
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        // `a` is settled on v0. `b` is brand new and wants v9; its node n-b is already published on
        // v0 (it ran under another group until an operator relabelled it a moment ago).
        let groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v9"))),
        ]);
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let published = BTreeMap::from([
            ("n-a".to_string(), v0.clone()),
            ("n-b".to_string(), v0.clone()),
        ]);
        let reports = HashMap::from([
            report_at(monday, "n-a", "v0", true),
            report_at(monday, "n-b", "v0", true),
        ]);
        let mut admitted = BTreeMap::from([("a".to_string(), admitted(deployment_named("v0")))]);
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday, // closed
        );
        assert!(plan.sets[0].frozen);
        assert!(
            !admitted.contains_key("b"),
            "a new group over already-published machines is admitted only inside the window"
        );
        assert_eq!(
            plan.node_deployments
                .get("n-b")
                .map(|d| d.deployment.clone()),
            None,
            "the live machine keeps the assignment the last generation gave it"
        );

        // Sunday: the window opens and the same admission goes through.
        let sunday = at("2026-07-26T12:00:00Z");
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &HashMap::from([
                    report_at(sunday, "n-a", "v0", true),
                    report_at(sunday, "n-b", "v0", true),
                ]),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            sunday, // open
        );
        assert!(!plan.sets[0].frozen);
        assert_eq!(admitted["b"].current.deployment, "v9");
    }

    /// The other half of the same rule: a group whose nodes have never been published anywhere is
    /// genuinely greenfield, so its first admission is not a change to anything running and is not
    /// held behind the set's window.
    #[test]
    fn a_new_group_selecting_only_unpublished_nodes_is_admitted_while_frozen() {
        let monday = at("2026-07-20T12:00:00Z");
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let groups = BTreeMap::from([("b".to_string(), group("b", deployment_named("v9")))]);
        let node_groups = BTreeMap::from([("n-b".to_string(), "b".to_string())]);
        let mut admitted = BTreeMap::new();
        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &pair_labels(),
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &HashMap::new(),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday, // closed
        );
        assert_eq!(admitted["b"].current.deployment, "v9");
    }

    /// A first admission over already-published nodes has NO predecessor to record (there is no
    /// prior admitted entry to derive one from) and `assign_nodes` stages it anyway — one
    /// `maxUnavailable` batch per generation, holding each unmoved node on its own placement. So
    /// staging must be judged on "has every selected node been handed `current`?", never on
    /// "is `previous` non-empty?".
    ///
    /// Judging it on `previous` reported these groups Unobservable, which holds no concurrency slot:
    /// three new `UpdateGroup`s over already-published blind machines were admitted on three
    /// consecutive passes and moved three cohorts at once, past a `maxConcurrent` of 1 — exactly the
    /// harm the "a new group is not a waiver" gate was added to prevent.
    #[test]
    fn a_new_group_staging_already_published_nodes_holds_its_sets_concurrency_slot() {
        let mut set = pair_set();
        set.spec.max_concurrent = Some(1);
        let names = ["b1", "b2", "b3"];
        let groups: BTreeMap<String, ResolvedGroup> = names
            .iter()
            .map(|name| ((*name).to_string(), group(name, deployment_named("v9"))))
            .collect();
        let group_labels: BTreeMap<String, BTreeMap<String, String>> = names
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
                )
            })
            .collect();
        // Three nodes each, every one missing a pinned key (so nothing about them is ever
        // observable) and already published on v0 by the last generation.
        let node_groups: BTreeMap<String, String> = names
            .iter()
            .flat_map(|name| (0..3).map(move |i| (format!("n-{name}-{i}"), (*name).to_string())))
            .collect();
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let mut published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        let mut admitted = BTreeMap::new();
        let admitted_names = |admitted: &BTreeMap<String, AdmittedDeployment>| {
            admitted.keys().cloned().collect::<Vec<_>>()
        };
        // Three passes to stage b1's three nodes, one per generation. Nothing else is admitted
        // while it does: b1 is ROLLING, so it holds the set's single slot.
        for pass in 0..3 {
            let plan = plan_rollouts(
                &[set.clone()],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &HashMap::new(),
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &HashMap::new(),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert_eq!(
                admitted_names(&admitted),
                vec!["b1".to_string()],
                "pass {pass}: only one group of this set may be moving at a time"
            );
            assert_eq!(
                plan.groups["b1"],
                GroupProgress::Rolling,
                "pass {pass}: b1 is still being staged, so it is not settled and not unobservable"
            );
            assert_eq!(plan.sets[0].rolling, vec!["b1".to_string()]);
            // What the last generation handed each node, carried forward as
            // `domain::plan_reconcile` does it.
            published.extend(published_from(&plan));
            assert_eq!(
                published.values().filter(|id| *id != &v0).count(),
                pass + 1,
                "pass {pass}: exactly one more node has been moved"
            );
        }
        // b1 has now been handed v9 everywhere, so its slot frees and the next group takes it.
        let plan = plan_rollouts(
            &[set.clone()],
            RolloutInputs {
                groups: &groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &HashMap::new(),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &HashMap::new(),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted_names(&admitted),
            vec!["b1".to_string(), "b2".into()]
        );
        assert_eq!(
            plan.groups["b1"],
            GroupProgress::Unobservable,
            "b1 is fully staged and nothing about it can be observed"
        );
    }

    /// The same rule seen by a DEPENDENT: a group whose staging is still in flight is not Settled,
    /// so nothing sequenced behind it opens. Reading settlement off telemetry alone — which a first
    /// admission over already-published nodes reached, having no `previous` — reported the group
    /// settled the moment its one observable node converged, and released the dependent while a
    /// third of the fleet was still on the old deployment.
    #[test]
    fn a_dependent_waits_for_the_blind_two_thirds_of_its_prerequisite() {
        let mut groups = BTreeMap::from([
            ("b".to_string(), group("b", deployment_named("v9"))),
            ("c".to_string(), group("c", deployment_named("c9"))),
        ]);
        groups.get_mut("c").unwrap().depends_on = vec!["b".to_string()];
        // b: n0 is enrolled and reports; n1 and n2 are offline-provisioned and never will. All
        // three are already published on v0, so this first admission is a change to production.
        let node_groups = BTreeMap::from([
            ("n0".to_string(), "b".to_string()),
            ("n1".to_string(), "b".to_string()),
            ("n2".to_string(), "b".to_string()),
            ("n-c".to_string(), "c".to_string()),
        ]);
        let public_keys = HashMap::from([("n0".to_string(), TEST_KEY.1.clone())]);
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let mut published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        let mut reports = HashMap::from([report("n0", "v0", true)]);
        let mut admitted = BTreeMap::new();
        for pass in 0..3 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    public_keys: &public_keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &reports,
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert_eq!(
                plan.groups["b"],
                GroupProgress::Rolling,
                "pass {pass}: b is still handing v9 to its blind nodes"
            );
            assert!(
                !admitted.contains_key("c"),
                "pass {pass}: the dependent must not open while its prerequisite is mid-roll"
            );
            published.extend(published_from(&plan));
            // The one node that can report does, as soon as it is handed the deployment.
            if let Some(deployment) = plan.node_deployments.get("n0") {
                let (node, envelope) = report("n0", &deployment.deployment, true);
                reports.insert(node, envelope);
            }
        }
        // Every node of b has been handed v9 and the one observable node reports it healthy, so b
        // settles and c is admitted.
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                public_keys: &public_keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(plan.groups["b"], GroupProgress::Settled);
        assert_eq!(admitted["c"].current.deployment, "c9");
    }

    fn calendared_set(calendar: Vec<crate::window::CalendarEntry>) -> UpdateGroupSet {
        UpdateGroupSet::new(
            "pair-00",
            crate::UpdateGroupSetSpec {
                repository_ref: crate::LocalObjectReference {
                    name: "default".into(),
                },
                selector: crate::LabelSelector {
                    match_labels: BTreeMap::from([("set".into(), "pair-00".into())]),
                },
                max_concurrent: None,
                rollout_windows: vec![],
                calendar,
                on_regression: crate::RegressionResponse::Halt,
                max_regressions: None,
                stuck_after_seconds: None,
            },
        )
    }

    #[test]
    fn a_dated_calendar_gates_then_runs_out_and_falls_back_open() {
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        // The only approved window is 2026-08-25 06:00–09:00 UTC.
        let sets = [calendared_set(vec![crate::window::CalendarEntry {
            date: "2026-08-25".into(),
            start: "06:00".into(),
            end: "09:00".into(),
        }])];
        let mut admitted = BTreeMap::new();
        let seed = |groups: &mut BTreeMap<String, ResolvedGroup>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    now| {
            // Both members report themselves settled on v0 as of this pass.
            let reports_v0 = HashMap::from([
                report_at(now, "n-a", "v0", true),
                report_at(now, "n-b", "v0", true),
            ]);
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &pubkeys(&node_groups),
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &reports_v0,
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                now,
            )
        };

        // Baseline seeded before the window (baseline is never throttled).
        seed(&mut groups, &mut admitted, at("2026-08-25T05:00:00Z"));

        // Want v1 before the window: frozen (outside the dated window).
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = seed(&mut groups, &mut admitted, at("2026-08-25T05:30:00Z"));
        assert_eq!(
            admitted["a"].current.deployment, "v0",
            "held: before the window"
        );
        assert!(statuses.sets[0].frozen);

        // Inside the window: admits up to max_concurrent (1).
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = seed(&mut groups, &mut admitted, at("2026-08-25T07:00:00Z"));
        assert_eq!(
            admitted["a"].current.deployment, "v1",
            "admitted inside the window"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v0",
            "held by concurrency"
        );
        assert!(!statuses.sets[0].frozen);

        // Long after the window: the calendar has run out, so it stops gating and the held
        // member is free to roll (fallback to open).
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        // "a" settled on v1 so its slot is free; "b" now rolls because the calendar ran out.
        let later = at("2026-09-15T12:00:00Z");
        let reports_a_done = HashMap::from([
            report_at(later, "n-a", "v1", true),
            report_at(later, "n-b", "v0", true),
        ]);
        let statuses = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &mut groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
                reports: &reports_a_done,
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            later,
        );
        assert_eq!(
            admitted["b"].current.deployment, "v1",
            "calendar ran out: b rolls"
        );
        assert!(!statuses.sets[0].frozen);
    }

    /// A whole-day calendar entry for `date`, so the exact wall-clock moment a test runs at
    /// never lands on a window boundary.
    fn full_day(date: chrono::NaiveDate) -> crate::window::CalendarEntry {
        crate::window::CalendarEntry {
            date: date.format("%Y-%m-%d").to_string(),
            start: "00:00".into(),
            end: "24:00".into(),
        }
    }

    /// Two members of one set, baseline v0, one agent each. Returns everything an
    /// `plan_rollouts` call needs plus the reports showing both settled on v0.
    struct TwoMemberPair {
        groups: BTreeMap<String, ResolvedGroup>,
        group_labels: BTreeMap<String, BTreeMap<String, String>>,
        node_groups: BTreeMap<String, String>,
        reports: HashMap<String, Envelope>,
    }

    fn two_member_pair(now: chrono::DateTime<chrono::Utc>) -> TwoMemberPair {
        let groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let reports = HashMap::from([
            report_at(now, "n-a", "v0", true),
            report_at(now, "n-b", "v0", true),
        ]);
        TwoMemberPair {
            groups,
            group_labels: pair_labels(),
            node_groups: pair_node_groups(),
            reports,
        }
    }

    // These two exercise the operator's real admission decision (`plan_rollouts`, the same
    // call `reconcile_once` makes) against calendars built from the actual current time —
    // one covering "now", one a year out — so the gating is validated end-to-end against the
    // wall clock rather than a hardcoded date. The whole-day windows keep the outcome
    // independent of the exact instant the test runs.

    #[test]
    fn calendar_window_covering_the_current_time_admits_the_rollout() {
        let now = chrono::Utc::now();
        // The only approved window is the whole of today (UTC), so `now` is inside it.
        let sets = [calendared_set(vec![full_day(now.date_naive())])];
        let TwoMemberPair {
            mut groups,
            group_labels,
            node_groups,
            reports,
        } = two_member_pair(now);
        let mut admitted = BTreeMap::new();
        let mut run = |groups: &mut BTreeMap<String, ResolvedGroup>| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &pubkeys(&node_groups),
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &reports,
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                now,
            )
        };

        run(&mut groups); // seed baseline v0
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = run(&mut groups);

        assert!(!statuses.sets[0].frozen, "the current-time window is open");
        assert_eq!(
            admitted["a"].current.deployment, "v1",
            "admitted: inside today's window"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v0",
            "held by concurrency, not the calendar"
        );
        assert_eq!(statuses.sets[0].rolling, vec!["a".to_string()]);
    }

    #[test]
    fn calendar_window_a_year_from_today_freezes_the_rollout() {
        let now = chrono::Utc::now();
        // The only approved window is a year out — a pending future window, so the set is
        // frozen now (it has not run out; it has not yet begun).
        let next_year = now.date_naive() + chrono::Duration::days(365);
        let sets = [calendared_set(vec![full_day(next_year)])];
        let TwoMemberPair {
            mut groups,
            group_labels,
            node_groups,
            reports,
        } = two_member_pair(now);
        let mut admitted = BTreeMap::new();
        let mut run = |groups: &mut BTreeMap<String, ResolvedGroup>| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &pubkeys(&node_groups),
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &reports,
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                now,
            )
        };

        run(&mut groups); // seed baseline v0
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = run(&mut groups);

        assert!(
            statuses.sets[0].frozen,
            "a window a year out has not opened yet"
        );
        assert_eq!(
            admitted["a"].current.deployment, "v0",
            "held: outside the calendar"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v0",
            "held: outside the calendar"
        );
        assert!(statuses.sets[0].rolling.is_empty());
    }

    #[test]
    fn dependency_edges_wait_for_authentic_prerequisite_settlement() {
        let mut groups = BTreeMap::from([
            (
                "initialize".into(),
                group("initialize", deployment_named("v0")),
            ),
            ("join".into(), group("join", deployment_named("v0"))),
        ]);
        groups.get_mut("join").unwrap().depends_on = vec!["initialize".into()];
        let node_groups = BTreeMap::from([
            ("node-init".into(), "initialize".into()),
            ("node-join".into(), "join".into()),
        ]);
        let keys = pubkeys(&node_groups);
        let labels = BTreeMap::new();
        let mut reports = HashMap::from([
            report("node-init", "v0", true),
            report("node-join", "v0", true),
        ]);
        let mut admitted = BTreeMap::new();
        let run = |groups: &BTreeMap<String, ResolvedGroup>,
                   reports: &HashMap<String, Envelope>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            )
        };

        run(&groups, &reports, &mut admitted);
        groups.get_mut("initialize").unwrap().deployment = deployment_named("v1");
        groups.get_mut("join").unwrap().deployment = deployment_named("v1");
        run(&groups, &reports, &mut admitted);
        assert_eq!(admitted["initialize"].current.deployment, "v1");
        assert_eq!(admitted["join"].current.deployment, "v0");

        reports.insert("node-init".into(), report("node-init", "v1", true).1);
        run(&groups, &reports, &mut admitted);
        assert_eq!(admitted["join"].current.deployment, "v1");
    }

    #[test]
    fn an_operator_can_revert_a_rollout_that_never_settles() {
        // The first node takes v1 and never becomes healthy, so `previous` never clears. Without an
        // explicit revert path the group is stuck half-rolled forever: every new desired value is
        // refused while a predecessor is held — including the one that undoes the rollout.
        let (mut groups, node_groups, labels) = three_node_group();
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v0");
        let reports = HashMap::from([
            report("n0", "v1", false), // took the new deployment and is not healthy
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["g"].current.deployment, "v0",
            "the revert is admitted"
        );
        assert_eq!(
            admitted["g"].previous[0].deployment, "v1",
            "and it is staged like any other change: the nodes left to move are the ones already \
             handed the half-rolled v1"
        );
        assert!(
            plan.node_deployments
                .values()
                .all(|deployment| deployment.deployment == "v0"),
            "and every node is published back onto the predecessor"
        );
    }

    #[test]
    fn a_group_with_no_agents_never_holds_its_sets_concurrency_slot() {
        // A pre-enrollment (or decommissioned) member has no telemetry and so can never be
        // "settled" — but it is not rolling either, and treating it as in-flight starves every
        // sibling in the set forever.
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        // Only `b` has an agent; `a` selects nobody.
        let node_groups = BTreeMap::from([("n-b".to_string(), "b".to_string())]);
        let reports = HashMap::from([report("n-b", "v0", true)]);
        let sets = [pair_set()];
        let mut admitted = BTreeMap::new();
        let run = |groups: &BTreeMap<String, ResolvedGroup>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &pubkeys(&node_groups),
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                    reports: &reports,
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            )
        };
        run(&groups, &mut admitted);

        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let statuses = run(&groups, &mut admitted);
        assert_eq!(
            admitted["b"].current.deployment, "v1",
            "the empty member must not consume the set's only slot"
        );
        assert_eq!(statuses.sets[0].rolling, vec!["b".to_string()]);
        assert_eq!(statuses.sets[0].unobservable, vec!["a".to_string()]);

        // And it stays updatable itself: it holds no slot of its own, so once its sibling stops
        // rolling the set's slot is free for it. Nothing it can (never) report gates its retarget.
        groups.get_mut("b").unwrap().deployment = deployment_named("v0");
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        run(&groups, &mut admitted);
        run(&groups, &mut admitted);
        assert_eq!(
            admitted["a"].current.deployment, "v1",
            "an agent-less member must not be pinned forever to its first admission"
        );
    }

    /// An inventory entry without a pinned public key cannot produce verifiable evidence and its
    /// group can never be seen as settled. That must make the group UNOBSERVABLE, not permanently
    /// rolling: it holds no concurrency slot, its predecessor retires, and the operator can still
    /// retarget it.
    #[test]
    fn a_group_holding_an_unverifiable_agent_stays_updatable() {
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        let node_groups = pair_node_groups();
        let reports = HashMap::from([report("n-a", "v0", true), report("n-b", "v0", true)]);
        // `n-b` has not been provisioned yet, so it has no pinned key.
        let keys: HashMap<String, P256PublicKey> =
            HashMap::from([("n-a".to_string(), TEST_KEY.1.clone())]);
        let sets = [pair_set()];
        let mut admitted = BTreeMap::new();
        let mut published = BTreeMap::new();
        // A real reconcile feeds the identities it just published back into the next pass; for a
        // blind node that map is the ONLY way its staging can be observed at all.
        let run = |groups: &BTreeMap<String, ResolvedGroup>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>,
                   published: &mut BTreeMap<String, String>| {
            let plan = plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    public_keys: &keys,
                    published,
                    reports: &reports,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            *published = published_from(&plan);
            plan
        };
        run(&groups, &mut admitted, &mut published);

        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        let staging = run(&groups, &mut admitted, &mut published);
        assert_eq!(
            admitted["b"].current.deployment, "v1",
            "a group whose reports can never be verified must still be retargetable"
        );
        assert_eq!(
            staging.sets[0].rolling,
            vec!["b".to_string()],
            "while the blind node is still being handed the new deployment the rollout is in \
             flight, whatever telemetry can (never) say about it"
        );

        // One pass later every node has been handed it, so the staging is finished and the member
        // goes back to being unobservable rather than rolling forever.
        let statuses = run(&groups, &mut admitted, &mut published);
        assert!(admitted["b"].previous.is_empty());
        assert_eq!(statuses.sets[0].unobservable, vec!["b".to_string()]);
        assert!(statuses.sets[0].rolling.is_empty());

        // It holds no slot once it has stopped staging, so its verifiable sibling rolls next.
        groups.get_mut("a").unwrap().deployment = deployment_named("v1");
        run(&groups, &mut admitted, &mut published);
        assert_eq!(admitted["a"].current.deployment, "v1");
    }

    /// A group holding ONE unverifiable agent alongside verifiable ones keeps a real, stageable
    /// rollout, so it stays [`GroupProgress::Rolling`] and never settles — but that must not make it
    /// un-updatable. The operator's retarget preempts the rollout it can never finish.
    #[test]
    fn a_group_that_can_never_settle_is_still_retargetable() {
        let (mut groups, node_groups, labels) = three_node_group();
        groups.get_mut("g").unwrap().deployment = deployment_named("v2");
        let mut keys = pubkeys(&node_groups);
        keys.remove("n2");
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v1")))]);
        let reports = HashMap::from([report("n0", "v1", true), report("n1", "v1", true)]);
        plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current.deployment, "v2");
        assert_eq!(
            admitted["g"].previous[0].deployment, "v1",
            "the rollout still stages: the unverifiable node does not disable maxUnavailable"
        );
    }

    /// A node rebooting into the update it was just handed stops reporting for longer than the
    /// telemetry freshness bound. Judging solely on live telemetry republished it under the
    /// PREDECESSOR — telling a machine mid-update to go back — and then flipped it forward again
    /// once it reported. A node's assignment only ever moves forward within a rollout.
    #[test]
    fn a_node_that_goes_silent_mid_update_is_not_demoted() {
        let (mut groups, node_groups, labels) = three_node_group();
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        // `n0` was handed v1 last generation and is now rebooting: no fresh report at all.
        let published = BTreeMap::from([(
            "n0".to_string(),
            crate::deployment_identity(&deployment_named("v1")).unwrap(),
        )]);
        let reports = HashMap::from([report("n1", "v0", true), report("n2", "v0", true)]);
        let outcome = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(outcome.node_deployments["n0"].deployment, "v1");
        // The silent node still spends the availability budget, so nothing else advances.
        assert_eq!(outcome.node_deployments["n1"].deployment, "v0");
        assert_eq!(outcome.node_deployments["n2"].deployment, "v0");
    }

    #[test]
    fn a_first_sighting_is_gated_like_every_later_admission() {
        // Cold cluster: nothing admitted, no telemetry yet. A consumer group must NOT be published
        // on first sight just because it has no admitted entry — its prerequisite has not settled
        // and its inputs are unresolved, so it would ship with an empty `runtime.inputs`. Its nodes
        // get no assignment at all this generation and hold whatever they already have.
        let mut groups = BTreeMap::from([
            (
                "initialize".into(),
                group("initialize", deployment_named("init-v1")),
            ),
            ("join".into(), group("join", deployment_named("join-v1"))),
        ]);
        groups.get_mut("join").unwrap().depends_on = vec!["initialize".into()];
        groups.get_mut("join").unwrap().input_snapshot = None;
        let node_groups = BTreeMap::from([
            ("node-init".into(), "initialize".into()),
            ("node-join".into(), "join".into()),
        ]);
        let keys = pubkeys(&node_groups);
        let labels = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &HashMap::new(),
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["initialize"].current.deployment, "init-v1");
        assert!(
            !admitted.contains_key("join"),
            "a consumer whose inputs are unresolved is not admitted on first sight"
        );
        assert!(
            !plan.node_deployments.contains_key("node-join"),
            "an unadmitted group publishes nothing for its nodes"
        );

        // The producer settles and the consumer's inputs resolve: now it is admitted.
        groups.get_mut("join").unwrap().input_snapshot =
            Some(updated_contracts::dataflow::FileSnapshot::default());
        let reports = HashMap::from([report("node-init", "init-v1", true)]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["join"].current.deployment, "join-v1");
        assert_eq!(plan.node_deployments["node-join"].deployment, "join-v1");
    }

    #[test]
    fn a_same_name_deployment_change_is_still_re_admitted_and_published() {
        // Dependency inputs resolve inside the control plane, so the deployment body changes with
        // no name to bump. Admission that compared only the name dropped this forever while
        // reporting the group Published.
        let (mut groups, node_groups, labels) = three_node_group();
        let keys = pubkeys(&node_groups);
        let reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let mut admitted = BTreeMap::new();
        let run = |groups: &BTreeMap<String, ResolvedGroup>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            )
        };
        run(&groups, &mut admitted);

        // Same `deployment` identity, different body.
        let generation = "a".repeat(64);
        groups
            .get_mut("g")
            .unwrap()
            .deployment
            .runtime
            .inputs
            .generation = generation.clone();
        groups
            .get_mut("g")
            .unwrap()
            .deployment
            .runtime
            .inputs
            .object_sha256 = "b".repeat(64);
        groups
            .get_mut("g")
            .unwrap()
            .deployment
            .runtime
            .inputs
            .files
            .insert("leader".into());
        let plan = run(&groups, &mut admitted);

        assert_eq!(
            admitted["g"].current.runtime.inputs.generation, generation,
            "a body change under an unchanged name must be re-admitted"
        );
        assert!(
            !admitted["g"].previous.is_empty(),
            "and it must be STAGED: the predecessor is retained so the group rolls in batches"
        );
        // `max_unavailable` is 1 for this fixture, so exactly one of the three nodes receives the
        // new body this pass and the other two hold the old one.
        let advanced = plan
            .node_deployments
            .values()
            .filter(|deployment| deployment.runtime.inputs.generation == generation)
            .count();
        assert_eq!(
            advanced, 1,
            "an edit that renames nothing must still respect maxUnavailable"
        );
    }
    /// The durable "node → deployment identity we published for it" map, as the operator would
    /// persist it after signing this generation. Feeding it back into the next pass is what a real
    /// reconcile loop does, and it is the only way a blind node's staging can be observed at all.
    fn published_from(plan: &RolloutPlan) -> BTreeMap<String, String> {
        plan.node_deployments
            .iter()
            .filter_map(|(node, deployment)| {
                Some((node.clone(), crate::deployment_identity(deployment)?))
            })
            .collect()
    }

    /// An inventory entry with no pinned key sitting in a group alongside provisioned ones must not
    /// wedge that group: the rollout stages through every node, one `maxUnavailable` batch per pass,
    /// and finishes. Judging the blind node as "not yet healthy" spent the whole availability
    /// budget on a node that could never release it, so the group re-published its predecessor to
    /// everyone forever while claiming to be rolling.
    #[test]
    fn a_blind_agent_never_wedges_its_groups_healthy_siblings() {
        let (mut groups, node_groups, labels) = three_node_group();
        // `n2` has not acquired a pinned identity.
        let mut keys = pubkeys(&node_groups);
        keys.remove("n2");
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let mut published = BTreeMap::new();
        let mut reports = HashMap::from([report("n0", "v0", true), report("n1", "v0", true)]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");

        let mut advanced = Vec::new();
        for _ in 0..4 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            advanced.push(
                plan.node_deployments
                    .values()
                    .filter(|deployment| deployment.deployment == "v1")
                    .count(),
            );
            published = published_from(&plan);
            // Every observable node that was handed v1 reports it healthy on the next tick.
            for (node, deployment) in &plan.node_deployments {
                if keys.contains_key(node) {
                    let (node, envelope) = report(node, &deployment.deployment, true);
                    reports.insert(node, envelope);
                }
            }
        }
        assert_eq!(
            advanced,
            vec![1, 2, 3, 3],
            "one node per pass, blind node included, until the whole group has v1"
        );
        assert!(
            admitted["g"].previous.is_empty(),
            "and the rollout finishes: staging is judged on what was published, so a node that can \
             never report still completes it"
        );
    }

    /// A node enrolled INTO a group while that group's rollout is already staged must not freeze
    /// it. Such a node has no placement at all: nothing was ever published for it and it has never
    /// reported. Counting it against `maxUnavailable` was a deadlock, because with nothing to hold
    /// it on it is also left out of every generation it has no movement slot for — so it could
    /// never be published, never report, and never release the slot it was spending. The group
    /// stayed `Rolling` forever, holding its set's concurrency slot, and the new agent was never
    /// handed anything at all.
    #[test]
    fn an_agent_enrolled_mid_rollout_does_not_freeze_its_group() {
        let (mut groups, mut node_groups, labels) = three_node_group();
        // Two agents an autoscaler enrolled after the rollout to v1 was already staged: keyed, but
        // never published to and never heard from.
        node_groups.insert("n3".into(), "g".into());
        node_groups.insert("n4".into(), "g".into());
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let mut reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        let mut published: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .into_iter()
            .map(|node| {
                (
                    node.to_string(),
                    crate::deployment_identity(&deployment_named("v0")).unwrap(),
                )
            })
            .collect();
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");

        let mut last = None;
        for _ in 0..12 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            published = published_from(&plan);
            for (node, deployment) in &plan.node_deployments {
                let (node, envelope) = report(node, &deployment.deployment, true);
                reports.insert(node, envelope);
            }
            last = Some(plan);
        }
        let plan = last.unwrap();
        assert_eq!(
            plan.node_deployments.len(),
            5,
            "every node of the group, the two new ones included, is in the generation"
        );
        assert!(
            plan.node_deployments
                .values()
                .all(|deployment| deployment.deployment == "v1"),
            "and the rollout reaches all of them: {:?}",
            plan.node_deployments
        );
        assert!(
            admitted["g"].previous.is_empty(),
            "so the rollout finishes and stops holding its set's concurrency slot"
        );
    }

    /// A blind node that has been HANDED the deployment is never counted as healthy, only as
    /// unjudgeable: a group whose observable agents are all healthy on the desired deployment
    /// settles (so dependents are not blocked forever), while a group where NOTHING is observable is
    /// reported unobservable instead. Staging is decided first and separately — see
    /// `a_group_still_being_staged_is_rolling_even_with_no_predecessor`.
    #[test]
    fn settlement_excludes_blind_nodes_rather_than_assuming_them_healthy() {
        let (groups, node_groups, _) = three_node_group();
        let mut keys = pubkeys(&node_groups);
        keys.remove("n2");
        let reports = HashMap::from([report("n0", "v0", true), report("n1", "v0", true)]);
        // Every node has been handed the deployment, the blind one included, so staging is over and
        // the verdict is the telemetry question this test is about.
        let identity = crate::deployment_identity(&groups["g"].deployment).unwrap();
        let no_cordons = BTreeSet::new();
        let handed: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), identity.clone()))
            .collect();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &keys);
        let observations = Observations::new(
            &node_groups,
            &reports,
            &keys,
            &handed,
            &no_cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );
        assert_eq!(
            observations.progress(
                "g",
                &admitted_now(&groups["g"].deployment),
                &open_movement()
            ),
            GroupProgress::Settled
        );
        assert_eq!(
            observations.evidence(
                "n2",
                &crate::deployment_identity(&groups["g"].deployment).unwrap()
            ),
            NodeEvidence::Blind,
            "the blind node is excluded from the verdict, never counted healthy"
        );

        let no_keys = HashMap::new();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &no_keys);
        let blind_only = Observations::new(
            &node_groups,
            &reports,
            &no_keys,
            &handed,
            &no_cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );
        assert_eq!(
            blind_only.progress(
                "g",
                &admitted_now(&groups["g"].deployment),
                &open_movement()
            ),
            GroupProgress::Unobservable,
            "a group nothing can be observed about is never claimed to be settled"
        );
    }

    /// `progress` and `assign_nodes` read the SAME movement verdict, never half of it.
    ///
    /// A node the planner will not move is not "still rolling". Here one node's durable rejection
    /// stands without reaching the fleet-wide threshold (so there is no halt of its own) while the
    /// body is refused by an external compliance block: `assign_nodes` hands the deployment to
    /// nobody, so the un-advanced nodes are blocked rather than pending, and the rollout is over
    /// and lost. Asking only the regression halts reported the group `staging` for ever, for a
    /// rollout the planner itself had stopped.
    #[test]
    fn a_rollout_blocked_by_compliance_is_not_reported_as_still_staging() {
        let (groups, node_groups, _) = three_node_group();
        let keys = pubkeys(&node_groups);
        let identity = crate::deployment_identity(&groups["g"].deployment).unwrap();
        // Nothing has been handed the deployment and nothing reports it: n1 and n2 are un-advanced,
        // and n0's rejection is the standing evidence the verdict carries.
        let reports = HashMap::new();
        let published = BTreeMap::new();
        let no_cordons = BTreeSet::new();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &keys);
        let observations = Observations::new(
            &node_groups,
            &reports,
            &keys,
            &published,
            &no_cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );
        let proofs = BTreeMap::from([(identity.clone(), BTreeSet::from(["n0".to_string()]))]);
        let state = admitted_now(&groups["g"].deployment);
        assert_eq!(
            observations.progress(
                "g",
                &state,
                &MovementVerdict {
                    proofs: &proofs,
                    blocked: &BTreeSet::new(),
                }
            ),
            GroupProgress::Rolling,
            "with nothing refusing the body, the un-advanced nodes are genuinely still pending"
        );
        assert_eq!(
            observations.progress(
                "g",
                &state,
                &MovementVerdict {
                    proofs: &proofs,
                    blocked: &BTreeSet::from([identity]),
                }
            ),
            GroupProgress::Failed,
            "once movement is refused, nothing is pending: the rollout ended with a rejection"
        );
    }

    /// A halt with no rejection of this group's own is its own verdict, and it is not `Rolling`.
    ///
    /// The verdict and the concurrency-slot question are separate answers from one walk, so this
    /// pins both: what the operator is shown, and whether siblings stay starved behind it.
    #[test]
    fn a_group_frozen_by_a_halt_it_did_not_cause_is_blocked_and_holds_no_slot() {
        let (groups, node_groups, _) = three_node_group();
        let keys = pubkeys(&node_groups);
        let identity = crate::deployment_identity(&groups["g"].deployment).unwrap();
        let reports = HashMap::new();
        let published = BTreeMap::new();
        let no_cordons = BTreeSet::new();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &keys);
        let observations = Observations::new(
            &node_groups,
            &reports,
            &keys,
            &published,
            &no_cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );
        let state = admitted_now(&groups["g"].deployment);
        // No proof from anyone: the halt is another group's, or an external compliance block.
        let movement = MovementVerdict {
            proofs: &BTreeMap::new(),
            blocked: &BTreeSet::from([identity]),
        };
        let seen = observations.observe("g", &state, &movement);
        assert_eq!(
            seen.verdict(),
            GroupProgress::Blocked,
            "nothing is moving, nothing was rejected here, and nothing ever will move: that is not \
             a rollout in progress"
        );
        assert!(
            !seen.holds_slot(),
            "a rollout that cannot finish must not starve its siblings"
        );
        assert!(
            !seen.verdict().satisfies_dependency() && !seen.verdict().is_advancing(),
            "a frozen group neither opens a dependent gate nor counts as advancing"
        );
    }

    /// The case the slot question cannot be answered from the verdict alone.
    ///
    /// A halt stops anyone NEW being handed the body; it does not stop nodes already holding it
    /// from converging. Such a group is honestly still `Rolling` — something really is in flight —
    /// and must still release its slot, because nothing more will move onto it.
    #[test]
    fn a_halted_group_with_nodes_still_converging_rolls_but_yields_its_slot() {
        let (groups, node_groups, _) = three_node_group();
        let keys = pubkeys(&node_groups);
        let identity = crate::deployment_identity(&groups["g"].deployment).unwrap();
        let reports = HashMap::new();
        // n0 was already handed the body before the halt landed; it has not reported back yet.
        let published = BTreeMap::from([("n0".to_string(), identity.clone())]);
        let no_cordons = BTreeSet::new();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &keys);
        let observations = Observations::new(
            &node_groups,
            &reports,
            &keys,
            &published,
            &no_cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );
        let state = admitted_now(&groups["g"].deployment);
        let seen = observations.observe(
            "g",
            &state,
            &MovementVerdict {
                proofs: &BTreeMap::new(),
                blocked: &BTreeSet::from([identity]),
            },
        );
        assert_eq!(
            seen.verdict(),
            GroupProgress::Rolling,
            "a node that already holds the body is genuinely still converging on it"
        );
        assert!(
            !seen.holds_slot(),
            "but the halt means nothing further will move, so the slot must be released"
        );
    }

    /// Preemption of an in-flight rollout bypasses the set's concurrency SLOTS — it already holds
    /// one — but never its SCHEDULE. A rollout window is the operator's statement about when this
    /// fleet may change at all, so a spec change to an in-flight member waits for the window like
    /// every other change.
    #[test]
    fn preempting_an_in_flight_rollout_still_waits_for_the_rollout_window() {
        let (mut groups, node_groups, _) = three_node_group();
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let keys = pubkeys(&node_groups);
        // `g` is mid-rollout and rolling FORWARD: n0 has v1 and is healthy, n1/n2 still run v0.
        // Nothing reports the admitted deployment broken, so the retarget is ordinary new change.
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let reports = HashMap::from([
            report_at(at("2026-07-19T01:30:00Z"), "n0", "v1", true),
            report_at(at("2026-07-19T01:30:00Z"), "n1", "v0", true),
            report_at(at("2026-07-19T01:30:00Z"), "n2", "v0", true),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v2");
        let run = |now: chrono::DateTime<chrono::Utc>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                now,
            )
        };
        // Tuesday afternoon: outside the Sunday window.
        let frozen = run(at("2026-07-21T14:00:00Z"), &mut admitted);
        assert_eq!(
            admitted["g"].current.deployment, "v1",
            "a frozen set admits nothing, preemption included"
        );
        assert!(frozen.sets[0].frozen);
        // Sunday, inside the window: the preemption goes through without needing a free slot.
        run(at("2026-07-19T01:30:00Z"), &mut admitted);
        assert_eq!(admitted["g"].current.deployment, "v2");
    }

    /// A rollback is a generation change like any other, so `maxUnavailable` applies to it.
    /// Clearing the predecessor on a rollback made `assign_nodes` take the no-predecessor path and
    /// downgrade every advanced machine in one signed generation.
    #[test]
    fn a_rollback_is_staged_one_node_at_a_time() {
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2", "n3"]
            .into_iter()
            .map(|node| (node.to_string(), "g".to_string()))
            .collect();
        let groups = BTreeMap::from([("g".to_string(), group("g", deployment_named("v0")))]);
        let keys = pubkeys(&node_groups);
        // Half the group has already advanced to v1, healthily; the operator reverts to v0.
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v1"),
                previous: vec![deployment_named("v0")],
            },
        )]);
        let reports = HashMap::from([
            report("n0", "v1", true),
            report("n1", "v1", true),
            report("n2", "v0", true),
            report("n3", "v0", true),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current.deployment, "v0");
        assert_eq!(
            admitted["g"].previous[0].deployment, "v1",
            "the nodes left to move are the ones already on v1, so v1 is what is staged away from"
        );
        let reverted = plan
            .node_deployments
            .values()
            .filter(|deployment| deployment.deployment == "v0")
            .count();
        assert_eq!(
            reverted, 3,
            "the two already-advanced nodes revert one at a time, not both at once"
        );
    }

    /// Losing every pinned key mid-rollout (the agents were deleted and re-created, or re-declared
    /// as `manual`) must not convert a throttled rollout into an unthrottled fleet-wide swap. The
    /// predecessor is retired on what was PUBLISHED, never on whether telemetry can be read, so the
    /// next change is still staged.
    #[test]
    fn a_group_that_loses_every_pinned_key_still_stages_its_next_change() {
        let (mut groups, node_groups, labels) = three_node_group();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        // Every node was published v0 by the last generation; none of them can be verified now.
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| {
                (
                    node.clone(),
                    crate::deployment_identity(&deployment_named("v0")).unwrap(),
                )
            })
            .collect();
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &HashMap::new(),
                public_keys: &HashMap::new(),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["g"].previous[0].deployment, "v0",
            "an unobservable group keeps its predecessor: staging is not an evidence question"
        );
        assert_eq!(
            plan.node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v1")
                .count(),
            1,
            "maxUnavailable still applies when nothing can be observed"
        );
    }

    type EscapeHatchFixture = (
        BTreeMap<String, ResolvedGroup>,
        BTreeMap<String, String>,
        BTreeMap<String, BTreeMap<String, String>>,
        [UpdateGroupSet; 1],
        BTreeMap<String, AdmittedDeployment>,
    );

    /// The windowed-set fixture the emergency-correction tests share: `g` governed by a
    /// Sunday-only set, already admitted to `v2` (rolled out inside the window) and now being
    /// retargeted on a Monday afternoon.
    fn escape_hatch_fixture() -> EscapeHatchFixture {
        let (groups, node_groups, _) = three_node_group();
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: deployment_named("v2"),
                previous: vec![deployment_named("v1")],
            },
        )]);
        (groups, node_groups, labels, sets, admitted)
    }

    /// Monday afternoon, far outside the Sunday window.
    fn monday() -> chrono::DateTime<chrono::Utc> {
        at("2026-07-20T14:00:00Z")
    }

    /// A schedule controls when NEW change is introduced; it must never trap a fleet on a release
    /// the operator is trying to escape. The hatch is the operator STATING the emergency
    /// (`spec.emergencyCorrection`), which is why it works in the case telemetry can never
    /// describe: a release that bricks the agent itself produces no reports at all, so every node
    /// is Silent and no amount of health evidence would ever have opened it.
    #[test]
    fn an_operator_declared_emergency_correction_is_admitted_outside_the_window() {
        let (mut groups, node_groups, labels, sets, mut admitted) = escape_hatch_fixture();
        let keys = pubkeys(&node_groups);
        // v2 bricked the agent: nothing reports anything, ever.
        let reports = HashMap::new();
        // The operator reverts to v1 and says so.
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        groups.get_mut("g").unwrap().emergency_correction = true;
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday(),
        );
        assert!(
            plan.sets[0].frozen,
            "the set really is outside its schedule; the declared emergency is what is exempt"
        );
        assert_eq!(
            admitted["g"].current.deployment, "v1",
            "a declared emergency correction must not wait six days for the next window, and \
             silence must not be able to refuse it"
        );
        assert_eq!(
            plan.sets[0].emergency,
            vec!["g".to_string()],
            "the set's status names the member that is bypassing its schedule"
        );
    }

    /// The converse, and the reason intent is stated rather than inferred: a group carrying a
    /// chronically unhealthy node (a failing downstream dependency, an expired licence) is NOT an
    /// emergency. Reading "some node reports unhealthy" as a correction silently exempted every
    /// later forward change to that group from the set's schedule.
    #[test]
    fn a_chronically_unhealthy_member_does_not_exempt_an_ordinary_change_from_the_window() {
        let (mut groups, node_groups, labels, sets, mut admitted) = escape_hatch_fixture();
        let keys = pubkeys(&node_groups);
        // Fully rolled out on v2 — and n0 has been reporting unhealthy for weeks for reasons that
        // have nothing to do with the rollout.
        admitted.get_mut("g").unwrap().previous.clear();
        let reports = HashMap::from([
            report_at(monday(), "n0", "v2", false),
            report_at(monday(), "n1", "v2", true),
            report_at(monday(), "n2", "v2", true),
        ]);
        // An ordinary GitOps forward change lands on a Monday afternoon. No emergency is declared.
        groups.get_mut("g").unwrap().deployment = deployment_named("v3");
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday(),
        );
        assert!(plan.sets[0].frozen);
        assert_eq!(
            admitted["g"].current.deployment, "v2",
            "an unhealthy node is not a statement of intent; the change waits for the window"
        );
        assert!(
            plan.sets[0].emergency.is_empty(),
            "nothing was exempted, so nothing is reported as exempt"
        );
    }

    /// The case the hatch exists for and the one it used to miss: a group that is SETTLED, so it
    /// holds no in-flight slot of its own. When the schedule was expressed twice — as `frozen` AND
    /// as zero free slots — waiving `frozen` left the retarget refused by the slot the freeze had
    /// taken away, and the hatch worked only for a group that happened to be mid-rollout.
    #[test]
    fn an_emergency_correction_to_a_settled_group_is_admitted_outside_the_window() {
        let (mut groups, node_groups, labels, sets, mut admitted) = escape_hatch_fixture();
        let keys = pubkeys(&node_groups);
        // Fully rolled out on v2 and reporting healthy: nothing is in flight, so nothing about
        // this group bypasses a slot for any other reason.
        admitted.get_mut("g").unwrap().previous.clear();
        let reports = HashMap::from([
            report_at(monday(), "n0", "v2", true),
            report_at(monday(), "n1", "v2", true),
            report_at(monday(), "n2", "v2", true),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v3");
        groups.get_mut("g").unwrap().emergency_correction = true;
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday(),
        );
        assert!(
            plan.sets[0].frozen,
            "the set really is outside its schedule; the declared emergency is what is exempt"
        );
        assert_eq!(
            admitted["g"].current.deployment, "v3",
            "a settled group's declared emergency correction must be admitted outside the window"
        );
        assert_eq!(
            plan.sets[0].emergency,
            vec!["g".to_string()],
            "the set's status names the member that is bypassing its schedule"
        );
    }

    /// The control: the identical retarget of the identical settled group, without the operator's
    /// statement, still waits for the window.
    #[test]
    fn an_ordinary_retarget_of_a_settled_group_is_refused_outside_the_window() {
        let (mut groups, node_groups, labels, sets, mut admitted) = escape_hatch_fixture();
        let keys = pubkeys(&node_groups);
        admitted.get_mut("g").unwrap().previous.clear();
        let reports = HashMap::from([
            report_at(monday(), "n0", "v2", true),
            report_at(monday(), "n1", "v2", true),
            report_at(monday(), "n2", "v2", true),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v3");
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            monday(),
        );
        assert!(plan.sets[0].frozen);
        assert_eq!(
            admitted["g"].current.deployment, "v2",
            "without a declared emergency the schedule binds an already-published group"
        );
        assert!(plan.sets[0].emergency.is_empty());
    }

    /// The schedule is waived; the blast radius is not. A declared emergency still claims one of
    /// the set's `maxConcurrent` slots, so declaring one across a fleet rolls it a slot at a time
    /// rather than changing every group at once.
    #[test]
    fn an_emergency_correction_still_waits_for_a_free_concurrency_slot() {
        // Two members, so `maxConcurrent` defaults to one. `a` is mid-rollout and holds it.
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v1"))),
            ("b".to_string(), group("b", deployment_named("v2"))),
        ]);
        // `a` has two nodes so its rollout can be genuinely half-staged: with only one node it
        // would be fully handed `v1` on the first pass and settle immediately.
        let node_groups = BTreeMap::from([
            ("n-a0".to_string(), "a".to_string()),
            ("n-a1".to_string(), "a".to_string()),
            ("n-b".to_string(), "b".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        let sets = [windowed_set(vec![crate::window::RolloutWindow {
            weekdays: vec![crate::window::Weekday::Sunday],
            ..Default::default()
        }])];
        let mut admitted = BTreeMap::from([
            (
                "a".to_string(),
                AdmittedDeployment {
                    current: deployment_named("v1"),
                    previous: vec![deployment_named("v0")],
                },
            ),
            ("b".to_string(), admitted(deployment_named("v2"))),
        ]);
        // `a` is half-staged (n-a1 still on v0), so it genuinely occupies the set's only slot.
        // `b` is settled on v2, and the operator declares an emergency correction back to v1.
        let reports = HashMap::from([
            report_at(monday(), "n-a0", "v1", true),
            report_at(monday(), "n-a1", "v0", true),
            report_at(monday(), "n-b", "v2", true),
        ]);
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        groups.get_mut("b").unwrap().emergency_correction = true;
        let run = |groups: &BTreeMap<String, ResolvedGroup>,
                   reports: &HashMap<String, Envelope>,
                   admitted: &mut BTreeMap<String, AdmittedDeployment>| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &pair_labels(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                monday(),
            )
        };
        let plan = run(&groups, &reports, &mut admitted);
        assert!(plan.sets[0].frozen);
        assert_eq!(
            plan.sets[0].max_concurrent, 1,
            "two members, so one group may change at a time"
        );
        assert_eq!(
            admitted["b"].current.deployment, "v2",
            "the emergency waives the schedule, not the set's concurrency limit"
        );
        // `a` finishes staging and settles, freeing the slot; the emergency then goes through, still
        // outside the window.
        let settled_reports = HashMap::from([
            report_at(monday(), "n-a0", "v1", true),
            report_at(monday(), "n-a1", "v1", true),
            report_at(monday(), "n-b", "v2", true),
        ]);
        let plan = run(&groups, &settled_reports, &mut admitted);
        assert!(plan.sets[0].frozen);
        assert_eq!(
            admitted["b"].current.deployment, "v1",
            "once a slot frees, the declared emergency is admitted without waiting for the window"
        );
        assert_eq!(plan.sets[0].emergency, vec!["b".to_string()]);
    }

    /// The rescue exemption is from the availability SHORTFALL, not from the batch size. An
    /// app-level dependency outage that makes most of a group report unhealthy must not move the
    /// whole fleet in one signed generation.
    #[test]
    fn a_rescue_is_bounded_per_generation_like_every_other_movement() {
        let node_groups: BTreeMap<String, String> = (0..100)
            .map(|index| (format!("n{index:03}"), "g".to_string()))
            .collect();
        let groups = BTreeMap::from([("g".to_string(), group("g", deployment_named("v2")))]);
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([(
            "g".into(),
            AdmittedDeployment {
                current: deployment_named("v2"),
                previous: vec![deployment_named("v1")],
            },
        )]);
        // n000 already advanced and is healthy on v2, so v2 is PROVEN. Every other node reports
        // itself unhealthy on v1 — a downstream dependency the application health-checks, not a
        // property of the rollout at all.
        let mut reports = HashMap::from([report("n000", "v2", true)]);
        for index in 1..100 {
            let (node, envelope) = report(&format!("n{index:03}"), "v1", false);
            reports.insert(node, envelope);
        }
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        let on_current = plan
            .node_deployments
            .values()
            .filter(|deployment| deployment.deployment == "v2")
            .count();
        assert_eq!(
            on_current, 2,
            "the node already on v2 plus at most maxUnavailable rescued nodes — never all 99"
        );
    }

    /// The case a rollback EXISTS for: a release that is bad on every node. Nothing is observed
    /// healthy on the deployment being reverted to — nothing can be, until a node gets there — so
    /// requiring a proven target made this a fixed point. The whole `maxUnavailable` budget was
    /// consumed by the very nodes the rollback had to rescue, not one node was ever placed on
    /// `current`, and the group reported `Rolling` for ever while holding its set's concurrency
    /// slot against every sibling.
    #[test]
    fn a_rollback_of_a_fully_broken_release_reaches_every_node() {
        let (mut groups, node_groups, labels) = three_node_group();
        let keys = pubkeys(&node_groups);
        // v1 rolled out completely and then went bad on all three nodes; the operator reverts to v0.
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v1")))]);
        let broken = HashMap::from([
            report("n0", "v1", false),
            report("n1", "v1", false),
            report("n2", "v1", false),
        ]);
        let on_v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let mut published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), on_v1.clone()))
            .collect();
        groups.get_mut("g").unwrap().deployment = deployment_named("v0");
        // One more node every pass, and never zero: no node ever reports itself healthy on v0, so
        // the rollback runs entirely on the evidence it actually has — that the nodes it has not
        // reached are already down.
        for pass in 1..=3 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &broken,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert_eq!(admitted["g"].current.deployment, "v0");
            let reverted = plan
                .node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v0")
                .count();
            assert_eq!(
                reverted, pass,
                "pass {pass} places exactly one more node on the reverted deployment"
            );
            published = published_from(&plan);
        }
    }

    /// The same starvation with a single casualty: one node broken on the release, the rest healthy
    /// on it, and a forward correction. That one node's own unavailability spent the entire budget,
    /// so the correction could never reach it and the group stayed `Rolling` for ever. The broken
    /// node moves; its HEALTHY siblings do not, because the target is still unproven.
    #[test]
    fn a_forward_correction_reaches_the_one_node_the_release_broke() {
        let (mut groups, node_groups, labels) = three_node_group();
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v1")))]);
        let mut reports = HashMap::from([
            report("n0", "v1", false),
            report("n1", "v1", true),
            report("n2", "v1", true),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v2");
        let first = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(first.node_deployments["n0"].deployment, "v2");
        assert_eq!(first.node_deployments["n1"].deployment, "v1");
        assert_eq!(first.node_deployments["n2"].deployment, "v1");
        // Once the rescued node reports the correction healthy, the budget is whole again and the
        // healthy cohort follows one node at a time like any other rollout.
        reports.extend([report("n0", "v2", true)]);
        let second = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published_from(&first),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        let on_current = second
            .node_deployments
            .values()
            .filter(|deployment| deployment.deployment == "v2")
            .count();
        assert_eq!(on_current, 2, "the rescued node plus one healthy sibling");
    }

    /// Which nodes a pass moves is a function of the fleet's STATE, never of what the machines are
    /// called.
    ///
    /// The rescue budget and the healthy `capacity` are drawn from one shared per-generation
    /// counter, so the order the two are spent in decides how many nodes move. Walking the group's
    /// nodes in their natural (name-sorted) order let the alphabet decide: with `maxUnavailable: 2`
    /// and one broken node, a broken `n0` moved alone, while a broken `n2` moved *and* let a
    /// healthy sibling through first — same fleet, same evidence, different batch, and the rescue
    /// itself delayed behind a node that was still working. Rescues are spent first, so both
    /// arrangements produce the same move.
    #[test]
    fn the_batch_a_pass_moves_does_not_depend_on_what_the_nodes_are_called() {
        /// Roll `broken_node` (unhealthy on v1) plus two healthy siblings from v1 to v2 under
        /// `maxUnavailable: 2`, and answer with the nodes the pass actually moved.
        fn moved_nodes(broken_node: &str) -> Vec<String> {
            let (mut groups, node_groups, labels) = three_node_group();
            groups.get_mut("g").unwrap().max_unavailable = 2;
            groups.get_mut("g").unwrap().deployment = deployment_named("v2");
            let keys = pubkeys(&node_groups);
            let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v1")))]);
            let reports: HashMap<String, Envelope> = node_groups
                .keys()
                .map(|node| report(node, "v1", node != broken_node))
                .collect();
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &BTreeMap::new(),
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            plan.node_deployments
                .into_iter()
                .filter(|(_, deployment)| deployment.deployment == "v2")
                .map(|(node, _)| node)
                .collect()
        }

        // The broken node is the one that moves, whether it sorts first, last, or in the middle —
        // and it never brings a healthy sibling along, because it spends the shared budget first.
        for broken_node in ["n0", "n1", "n2"] {
            assert_eq!(
                moved_nodes(broken_node),
                vec![broken_node.to_string()],
                "with {broken_node} broken, the pass must move exactly the broken node"
            );
        }
    }

    /// A fleet-wide telemetry outage is NOT "everything is already down". Silence holds every node
    /// exactly where it is — an unobservable fleet is not one to feed a release nothing is known
    /// about — and it is not a fixed point either: the moment any evidence arrives the pass acts on
    /// it. Reading silence as a rescue would have made a lost report endpoint move the whole fleet
    /// one batch per pass with no health gate left anywhere.
    #[test]
    fn fleet_wide_silence_holds_every_node_and_clears_the_moment_evidence_arrives() {
        let (mut groups, node_groups, labels) = three_node_group();
        let keys = pubkeys(&node_groups);
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v1")))]);
        let on_v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), on_v1.clone()))
            .collect();
        groups.get_mut("g").unwrap().deployment = deployment_named("v0");
        let silent = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &HashMap::new(),
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current.deployment, "v0");
        assert!(
            silent
                .node_deployments
                .values()
                .all(|deployment| deployment.deployment == "v1"),
            "nothing can be observed, so every node is republished exactly where it is"
        );
        // The agents come back and say the release is broken. That is evidence, so the rollback
        // starts moving on the very next pass.
        let broken = HashMap::from([
            report("n0", "v1", false),
            report("n1", "v1", false),
            report("n2", "v1", false),
        ]);
        let observed = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &broken,
                public_keys: &keys,
                published: &published_from(&silent),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            observed
                .node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v0")
                .count(),
            1,
            "one node per pass — the outage never bought the rollback a bigger batch"
        );
    }

    /// A member retargeted while its previous rollout is still in flight is `Held` on the
    /// operator's question and still holds its set's concurrency slot. Reporting only the verdict
    /// left it out of every status list, so the set published `rollingCount: 0` while refusing its
    /// sibling with nothing naming the holder.
    #[test]
    fn a_held_member_with_an_in_flight_rollout_is_reported_as_holding_the_slot() {
        let node_groups = BTreeMap::from([
            ("n-a0".to_string(), "a".to_string()),
            ("n-a1".to_string(), "a".to_string()),
            ("n-b".to_string(), "b".to_string()),
        ]);
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v2"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        // `a`'s retarget cannot be admitted — a producer group has not published its outputs yet —
        // so `a` stays Held while the v1 rollout it is running keeps the pair's only slot.
        groups.get_mut("a").unwrap().inputs.insert(
            "leader".into(),
            crate::GroupOutputReference {
                group: "producer".into(),
                output: "endpoint".into(),
            },
        );
        groups.get_mut("a").unwrap().input_snapshot = None;
        let mut admitted = BTreeMap::from([
            (
                "a".to_string(),
                AdmittedDeployment {
                    current: deployment_named("v1"),
                    previous: vec![deployment_named("v0")],
                },
            ),
            ("b".to_string(), admitted(deployment_named("v0"))),
        ]);
        let reports = HashMap::from([
            report("n-a0", "v1", true),
            report("n-a1", "v0", true),
            report("n-b", "v0", true),
        ]);
        let plan = plan_rollouts(
            &[pair_set()],
            RolloutInputs {
                groups: &groups,
                group_labels: &pair_labels(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(plan.groups["a"], GroupProgress::Held);
        assert_eq!(admitted["a"].current.deployment, "v1");
        assert_eq!(
            plan.sets[0].rolling,
            vec!["a".to_string()],
            "the member occupying the set's only slot is named, whatever its own verdict is"
        );
        assert_eq!(plan.sets[0].settled, vec!["b".to_string()]);
    }

    /// Every consumer reads ONE verdict per group. A change to a deployment's body that keeps its
    /// name is a real change the nodes have not received, so while the set has no free slot for it
    /// the group is `Held` — the deployment NAME comparison the status path used reported it fully
    /// admitted and `Ready`.
    #[test]
    fn a_body_change_that_keeps_the_deployment_name_is_reported_held() {
        // Two members of `pair-00`, so its effective concurrency is one. `sibling` is mid-rollout
        // and holds that slot, which is what makes `g`'s body change wait.
        let mut groups = BTreeMap::from([
            ("g".to_string(), group("g", deployment_named("v0"))),
            (
                "sibling".to_string(),
                group("sibling", deployment_named("s1")),
            ),
        ]);
        let mut node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .into_iter()
            .map(|node| (node.to_string(), "g".to_string()))
            .collect();
        node_groups.insert("n-sibling".to_string(), "sibling".to_string());
        let labels = BTreeMap::from([
            (
                "g".to_string(),
                BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
            ),
            (
                "sibling".to_string(),
                BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
            ),
        ]);
        let keys = pubkeys(&node_groups);
        let reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
            report("n-sibling", "s0", true),
        ]);
        let sets = [pair_set()];
        let mut admitted = BTreeMap::from([
            ("g".to_string(), admitted(deployment_named("v0"))),
            (
                "sibling".to_string(),
                AdmittedDeployment {
                    current: deployment_named("s1"),
                    previous: vec![deployment_named("s0")],
                },
            ),
        ]);
        // Same deployment NAME, different resolved body.
        let mut changed = deployment_named("v0");
        changed.runtime.channel = "canary".into();
        groups.get_mut("g").unwrap().deployment = changed.clone();
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &BTreeMap::new(),
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["g"].current,
            deployment_named("v0"),
            "the set's only slot is taken, so the body change is not admitted this pass"
        );
        assert_eq!(
            plan.groups["g"],
            GroupProgress::Held,
            "a body change that keeps the deployment name is still an unadmitted change"
        );
        assert!(
            !plan.sets[0].settled.contains(&"g".to_string())
                && !plan.sets[0].rolling.contains(&"g".to_string()),
            "and the set reports it as neither settled nor rolling"
        );
    }

    /// A group with SOME blind agents is still staging while `assign_nodes` moves them one batch
    /// per generation, so it is `Rolling` and keeps its set's concurrency slot until every node has
    /// been handed the deployment. Judging it on telemetry alone declared it settled — freeing the
    /// slot and reporting the rollout finished — as soon as its observable node converged, while
    /// dozens of blind ones had not been moved at all.
    #[test]
    fn a_mixed_group_holds_its_slot_until_its_blind_nodes_are_staged() {
        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", deployment_named("v0"))),
            ("b".to_string(), group("b", deployment_named("v0"))),
        ]);
        let group_labels = pair_labels();
        let mut node_groups = pair_node_groups();
        // `b` also holds three offline-provisioned agents.
        for index in 0..3 {
            node_groups.insert(format!("blind{index}"), "b".to_string());
        }
        let keys: HashMap<String, P256PublicKey> = ["n-a", "n-b"]
            .into_iter()
            .map(|node| (node.to_string(), TEST_KEY.1.clone()))
            .collect();
        let sets = [pair_set()];
        let mut admitted = BTreeMap::from([
            ("a".to_string(), admitted(deployment_named("v0"))),
            ("b".to_string(), admitted(deployment_named("v0"))),
        ]);
        let mut published = BTreeMap::new();
        let mut reports = HashMap::from([report("n-a", "v0", true), report("n-b", "v0", true)]);
        groups.get_mut("b").unwrap().deployment = deployment_named("v1");
        // `b` is retargeted; from the next pass its observable node reports v1 healthy, while the
        // blind ones can only be staged one per generation — four passes for four nodes.
        for pass in 0..4 {
            let plan = plan_rollouts(
                &sets,
                RolloutInputs {
                    groups: &groups,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert_eq!(
                plan.groups["b"],
                GroupProgress::Rolling,
                "pass {pass}: blind nodes are still being handed v1, so the rollout is in flight"
            );
            assert_eq!(plan.sets[0].rolling, vec!["b".to_string()]);
            assert_eq!(
                plan.sets[0].settled,
                vec!["a".to_string()],
                "pass {pass}: only the untouched sibling is settled"
            );
            // And the slot it holds is real: a sibling retarget cannot claim one.
            let mut contending = groups.clone();
            contending.get_mut("a").unwrap().deployment = deployment_named("v9");
            let contended = plan_rollouts(
                &sets,
                RolloutInputs {
                    groups: &contending,
                    group_labels: &group_labels,
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted.clone(),
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert_eq!(
                contended.groups["a"],
                GroupProgress::Held,
                "pass {pass}: the set's only slot is still occupied"
            );
            // Only now does the generation this pass planned become the published one.
            published = published_from(&plan);
            for (node, deployment) in &plan.node_deployments {
                if keys.contains_key(node) {
                    let (node, envelope) = report(node, &deployment.deployment, true);
                    reports.insert(node, envelope);
                }
            }
        }
        // The next pass sees every node handed v1, so the staging is finished.
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &group_labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(admitted["b"].previous.is_empty());
        assert_eq!(plan.groups["b"], GroupProgress::Settled);
    }

    /// A rollout whose nodes sit on a deployment the group does not name can never finish staging:
    /// nothing is ever handed `current`, and no predecessor is ever retired because no node is on
    /// one either. Retargeting such a group prepends the abandoned `current` every time, so keeping
    /// the whole un-retirable list grew the durable ConfigMap by one deployment per retarget —
    /// forever, until the apiserver refused the write at 1 MiB and no generation could publish
    /// again. It collapses to the single entry `assign_nodes` actually falls back to instead.
    #[test]
    fn repeated_retargets_that_can_never_finish_staging_keep_the_state_bounded() {
        let mut groups = BTreeMap::from([("g".into(), group("g", deployment_named("v0")))]);
        let node_groups = BTreeMap::from([("n0".to_string(), "g".to_string())]);
        let keys = pubkeys(&node_groups);
        // The node was published a deployment no group here holds (its own group was deleted), and
        // it is silent, so it spends the whole `maxUnavailable` budget and never moves.
        let published = BTreeMap::from([(
            "n0".to_string(),
            crate::deployment_identity(&deployment_named("elsewhere")).unwrap(),
        )]);
        let mut admitted = BTreeMap::from([("g".to_string(), admitted(deployment_named("v0")))]);
        for version in 1..=8 {
            let target = format!("v{version}");
            groups.get_mut("g").unwrap().deployment = deployment_named(&target);
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports: &HashMap::new(),
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            assert!(
                admitted["g"].previous.len() <= 2,
                "retarget {version} left {} staged deployments in the durable state: {:?}",
                admitted["g"].previous.len(),
                admitted["g"]
                    .previous
                    .iter()
                    .map(|deployment| deployment.deployment.clone())
                    .collect::<Vec<_>>()
            );
            // The bound costs the node nothing, because the node is not moved either way: the
            // control plane has no body for where it actually is, so it is left OUT of the
            // generation until a `maxUnavailable` slot frees (`domain::plan_reconcile` republishes
            // its last routing meanwhile). Publishing it `previous[0]` instead — a deployment it
            // was never on — was a move, and the one move no budget was ever checked against.
            assert!(
                !plan.node_deployments.contains_key("n0"),
                "retarget {version}: a node the control plane cannot place is never moved unbudgeted"
            );
        }
    }

    /// Relabelling a node OUT of a quarantined group is the documented remediation for one, so the
    /// group it lands in must recognize where it is. A quarantined group is pruned from `admitted`
    /// before `assign_nodes` runs and restored only afterwards, so reading `admitted` alone left
    /// the node's deployment unrecognized and published it on the new group's predecessor — a
    /// backward move, and the one move no `maxUnavailable` budget is ever checked against.
    #[test]
    fn a_node_relabelled_off_a_quarantined_group_is_never_moved_backward() {
        let groups = BTreeMap::from([("core".into(), group("core", deployment_named("core-v2")))]);
        let node_groups = BTreeMap::from([
            ("n-moved".to_string(), "core".to_string()),
            ("n-stuck".to_string(), "core".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        // `core` is mid-rollout from core-v1 to core-v2: `n-stuck` was handed core-v2 and has gone
        // quiet, which spends the group's single `maxUnavailable` slot.
        let mut admitted = BTreeMap::from([(
            "core".to_string(),
            AdmittedDeployment {
                current: deployment_named("core-v2"),
                previous: vec![deployment_named("core-v1")],
            },
        )]);
        // `edge` is quarantined: it is absent from the planned groups and its nodes are pinned.
        let held = BTreeMap::from([(
            "edge".to_string(),
            AdmittedDeployment {
                current: deployment_named("edge-v1"),
                previous: Vec::new(),
            },
        )]);
        let published = BTreeMap::from([
            (
                "n-moved".to_string(),
                crate::deployment_identity(&deployment_named("edge-v1")).unwrap(),
            ),
            (
                "n-stuck".to_string(),
                crate::deployment_identity(&deployment_named("core-v2")).unwrap(),
            ),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &HashMap::new(),
                public_keys: &keys,
                published: &published,
                held: &held,
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            plan.node_deployments["n-moved"],
            deployment_named("edge-v1"),
            "the relabelled node is republished on exactly what it is running, which is a no-op"
        );
        assert_eq!(
            plan.node_deployments["n-stuck"],
            deployment_named("core-v2")
        );
    }

    /// A bulk relabel INTO a group that is not mid-rollout is still a move for every machine that
    /// arrives, so it is staged against `maxUnavailable` like any other. The group's `previous` is
    /// empty (no deployment change is in flight) and short-circuiting on that handed `current` to
    /// all of them in one signed generation: three machines relabelled from `a` to `b` restarted at
    /// once, with no budget and no health gate.
    #[test]
    fn nodes_relabelled_into_a_settled_group_are_staged_against_max_unavailable() {
        // `b` is settled on v2; `a` is settled on v1 and still exists (it keeps a node of its own).
        let groups = BTreeMap::from([
            ("a".into(), group("a", deployment_named("v1"))),
            ("b".into(), group("b", deployment_named("v2"))),
        ]);
        let node_groups = BTreeMap::from([
            ("a-keeper".to_string(), "a".to_string()),
            ("n0".to_string(), "b".to_string()),
            // n1..n3 were just relabelled out of `a`, so they are still running v1.
            ("n1".to_string(), "b".to_string()),
            ("n2".to_string(), "b".to_string()),
            ("n3".to_string(), "b".to_string()),
        ]);
        let mut admitted = BTreeMap::from([
            ("a".to_string(), admitted(deployment_named("v1"))),
            ("b".to_string(), admitted(deployment_named("v2"))),
        ]);
        let v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let v2 = crate::deployment_identity(&deployment_named("v2")).unwrap();
        let published = BTreeMap::from([
            ("a-keeper".to_string(), v1.clone()),
            ("n0".to_string(), v2),
            ("n1".to_string(), v1.clone()),
            ("n2".to_string(), v1.clone()),
            ("n3".to_string(), v1),
        ]);
        let reports: HashMap<String, Envelope> = ["a-keeper", "n1", "n2", "n3"]
            .iter()
            .map(|node| report(node, "v1", true))
            .chain(std::iter::once(report("n0", "v2", true)))
            .collect();

        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &BTreeMap::new(),
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );

        assert_eq!(
            ["n1", "n2", "n3"]
                .iter()
                .filter(|node| plan.node_deployments[**node].deployment == "v2")
                .count(),
            1,
            "one relabelled node per generation moves; maxUnavailable is 1"
        );
        assert_eq!(
            plan.node_deployments["n0"],
            deployment_named("v2"),
            "the node already on the group's deployment is republished on it"
        );
        assert_eq!(
            plan.node_deployments["a-keeper"],
            deployment_named("v1"),
            "the source group is untouched"
        );
    }

    /// The same bulk relabel with the source group DELETED in the same commit. Nothing in the
    /// desired state holds v1 any more, so a group that answered "where is this node?" from the
    /// planned groups alone could not place any of the arrivals and handed all of them `current` at
    /// once: `hold == current` makes the `moved < budget` throttle a no-op, so every machine
    /// restarted in one signed generation with no `maxUnavailable` and no health gate. The body of
    /// a deleted group is retained for exactly as long as a node is placed on it, so the arrivals
    /// are recognized and staged one per generation — and the relabel still converges.
    #[test]
    fn nodes_relabelled_in_from_a_deleted_group_are_staged_against_max_unavailable() {
        // `a` is gone from desired state; only its retained admitted body says where its nodes are.
        let groups = BTreeMap::from([("b".into(), group("b", deployment_named("v2")))]);
        let node_groups: BTreeMap<String, String> = ["n1", "n2", "n3"]
            .iter()
            .map(|node| (node.to_string(), "b".to_string()))
            .collect();
        let mut admitted = BTreeMap::from([
            ("a".to_string(), admitted(deployment_named("v1"))),
            ("b".to_string(), admitted(deployment_named("v2"))),
        ]);
        let v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let keys = pubkeys(&node_groups);
        let mut published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v1.clone()))
            .collect();
        let mut reports: HashMap<String, Envelope> = ["n1", "n2", "n3"]
            .iter()
            .map(|node| report(node, "v1", true))
            .collect();

        let mut moved = Vec::new();
        for _ in 0..4 {
            let plan = plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                &mut admitted,
                &mut BTreeMap::new(),
                &mut ObservationLog::default(),
                &mut Default::default(),
                test_now(),
            );
            moved.push(
                plan.node_deployments
                    .values()
                    .filter(|deployment| deployment.deployment == "v2")
                    .count(),
            );
            published = published_from(&plan);
            for (node, deployment) in &plan.node_deployments {
                let (node, envelope) = report(node, &deployment.deployment, true);
                reports.insert(node, envelope);
            }
        }
        assert_eq!(
            moved,
            vec![1, 2, 3, 3],
            "one relabelled machine per generation; maxUnavailable is 1"
        );
        assert!(
            !admitted.contains_key("a"),
            "and the deleted group's body is dropped the moment nobody is on it"
        );
    }

    /// docs/node-controls-design.md — hold: a held node is excluded from admission (never moved,
    /// never handed the staged deployment) and left out of the map entirely, so the domain
    /// carry-forward republishes its recorded body verbatim. Clearing the hold returns it to
    /// ordinary candidacy under `maxUnavailable`, not a special case.
    #[test]
    fn a_held_node_is_excluded_from_admission_and_released_cleanly() {
        let (mut groups, node_groups, labels) = three_node_group();
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        let reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v0", true),
            report("n2", "v0", true),
        ]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let holds = BTreeSet::from(["n0".to_string()]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &holds,
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(
            !plan.node_deployments.contains_key("n0"),
            "the held node is left out for the carry-forward to republish its recorded body"
        );
        assert_eq!(
            plan.node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v1")
                .count(),
            1,
            "the rollout stages around the hold, one node per pass as ever"
        );
        assert_eq!(
            plan.groups["g"],
            GroupProgress::Rolling,
            "a rollout staging past a held node does not release its slot: the change is not done"
        );

        // The other two settle on v1; the operator clears the hold. The node becomes an ordinary
        // candidate under maxUnavailable and is handed the deployment it missed.
        let published: BTreeMap<String, String> = BTreeMap::from([
            ("n0".to_string(), v0),
            ("n1".to_string(), v1.clone()),
            ("n2".to_string(), v1),
        ]);
        let reports = HashMap::from([
            report("n0", "v0", true),
            report("n1", "v1", true),
            report("n2", "v1", true),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            plan.node_deployments["n0"].deployment, "v1",
            "a cleared hold releases cleanly: the node takes the next budget slot"
        );
    }

    /// docs/node-controls-design.md — cordon: rollout accounting treats a cordoned node as ABSENT
    /// (like a departed node), so it neither spends the group's availability budget nor wedges
    /// settlement — while the update still lands on it, because draining traffic must not stop the
    /// rollout.
    #[test]
    fn a_cordoned_node_is_absent_from_accounting_and_still_receives_the_update() {
        let (mut groups, node_groups, labels) = three_node_group();
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        // The cordoned node is SILENT — the shape that, uncordoned, spends the whole
        // `maxUnavailable` budget and freezes its siblings.
        let reports = HashMap::from([report("n0", "v0", true), report("n1", "v0", true)]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let cordons = BTreeSet::from(["n2".to_string()]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &cordons,
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            plan.node_deployments["n2"].deployment, "v1",
            "the cordoned node is updated immediately: it is out of rotation, so moving it \
             disrupts nothing"
        );
        assert_eq!(
            plan.node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v1")
                .count(),
            2,
            "…and it spends neither the availability budget nor a movement slot: one ordinary \
             node still moves this pass"
        );

        // The two ordinary nodes settle on v1; the cordoned one stays silent. The group settles
        // around the machine the operator deliberately benched instead of wedging on it.
        let v1 = crate::deployment_identity(&deployment_named("v1")).unwrap();
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v1.clone()))
            .collect();
        let reports = HashMap::from([report("n0", "v1", true), report("n1", "v1", true)]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &cordons,
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            plan.groups["g"],
            GroupProgress::Settled,
            "a cordon must not wedge an in-flight rollout waiting for a benched machine"
        );
    }

    /// The two node controls are ORTHOGONAL (`UpdateAgentSpec::cordon`): a node may be both held
    /// and cordoned. Hold decides ROUTING — it is never moved — and cordon decides ACCOUNTING —
    /// it is absent, exactly as a departed node is. Charging a held-and-cordoned node against
    /// `maxUnavailable` collapsed the budget to zero permanently: held, it is never republished,
    /// so it never reports, so its Silent charge never cleared, while `progress` (which excludes
    /// cordoned nodes) reported `Rolling` for ever and held the set's concurrency slot.
    #[test]
    fn a_node_that_is_both_held_and_cordoned_is_pinned_without_spending_availability() {
        let (mut groups, node_groups, labels) = three_node_group();
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        // n2 is benched AND pinned, and it is silent — the shape that, charged, freezes the group.
        let reports = HashMap::from([report("n0", "v0", true), report("n1", "v0", true)]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let benched = BTreeSet::from(["n2".to_string()]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &benched,
                cordons: &benched,
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(
            !plan.node_deployments.contains_key("n2"),
            "hold still wins for routing: the benched node is left out of the generation and \
             republished on its recorded body"
        );
        assert_eq!(
            plan.node_deployments
                .values()
                .filter(|deployment| deployment.deployment == "v1")
                .count(),
            1,
            "…and it spends no availability, so the rollout still advances one ordinary node"
        );
    }

    /// `observable` is "its silence would be news", not "it has a key". A node's key is pinned at
    /// enrollment — generations before it can fetch an assignment and upload anything — so counting
    /// keyed-but-never-heard-from nodes made every mass enrollment and every scale-out larger than
    /// `maxUnavailable` raise `ReportsStale` and then resolve itself, the alert-on-a-healthy-fleet
    /// the condition is tuned against. A node that reported once and then went silent still counts,
    /// because its envelope stays in the store: that is the failure the alert exists for.
    #[test]
    fn a_node_that_has_never_reported_is_unobserved_rather_than_stale() {
        let (groups, node_groups, labels) = three_node_group();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| {
                (
                    node.clone(),
                    crate::deployment_identity(&deployment_named("v0")).unwrap(),
                )
            })
            .collect();
        // n0 reports freshly; n1 reported once and has gone silent since (its envelope is still in
        // the store, just too old to verify); n2 has never uploaded anything at all.
        let stale_at = test_now() - chrono::Duration::seconds(600);
        let reports = HashMap::from([
            report("n0", "v0", true),
            report_at(stale_at, "n1", "v0", true),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        let counts = &plan.node_counts["g"];
        assert_eq!(counts.total, 3);
        assert_eq!(counts.fresh, 1, "only n0's report verifies fresh");
        assert_eq!(
            counts.observable, 2,
            "n1 (reported, then silent) is observable; n2 (never reported) is not"
        );
        assert_eq!(
            counts.observable - counts.fresh,
            1,
            "so the staleness the alert reads is n1 alone, not the un-enrolled n2 as well"
        );
    }

    /// docs/regression-response-design.md, end to end through the durable rejection each node
    /// reports: before any node claims one admission proceeds normally; at the threshold the
    /// deployment is halted for the set (no further node moved to it, nodes already on it left
    /// where they are); the identical body cannot be re-admitted while the evidence stands; and a
    /// deployment with a different identity — corrected bytes — clears the halt.
    #[test]
    fn regression_evidence_halts_the_set_and_only_corrected_bytes_clear_it() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch0 = hex('3');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([("g".to_string(), group("g", v0.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let sets = [pair_set()];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();

        let settled_v0: HashMap<String, Envelope> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();

        // Pass 0: baseline on v0, everyone settled.
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["g"].current, v0);

        // Pass 1: the operator stages v1; the first node is handed it.
        groups.get_mut("g").unwrap().deployment = v1.clone();
        let all_on_v0: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v0)))
            .collect();
        let plan = pass(
            &groups,
            &settled_v0,
            &all_on_v0,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(plan.node_deployments["n0"], v1);
        let mut published = all_on_v0.clone();
        published.insert("n0".to_string(), id(&v1));

        // Pass 2: n0 is mid-attempt — unsettled on exactly v1's assignment, claiming nothing yet.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_running("n0", &v1, &arch0, false);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert!(
            plan.sets[0].halted.is_empty(),
            "an attempt in flight is not evidence; only the node's durable rejection is"
        );

        // Pass 3: n0 has rejected those bytes — settled healthy on v1's assignment, running the
        // archive it ran before the attempt, and saying it refused v1 for good. That reaches the
        // default threshold of one: v1 is halted for the set.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_rejected("n0", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 1
            }],
            "the halt is projected into the set status with its evidence count"
        );
        assert_eq!(
            plan.node_deployments["n1"], v0,
            "no further node is moved to the halted deployment"
        );
        assert_eq!(plan.node_deployments["n2"], v0);
        assert_eq!(
            plan.node_deployments["n0"], v1,
            "nodes already on it are left where they are — they contained themselves"
        );

        // Below the threshold the same evidence admits normally: with maxRegressions 2, one
        // node's rollback is containment, not a fleet verdict.
        let mut tolerant = pair_set();
        tolerant.spec.max_regressions = Some(2);
        let plan = plan_rollouts(
            &[tolerant],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted.clone(),
            &mut vetoed.clone(),
            &mut attempts.clone(),
            &mut Default::default(),
            test_now(),
        );
        assert!(plan.sets[0].halted.is_empty());
        assert_eq!(
            plan.node_deployments
                .values()
                .filter(|deployment| **deployment == v1)
                .count(),
            2,
            "below the threshold the rollout keeps staging under maxUnavailable"
        );

        // The operator retargets the predecessor to recover: v0 is NOT halted — the fleet is
        // already converged on the last good state and the recovery path must stay open.
        groups.get_mut("g").unwrap().deployment = v0.clone();
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            admitted["g"].current, v0,
            "retargeting the predecessor is the documented exit and is never halted"
        );
        assert!(plan.sets[0]
            .halted
            .iter()
            .all(|halt| halt.deployment != "v0"));

        // Republishing the identical body cannot un-halt it: the rejecting node's evidence still
        // stands, so v1 is refused admission until corrected bytes (a new digest) are published.
        groups.get_mut("g").unwrap().deployment = v1.clone();
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            admitted["g"].current, v0,
            "the identical body is refused admission while the evidence stands"
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 1
            }]
        );

        // Corrected bytes have a new digest, hence no standing evidence: admission proceeds.
        let v2 = deployment_with_app("v2", &hex('4'));
        groups.get_mut("g").unwrap().deployment = v2.clone();
        pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            admitted["g"].current, v2,
            "a deployment with a different identity clears the halt"
        );
    }

    /// The regression evidence is the node's own durable REJECTION, never a health blip: a node
    /// that goes unhealthy and recovers on the same assignment and archive — one failed readiness
    /// probe, a relaunch — claims nothing and proves nothing. Reading an unhealthy tick as an
    /// attempt turned every such blip into a "proven rollback" at the default threshold of one,
    /// freezing the mid-flight rollout the node is healthy on.
    #[test]
    fn a_health_blip_on_a_settled_node_is_not_rollback_evidence() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let (arch0, arch1) = (hex('3'), hex('5'));
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let sets = [pair_set()];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        // Mid-rollout: n0 was handed v1 and committed it; n1/n2 still on v0, so `previous`
        // survives and the application-differs guard passes.
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v1, &arch1, true),
            report_running("n1", &v0, &arch0, true),
            report_running("n2", &v0, &arch0, true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);

        // One unhealthy tick on the assignment and archive n0 is already committed to — a
        // readiness failure with no update transaction in flight.
        let (node, envelope) = report_unready("n0", &v1, &arch1);
        reports.insert(node, envelope);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);

        // The blip clears: no evidence, no halt, and the rollout keeps staging.
        let (node, envelope) = report_running("n0", &v1, &arch1, true);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            plan.sets[0].halted.is_empty(),
            "a heal after a blip is not a rollback: {:?}",
            plan.sets[0].halted
        );
        assert_eq!(
            plan.node_deployments["n1"], v1,
            "the rollout keeps moving: the next node takes the freed budget slot"
        );
    }

    /// docs/regression-response-design.md binds the whole fleet: the verdict is per deployment
    /// identity, so a group NO set governs is refused a proven-bad body exactly as a set member
    /// is, at the default threshold.
    #[test]
    fn the_regression_verdict_binds_groups_no_set_governs() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch0 = hex('3');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v0, &arch0, true),
            report_running("n1", &v0, &arch0, true),
            report_running("n2", &v0, &arch0, true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        // n0 attempts v1 and durably rejects it: settled healthy on v1's assignment, running the
        // pre-attempt archive, claiming the rejection.
        let (node, envelope) = report_rejected("n0", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.node_deployments["n1"], v0,
            "no set governs this group, and the fleet-wide verdict still stops admission"
        );
        assert_eq!(plan.node_deployments["n2"], v0);
        assert_eq!(
            plan.node_deployments["n0"], v1,
            "the contained node stays put"
        );
    }

    /// A held node's UNAVAILABILITY still spends the group's budget: unlike a cordoned node it is
    /// still in rotation, so a held node that is silent — the machine powered down ahead of its
    /// hardware swap — must stop a healthy sibling being restarted on top of it.
    #[test]
    fn a_held_unavailable_node_still_spends_the_groups_budget() {
        let (mut groups, node_groups, labels) = three_node_group();
        let v0 = crate::deployment_identity(&deployment_named("v0")).unwrap();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), v0.clone()))
            .collect();
        // n0 is held and SILENT; the others are healthy on v0.
        let reports = HashMap::from([report("n1", "v0", true), report("n2", "v0", true)]);
        groups.get_mut("g").unwrap().deployment = deployment_named("v1");
        let holds = BTreeSet::from(["n0".to_string()]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &pubkeys(&node_groups),
                published: &published,
                held: &BTreeMap::new(),
                holds: &holds,
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut BTreeMap::new(),
            &mut ObservationLog::default(),
            &mut Default::default(),
            test_now(),
        );
        assert!(!plan.node_deployments.contains_key("n0"));
        assert_eq!(
            plan.node_deployments["n1"].deployment, "v0",
            "the silent held node consumes the whole maxUnavailable budget; no sibling moves"
        );
        assert_eq!(plan.node_deployments["n2"].deployment, "v0");
    }

    /// The canary shape the verdict exists for: a one-node canary group staged onto the target
    /// while the main group holds the baseline. `finish_staged_rollouts` empties the canary's
    /// `previous` the pass after handout (the baseline is the main group's `current`), so the
    /// evidence guard must not depend on that list — it is derived from each node's own movement
    /// origin instead, and the canary's rollback halts the target before the main group can be
    /// retargeted onto it.
    #[test]
    fn a_canary_rollback_halts_the_target_after_its_previous_list_empties() {
        let hex = |c: char| c.to_string().repeat(64);
        let baseline = deployment_with_app("baseline", &hex('1'));
        let target = deployment_with_app("target", &hex('2'));
        let arch = hex('3');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([
            ("canary".to_string(), group("canary", target.clone())),
            ("main".to_string(), group("main", baseline.clone())),
        ]);
        let node_groups: BTreeMap<String, String> = BTreeMap::from([
            ("n0".to_string(), "canary".to_string()),
            ("n1".to_string(), "main".to_string()),
            ("n2".to_string(), "main".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([
            (
                "canary".to_string(),
                AdmittedDeployment {
                    current: target.clone(),
                    previous: vec![baseline.clone()],
                },
            ),
            ("main".to_string(), admitted(baseline.clone())),
        ]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&target)),
            ("n1".to_string(), id(&baseline)),
            ("n2".to_string(), id(&baseline)),
        ]);
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        // Pass 1: the canary is fully handed the target, so its `previous` is emptied — the
        // baseline body survives only as the main group's `current`.
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &baseline, &arch, true),
            report_running("n1", &baseline, &arch, true),
            report_running("n2", &baseline, &arch, true),
        ]);
        pass(&groups, &reports, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            admitted["canary"].previous.is_empty(),
            "the setup this test exists for: the canary's previous list is gone"
        );
        // Pass 2: the canary reports its durable rejection of the target.
        let (node, envelope) = report_rejected("n0", &target, &arch);
        reports.insert(node, envelope);
        let plan = pass(&groups, &reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.halted_groups.get("canary"),
            Some(&crate::HaltedDeployment {
                rolled_back: false,
                deployment: "target".into(),
                evidence: 1
            }),
            "the canary's own status carries the verdict"
        );
        // The operator retargets the main group onto the proven-bad body: refused.
        groups.get_mut("main").unwrap().deployment = target.clone();
        let plan = pass(&groups, &reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            admitted["main"].current, baseline,
            "the fleet is never admitted onto the body the canary proved bad"
        );
        assert_eq!(plan.node_deployments["n1"], baseline);
        assert_eq!(plan.node_deployments["n2"], baseline);
        // …and `main` — a set-less group, so it has no set status to speak for it — carries the
        // verdict on its OWN status. Its admitted current is perfectly healthy; what freezes it is
        // `admit_pending` refusing its DESIRED body, which is exactly the invisible freeze this
        // projection exists to prevent (its `Held` reason otherwise names only rollout capacity, a
        // window, its inputs, or a prerequisite — all false here).
        assert_eq!(
            plan.halted_groups.get("main"),
            Some(&crate::HaltedDeployment {
                rolled_back: false,
                deployment: "target".into(),
                evidence: 1
            }),
            "a group frozen by a halt on its DESIRED body must say so"
        );
    }

    /// The merely-fetched tick is the report shape a rejection ALSO produces, and it must not be
    /// read as one: the agent reports settled on the assignment it RESOLVED even when a transient
    /// failure kept it from installing, so a node healthy on the new assignment while executing the
    /// old archive is a rollout still in flight. Only the node's own durable claim tells the two
    /// apart, which is why the claim is a field it signs rather than a shape a reader infers.
    #[test]
    fn a_merely_fetched_tick_is_not_a_rejection() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch = hex('3');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v0, &arch, true),
            report_running("n1", &v0, &arch, true),
            report_running("n2", &v0, &arch, true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);

        // The merely-fetched tick: settled=true on v1's assignment, still running v0's archive,
        // claiming no rejection. This is a node that resolved the new assignment and could not yet
        // fetch its archive — it converges on a later tick — and it is the SAME report shape a
        // rejection leaves behind, which is exactly why the rejection must be the node's own
        // statement and never a shape a reader guesses at.
        let (node, envelope) = report_running("n0", &v1, &arch, true);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            plan.halted_groups.is_empty(),
            "a fetched-but-not-attempted assignment is not evidence"
        );
        assert_eq!(
            plan.groups["g"],
            GroupProgress::Rolling,
            "and its group's rollout is still in flight, not failed"
        );

        // The node then attempts those bytes and durably refuses them. Same report shape, one
        // field different — the node's own claim — and now the halt fires.
        let (node, envelope) = report_rejected("n0", &v1, &arch);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.halted_groups.get("g"),
            Some(&crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 1
            }),
            "the node's own durable rejection is the evidence"
        );
    }

    #[test]
    fn matching_package_bytes_are_the_complete_deployment_unit() {
        let deployment = deployment_with_app("database", &"2".repeat(64));
        let identity = crate::deployment_identity(&deployment).unwrap();
        let mut report = NodeReport::new(
            "n0",
            &deployment.deployment,
            identity,
            "1.0.0",
            deployment
                .application
                .target_reference()
                .expect("validated release graph")
                .sha256
                .clone(),
            "9".repeat(64),
            true,
        )
        .unwrap();
        report.reported_at_ms = test_now().timestamp_millis() as u64;
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        let node_groups = BTreeMap::from([("n0".to_string(), "g".to_string())]);
        let reports = HashMap::from([("n0".to_string(), envelope)]);
        let keys = pubkeys(&node_groups);
        let published = BTreeMap::new();
        let cordons = BTreeSet::new();
        let mut verified = crate::evidence::VerifiedReports::default();
        verified.verify_fleet(&reports, &keys);
        let observations = Observations::new(
            &node_groups,
            &reports,
            &keys,
            &published,
            &cordons,
            test_now().timestamp_millis() as u64,
            &verified,
        );

        let identity = crate::deployment_identity(&deployment).unwrap();
        assert!(matches!(
            observations.evidence("n0", &identity),
            NodeEvidence::Healthy
        ));
        assert!(
            observations.converged("n0", &identity, &deployment),
            "the execution definition is contained in the signed package"
        );
    }

    /// The documented EXIT from a halt must not halt itself. A contained node sits on the bad
    /// assignment while running its predecessor's archive; the operator retargets the group back
    /// to the deployment whose application IS that archive. That retarget is a transition, so a
    /// movement record opens with the recovery target's own archive as its remembered origin —
    /// and one later unhealthy tick (an app restart, a failed readiness probe, a reboot) marks it
    /// `attempted`, at which point the node "proves" a rollback it never performed. A node settled
    /// healthy on a target while running what the target INSTALLS has committed it, so no evidence
    /// may be minted; anything else halts the recovery target fleet-wide with no exit but a
    /// brand-new deployment identity, because the halt itself pins nodes on the bad body and keeps
    /// the origin resolvable for ever.
    #[test]
    fn a_node_running_the_targets_own_archive_has_committed_it_and_proves_no_rollback() {
        let hex = |c: char| c.to_string().repeat(64);
        // v0's application IS `arch`: a node running `arch` while assigned v0 has committed v0.
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v0.clone()))]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        // The post-halt state: the group is retargeted back to v0, and n0 is still pinned on the
        // halted v1 — which is why v1 stays a live body the origin lookup can resolve.
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v0.clone(),
                previous: vec![v1.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        // n0 is contained on v1 while running v0's archive — the shape a rollback leaves.
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v1, &arch, true),
            report_running("n1", &v0, &arch, true),
            report_running("n2", &v0, &arch, true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        // The exit: n0 is handed v0 back and reports it. A transition, so a record opens whose
        // remembered archive is v0's own application.
        let (node, envelope) = report_running("n0", &v0, &arch, true);
        reports.insert(node, envelope);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        // An ordinary health blip on the recovery target, then healthy again.
        let (node, envelope) = report_unready("n0", &v0, &arch);
        reports.insert(node, envelope);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        let (node, envelope) = report_running("n0", &v0, &arch, true);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            plan.halted_groups.is_empty(),
            "a node successfully running the recovery target's own archive is not evidence \
             against it: {:?}",
            plan.halted_groups
        );
        assert_eq!(
            admitted["g"].current, v0,
            "…so the group stays admitted on the deployment the operator recovered onto"
        );
    }

    /// The origin index spans the same bodies `assign_nodes` answers placements from — quarantined
    /// pins included. Relabelling a node OUT of a quarantined group is the documented remediation,
    /// and once the last such node has moved on, that group's body lives only in `held`
    /// (`retire_deleted_groups` has pruned it from `admitted`). Indexing `admitted` alone left the
    /// remediated node's movement origin unresolvable, so it could never produce rollback evidence
    /// — a canary cohort made of exactly those nodes never halted anything.
    #[test]
    fn a_node_relabelled_out_of_a_quarantined_group_still_proves_a_rollback() {
        let hex = |c: char| c.to_string().repeat(64);
        let quarantined = deployment_with_app("q", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        // The archive the remediated node came from: the quarantined group's own application.
        let arch = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        // The quarantined group's pin: present ONLY in `held`, exactly as `plan_rollouts` receives
        // it (the planner pruned it from `admitted`, and `domain::plan_reconcile` restores it only
        // after this returns).
        let held = BTreeMap::from([("q".to_string(), admitted(quarantined.clone()))]);
        let mut admitted = BTreeMap::from([("g".to_string(), admitted(v1.clone()))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v1)))
            .collect();
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &held,
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        // n0 arrives from the quarantined group still on its body; its siblings are already on v1.
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &quarantined, &arch, true),
            report_running("n1", &v1, &hex('2'), true),
            report_running("n2", &v1, &hex('2'), true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        // It attempts v1, rejects it, and holds the archive it came from.
        let (node, envelope) = report_rejected("n0", &v1, &arch);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.halted_groups.get("g"),
            Some(&crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 1
            }),
            "an origin body held for a quarantined group still resolves, so the remediated \
             node's rollback is evidence"
        );
    }

    /// docs/regression-response-design.md: "no further node is moved to the halted deployment, in
    /// any group — a proven-bad body must not reach anyone through a second door." Quarantine is a
    /// statement about a group's SPEC (a bad `dependsOn`, an unresolvable input), never a statement
    /// that the bytes its nodes refused became good, so the standing evidence keeps the fleet-wide
    /// halt up while the group is out of the plan.
    ///
    /// Counting evidence per PLANNED GROUP withdrew it on two paths at once, both of which this
    /// pass exercises: the quarantined group is absent from the planned set, and its nodes resolve
    /// to the reserved `default` name so they are nobody's members. The sibling group naming the
    /// same body was then admitted its next `maxUnavailable` batch straight onto it, with its
    /// `DeploymentHalted` status flipping back to False — the halt disappearing rather than
    /// widening, on the pass an operator broke one group's spec.
    #[test]
    fn quarantining_the_proving_group_does_not_withdraw_its_evidence() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        // `canary` proves v1 bad; `prod` names the same body and must stay refused it.
        let both = BTreeMap::from([
            ("canary".to_string(), group("canary", v1.clone())),
            ("prod".to_string(), group("prod", v1.clone())),
        ]);
        let routed = BTreeMap::from([
            ("n0".to_string(), "canary".to_string()),
            ("n1".to_string(), "prod".to_string()),
            ("n2".to_string(), "prod".to_string()),
        ]);
        let keys = pubkeys(&routed);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([
            (
                "canary".to_string(),
                AdmittedDeployment {
                    current: v1.clone(),
                    previous: vec![v0.clone()],
                },
            ),
            ("prod".to_string(), admitted(v0.clone())),
        ]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        // n0 attempted v1 and durably rejected it; prod's nodes are still on v0.
        let reports: HashMap<String, Envelope> = HashMap::from([
            report_rejected("n0", &v1, &arch0),
            report_running("n1", &v0, &arch0, true),
            report_running("n2", &v0, &arch0, true),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &both,
                group_labels: &BTreeMap::new(),
                node_groups: &routed,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut attempts,
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            plan.node_deployments["n1"], v0,
            "the fleet-wide halt refuses the sibling group the proven-bad body"
        );
        assert!(plan.halted_groups.contains_key("prod"));

        // The operator breaks `canary`'s spec, so validation quarantines it: it leaves the planned
        // set, its durable pin is handed to the planner as `held`, and every node it selects
        // resolves to the reserved pseudo-group `default`.
        let planned = BTreeMap::from([("prod".to_string(), group("prod", v1.clone()))]);
        let held = BTreeMap::from([("canary".to_string(), admitted["canary"].clone())]);
        let quarantined_routing = BTreeMap::from([
            ("n0".to_string(), crate::DEFAULT_GROUP.to_string()),
            ("n1".to_string(), "prod".to_string()),
            ("n2".to_string(), "prod".to_string()),
        ]);
        let plan = plan_rollouts(
            &[],
            RolloutInputs {
                groups: &planned,
                group_labels: &BTreeMap::new(),
                node_groups: &quarantined_routing,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &held,
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut attempts,
            &mut Default::default(),
            test_now(),
        );
        assert!(
            plan.blocked.contains(&id(&v1)),
            "the claim is about the BYTES, so quarantining the group that made it withdraws \
             nothing: {:?}",
            plan.blocked
        );
        assert_eq!(
            plan.node_deployments["n1"], v0,
            "so no sibling node is moved onto the proven-bad body through the second door"
        );
        assert_eq!(
            plan.node_deployments["n2"], v0,
            "and the batch after it is refused too"
        );
        assert_eq!(
            plan.halted_groups.get("prod"),
            Some(&crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: false,
            }),
            "and the operator sees the halt widen rather than disappear"
        );
    }

    /// The unmatched cohort's own rejections halt the repository default, and that halt is
    /// PROJECTED — the freeze is never invisible.
    ///
    /// Nodes matching no `UpdateGroup` take `spec.defaultDeployment` directly: no group, no set,
    /// and so no `DeploymentHalted` status anywhere on the grouped side to say the fleet-wide
    /// switch has stopped. Their rejections are counted like any other machine's, and
    /// `domain::plan_reconcile` then withholds the default from every one of them, so without an
    /// entry here the operator sees a repository reporting `Ready`/`Published` on the new digest
    /// while nothing at all can be handed the body. It is the same invisible freeze the per-group
    /// projection exists to prevent, one cohort over, so it is answered the same way: an entry
    /// under the reserved `default` key, which no real `UpdateGroup` can hold.
    #[test]
    fn the_repository_defaults_halt_is_projected_under_the_reserved_key() {
        let hex = |c: char| c.to_string().repeat(64);
        let d1 = deployment_with_app("d1", &hex('1'));
        let d2 = deployment_with_app("d2", &hex('2'));
        let arch = hex('9');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        // No groups at all: two machines that matched nothing, both published the default and both
        // durably rejecting it. A set-less cohort's threshold is one, so one would do; two is the
        // finding's shape and proves the evidence count is projected, not just the fact.
        let node_groups = BTreeMap::from([
            ("u1".to_string(), crate::DEFAULT_GROUP.to_string()),
            ("u2".to_string(), crate::DEFAULT_GROUP.to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        let published = BTreeMap::from([("u1".to_string(), id(&d1)), ("u2".to_string(), id(&d1))]);
        let reports: HashMap<String, Envelope> = HashMap::from([
            report_rejected("u1", &d1, &arch),
            report_rejected("u2", &d1, &arch),
        ]);
        // The default lineage as `domain::plan_reconcile` records it, under the same reserved key.
        let mut admitted =
            BTreeMap::from([(crate::DEFAULT_GROUP.to_string(), admitted(d1.clone()))]);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let pass = |default: &DesiredDeployment,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &BTreeMap::new(),
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports: &reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: default,
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let plan = pass(&d1, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            plan.blocked.contains(&id(&d1)),
            "the unmatched machines' evidence halts the body they proved bad: {:?}",
            plan.blocked
        );
        assert_eq!(
            plan.halted_groups.get(crate::DEFAULT_GROUP),
            Some(&crate::HaltedDeployment {
                deployment: "d1".into(),
                evidence: 2,
                rolled_back: false,
            }),
            "…and the freeze of the fleet-wide switch is projected where an operator can read it"
        );

        // Corrected bytes are the exit here exactly as they are for a group: the cohort is free to
        // move again the moment the repository names a body nothing has proved bad, so there is no
        // freeze left to project — even though the machines are still on d1 and still claim it.
        let mut moved = BTreeMap::from([(
            crate::DEFAULT_GROUP.to_string(),
            AdmittedDeployment {
                current: d2.clone(),
                previous: vec![d1.clone()],
            },
        )]);
        let plan = pass(&d2, &mut moved, &mut vetoed, &mut attempts);
        assert!(
            plan.blocked.contains(&id(&d1)) && !plan.blocked.contains(&id(&d2)),
            "the standing claim still refuses the old body and nothing refuses the new one: {:?}",
            plan.blocked
        );
        assert_eq!(
            plan.halted_groups.get(crate::DEFAULT_GROUP),
            None,
            "so the cohort is not frozen, and a status that said so would be a false alarm"
        );
    }

    /// A rejection is monotone for a live node and deployment identity. A node that committed a
    /// release and later merely fetches it again claims nothing, so nothing halts; once the same
    /// node does prove those bytes bad, neither silence nor a later negative report can erase it.
    #[test]
    fn a_rejection_claim_is_monotone_for_a_live_node_and_deployment() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let (arch0, arch1) = (hex('1'), hex('2'));
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        // g is the canary the operator cycles; g2 is settled and healthy on v1 the whole time, so
        // it both keeps v1 a live identity and is what a fleet-wide halt would freeze.
        let mut groups = BTreeMap::from([
            ("g".to_string(), group("g", v0.clone())),
            ("g2".to_string(), group("g2", v1.clone())),
        ]);
        let node_groups: BTreeMap<String, String> = BTreeMap::from([
            ("n0".to_string(), "g".to_string()),
            ("n1".to_string(), "g2".to_string()),
            ("n2".to_string(), "g2".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([
            ("g".to_string(), admitted(v0.clone())),
            ("g2".to_string(), admitted(v1.clone())),
        ]);
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        let mut published = BTreeMap::from([
            ("n0".to_string(), id(&v0)),
            ("n1".to_string(), id(&v1)),
            ("n2".to_string(), id(&v1)),
        ]);
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v0, &arch0, true),
            report_running("n1", &v1, &arch1, true),
            report_running("n2", &v1, &arch1, true),
        ]);
        pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );

        // Movement one: the canary is retargeted to v1, the transaction runs, and it COMMITS —
        // healthy on v1 running v1's own application.
        groups.get_mut("g").unwrap().deployment = v1.clone();
        published.insert("n0".to_string(), id(&v1));
        let (node, envelope) = report_running("n0", &v1, &arch0, false);
        reports.insert(node, envelope);
        pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        let (node, envelope) = report_running("n0", &v1, &arch1, true);
        reports.insert(node, envelope);
        pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );

        // The canary is cycled back to v0 and settles there. The movement toward v1 is over.
        groups.get_mut("g").unwrap().deployment = v0.clone();
        published.insert("n0".to_string(), id(&v0));
        let (node, envelope) = report_running("n0", &v0, &arch0, true);
        reports.insert(node, envelope);
        pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );

        // Movement two, toward the same v1 — and this time the archive download stalls, so the node
        // emits exactly ONE report: settled on v1's assignment while still running v0's archive,
        // claiming no rejection.
        groups.get_mut("g").unwrap().deployment = v1.clone();
        let (node, envelope) = report_running("n0", &v1, &arch0, true);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert!(
            plan.halted_groups.is_empty(),
            "a node that COMMITTED these bytes once and is now merely fetching them again claims \
             no rejection, so nothing is halted: {:?}",
            plan.halted_groups
        );
        assert_eq!(
            admitted["g2"].current, v1,
            "…so the group settled and healthy on v1 keeps moving instead of being frozen \
             fleet-wide"
        );

        // The node now DOES reject v1, halting it fleet-wide. A later negative statement cannot
        // erase append-only evidence for the same live node and deployment identity.
        let (node, envelope) = report_rejected("n0", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert!(plan.halted_groups.contains_key("g"));
        let (node, envelope) = report_running("n0", &v1, &arch0, true);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert!(
            plan.halted_groups.contains_key("g"),
            "a negative report cannot retract a durable rejection: {:?}",
            plan.halted_groups
        );
    }

    /// `attempted` means the update TRANSACTION ran, which only the node can say — it reports it
    /// beside `healthy` for exactly this reason. Inferring it from `healthy == false` conflated the
    /// two meanings of an unsettled report: a node whose install never started (a stalled archive
    /// download, the fleet-wide shape of a CDN outage) still fails an ordinary readiness probe now
    /// and then, and that blip minted rollback evidence for a transaction that never ran — halting
    /// the deployment across the whole fleet at the default threshold of one.
    #[test]
    fn a_readiness_blip_during_a_stalled_fetch_is_not_rollback_evidence() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v0)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &BTreeMap::new(),
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v0, &arch, true),
            report_running("n1", &v0, &arch, true),
            report_running("n2", &v0, &arch, true),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);

        // n0 resolves v1 but cannot fetch its archive: it reports settled on v1's assignment while
        // still running v0's, and nothing is ever installed.
        let (node, envelope) = report_running("n0", &v1, &arch, true);
        reports.insert(node, envelope);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);

        // The running application then fails a readiness probe — no update in flight — and recovers.
        let (node, envelope) = report_unready("n0", &v1, &arch);
        reports.insert(node, envelope);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        let (node, envelope) = report_running("n0", &v1, &arch, true);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert!(
            plan.halted_groups.is_empty(),
            "no transaction ever ran, so there is nothing a rollback could have rolled back \
             from: {:?}",
            plan.halted_groups
        );
        assert_eq!(
            plan.node_deployments["n1"], v1,
            "…and the rollout keeps staging under maxUnavailable"
        );
    }

    /// `observable` is what `ReportsStale` measures freshness AGAINST, so it must not be derived
    /// from the same store read whose failure the alert exists to report. Re-derived each pass, an
    /// object store that stopped answering drove every group's `observable` to zero along with
    /// `fresh` — and `observable > 0` gates the condition, so a group that was correctly firing
    /// went False and delivered a "recovered" webhook at the exact moment the whole fleet went
    /// dark.
    #[test]
    fn an_unreadable_report_store_keeps_nodes_observable_so_staleness_still_fires() {
        let (groups, node_groups, labels) = three_node_group();
        let mut admitted = BTreeMap::from([("g".into(), admitted(deployment_named("v0")))]);
        let published: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| {
                (
                    node.clone(),
                    crate::deployment_identity(&deployment_named("v0")).unwrap(),
                )
            })
            .collect();
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &[],
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &pubkeys(&node_groups),
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };
        // A steady fleet: n0 and n1 report, n2 has never uploaded anything.
        let reports = HashMap::from([report("n0", "v0", true), report("n1", "v0", true)]);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(plan.node_counts["g"].observable, 2);
        assert_eq!(plan.node_counts["g"].fresh, 2);

        // The telemetry store stops answering: every per-object read fails, so the pass sees an
        // empty report map while everything else about the fleet is unchanged.
        let plan = pass(&HashMap::new(), &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.node_counts["g"].fresh, 0,
            "nothing is fresh while the store is unreadable"
        );
        assert_eq!(
            plan.node_counts["g"].observable, 2,
            "but the two nodes known to report stay observable, so the staleness the alert reads \
             is the whole fleet rather than nothing at all"
        );
    }

    /// A node that ATTEMPTED the release and rolled ITSELF back reports settled and healthy on
    /// exactly the target's assignment — the agent stamps the assignment it RESOLVED, not the
    /// bytes it committed. Reading that as settlement made a canary that REJECTED a release release
    /// its set's concurrency slot and satisfy `dependsOn`, green-lighting across every dependent
    /// group the very bytes it had just refused. Settlement asks the archive question too, which is
    /// the positive of the clause `regressed_nodes` already applies.
    #[test]
    fn a_canary_that_rolled_itself_back_never_settles_or_opens_its_dependents() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        // The canary's pre-movement archive is v0's own application — what it is still running.
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([
            ("canary".to_string(), group("canary", v0.clone())),
            ("web".to_string(), group("web", v0.clone())),
        ]);
        groups.get_mut("web").unwrap().depends_on = vec!["canary".to_string()];
        let labels: BTreeMap<String, BTreeMap<String, String>> = ["canary", "web"]
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
                )
            })
            .collect();
        let node_groups = BTreeMap::from([
            ("c0".to_string(), "canary".to_string()),
            ("w0".to_string(), "web".to_string()),
            ("w1".to_string(), "web".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        // The threshold is out of reach, so this is the SETTLEMENT verdict on its own: the halt is
        // the other, independent guard, and it must not be what saves the fleet here.
        let mut set = pair_set();
        set.spec.max_regressions = Some(9);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["canary"].current, v0);

        // The operator stages v1 everywhere; the canary is admitted first and its node handed v1.
        groups.get_mut("canary").unwrap().deployment = v1.clone();
        groups.get_mut("web").unwrap().deployment = v1.clone();
        let all_on_v0: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v0)))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &all_on_v0,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["canary"].current, v1);
        let mut published = all_on_v0.clone();
        published.insert("c0".to_string(), id(&v1));

        // c0 attempts v1 and durably rejects it: settled and healthy on v1's assignment while
        // executing the archive it had before the attempt, and saying so.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_rejected("c0", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );

        assert!(
            plan.sets[0].halted.is_empty(),
            "the threshold is out of reach: settlement alone has to hold the line here"
        );
        assert_eq!(
            plan.groups["canary"],
            GroupProgress::Failed,
            "a node executing the predecessor's archive has not settled on the target, however the \
             assignment it names — and having durably rejected it, it never will, so the rollout is \
             over rather than eternally in flight"
        );
        assert_eq!(
            plan.sets[0].failed,
            vec!["canary".to_string()],
            "the set reports it as failed: not settled, and not a slot holder either"
        );
        assert!(
            plan.sets[0].rolling.is_empty() && plan.sets[0].settled.is_empty(),
            "a failed rollout is neither in flight nor done"
        );
        assert_eq!(
            admitted["web"].current, v0,
            "so the dependency stays shut and the rejected release reaches no dependent group"
        );
        assert_eq!(plan.node_deployments["w0"], v0);
        assert_eq!(plan.node_deployments["w1"], v0);
    }

    /// The halt is a standing verdict about BYTES; a report is a perishable fact about one machine.
    /// Re-deriving the proof from each contained node's CURRENT report meant one of them going
    /// quiet for longer than `REPORT_FRESHNESS` — a rollback restarts the app and often reboots the
    /// host — dropped the evidence below the threshold and UN-HALTED the proven-bad deployment for
    /// that pass, leaking another `maxUnavailable` batch onto it. The proof lives in the
    /// observation log and outlives the silence.
    #[test]
    fn a_contained_node_going_silent_does_not_clear_the_halt() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let nodes = ["n0", "n1", "n2", "n3", "n4", "n5"];
        let mut groups = BTreeMap::from([("g".to_string(), group("g", v0.clone()))]);
        groups.get_mut("g").unwrap().max_unavailable = 3;
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = nodes
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.max_regressions = Some(3);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = nodes
            .iter()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        groups.get_mut("g").unwrap().deployment = v1.clone();
        let all_on_v0: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v0)))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &all_on_v0,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        let contained = ["n0", "n1", "n2"];
        let mut published = all_on_v0.clone();
        for node in contained {
            published.insert(node.to_string(), id(&v1));
        }

        // The whole batch attempts v1 and rejects it: the threshold is met and v1 is halted.
        let mut rolled_back = settled_v0.clone();
        for node in contained {
            let (name, envelope) = report_rejected(node, &v1, &arch0);
            rolled_back.insert(name, envelope);
        }
        let plan = pass(
            &groups,
            &rolled_back,
            &published,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 3
            }]
        );

        // One contained node misses its upload window — a reboot, a lost write, a partition. It is
        // the ONLY change; the bytes are exactly as proven-bad as they were a second ago.
        let mut blip = rolled_back.clone();
        blip.remove("n0");
        let plan = pass(
            &groups,
            &blip,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 3
            }],
            "the proof is in the observation log, not in whether the machine answered this second"
        );
        for node in ["n3", "n4", "n5"] {
            assert_eq!(
                plan.node_deployments[node], v0,
                "no further node is leaked onto the halted body on a report blip"
            );
        }
    }

    /// A group the halt has FROZEN is not in flight: `assign_nodes` publishes a hold for every node
    /// it has not moved, so its `progress` is pinned at `Rolling` for ever. Counting it as a slot
    /// holder starved every sibling in its set indefinitely — the operator's `emergencyCorrection`
    /// waiver included, since that flag waives the schedule and not the slot gate.
    #[test]
    fn a_halted_group_stops_holding_its_sets_concurrency_slot() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let w1 = deployment_with_app("w1", &hex('4'));
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([
            ("canary".to_string(), group("canary", v0.clone())),
            ("web".to_string(), group("web", v0.clone())),
        ]);
        let labels: BTreeMap<String, BTreeMap<String, String>> = ["canary", "web"]
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
                )
            })
            .collect();
        let node_groups = BTreeMap::from([
            ("c0".to_string(), "canary".to_string()),
            ("w0".to_string(), "web".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        // One slot for the pair, and one rollback is a fleet verdict.
        let mut set = pair_set();
        set.spec.max_concurrent = Some(1);
        set.spec.max_regressions = Some(1);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        groups.get_mut("canary").unwrap().deployment = v1.clone();
        let all_on_v0: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v0)))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &all_on_v0,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["canary"].current, v1);
        let mut published = all_on_v0.clone();
        published.insert("c0".to_string(), id(&v1));

        // c0 attempts v1 and rejects it: v1 is halted, and `canary` is frozen on it for ever.
        let mut reports = settled_v0.clone();
        let (name, envelope) = report_rejected("c0", &v1, &arch0);
        reports.insert(name, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                rolled_back: false,
                deployment: "v1".into(),
                evidence: 1
            }]
        );
        assert!(
            !plan.sets[0].rolling.contains(&"canary".to_string()),
            "the planner itself stopped this rollout, so it is not in flight and holds no slot"
        );
        assert!(
            plan.halted_groups.contains_key("canary"),
            "the freeze stays visible on the group's own status"
        );

        // A CVE lands and the operator retargets the SIBLING to patched bytes. Its set's only slot
        // must not still be pinned by the group the planner froze.
        groups.get_mut("web").unwrap().deployment = w1.clone();
        groups.get_mut("web").unwrap().emergency_correction = true;
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            admitted["web"].current, w1,
            "the emergency correction is admitted rather than starved by a frozen sibling"
        );
        assert_eq!(plan.node_deployments["w0"], w1);
        assert_eq!(
            admitted["canary"].current, v1,
            "and the halted group stays exactly where the halt left it"
        );
    }

    /// A two-group set with ONE slot, whose first member's nodes durably reject the release.
    ///
    /// The deadlock this fixes: a rejecting group's nodes never report the ASSIGNED identity —
    /// they are healthy on the assignment while executing the archive they rolled back to — so the
    /// group stayed `Rolling` for ever, held its set's only concurrency slot for ever, and every
    /// sibling queued behind it waited on a rollout the control plane will never finish. The fleet
    /// e2e worked around it by driving one group per set.
    ///
    /// The threshold here is deliberately out of reach (`maxRegressions: 9`), so the fleet-wide
    /// HALT — which already releases a slot — cannot be what saves the sibling. The settlement
    /// verdict has to do it on its own: the rollout is over, it failed, and it holds nothing.
    #[test]
    fn a_rejecting_group_releases_its_sets_slot_so_a_sibling_can_roll() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let a1 = deployment_with_app("a1", &hex('2'));
        let b1 = deployment_with_app("b1", &hex('3'));
        let arch0 = hex('1');

        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", v0.clone())),
            ("b".to_string(), group("b", v0.clone())),
        ]);
        let labels = pair_labels();
        let node_groups = pair_node_groups();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.max_concurrent = Some(1);
        set.spec.max_regressions = Some(9);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        let plan = pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        let published = published_from(&plan);

        // Both members are retargeted at once; the set's single slot admits `a` and holds `b`.
        groups.get_mut("a").unwrap().deployment = a1.clone();
        groups.get_mut("b").unwrap().deployment = b1.clone();
        let plan = pass(
            &groups,
            &settled_v0,
            &published,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["a"].current, a1);
        assert_eq!(
            admitted["b"].current, v0,
            "the sibling waits for the set's one slot"
        );
        assert_eq!(plan.sets[0].rolling, vec!["a".to_string()]);
        let published = published_from(&plan);

        // n-a attempts a1 and durably rejects it: healthy on a1's assignment, executing the archive
        // it had before the attempt. It will never report a1 — the rejection is recorded by content
        // hash and never retried — and it says so in its report.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_rejected("n-a", &a1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );

        assert!(
            plan.sets[0].halted.is_empty(),
            "the threshold is out of reach: the settlement verdict alone has to release the slot"
        );
        assert_eq!(plan.groups["a"], GroupProgress::Failed);
        assert_eq!(plan.sets[0].failed, vec!["a".to_string()]);
        assert!(
            !plan.sets[0].rolling.contains(&"a".to_string()),
            "a rollout that can never finish is not in flight and holds no slot"
        );
        assert_eq!(
            admitted["b"].current, b1,
            "so the sibling is admitted in this very pass instead of waiting for ever"
        );
        assert_eq!(plan.node_deployments["n-b"], b1);
        assert_eq!(
            plan.node_deployments["n-a"], a1,
            "and the rejecting group keeps its own body: nothing yanks a contained node back"
        );

        // The failed rollout is never counted as settlement, in any projection, however many passes
        // it sits there — that is what would make a dashboard claim the release landed.
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(plan.groups["a"], GroupProgress::Failed);
        assert!(!plan.sets[0].settled.contains(&"a".to_string()));
    }

    /// The report shape a rejection leaves behind — healthy on the target's assignment while
    /// executing another archive — is ALSO what a node writes when it fetched the assignment and
    /// could not yet fetch its archive (a transient repository failure). That node converges on a
    /// later tick, so calling its group's rollout over would release the set's slot, admit a sibling
    /// past `maxConcurrent`, and report a failure that never happened.
    ///
    /// Only the standing rollback proof — the transaction seen genuinely in flight, then at rest
    /// back on the pre-attempt archive — separates them, which is why the verdict reads that and
    /// never the snapshot.
    #[test]
    fn a_transient_fetch_failure_holds_the_slot_instead_of_failing_the_rollout() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let a1 = deployment_with_app("a1", &hex('2'));
        let b1 = deployment_with_app("b1", &hex('3'));
        let arch0 = hex('1');

        let mut groups = BTreeMap::from([
            ("a".to_string(), group("a", v0.clone())),
            ("b".to_string(), group("b", v0.clone())),
        ]);
        let labels = pair_labels();
        let node_groups = pair_node_groups();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.max_concurrent = Some(1);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        let plan = pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        let published = published_from(&plan);
        groups.get_mut("a").unwrap().deployment = a1.clone();
        groups.get_mut("b").unwrap().deployment = b1.clone();
        let plan = pass(
            &groups,
            &settled_v0,
            &published,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        assert_eq!(admitted["a"].current, a1);
        let published = published_from(&plan);

        // n-a resolves a1 and reports settled on it while still running the old archive: no
        // transaction ever ran, so nothing about these bytes is proven.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_running("n-a", &a1, &arch0, true);
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            plan.groups["a"],
            GroupProgress::Rolling,
            "a merely-fetched tick is a rollout still in flight, not a failed one"
        );
        assert_eq!(plan.sets[0].rolling, vec!["a".to_string()]);
        assert!(plan.sets[0].failed.is_empty());
        assert_eq!(
            admitted["b"].current, v0,
            "so the slot is still held and the sibling still waits"
        );

        // The fetch succeeds on a later tick and the node commits: ordinary settlement, unchanged.
        let mut reports = settled_v0.clone();
        let (node, envelope) = report_running(
            "n-a",
            &a1,
            &a1.application
                .target_reference()
                .expect("validated release graph")
                .sha256,
            true,
        );
        reports.insert(node, envelope);
        let plan = pass(
            &groups,
            &reports,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(plan.groups["a"], GroupProgress::Settled);
        assert_eq!(plan.sets[0].settled, vec!["a".to_string()]);
        assert!(plan.sets[0].failed.is_empty());
        assert_eq!(
            admitted["b"].current, b1,
            "and the freed slot admits the sibling"
        );
    }

    /// A rollout is only OVER when nothing can still move. A group where one node rejected the
    /// release while another is still converging is `Rolling` — its outcome is not decided — and
    /// becomes `Failed` only once the last node has landed. Reading the first rejection as the
    /// whole group's verdict would release the set's slot with a node still mid-update.
    #[test]
    fn a_group_still_converging_around_a_rejection_stays_rolling_until_the_last_node_lands() {
        let hex = |c: char| c.to_string().repeat(64);
        let v0 = deployment_with_app("v0", &hex('1'));
        let v1 = deployment_with_app("v1", &hex('2'));
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([
            ("g".to_string(), group("g", v0.clone())),
            // A sibling still on the baseline, as in any real fleet: it is what keeps v0's BODY
            // resolvable while `g`'s own nodes have all been handed v1, which is what each node's
            // movement ORIGIN is checked against.
            ("rest".to_string(), group("rest", v0.clone())),
        ]);
        groups.get_mut("g").unwrap().max_unavailable = 2;
        let labels: BTreeMap<String, BTreeMap<String, String>> = ["g", "rest"]
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
                )
            })
            .collect();
        let node_groups: BTreeMap<String, String> = [("n0", "g"), ("n1", "g"), ("n2", "rest")]
            .into_iter()
            .map(|(node, group)| (node.to_string(), group.to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        // Out of reach, so the halt is not what decides anything here.
        let mut set = pair_set();
        set.spec.max_regressions = Some(9);
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::new();
        let pass = |groups: &BTreeMap<String, ResolvedGroup>,
                    reports: &HashMap<String, Envelope>,
                    published: &BTreeMap<String, String>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        let settled_v0: HashMap<String, Envelope> = node_groups
            .keys()
            .map(|node| report_running(node, &v0, &arch0, true))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &BTreeMap::new(),
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        groups.get_mut("g").unwrap().deployment = v1.clone();
        let all_on_v0: BTreeMap<String, String> = node_groups
            .keys()
            .map(|node| (node.clone(), id(&v0)))
            .collect();
        pass(
            &groups,
            &settled_v0,
            &all_on_v0,
            &mut admitted,
            &mut BTreeMap::new(),
            &mut attempts,
        );
        let mut published = all_on_v0.clone();
        for node in ["n0", "n1"] {
            published.insert(node.to_string(), id(&v1));
        }

        // n0 attempts v1 and rolls back; n1 is still in its confirmation window.
        let mut moving = settled_v0.clone();
        for node in ["n0", "n1"] {
            let (name, envelope) = report_running(node, &v1, &arch0, false);
            moving.insert(name, envelope);
        }
        pass(
            &groups,
            &moving,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        let mut mixed = moving.clone();
        let (name, envelope) = report_rejected("n0", &v1, &arch0);
        mixed.insert(name, envelope);
        let plan = pass(
            &groups,
            &mixed,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(
            plan.groups["g"],
            GroupProgress::Rolling,
            "one node is still mid-update, so the rollout's outcome is not decided"
        );
        assert_eq!(plan.sets[0].rolling, vec!["g".to_string()]);

        // n1 commits v1. The group is now done — and done FAILED, because a node of it never got
        // the release and never will.
        let mut landed = mixed.clone();
        let (name, envelope) = report_running(
            "n1",
            &v1,
            &v1.application
                .target_reference()
                .expect("validated release graph")
                .sha256,
            true,
        );
        landed.insert(name, envelope);
        let plan = pass(
            &groups,
            &landed,
            &published,
            &mut admitted,
            &mut vetoed,
            &mut attempts,
        );
        assert_eq!(plan.groups["g"], GroupProgress::Failed);
        assert_eq!(plan.sets[0].failed, vec!["g".to_string()]);
        assert!(
            !plan.sets[0].settled.contains(&"g".to_string()),
            "a group one of whose nodes rejected the release has not settled on it"
        );
    }

    /// A node that has durably rejected `deployment` but whose own rollback has NOT landed yet:
    /// the claim stands while the machine is still unhealthy. Exactly the shape the rollback
    /// response must wait out.
    fn report_rejected_unrecovered(
        node: &str,
        deployment: &DesiredDeployment,
        archive: &str,
    ) -> (String, Envelope) {
        let identity = crate::deployment_identity(deployment).unwrap();
        let mut report = NodeReport::new(
            node,
            &deployment.deployment,
            identity,
            "1.0.0",
            archive,
            "f".repeat(64),
            false,
        )
        .unwrap();
        report.rejected = true;
        report.reported_at_ms = test_now().timestamp_millis() as u64;
        let envelope = sign_test_report(&mut report, &TEST_KEY.0);
        (node.into(), envelope)
    }

    /// docs/regression-response-design.md — the `onRegression: rollback` response, end to end:
    ///
    /// 1. While the rejecting node is still UNHEALTHY, the halt stands alone — a machine whose own
    ///    rollback has not landed is evidence the bytes are bad, never license to churn its peers.
    /// 2. The pass the node reports healthy again with its claim standing, the group is rebased
    ///    onto the predecessor (the halted body moves into `previous`, so the node that settled on
    ///    it is staged back), the identity is durably vetoed, and the status says `rolledBack`.
    /// 3. With ALL live evidence gone — the restart shape: a fresh observation log and reports
    ///    that no longer name the halted assignment — the veto alone still refuses re-admission.
    /// 4. A different identity is the exit, exactly as for a plain halt.
    #[test]
    fn a_rollback_policy_rebases_onto_the_predecessor_and_the_veto_survives_evidence_loss() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        let mut v2 = deployment_with_app("v2", &hex('3'));
        share_release_catalog(&mut [&mut v0, &mut v1, &mut v2]);
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let mut groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        // Mid-rollout: v1 admitted over v0, n0 advanced and settled on it, n1 handed it, n2 not
        // yet moved.
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v1)),
            ("n1".to_string(), id(&v1)),
            ("n2".to_string(), id(&v0)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    groups: &BTreeMap<String, ResolvedGroup>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        // 1. n1 rejected v1 and is still unhealthy: halted, not rebased, nothing vetoed.
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_running(
                "n0",
                &v1,
                &v1.application
                    .target_reference()
                    .expect("validated release graph")
                    .sha256,
                true,
            ),
            report_running("n2", &v0, &arch0, true),
            report_rejected_unrecovered("n1", &v1, &arch0),
        ]);
        let plan = pass(&reports, &groups, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: false,
            }],
            "an unrecovered rejector halts the deployment and nothing more"
        );
        assert_eq!(
            admitted["g"].current, v1,
            "no rebase while the rejector is down"
        );
        assert!(vetoed.is_empty());

        // 2. n1's rollback lands — healthy again, claim standing — and the response fires.
        let (node, envelope) = report_rejected("n1", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(&reports, &groups, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            admitted["g"].current, v0,
            "the group is rebased onto its predecessor"
        );
        assert_eq!(
            admitted["g"].previous,
            vec![v1.clone()],
            "the halted body stays named while nodes are still on it, so the revert is staged"
        );
        assert_eq!(
            vetoed.get(&id(&v1)),
            Some(&crate::VetoedDeployment {
                deployment: "v1".into(),
                evidence: 1,
            }),
            "the response records the durable veto it consumed the evidence for"
        );
        assert_eq!(
            plan.halted_groups.get("g"),
            Some(&crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: true,
            }),
            "the group's status says the halt was answered with a rollback"
        );

        // 3. The restart shape: a fresh observation log and a fleet whose reports no longer name
        // v1 at all. The veto alone must keep the still-desired v1 from being re-admitted.
        let recovered: HashMap<String, Envelope> = [("n0", &v0), ("n1", &v0), ("n2", &v0)]
            .iter()
            .map(|(node, deployment)| report_running(node, deployment, &arch0, true))
            .collect();
        let mut fresh_attempts = ObservationLog::new();
        let plan = pass(
            &recovered,
            &groups,
            &mut admitted,
            &mut vetoed,
            &mut fresh_attempts,
        );
        assert_eq!(
            admitted["g"].current, v0,
            "no live evidence, and still no way back onto the vetoed body"
        );
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: true,
            }],
            "the veto carries the halt across the loss of every live claim"
        );

        // 4. Corrected bytes — a different identity — are the exit.
        groups.get_mut("g").unwrap().deployment = v2.clone();
        pass(
            &recovered,
            &groups,
            &mut admitted,
            &mut vetoed,
            &mut fresh_attempts,
        );
        assert_eq!(
            admitted["g"].current, v2,
            "a new identity is admitted normally"
        );
    }

    /// The completion gate waits on the provers THIS rebase moves — the group's own members — and
    /// not on the whole fleet's.
    ///
    /// The evidence set is fleet-wide by design: a machine that proved the bytes bad keeps the halt
    /// up after it is relabelled, after its group is quarantined (its nodes then resolve to the
    /// pseudo-group `default`), and when it matched no group at all. But a rebase moves exactly one
    /// group's nodes, and a prover in another cohort is a machine this response will never touch.
    /// Waiting on it turned the ordinary aftermath of a release that will not activate — the
    /// rejecting machine going offline — into a `rollback` group frozen on the halted body for as
    /// long as an unrelated node stayed down, with the automatic revert its set asked for never
    /// firing.
    #[test]
    fn a_rollback_does_not_wait_on_a_prover_outside_the_group_it_rebases() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        share_release_catalog(&mut [&mut v0, &mut v1]);
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        // n1 is the group's own prover and n2 is its sibling, still on the predecessor (which is
        // what keeps v0 named, so there is somewhere to rebase to); u1 matched no `UpdateGroup` (or
        // its group was quarantined out of this pass), so it sits in the pseudo-group `default` and
        // no rebase of `g` moves it.
        let node_groups = BTreeMap::from([
            ("n1".to_string(), "g".to_string()),
            ("n2".to_string(), "g".to_string()),
            ("u1".to_string(), crate::DEFAULT_GROUP.to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n1".to_string(), id(&v1)),
            ("n2".to_string(), id(&v0)),
            ("u1".to_string(), id(&v1)),
        ]);
        let pass = |reports: &HashMap<String, Envelope>,
                    admitted: &mut BTreeMap<String, AdmittedDeployment>,
                    vetoed: &mut BTreeMap<String, crate::VetoedDeployment>,
                    attempts: &mut ObservationLog| {
            plan_rollouts(
                &sets,
                RolloutInputs {
                    groups: &groups,
                    group_labels: &labels,
                    node_groups: &node_groups,
                    reports,
                    public_keys: &keys,
                    published: &published,
                    held: &BTreeMap::new(),
                    holds: &BTreeSet::new(),
                    cordons: &BTreeSet::new(),
                    blocked_deployments: &BTreeSet::new(),
                    default_deployment: &deployment_named("repository-default"),
                },
                admitted,
                vetoed,
                attempts,
                &mut Default::default(),
                test_now(),
            )
        };

        // Both machines attempted v1 and rejected it; the group's own prover has not recovered
        // yet, so the halt stands alone.
        let mut reports: HashMap<String, Envelope> = HashMap::from([
            report_rejected_unrecovered("n1", &v1, &arch0),
            report_running("n2", &v0, &arch0, true),
            report_rejected("u1", &v1, &arch0),
        ]);
        pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(admitted["g"].current, v1, "no rebase while n1 is down");

        // u1 goes offline — its claim stands, so the halt does — and n1's own rollback lands.
        reports.remove("u1");
        let (node, envelope) = report_rejected("n1", &v1, &arch0);
        reports.insert(node, envelope);
        let plan = pass(&reports, &mut admitted, &mut vetoed, &mut attempts);
        assert_eq!(
            admitted["g"].current, v0,
            "every prover `g`'s rebase moves has completed its own rollback, so the revert fires \
             whatever an unmatched machine in another cohort is doing"
        );
        assert_eq!(
            vetoed.get(&id(&v1)),
            Some(&crate::VetoedDeployment {
                deployment: "v1".into(),
                evidence: 2,
            }),
            "the veto still records the FLEET-WIDE evidence: both machines proved the bytes bad"
        );
        assert_eq!(
            plan.halted_groups.get("g"),
            Some(&crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 2,
                rolled_back: true,
            })
        );
    }

    /// The rollback response must never rebase a group onto a body the SAME verdict refuses.
    ///
    /// The shape is a rollback whose own revert regressed: the group is back on v0 with the vetoed
    /// v1 sitting in `previous`, and now v0 is halted too — the staged-back node could not activate
    /// it and durably rejected those bytes as well, which the agent records by content hash for an
    /// activation failure exactly as for a failed confirmation window. Restoring v1 would name a
    /// vetoed deployment as `current`, which `assign_nodes` then refuses to hand to any node: the
    /// group would be frozen on a body nothing can converge onto, and with no live prover of v1
    /// left the two bodies would swap places (and rewrite the durable state) every pass. The halt
    /// stands instead, and corrected bytes are the exit.
    #[test]
    fn a_rollback_refuses_a_predecessor_the_same_verdict_halted() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        share_release_catalog(&mut [&mut v0, &mut v1]);
        let arch_pre = hex('9');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v0.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        // What an earlier rollback left behind: rebased onto v0, with the vetoed v1 retained in
        // `previous` because n1 is still placed on it.
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v0.clone(),
                previous: vec![v1.clone()],
            },
        )]);
        let mut vetoed = BTreeMap::from([(
            id(&v1),
            crate::VetoedDeployment {
                deployment: "v1".into(),
                evidence: 1,
            },
        )]);
        let published = BTreeMap::from([("n0".to_string(), id(&v0)), ("n1".to_string(), id(&v1))]);
        // n0 was staged back onto v0, the revert failed, and it rejected those bytes too — healthy
        // again on the release it was running before, with its claim standing. That is precisely
        // the "every prover recovered" shape the response fires on.
        let reports: HashMap<String, Envelope> = HashMap::from([
            report_rejected("n0", &v0, &arch_pre),
            report_running(
                "n1",
                &v1,
                &v1.application
                    .target_reference()
                    .expect("validated release graph")
                    .sha256,
                true,
            ),
        ]);
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut ObservationLog::new(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["g"].current, v0,
            "the group is not rebased onto a vetoed predecessor"
        );
        assert_eq!(
            admitted["g"].previous,
            vec![v1.clone()],
            "and the two bodies do not swap places"
        );
        assert!(
            !vetoed.contains_key(&id(&v0)),
            "no rebase happened, so nothing consumed v0's evidence into a veto: the halt is \
             recomputed from the standing claim until the node or deployment identity leaves"
        );
        assert_eq!(
            plan.halted_groups.get("g"),
            Some(&crate::HaltedDeployment {
                deployment: "v0".into(),
                evidence: 1,
                rolled_back: false,
            }),
            "the group's status says the halt stands unanswered, which is what it is"
        );
    }

    #[test]
    fn rollback_skips_an_unreachable_baseline_for_a_supported_older_release() {
        let mut oldest = deployment_with_app("oldest", &"1".repeat(64));
        let mut previous = deployment_with_app("previous", &"2".repeat(64));
        let mut current = deployment_with_app("current", &"3".repeat(64));
        share_release_catalog(&mut [&mut oldest, &mut previous, &mut current]);
        current
            .application
            .releases
            .get_mut("2.0.0")
            .unwrap()
            .rollback_from
            .clear();
        let (index, restored) = rollback_target(&current, [&previous, &oldest], &BTreeSet::new())
            .expect("the declared direct return to 1.0.0 remains usable");
        assert_eq!(index, 1);
        assert_eq!(restored.deployment, oldest.deployment);
        assert_eq!(restored.application.target, "1.0.0");
        assert_eq!(
            restored
                .application
                .route(Some("3.0.0"), |_, _| true)
                .unwrap(),
            ["1.0.0"]
        );
    }

    /// The predecessor gate reads the SAME union `assign_nodes` does, so external compliance
    /// blocks it too — and, having refused one predecessor, the walk carries on to the next.
    ///
    /// The ordinary shape: an older release with a known CVE that the admission policy blocks
    /// sitting between the regressed body and a viable one. Reading the regression halts alone here
    /// stopped the walk at that entry and rebased onto it, naming as `current` a body `assign_nodes`
    /// then hands to nobody — a recoverable rollback turned into a freeze, with a viable body one
    /// entry further back the whole time.
    #[test]
    fn a_rollback_walks_past_a_predecessor_external_compliance_blocks() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        let mut v2 = deployment_with_app("v2", &hex('3'));
        share_release_catalog(&mut [&mut v0, &mut v1, &mut v2]);
        let (arch0, arch1) = (hex('1'), hex('2'));
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v2.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups: BTreeMap<String, String> = ["n0", "n1", "n2"]
            .iter()
            .map(|node| ((*node).to_string(), "g".to_string()))
            .collect();
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        // Mid-rollout onto v2, with two predecessors still named because nodes are on both.
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v2.clone(),
                previous: vec![v1.clone(), v0.clone()],
            },
        )]);
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v2)),
            ("n1".to_string(), id(&v1)),
            ("n2".to_string(), id(&v0)),
        ]);
        // n0 attempted v2, durably rejected it, and is healthy again on what it was running.
        let reports: HashMap<String, Envelope> = HashMap::from([
            report_rejected("n0", &v2, &arch1),
            report_running("n1", &v1, &arch1, true),
            report_running("n2", &v0, &arch0, true),
        ]);
        // The compliance webhook marks v1 non-compliant — the CVE'd release the fleet moved off.
        let blocked = BTreeSet::from([id(&v1)]);
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &blocked,
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut ObservationLog::new(),
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["g"].current, v0,
            "the blocked predecessor is stepped over, not stopped at"
        );
        assert_eq!(
            admitted["g"].previous,
            vec![v2.clone(), v1.clone()],
            "the halted body is staged back and the blocked one keeps its place behind it"
        );
        assert_eq!(
            vetoed.get(&id(&v2)),
            Some(&crate::VetoedDeployment {
                deployment: "v2".into(),
                evidence: 1,
            }),
            "the response is durable exactly as any other rebase is"
        );
        assert_eq!(
            plan.node_deployments["n2"], v0,
            "and the restored body is one nodes can actually be handed"
        );
    }

    /// A group that qualifies for the rollback response LATE still gets it: the "every prover has
    /// completed its own rollback" gate waits only on provers still ON the halted body.
    ///
    /// A rejection claim is remembered until its identity or its node leaves the fleet, so an
    /// earlier rebase — which reassigns the provers to the predecessor — leaves claims standing
    /// whose reports name a different assignment altogether. Requiring every prover to still name
    /// the halted assignment made the gate permanently unsatisfiable for the group that qualifies
    /// afterwards: the operator flips a sibling set to `rollback` mid-incident and the group stays
    /// frozen on the halted body with nothing able to release it, since the very thing the gate
    /// waits to observe — the prover moving off — is what makes it fail.
    #[test]
    fn a_late_qualifying_group_rebases_though_its_provers_have_moved_off() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        share_release_catalog(&mut [&mut v0, &mut v1]);
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        // `edge` was rebased onto v0 by an earlier pass; `core` is still frozen on the halted v1,
        // which the operator's spec still names — that is what makes it Held.
        let groups = BTreeMap::from([
            ("edge".to_string(), group("edge", v1.clone())),
            ("core".to_string(), group("core", v1.clone())),
        ]);
        let labels: BTreeMap<String, BTreeMap<String, String>> = ["edge", "core"]
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
                )
            })
            .collect();
        let node_groups = BTreeMap::from([
            ("n0".to_string(), "edge".to_string()),
            ("n1".to_string(), "core".to_string()),
            ("n2".to_string(), "core".to_string()),
        ]);
        let keys = pubkeys(&node_groups);
        // The set the operator has just flipped to `rollback` after watching `edge` recover.
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        let mut admitted = BTreeMap::from([
            (
                "edge".to_string(),
                AdmittedDeployment {
                    current: v0.clone(),
                    previous: vec![v1.clone()],
                },
            ),
            (
                "core".to_string(),
                AdmittedDeployment {
                    current: v1.clone(),
                    previous: vec![v0.clone()],
                },
            ),
        ]);
        // The veto `edge`'s rebase minted, and the claim behind it.
        let mut vetoed = BTreeMap::from([(
            id(&v1),
            crate::VetoedDeployment {
                deployment: "v1".into(),
                evidence: 1,
            },
        )]);
        let mut attempts = ObservationLog::new();
        attempts.note_rejection("n0", &id(&v1));
        let published = BTreeMap::from([
            ("n0".to_string(), id(&v0)),
            ("n1".to_string(), id(&v1)),
            ("n2".to_string(), id(&v0)),
        ]);
        // n0 has been running the predecessor for hours; its claim about v1 stands regardless.
        let reports: HashMap<String, Envelope> = HashMap::from([
            report_running("n0", &v0, &arch0, true),
            report_running(
                "n1",
                &v1,
                &v1.application
                    .target_reference()
                    .expect("validated release graph")
                    .sha256,
                true,
            ),
            report_running("n2", &v0, &arch0, true),
        ]);
        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut attempts,
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(
            admitted["core"].current, v0,
            "a prover already moved off the halted body is what the gate waits to see, not a \
             machine still to be waited for"
        );
        assert_eq!(
            admitted["core"].previous,
            vec![v1.clone()],
            "the halted body stays named while n1 is still on it, so the revert is staged"
        );
        assert_eq!(
            admitted["edge"].current, v0,
            "and the group already on its predecessor is left where it is"
        );
        assert_eq!(
            plan.halted_groups.get("core"),
            Some(&crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: true,
            }),
            "the group's status says the halt was answered with a rollback"
        );
    }

    /// Automatic movement needs unanimous intent: a group governed by a `rollback` set AND a
    /// `halt` set freezes exactly as if every set said `halt`.
    #[test]
    fn a_split_regression_policy_freezes_without_moving_anyone() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v0 = deployment_with_app("v0", &hex('1'));
        let mut v1 = deployment_with_app("v1", &hex('2'));
        share_release_catalog(&mut [&mut v0, &mut v1]);
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups = BTreeMap::from([("n0".to_string(), "g".to_string())]);
        let keys = pubkeys(&node_groups);
        let mut rollback_set = pair_set();
        rollback_set.spec.on_regression = crate::RegressionResponse::Rollback;
        let halt_set = pair_set();
        let sets = [rollback_set, halt_set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![v0.clone()],
            },
        )]);
        let published = BTreeMap::from([("n0".to_string(), id(&v1))]);
        let reports = HashMap::from([report_rejected("n0", &v1, &arch0)]);

        plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut attempts,
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current, v1, "a split policy moves nobody");
        assert!(vetoed.is_empty(), "no response, no veto");
    }

    /// A group whose FIRST deployment regresses has no predecessor: the response cannot fire and
    /// the halt alone stands, whatever the policy says.
    #[test]
    fn a_first_deployment_regression_only_halts_when_there_is_no_predecessor() {
        let hex = |c: char| c.to_string().repeat(64);
        let mut v1 = deployment_with_app("v1", &hex('2'));
        share_release_catalog(&mut [&mut v1]);
        let arch0 = hex('1');
        let id = |d: &DesiredDeployment| crate::deployment_identity(d).unwrap();

        let groups = BTreeMap::from([("g".to_string(), group("g", v1.clone()))]);
        let labels = BTreeMap::from([(
            "g".to_string(),
            BTreeMap::from([("set".to_string(), "pair-00".to_string())]),
        )]);
        let node_groups = BTreeMap::from([("n0".to_string(), "g".to_string())]);
        let keys = pubkeys(&node_groups);
        let mut set = pair_set();
        set.spec.on_regression = crate::RegressionResponse::Rollback;
        let sets = [set];
        let mut attempts = ObservationLog::new();
        let mut vetoed: BTreeMap<String, crate::VetoedDeployment> = BTreeMap::new();
        let mut admitted = BTreeMap::from([(
            "g".to_string(),
            AdmittedDeployment {
                current: v1.clone(),
                previous: vec![],
            },
        )]);
        let published = BTreeMap::from([("n0".to_string(), id(&v1))]);
        let reports = HashMap::from([report_rejected("n0", &v1, &arch0)]);

        let plan = plan_rollouts(
            &sets,
            RolloutInputs {
                groups: &groups,
                group_labels: &labels,
                node_groups: &node_groups,
                reports: &reports,
                public_keys: &keys,
                published: &published,
                held: &BTreeMap::new(),
                holds: &BTreeSet::new(),
                cordons: &BTreeSet::new(),
                blocked_deployments: &BTreeSet::new(),
                default_deployment: &deployment_named("repository-default"),
            },
            &mut admitted,
            &mut vetoed,
            &mut attempts,
            &mut Default::default(),
            test_now(),
        );
        assert_eq!(admitted["g"].current, v1, "nowhere to go, so nobody moves");
        assert!(vetoed.is_empty());
        assert_eq!(
            plan.sets[0].halted,
            vec![crate::HaltedDeployment {
                deployment: "v1".into(),
                evidence: 1,
                rolled_back: false,
            }],
        );
    }
}
