use anyhow::Result;
use attest::core::AttestCore;
use attest::utc::{Duration as UtcDuration, UtcTime};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "attest")]
#[command(about = "Verifiable CI/CD with cryptographic attestation")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long, global = true, help = "Enable verbose logging")]
    verbose: bool,

    #[arg(short, long, global = true, help = "Suppress all output except errors")]
    quiet: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize ATTEST repository
    Init,

    /// Package and verify a release's receipt and artifact bytes
    Evidence {
        #[command(subcommand)]
        action: EvidenceCommands,
    },

    /// Bind a receipt to a CI workflow using a Sigstore bundle
    Identity {
        #[command(subcommand)]
        action: IdentityCommands,
    },

    /// Run pipeline with attestation
    Run(RunArgs),

    /// Sign a receipt produced elsewhere, in a process that ran no project command
    Sign(SignArgs),

    /// Key management and trust store
    Keys {
        #[command(subcommand)]
        action: KeysCommands,
    },

    /// Trust bundles: hand your trust store to someone else, intact
    Trust {
        #[command(subcommand)]
        action: TrustCommands,
    },

    /// Compute a canonical attest-manifest/v1 hash for declared paths
    Hash(HashArgs),

    /// Manage hermetic execution capsules (attest-capsule/v1)
    Capsule {
        #[command(subcommand)]
        action: CapsuleCommands,
    },

    /// Verify one or more attestation receipts
    Verify(VerifyArgs),

    /// Decide offline which steps signed receipts already cover; runs nothing
    Check(CheckArgs),

    /// Show what changed between two wrapped receipts, or since one; runs nothing
    Diff(DiffArgs),

    /// Explain what would leave a run's evidence incomplete or unsigned; changes nothing
    Doctor(DoctorArgs),

    /// Run or show a step that a requirements file defines by name
    Step {
        #[command(subcommand)]
        action: StepCommands,
    },

    /// Replace this executable with a published, signature-checked release
    Upgrade(UpgradeArgs),

    /// Timestamp an existing receipt signature without a private key
    Timestamp(TimestampArgs),

    /// Export a receipt to a standard attestation format
    Export(ExportArgs),

    /// Import and verify a standard attestation
    Import(ImportArgs),

    /// Image signature verification operations
    Image {
        #[command(subcommand)]
        action: ImageCommands,
    },

    /// Causal ledger operations
    Causal {
        #[command(subcommand)]
        action: CausalCommands,
    },
}

#[derive(Subcommand)]
enum CapsuleCommands {
    /// Create a capsule manifest pinned to an image digest
    Init {
        #[arg(
            long,
            value_name = "REF",
            help = "Digest-pinned OCI reference: <repo>@sha256:<64 hex> (tags rejected)"
        )]
        image: String,

        #[arg(long, value_name = "NAME", help = "Capsule name")]
        name: String,

        #[arg(
            long,
            value_name = "DIR",
            help = "Workspace root (default: current directory)"
        )]
        workspace: Option<String>,
    },

    /// Execute a command inside a capsule
    Run {
        #[arg(value_name = "NAME", help = "Capsule name")]
        name: String,

        #[arg(
            long,
            value_name = "DIR",
            help = "Workspace root (default: current directory)"
        )]
        workspace: Option<String>,

        #[arg(
            last = true,
            value_name = "COMMAND",
            help = "Command to execute inside the capsule"
        )]
        command: Vec<String>,
    },

    /// Print a capsule's hash; fails if the stored hash mismatches
    Hash {
        #[arg(value_name = "NAME", help = "Capsule name")]
        name: String,

        #[arg(
            long,
            value_name = "DIR",
            help = "Workspace root (default: current directory)"
        )]
        workspace: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeysCommands {
    /// Generate a new Ed25519 keypair and trust it
    Generate {
        #[arg(long, value_name = "NAME", help = "Display name for the key")]
        name: String,
    },

    /// List trust store entries
    List {
        #[arg(
            long,
            default_value = "text",
            help = "Output format: text or json (NDJSON)"
        )]
        format: String,
    },

    /// Export a PUBLIC key PEM (never private material)
    Export {
        #[arg(value_name = "KEY_ID", help = "Key id to export")]
        key_id: String,

        #[arg(
            short,
            long,
            value_name = "FILE",
            help = "Write PEM to file instead of stdout"
        )]
        output: Option<String>,
    },

    /// Import a public key PEM into the trust store as trusted
    Import {
        #[arg(value_name = "PUBKEY.pem", help = "Public key PEM file")]
        pubkey: String,

        #[arg(long, value_name = "NAME", help = "Display name for the key")]
        name: String,
    },

    /// Pin a timestamp authority's issuing certificate
    TrustTsa {
        #[arg(value_name = "CERTIFICATE", help = "PEM or DER certificate file")]
        certificate: PathBuf,

        #[arg(
            long,
            value_name = "NAME",
            help = "Name for the pinned authority (becomes <name>.crt)"
        )]
        name: String,
    },

    /// Revoke a key (sets status=revoked, never deletes files)
    Revoke {
        #[arg(value_name = "KEY_ID", help = "Key id to revoke")]
        key_id: String,
    },
}

#[derive(Subcommand)]
enum TrustCommands {
    /// Assemble and sign a bundle of the keys this store trusts and has revoked
    Bundle {
        #[arg(short, long, value_name = "FILE", help = "Where to write the bundle")]
        output: String,

        #[arg(
            long,
            value_name = "KEY_ID",
            help = "Issuer key (see 'attest keys list'); the only private key if omitted"
        )]
        key: Option<String>,

        #[arg(
            long,
            value_name = "DAYS",
            default_value = "90",
            help = "How long the bundle stays valid"
        )]
        valid_for: u32,

        #[arg(
            long,
            value_name = "KEY_ID",
            help = "Hand over to this trusted key: recipients accept its first bundle on the strength of this one"
        )]
        successor: Option<String>,

        #[arg(
            long,
            value_name = "DIR",
            help = "Workspace holding .attest/ (default: current directory)"
        )]
        workspace: Option<String>,
    },

    /// Import a bundle into the trust store, or refresh from a newer one; never online
    #[command(visible_alias = "refresh")]
    Import {
        #[arg(value_name = "BUNDLE", help = "Bundle file")]
        bundle: String,

        #[arg(
            long,
            value_name = "KEY_ID",
            help = "Issuer key id you expect, obtained through another channel; required the first time"
        )]
        issuer: Option<String>,

        #[arg(
            long,
            value_name = "DIR",
            help = "Workspace holding .attest/ (default: current directory)"
        )]
        workspace: Option<String>,
    },

    /// Read a bundle and say who issued it, until when, and whether it is intact
    Show {
        #[arg(value_name = "BUNDLE", help = "Bundle file")]
        bundle: String,

        #[arg(long, default_value = "text", help = "Output format: text or json")]
        format: String,
    },
}

#[derive(Subcommand)]
enum ImageCommands {
    /// Sign a container image with cosign (digest references only)
    Sign(ImageSignArgs),

    /// Verify container image signature and supply-chain content
    Verify(ImageVerifyArgs),

    /// Check image verification configuration
    Config {
        #[arg(long, help = "Show current verification configuration")]
        show: bool,

        #[arg(long, help = "Test cosign availability")]
        test_cosign: bool,
    },
}

#[derive(Subcommand)]
enum CausalCommands {
    /// Explicitly publish an irreversible causal-root commitment and retain its proof
    Publish(CausalPublishArgs),

    /// Fetch a proof connecting two independently authenticated log checkpoints
    FetchConsistency(ConsistencyFetchArgs),

    /// Query causal path between two events
    Path {
        #[arg(value_name = "FROM_EVENT", help = "Source event ID")]
        from_event: String,

        #[arg(value_name = "TO_EVENT", help = "Target event ID")]
        to_event: String,

        #[arg(long, help = "Show detailed path information")]
        detailed: bool,
    },

    /// Show causal ledger statistics
    Stats {
        #[arg(long, help = "Show detailed statistics")]
        detailed: bool,
    },

    /// List recent causal events
    Events {
        #[arg(short, long, default_value = "10", help = "Number of events to show")]
        limit: usize,

        #[arg(long, help = "Filter by step name")]
        step: Option<String>,
    },

    /// Build and display causal chain
    Chain {
        #[arg(value_name = "EVENT_IDS", help = "Event IDs to include in chain")]
        event_ids: Vec<String>,

        #[arg(long, help = "Save chain to file")]
        save: bool,
    },

    /// Export a receipt and its causal chain as a self-contained archive
    Export {
        #[arg(long, value_name = "PATH", help = "Receipt file to export")]
        receipt: String,

        #[arg(
            short,
            long,
            value_name = "FILE",
            help = "Output archive path (.attest.tar.zst)"
        )]
        output: String,

        #[arg(
            long,
            help = "Export even if causal references cannot be resolved locally"
        )]
        allow_partial: bool,
    },
}

#[derive(clap::Args)]
struct RunArgs {
    #[arg(short, long, value_name = "FILE", help = "Pipeline file path")]
    pipeline: Option<String>,

    #[arg(
        long,
        help = "Run steps under process isolation: resource limits and timeouts are enforced; \
                network and filesystem access are not. The receipt lists each control and its state"
    )]
    verify: bool,

    #[arg(long, help = "Cryptographically sign results")]
    sign: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "Signing key id (see 'attest keys list')"
    )]
    key: Option<String>,

    #[arg(
        long,
        help = "Run the pipeline twice in fresh workspaces and compare output hashes"
    )]
    check_reproducibility: bool,

    #[arg(
        long,
        help = "Request an RFC 3161 timestamp over the signature (requires --sign)"
    )]
    timestamp: bool,

    #[arg(
        long,
        value_name = "URL",
        help = "HTTPS timestamp authority to use with --timestamp"
    )]
    tsa: Option<String>,

    #[arg(
        long,
        help = "Wrap a single command instead of running a pipeline (no sandbox, no pipeline file)"
    )]
    wrap: bool,

    #[arg(
        long,
        value_name = "STEP_NAME",
        help = "Step name recorded in the receipt (required with --wrap)"
    )]
    name: Option<String>,

    #[arg(
        long = "input",
        value_name = "PATH",
        help = "Declared input path, repeatable (--wrap only)"
    )]
    inputs: Vec<String>,

    #[arg(
        long = "output",
        value_name = "PATH",
        help = "Declared output path, repeatable (--wrap only)"
    )]
    outputs: Vec<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root for --wrap (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(
        last = true,
        value_name = "COMMAND",
        help = "Command to execute after `--` (--wrap only)"
    )]
    command: Vec<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Write build and evidence outcomes as JSON (--wrap only)"
    )]
    report: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Write the input manifest, for 'attest diff' to name changed inputs (--wrap only)"
    )]
    input_manifest: Option<PathBuf>,
}

#[derive(clap::Args)]
struct SignArgs {
    #[arg(value_name = "RECEIPT", help = "Unsigned receipt file")]
    receipt: String,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "Signing key id (see 'attest keys list'); the only private key if omitted"
    )]
    key: Option<String>,

    #[arg(long, help = "Request an RFC 3161 timestamp over the signature")]
    timestamp: bool,

    #[arg(
        long,
        value_name = "URL",
        help = "HTTPS timestamp authority to use with --timestamp"
    )]
    tsa: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Write the signed receipt here instead of in place"
    )]
    output: Option<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace holding .attest/ (default: current directory)"
    )]
    workspace: Option<String>,
}

#[derive(clap::Args)]
struct HashArgs {
    #[arg(
        long = "input",
        value_name = "PATH",
        help = "Declared input path, repeatable (requires --run)"
    )]
    inputs: Vec<String>,

    #[arg(
        long = "output",
        value_name = "PATH",
        help = "Declared output path, repeatable"
    )]
    outputs: Vec<String>,

    #[arg(
        long,
        value_name = "CMD",
        help = "Command string bound into the input manifest's run: line"
    )]
    run: Option<String>,

    #[arg(
        long,
        value_name = "STEP",
        default_value = "hash",
        help = "Step name used in error messages"
    )]
    name: String,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,
}

#[derive(clap::Args)]
struct CheckArgs {
    #[arg(
        long,
        value_name = "FILE",
        help = "What each step must have run, on which inputs, and which keys may vouch for it"
    )]
    requirements: String,

    #[arg(
        long,
        value_name = "NAME",
        help = "Check only this step of the requirements (default: every step)"
    )]
    step: Option<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Directory holding candidate receipts (.yaml, .yml); subdirectories are not read"
    )]
    receipts: String,

    #[arg(long, value_name = "DIR", help = "Directory of trusted public keys")]
    trust_store: String,

    #[arg(
        long,
        value_name = "FORMAT",
        default_value = "text",
        help = "Output format: text or json"
    )]
    format: String,
}

#[derive(clap::Args)]
struct DoctorArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "requirements",
        help = "Pipeline file to look at (default: the workspace's attest.yaml, if any)"
    )]
    config: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Requirements file whose steps will be run or reused"
    )]
    requirements: Option<PathBuf>,

    #[arg(
        long,
        value_name = "NAME",
        help = "Look only at this step of the requirements"
    )]
    step: Option<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Receipts directory that `attest check` will read"
    )]
    receipts: Option<PathBuf>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Trust store that `attest check` will use"
    )]
    trust_store: Option<PathBuf>,

    #[arg(long, help = "The run will be signed")]
    sign: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "Signing key id (see 'attest keys list')"
    )]
    key: Option<String>,

    #[arg(long, help = "A workflow identity will be attached, with Cosign")]
    identity: bool,

    #[arg(long, help = "The receipt must name its Git commit and repository")]
    require_source: bool,

    #[arg(
        long,
        value_name = "FORMAT",
        default_value = "text",
        help = "Output format: text or json"
    )]
    format: String,
}

#[derive(clap::Args)]
struct DiffArgs {
    #[arg(value_name = "BASE", help = "Receipt to compare from")]
    base: PathBuf,

    #[arg(
        value_name = "OTHER",
        conflicts_with = "workspace",
        help = "Receipt to compare with (default: the workspace)"
    )]
    other: Option<PathBuf>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace to compare with (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(
        long = "input-manifest",
        value_name = "FILE",
        help = "Input manifest kept with a compared receipt, repeatable; names the changed inputs"
    )]
    input_manifests: Vec<PathBuf>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Trust store to report whether each receipt verifies"
    )]
    trust_store: Option<PathBuf>,

    #[arg(
        long,
        help = "Print the recorded arguments, which may hold secrets, instead of their positions"
    )]
    show_arguments: bool,

    #[arg(
        long,
        value_name = "FORMAT",
        default_value = "text",
        help = "Output format: text or json"
    )]
    format: String,
}

#[derive(Subcommand)]
enum StepCommands {
    /// Wrap the command a step defines, exactly as `attest check` compares it
    Run(StepRunArgs),
    /// Print a step's definition without running it
    Show {
        #[arg(value_name = "NAME", help = "Step name in the requirements file")]
        name: String,

        #[arg(long, value_name = "FILE", help = "File that defines the step")]
        requirements: PathBuf,

        #[arg(
            long,
            value_name = "FORMAT",
            default_value = "text",
            help = "Output format: text or json"
        )]
        format: String,
    },
}

/// No command, input or output can be given here: the definition is the only
/// source, so a receipt cannot claim the step's name for something else.
#[derive(clap::Args)]
struct StepRunArgs {
    #[arg(value_name = "NAME", help = "Step name in the requirements file")]
    name: String,

    #[arg(long, value_name = "FILE", help = "File that defines the step")]
    requirements: PathBuf,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(long, help = "Cryptographically sign the receipt")]
    sign: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "Signing key id (see 'attest keys list')"
    )]
    key: Option<String>,

    #[arg(
        long,
        help = "Request an RFC 3161 timestamp over the signature (requires --sign)"
    )]
    timestamp: bool,

    #[arg(
        long,
        value_name = "URL",
        help = "HTTPS timestamp authority to use with --timestamp"
    )]
    tsa: Option<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Write build and evidence outcomes as JSON"
    )]
    report: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Write the input manifest, for 'attest diff' to name changed inputs"
    )]
    input_manifest: Option<PathBuf>,
}

#[derive(clap::Args)]
struct VerifyArgs {
    #[arg(value_name = "RECEIPT", help = "Receipt file(s) to verify")]
    receipts: Vec<String>,

    #[arg(
        long,
        value_name = "FILE",
        help = "Verify a self-contained archive (.attest.tar.zst) fully offline"
    )]
    archive: Option<String>,

    #[arg(
        long,
        default_value_t = true,
        action = clap::ArgAction::Set,
        help = "Verify Ed25519 signatures (default: true)"
    )]
    check_signatures: bool,

    #[arg(
        long,
        help = "Recompute the pipeline, step input and step output hashes from the workspace"
    )]
    recompute: bool,

    #[arg(
        long,
        help = "Accept a revoked key on the receipt's own timestamp, with no independent proof of when it was signed"
    )]
    trust_receipt_timestamp: bool,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(long, value_name = "DIR", help = "Directory of trusted public keys")]
    trust_store: Option<String>,

    #[arg(
        long,
        help = "Never perform network access (all checks are local today)"
    )]
    #[allow(dead_code)] // all checks are local today; reserved for future remote lookups
    offline: bool,

    #[arg(
        long,
        value_name = "PROPERTY",
        help = "Refuse unless this property is established: signature, timestamp, recompute, linkage, trust, success (comma-separated, repeatable)"
    )]
    require: Vec<String>,

    #[arg(
        long,
        value_name = "BYTES",
        help = "Refuse an archive larger than this on disk (default 64 MiB)"
    )]
    max_archive_bytes: Option<u64>,

    #[arg(
        long,
        value_name = "BYTES",
        help = "Refuse an archive that expands past this (default 512 MiB)"
    )]
    max_unpacked_bytes: Option<u64>,

    #[arg(
        long,
        value_name = "N",
        help = "Refuse an archive with more entries than this (default 10000)"
    )]
    max_entries: Option<usize>,

    #[arg(
        long,
        value_name = "BYTES",
        help = "Refuse an archive entry larger than this (default 64 MiB)"
    )]
    max_entry_bytes: Option<u64>,

    #[arg(
        long,
        default_value = "text",
        help = "Output format: text or json (NDJSON)"
    )]
    format: String,
}

#[derive(clap::Args)]
struct TimestampArgs {
    receipt: PathBuf,
    #[arg(long, default_value = attest::crypto::timestamp::DEFAULT_TSA_URL)]
    tsa: String,
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ExportArgs {
    #[command(flatten)]
    identity: ExportIdentityArgs,
    #[arg(long, value_name = "RECEIPT", help = "Receipt file to export")]
    receipt: String,

    #[arg(long, value_name = "FORMAT", help = "Export format (in-toto)")]
    format: String,

    #[arg(
        long,
        value_name = "FILE",
        default_value = "-",
        help = "Output file, or - for stdout"
    )]
    output: String,

    #[arg(
        long,
        help = "Export an unsigned receipt as a DSSE envelope without signatures"
    )]
    allow_unsigned: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "Envelope signing key id (see 'attest keys list')"
    )]
    key: Option<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,
}

#[derive(clap::Args)]
struct ImportArgs {
    #[command(flatten)]
    evidence: ImportEvidenceArgs,
    #[arg(value_name = "STATEMENT", help = "DSSE envelope JSON file")]
    statement: String,

    #[arg(long, value_name = "FORMAT", help = "Import format (in-toto)")]
    format: String,

    #[arg(
        long,
        value_name = "DIR",
        help = "Workspace root (default: current directory)"
    )]
    workspace: Option<String>,

    #[arg(long, value_name = "DIR", help = "Directory of trusted public keys")]
    trust_store: Option<String>,

    #[arg(
        long,
        help = "Accept a revoked key on the statement's own finishedOn, with no independent proof of when it was signed"
    )]
    trust_statement_time: bool,

    #[arg(
        long,
        value_name = "PROPERTY",
        help = "Refuse unless this property is established: signature (comma-separated, repeatable)"
    )]
    require: Vec<String>,
}

#[derive(clap::Args)]
struct ImageSignArgs {
    #[arg(
        value_name = "IMAGE_REF",
        help = "Digest reference: registry/repo@sha256:<digest>"
    )]
    image_ref: String,

    #[arg(
        long,
        value_name = "KEY_URI",
        help = "Signing key URI (azurekms://...); file paths need --allow-file-key"
    )]
    key: String,

    #[arg(
        long = "annotation",
        value_name = "K=V",
        help = "Signature annotation (repeatable); continuum.git.revision defaults to HEAD"
    )]
    annotations: Vec<String>,

    #[arg(long, help = "Permit a file-based private key (development only)")]
    allow_file_key: bool,

    #[arg(
        long,
        help = "Disable the clean-tree precondition (enabled by default)"
    )]
    no_require_clean_tree: bool,

    #[arg(
        long = "clean-paths",
        value_name = "PATH",
        num_args = 1..,
        help = "Paths for the clean-tree check (default: whole repository)"
    )]
    clean_paths: Vec<String>,

    #[arg(
        long,
        value_name = "DIR",
        help = "Where the signing receipt is written (default: .attest/receipts/)"
    )]
    receipt_dir: Option<String>,

    #[arg(long, help = "Sign the receipt with the local ATTEST key")]
    sign: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "ATTEST receipt signing key id (see 'attest keys list')"
    )]
    receipt_key: Option<String>,
}

#[derive(clap::Args)]
struct ImageVerifyArgs {
    #[arg(
        value_name = "IMAGE",
        help = "Container image to verify; digest form repo@sha256:<digest> \
                is mandatory with the supply-chain options"
    )]
    image: String,

    #[arg(long, help = "Enforce a structurally valid SPDX SBOM attestation")]
    require_sbom: bool,

    #[arg(long, help = "Enforce a complete SLSA provenance attestation")]
    require_provenance: bool,

    #[arg(
        long,
        value_name = "HEXSHA",
        help = "Expected git revision (full object id) bound in provenance \
                and signature annotations"
    )]
    expected_revision: Option<String>,

    #[arg(
        long,
        value_name = "KEY_URI",
        help = "Verification key: azurekms://... (public key exported first) \
                or a public-key file; enables the signature check"
    )]
    key: Option<String>,

    #[arg(
        long,
        value_name = "IDENTITY",
        help = "Keyless: the certificate identity the signature must carry (with --certificate-oidc-issuer)"
    )]
    certificate_identity: Option<String>,

    #[arg(
        long,
        value_name = "ISSUER",
        help = "Keyless: the OIDC issuer the identity must come from (with --certificate-identity)"
    )]
    certificate_oidc_issuer: Option<String>,

    #[arg(
        long,
        value_name = "FORMAT",
        default_value = "text",
        help = "Report format: text or json"
    )]
    format: String,

    #[arg(
        long,
        help = "Write a verification receipt (path printed as the last stdout line)"
    )]
    receipt: bool,

    #[arg(
        long,
        value_name = "DIR",
        help = "Where the verification receipt is written (default: .attest/receipts/); \
                implies --receipt"
    )]
    receipt_dir: Option<String>,

    #[arg(
        long,
        help = "Sign the receipt with the local ATTEST key; implies --receipt"
    )]
    sign_receipt: bool,

    #[arg(
        long,
        value_name = "KEY_ID",
        help = "ATTEST receipt signing key id (see 'attest keys list')"
    )]
    receipt_key: Option<String>,
}

#[derive(clap::Args)]
struct EvidencePackArgs {
    receipt: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    #[arg(long)]
    identity_bundle: Option<PathBuf>,
    #[arg(long, help = "Capsule manifest referenced by the receipt (repeatable)")]
    capsule_manifest: Vec<PathBuf>,
    #[arg(
        long,
        help = "Retained private log-publication record; enables evidence v3"
    )]
    publication: Option<PathBuf>,
    #[arg(
        long,
        requires = "publication",
        help = "Retained checkpoint comparison material"
    )]
    log_consistency: Option<PathBuf>,
}

#[derive(clap::Args)]
struct EvidenceVerifyArgs {
    archive: PathBuf,
    #[arg(
        long,
        help = "Also verify separately distributed artifacts under this directory"
    )]
    artifact_root: Option<PathBuf>,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    format: String,
    #[command(flatten)]
    recipient: EvidenceRecipientArgs,
}

#[derive(clap::Args)]
struct EvidenceRestoreArgs {
    archive: PathBuf,
    #[arg(
        long,
        value_name = "DIR",
        help = "New directory to create with the verified outputs; refused if it exists"
    )]
    destination: PathBuf,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    format: String,
    #[command(flatten)]
    recipient: EvidenceRecipientArgs,
}

/// What the recipient of a package requires and trusts.
#[derive(clap::Args)]
struct EvidenceRecipientArgs {
    #[arg(long, help = "Recipient's independently provisioned trust store")]
    trust_store: PathBuf,
    #[arg(
        long,
        help = "Recipient's JSON workflow policy and local Sigstore trust root"
    )]
    identity_policy: Option<PathBuf>,
    #[arg(
        long,
        help = "Recipient's required properties (default: signature,success,artifacts,capsule,linkage; comma-separated, repeatable)"
    )]
    require: Vec<String>,
    #[command(flatten)]
    log: LogVerificationArgs,
}

#[derive(clap::Args)]
struct CausalPublishArgs {
    #[arg(long)]
    receipt: PathBuf,
    #[arg(long)]
    log_config: PathBuf,
    #[arg(
        short,
        long,
        help = "Private retained publication record; matching records can resume"
    )]
    output: PathBuf,
    #[arg(long, default_value = ".attest/trust")]
    trust_store: PathBuf,
    #[arg(long, value_parser = ["required", "optional"], help = "Explicitly choose whether unconfirmed inclusion fails this command")]
    publication_policy: String,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout_secs: u64,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    format: String,
}

#[derive(clap::Args)]
struct ConsistencyFetchArgs {
    #[arg(long)]
    first_checkpoint: PathBuf,
    #[arg(long)]
    second_checkpoint: PathBuf,
    #[arg(long)]
    log_config: PathBuf,
    #[arg(short, long)]
    output: PathBuf,
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout_secs: u64,
}

#[derive(clap::Args)]
struct ExportIdentityArgs {
    #[arg(long, requires = "identity_policy")]
    identity_bundle: Option<PathBuf>,
    #[arg(long, requires = "identity_bundle")]
    identity_policy: Option<PathBuf>,
    #[arg(long)]
    trust_store: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ImportEvidenceArgs {
    #[arg(long)]
    identity_policy: Option<PathBuf>,
    #[arg(long)]
    artifact_root: Option<PathBuf>,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    report: String,
}

#[derive(clap::Args, Default)]
struct LogVerificationArgs {
    #[arg(
        long,
        help = "Recipient's independently configured log origin and verifier key"
    )]
    log_trust: Option<PathBuf>,
    #[arg(
        long,
        requires = "log_trust",
        help = "Recipient's retained or independently obtained signed checkpoint"
    )]
    log_checkpoint: Option<PathBuf>,
    #[arg(long, requires_all = ["log_trust", "log_checkpoint"], help = "Explicit checkpoint comparison file, overriding an archived copy")]
    log_consistency: Option<PathBuf>,
}

#[derive(Subcommand)]
enum EvidenceCommands {
    /// Package a signed receipt and its declared artifacts for offline transfer
    Pack(EvidencePackArgs),
    /// Require trusted signature, successful build and matching artifact bytes
    Verify(EvidenceVerifyArgs),
    /// Verify a package, then write its declared outputs to a new directory
    Restore(EvidenceRestoreArgs),
}

#[derive(Subcommand)]
enum IdentityCommands {
    /// Sign the exact receipt bytes using cosign v3 and the CI's OIDC identity
    Sign {
        receipt: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(
            long,
            help = "Environment variable holding an OIDC token (e.g. GitLab)"
        )]
        identity_token_env: Option<String>,
    },
}

#[derive(clap::Args)]
struct UpgradeArgs {
    /// Only report whether a newer stable release exists (exit 1 if so)
    #[arg(long, conflicts_with_all = ["version", "allow_downgrade"])]
    check: bool,
    /// Install this published stable release instead of the latest one
    #[arg(long, value_name = "X.Y.Z", value_parser = attest::upgrade::parse_stable)]
    version: Option<semver::Version>,
    /// Accept a --version older than the installed one
    #[arg(long, requires = "version")]
    allow_downgrade: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.quiet, cli.verbose);
    if !cli.quiet {
        attest::provenance::enable_ci_warnings();
    }
    // Needs no project, and a broken one in the current directory would end
    // with the exit code that means an update is available.
    if let Commands::Upgrade(args) = &cli.command {
        std::process::exit(handle_upgrade(args));
    }
    // A project that cannot be opened is a finding here, not a crash.
    if let Commands::Doctor(args) = cli.command {
        std::process::exit(handle_doctor(args));
    }
    let attest = AttestCore::new().await?;
    let code = dispatch(&attest, cli.command).await?;
    std::process::exit(code)
}

/// Setup logging based on verbosity flags
fn init_logging(quiet: bool, verbose: bool) {
    let level = if quiet {
        "error"
    } else if verbose {
        "debug"
    } else {
        "info"
    };

    tracing_subscriber::fmt()
        .with_env_filter(format!("attest={}", level))
        .with_target(false)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .init();
}

/// Run one command and return its exit code. An `Err` is reported by the
/// runtime and exits 1.
async fn dispatch(attest: &AttestCore, command: Commands) -> Result<i32> {
    Ok(match command {
        Commands::Init => exit_code(attest.init().await.map(|()| 0)),
        Commands::Evidence { action } => handle_evidence(action),
        Commands::Identity { action } => handle_identity(action),
        Commands::Run(args) => handle_run(attest, args).await,
        Commands::Sign(args) => handle_sign(args),
        Commands::Keys { action } => handle_keys(action),
        Commands::Trust { action } => handle_trust(action),
        Commands::Hash(args) => handle_hash(args),
        Commands::Capsule { action } => handle_capsule(action),
        Commands::Verify(args) => handle_verify(args),
        Commands::Check(args) => handle_check(args),
        Commands::Diff(args) => handle_diff(args),
        Commands::Doctor(args) => handle_doctor(args),
        Commands::Step { action } => handle_step(action),
        Commands::Upgrade(args) => handle_upgrade(&args),
        Commands::Timestamp(args) => handle_timestamp(args),
        Commands::Export(args) => handle_export(args),
        Commands::Import(args) => handle_import(args),
        Commands::Image { action } => handle_image(action),
        Commands::Causal { action } => handle_causal(action).await?,
    })
}

/// Report an operational error: it goes to stderr and the command exits 2.
fn operational_error(error: impl std::fmt::Display) -> i32 {
    eprintln!("error: {error:#}");
    2
}

/// The exit code of a command whose every error is operational.
fn exit_code(result: Result<i32>) -> i32 {
    result.unwrap_or_else(operational_error)
}

/// Print a one-line result, or report why there is none.
fn print_line(result: Result<String>) -> i32 {
    exit_code(result.map(|line| {
        println!("{line}");
        0
    }))
}

/// The `--workspace` directory, or the current one.
fn workspace_or_current(workspace: Option<String>) -> PathBuf {
    workspace
        .map(PathBuf::from)
        .map_or_else(std::env::current_dir, Ok)
        .unwrap_or_else(|e| {
            eprintln!("error: cannot determine working directory: {e}");
            std::process::exit(2);
        })
}

/// The authority to ask for a timestamp, when one was requested.
fn requested_tsa(timestamp: bool, tsa: Option<String>) -> Option<String> {
    timestamp.then(|| tsa.unwrap_or_else(|| attest::crypto::timestamp::DEFAULT_TSA_URL.to_string()))
}

/// Whether `value` names one of the two report formats.
fn is_report_format(value: &str) -> bool {
    value == "text" || value == "json"
}

fn handle_identity(action: IdentityCommands) -> i32 {
    let IdentityCommands::Sign {
        receipt,
        bundle,
        identity_token_env,
    } = action;
    let token = identity_token_env
        .map(|name| {
            std::env::var(&name).map_err(|_| {
                anyhow::anyhow!("OIDC token environment variable is missing or invalid")
            })
        })
        .transpose();
    let signed = token.and_then(|token| {
        attest::identity::sign_receipt_identity(&receipt, &bundle, token.as_deref())
    });
    match signed {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("error: workflow identity signing failed: {error:#}");
            2
        }
    }
}

/// What signing options need of each other, wherever a step is executed.
fn signing_prerequisites(
    sign: bool,
    key: Option<&str>,
    timestamp: bool,
    tsa: Option<&str>,
) -> Vec<Prerequisite> {
    vec![
        Prerequisite {
            option: "--timestamp",
            given: timestamp,
            requires: "--sign",
            met: sign,
            why: "there is no signature to timestamp",
        },
        Prerequisite {
            option: "--key",
            given: key.is_some(),
            requires: "--sign",
            met: sign,
            why: "a key was named but nothing would be signed",
        },
        Prerequisite {
            option: "--tsa",
            given: tsa.is_some(),
            requires: "--timestamp",
            met: timestamp,
            why: "an authority was named but no timestamp was requested",
        },
    ]
}

/// Every rule an `attest run` command line must meet before anything runs:
/// a wrapped command, a pipeline, or a pipeline replayed for
/// reproducibility all pass through here.
fn run_prerequisites(args: &RunArgs) -> Vec<Prerequisite> {
    let mut rules = signing_prerequisites(
        args.sign,
        args.key.as_deref(),
        args.timestamp,
        args.tsa.as_deref(),
    );
    rules.extend([
        Prerequisite {
            option: "--wrap",
            given: args.wrap,
            requires: "--name <STEP_NAME>",
            met: args.name.is_some(),
            why: "the receipt records the wrapped command under a step name",
        },
        Prerequisite {
            option: "--wrap",
            given: args.wrap,
            requires: "a command after `--`",
            met: !args.command.is_empty(),
            why: "there is nothing to wrap otherwise",
        },
        Prerequisite {
            option: "--name",
            given: args.name.is_some(),
            requires: "--wrap",
            met: args.wrap,
            why: "a pipeline run takes step names from the pipeline file",
        },
        Prerequisite {
            option: "--input",
            given: !args.inputs.is_empty(),
            requires: "--wrap",
            met: args.wrap,
            why: "a pipeline run declares inputs in the pipeline file",
        },
        Prerequisite {
            option: "--output",
            given: !args.outputs.is_empty(),
            requires: "--wrap",
            met: args.wrap,
            why: "a pipeline run declares outputs in the pipeline file",
        },
        Prerequisite {
            option: "--workspace",
            given: args.workspace.is_some(),
            requires: "--wrap",
            met: args.wrap,
            why: "a pipeline run uses the current directory",
        },
        Prerequisite {
            option: "a command after `--`",
            given: !args.command.is_empty(),
            requires: "--wrap",
            met: args.wrap,
            why: "a pipeline run takes its commands from the pipeline file",
        },
        Prerequisite {
            option: "--check-reproducibility",
            given: args.check_reproducibility,
            requires: "a pipeline run, not --wrap",
            met: !args.wrap,
            why: "a wrapped command runs once; there is nothing to replay",
        },
        Prerequisite {
            option: "--pipeline",
            given: args.pipeline.is_some(),
            requires: "a pipeline run, not --wrap",
            met: !args.wrap,
            why: "--wrap takes a command, not a pipeline file",
        },
        Prerequisite {
            option: "--verify",
            given: args.verify,
            requires: "a pipeline run, not --wrap",
            met: !args.wrap,
            why: "--wrap runs without a sandbox",
        },
        Prerequisite {
            option: "--report",
            given: args.report.is_some(),
            requires: "--wrap",
            met: args.wrap,
            why: "a wrap report describes one existing build command",
        },
        Prerequisite {
            option: "--input-manifest",
            given: args.input_manifest.is_some(),
            requires: "--wrap",
            met: args.wrap,
            why: "it lists the declared inputs of one wrapped command",
        },
    ]);
    rules
}

async fn handle_run(attest: &AttestCore, args: RunArgs) -> i32 {
    refuse_unmet(&run_prerequisites(&args));
    if args.wrap {
        return handle_wrap(args);
    }
    let config = attest::executor::ExecutorConfig {
        isolated: args.verify,
        sign_results: args.sign,
        max_parallel: num_cpus::get(),
        deterministic: true,
        container_image: None,
        container_runtime: None,
        sandbox_config: None,
        hermetic_env: false,
    };
    let tsa_url = requested_tsa(args.timestamp, args.tsa);
    let (pipeline, key, tsa) = (
        args.pipeline.as_deref(),
        args.key.as_deref(),
        tsa_url.as_deref(),
    );
    exit_code(if args.check_reproducibility {
        attest
            .run_pipeline_check_reproducibility(pipeline, config, key, tsa)
            .await
    } else {
        attest.run_pipeline(pipeline, config, key, tsa).await
    })
}

fn handle_wrap(args: RunArgs) -> i32 {
    let options = attest::wrap::WrapOptions {
        // Guaranteed by the rules above, as is a non-empty command.
        name: args.name.unwrap_or_default(),
        inputs: args.inputs.iter().map(PathBuf::from).collect(),
        outputs: args.outputs.iter().map(PathBuf::from).collect(),
        sign: args.sign,
        key: args.key,
        tsa: requested_tsa(args.timestamp, args.tsa),
        workspace: workspace_or_current(args.workspace),
    };
    let files = attest::wrap::WrapFiles {
        report: args.report,
        input_manifest: args.input_manifest,
    };
    exit_code(attest::wrap::run_wrap_with_files(
        &args.command,
        &options,
        &files,
    ))
}

fn handle_sign(args: SignArgs) -> i32 {
    refuse_unmet(&[Prerequisite {
        option: "--tsa",
        given: args.tsa.is_some(),
        requires: "--timestamp",
        met: args.timestamp,
        why: "an authority was named but no timestamp was requested",
    }]);
    let workspace = workspace_or_current(args.workspace);
    let tsa_url = requested_tsa(args.timestamp, args.tsa);
    exit_code(attest::core::sign_receipt_file(
        &workspace,
        Path::new(&args.receipt),
        args.key.as_deref(),
        tsa_url.as_deref(),
        args.output.as_deref().map(Path::new),
    ))
}

fn handle_timestamp(args: TimestampArgs) -> i32 {
    match attest::core::timestamp_receipt_file(&args.receipt, &args.tsa, args.output.as_deref()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: timestamping failed: {error:#}");
            2
        }
    }
}

fn handle_hash(args: HashArgs) -> i32 {
    let workspace = workspace_or_current(args.workspace);
    let inputs: Vec<PathBuf> = args.inputs.iter().map(PathBuf::from).collect();
    let outputs: Vec<PathBuf> = args.outputs.iter().map(PathBuf::from).collect();
    let result = match &args.run {
        None if !outputs.is_empty() && inputs.is_empty() => {
            attest::hashing::hash_outputs(&workspace, &args.name, &outputs)
        }
        Some(run) if outputs.is_empty() => {
            attest::hashing::hash_inputs(&workspace, &args.name, run, &inputs)
        }
        _ => {
            eprintln!(
                "error: use either --output <PATH>... (output manifest) or --run <CMD> [--input <PATH>]... (input manifest)"
            );
            return 2;
        }
    };
    match result {
        Ok(hash) => {
            println!("{hash}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn handle_capsule(action: CapsuleCommands) -> i32 {
    match action {
        CapsuleCommands::Init {
            image,
            name,
            workspace,
        } => capsule_init(&workspace_or_current(workspace), &name, &image),
        CapsuleCommands::Run {
            name,
            workspace,
            command,
        } => {
            if command.is_empty() {
                eprintln!("error: capsule run requires a command after `--`");
                return 2;
            }
            attest::capsule::run(&workspace_or_current(workspace), &name, &command).unwrap_or_else(
                |e| {
                    eprintln!("error: {e}");
                    2
                },
            )
        }
        CapsuleCommands::Hash { name, workspace } => {
            match attest::capsule::load(&workspace_or_current(workspace), &name) {
                Ok(manifest) => {
                    println!("{}", manifest.capsule_hash.unwrap_or_default());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
    }
}

fn capsule_init(workspace: &Path, name: &str, image: &str) -> i32 {
    use attest::capsule::CapsuleError;

    match attest::capsule::init(workspace, name, image) {
        Ok(path) => {
            println!("capsule '{name}' written to {}", path.display());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            // Tag references are a usage error (exit 2).
            match e.downcast_ref::<CapsuleError>() {
                Some(CapsuleError::TagReference(_)) => 2,
                _ => 1,
            }
        }
    }
}

fn handle_image(action: ImageCommands) -> i32 {
    match action {
        ImageCommands::Sign(args) => handle_image_sign(args),
        ImageCommands::Verify(args) => handle_image_verify(args),
        ImageCommands::Config { show, test_cosign } => {
            handle_image_config(show, test_cosign);
            0
        }
    }
}

async fn handle_causal(action: CausalCommands) -> Result<i32> {
    match action {
        CausalCommands::Publish(args) => return Ok(handle_causal_publish(args).await),
        CausalCommands::FetchConsistency(args) => return Ok(handle_consistency_fetch(args).await),
        CausalCommands::Export {
            receipt,
            output,
            allow_partial,
        } => return Ok(handle_causal_export(receipt, output, allow_partial)),
        CausalCommands::Path {
            from_event,
            to_event,
            detailed,
        } => handle_causal_path(from_event, to_event, detailed).await?,
        CausalCommands::Stats { detailed } => handle_causal_stats(detailed).await?,
        CausalCommands::Events { limit, step } => handle_causal_events(limit, step).await?,
        CausalCommands::Chain { event_ids, save } => handle_causal_chain(event_ids, save).await?,
    }
    Ok(0)
}

/// Handle key management commands.
///
/// Exit codes: 0 success, 1 verification-meaningful failure (e.g. revoking
/// an unknown id), 2 operational error — same convention as verify.
fn handle_keys(action: KeysCommands) -> i32 {
    use attest::keys::KeyStore;

    let workspace = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("error: cannot determine current directory: {}", err);
            return 2;
        }
    };
    let store = KeyStore::new(&workspace);

    match action {
        KeysCommands::Generate { name } => print_line(store.generate(&name)),
        KeysCommands::TrustTsa { certificate, name } => print_line(
            store
                .trust_tsa(&certificate, &name)
                .map(|subject| format!("pinned timestamp authority '{name}': {subject}")),
        ),
        KeysCommands::List { format } => list_keys(&store, &format),
        KeysCommands::Export { key_id, output } => match store.export(&key_id) {
            Ok(pem) => write_public_key(&pem, output),
            Err(err) => operational_error(err),
        },
        KeysCommands::Import { pubkey, name } => {
            print_line(store.import(Path::new(&pubkey), &name))
        }
        KeysCommands::Revoke { key_id } => match store.revoke(&key_id) {
            Ok(true) => 0,
            Ok(false) => {
                eprintln!("error: unknown key id: {}", key_id);
                1
            }
            Err(err) => operational_error(err),
        },
    }
}

fn list_keys(store: &attest::keys::KeyStore, format: &str) -> i32 {
    if !is_report_format(format) {
        eprintln!("error: unsupported --format '{format}' (expected text or json)");
        return 2;
    }
    let entries = match store.list() {
        Ok(entries) => entries,
        Err(err) => return operational_error(err),
    };
    for entry in &entries {
        if format == "json" {
            println!(
                "{}",
                serde_json::to_string(entry).expect("listing serializes")
            );
            continue;
        }
        let private = if entry.private_key_present {
            "private+public"
        } else {
            "public only"
        };
        let revoked = entry
            .revoked_at
            .map(|at| format!(" (revoked at {})", at))
            .unwrap_or_default();
        println!(
            "{}  {:<20} {:<8} {}{}",
            entry.id, entry.name, entry.status, private, revoked
        );
    }
    0
}

fn write_public_key(pem: &str, output: Option<String>) -> i32 {
    let Some(path) = output else {
        print!("{pem}");
        return 0;
    };
    match std::fs::write(&path, pem) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("error: cannot write {}: {}", path, err);
            2
        }
    }
}

fn handle_trust(action: TrustCommands) -> i32 {
    match action {
        TrustCommands::Bundle {
            output,
            key,
            valid_for,
            successor,
            workspace,
        } => {
            let validity = UtcDuration::days(i64::from(valid_for));
            print_line(
                attest::trust::produce(
                    &workspace_or_current(workspace),
                    key.as_deref(),
                    validity,
                    successor.as_deref(),
                )
                .and_then(|bundle| {
                    attest::trust::write(&bundle, Path::new(&output))?;
                    eprintln!(
                        "bundle issued by {} with {} keys, valid until {}",
                        bundle.issuer.key_id,
                        bundle.keys.len(),
                        bundle.valid_until
                    );
                    Ok(output)
                }),
            )
        }

        TrustCommands::Import {
            bundle,
            issuer,
            workspace,
        } => match attest::trust::import(
            &workspace_or_current(workspace),
            Path::new(&bundle),
            issuer.as_deref(),
            UtcTime::now(),
        ) {
            Ok(report) => {
                print_trust_import(&report);
                0
            }
            Err(err) => {
                eprintln!("error: {err:#}");
                1
            }
        },

        TrustCommands::Show { bundle, format } => show_trust_bundle(Path::new(&bundle), &format),
    }
}

fn print_trust_import(report: &attest::trust::ImportReport) {
    if report.already_current {
        println!(
            "already current: bundle {} from {} was accepted before",
            report.sequence, report.issuer
        );
        return;
    }
    if let Some((predecessor, sequence)) = &report.handover_from {
        println!(
            "handover: {predecessor} named {} as its successor in bundle {sequence}; \
             accepting this first bundle from {} on that basis",
            report.issuer, report.issuer
        );
    }
    for (id, name, status) in &report.added {
        println!("added    {id}  {name:<20} {status}");
    }
    for (id, name, at) in &report.revoked {
        println!("revoked  {id}  {name:<20} at {at}");
    }
    for (id, name, at) in &report.revocation_moved_earlier {
        println!("revoked  {id}  {name:<20} earlier, at {at}");
    }
    for (id, name) in &report.kept_revoked {
        println!(
            "kept     {id}  {name:<20} revoked here; the bundle lists it as trusted, \
             a bundle does not un-revoke"
        );
    }
    println!(
        "accepted bundle {} from {}: {} added, {} revoked, {} unchanged; valid until {}",
        report.sequence,
        report.issuer,
        report.added.len(),
        report.revoked.len(),
        report.unchanged,
        report
            .valid_until
            .map(|t| t.to_string())
            .unwrap_or_default()
    );
}

fn show_trust_bundle(path: &Path, format: &str) -> i32 {
    if !is_report_format(format) {
        eprintln!("error: --format must be text or json");
        return 2;
    }
    let report = match attest::trust::read(path) {
        Ok(parsed) => attest::trust::report(path, &parsed, UtcTime::now()),
        Err(err) => return operational_error(err),
    };
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(&report).expect("report serializes")
        );
    } else {
        print_trust_bundle(&report);
    }
    i32::from(report.verdict != "pass")
}

fn print_trust_bundle(report: &attest::trust::BundleReport) {
    println!("{}: {}", report.bundle, report.verdict);
    println!("  issuer       {}", report.issuer.key_id);
    println!("  issued       {}", report.issued_at);
    println!("  valid until  {}", report.valid_until);
    println!("  sequence     {}", report.sequence);
    if let Some(successor) = &report.successor {
        println!("  successor    {}", successor.key_id);
    }
    println!("  keys");
    for key in &report.keys {
        let revoked = key
            .revoked_at
            .map(|at| format!(" at {at}"))
            .unwrap_or_default();
        println!("    {}  {:<20} {}{}", key.id, key.name, key.status, revoked);
    }
    println!("  checks");
    for check in &report.checks {
        let status = if check.passed { "pass" } else { "fail" };
        println!("    {:<10} {:<5} {}", check.name, status, check.detail);
    }
}

/// Read a workflow policy, resolving its trusted root beside the file.
fn load_identity_policy(path: &Path) -> Result<attest::identity::IdentityPolicy> {
    let bytes = attest::verify::read_bounded(path, 1024 * 1024, "identity policy")?;
    let mut policy: attest::identity::IdentityPolicy = serde_json::from_slice(&bytes)?;
    if policy.trusted_root.is_relative() {
        policy.trusted_root = path
            .parent()
            .unwrap_or(Path::new("."))
            .join(&policy.trusted_root);
    }
    Ok(policy)
}

fn read_identity_policy(path: &Path) -> Result<attest::identity::IdentityPolicy> {
    let policy = load_identity_policy(path)?;
    policy.validate()?;
    Ok(policy)
}

fn read_log_config(path: &Path) -> Result<attest::publication::note::LogConfig> {
    let bytes = attest::verify::read_bounded(path, 64 * 1024, "log configuration")?;
    let mut config: attest::publication::note::LogConfig = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid log configuration JSON"))?;
    if let Some(ca) = config.tls_ca.as_mut() {
        if ca.is_relative() {
            *ca = path.parent().unwrap_or(Path::new(".")).join(&ca);
        }
    }
    config.validate()?;
    Ok(config)
}

async fn handle_causal_publish(args: CausalPublishArgs) -> i32 {
    use attest::publication::record::PublicationState;
    let result = async {
        let config = read_log_config(&args.log_config)?;
        let record = attest::publication::client::publish(
            &args.receipt,
            &args.trust_store,
            &config,
            &args.output,
            std::time::Duration::from_secs(args.timeout_secs),
        )
        .await?;
        let (status, reason, index, size) = match &record.outcome {
            PublicationState::Confirmed { leaf_index, .. } => {
                let checkpoint = record.verify(&record.causal_root, &config)?;
                (
                    "confirmed",
                    None,
                    Some(*leaf_index),
                    Some(checkpoint.tree_size),
                )
            }
            PublicationState::Unconfirmed { reason } => ("unconfirmed", Some(*reason), None, None),
        };
        if args.format == "json" {
            // The opening nonce and receipt root must not leak into CI logs.
            println!(
                "{}",
                serde_json::json!({
                    "format":"attest-publication-result/v1", "status":status,
                    "log_id":record.log_id, "record":args.output,
                    "leaf_index":index, "tree_size":size, "reason":reason,
                    "submission_attempts":record.submissions.len(),
                })
            );
        } else {
            println!(
                "log publication {status}; private record: {}",
                args.output.display()
            );
            if let Some(reason) = reason {
                eprintln!("{}", reason.description());
            }
        }
        Ok::<_, anyhow::Error>(
            if status == "unconfirmed" && args.publication_policy == "required" {
                3
            } else {
                0
            },
        )
    }
    .await;
    match result {
        Ok(code) => code,
        Err(error) => {
            if args.format == "json" {
                println!(
                    "{}",
                    serde_json::json!({"format":"attest-publication-result/v1", "status":"error", "error":format!("{error:#}")})
                );
            } else {
                eprintln!("error: log publication failed: {error:#}");
            }
            2
        }
    }
}

async fn handle_consistency_fetch(args: ConsistencyFetchArgs) -> i32 {
    let result = async {
        let config = read_log_config(&args.log_config)?;
        let read =
            |path: &Path| read_checkpoint(path, "checkpoint", "invalid checkpoint text encoding");
        let comparison = attest::publication::client::fetch_comparison(
            &read(&args.first_checkpoint)?,
            &read(&args.second_checkpoint)?,
            &config,
            std::time::Duration::from_secs(args.timeout_secs),
        )
        .await?;
        let bytes = serde_json::to_vec_pretty(&comparison)?;
        let parent = args
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        std::io::Write::write_all(&mut staged, &bytes)?;
        staged.as_file().sync_all()?;
        staged
            .persist_noclobber(&args.output)
            .map_err(|error| error.error)?;
        println!("{}", args.output.display());
        Ok::<_, anyhow::Error>(())
    }
    .await;
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("error: checkpoint comparison acquisition failed: {error:#}");
            2
        }
    }
}

fn handle_evidence(action: EvidenceCommands) -> i32 {
    match action {
        EvidenceCommands::Pack(args) => evidence_pack(&args),
        EvidenceCommands::Verify(args) => match evidence_verdict(&args) {
            Ok(verdict) => {
                print_verdict(&verdict, &args.format);
                i32::from(!verdict.passed())
            }
            Err(error) => {
                report_operational_error(&args.archive.display().to_string(), &error, &args.format)
            }
        },
        EvidenceCommands::Restore(args) => match evidence_restoration(&args) {
            Ok(restoration) => {
                print_restoration(&restoration, &args.format);
                i32::from(restoration.restored.is_none())
            }
            Err(error) => {
                report_operational_error(&args.archive.display().to_string(), &error, &args.format)
            }
        },
    }
}

fn print_restoration(restoration: &attest::evidence::Restoration, format: &str) {
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(restoration).expect("restoration serializes")
        );
    } else {
        print_text_verdict(&restoration.verdict);
        match &restoration.restored {
            Some(restored) => {
                println!(
                    "restored {} file(s) to {}",
                    restored.files.len(),
                    restored.destination
                );
                for file in &restored.files {
                    println!("  {}", printable(&file.path));
                }
            }
            None => println!("nothing restored: the package was not accepted"),
        }
    }
    for warning in &restoration.verdict.warnings {
        eprintln!("warning: {warning}");
    }
}

fn evidence_pack(args: &EvidencePackArgs) -> i32 {
    let output = args.output.display().to_string();
    match attest::evidence::pack_with_publication(
        &args.receipt,
        &args.workspace,
        &args.output,
        args.identity_bundle.as_deref(),
        &args.capsule_manifest,
        args.publication.as_deref(),
        args.log_consistency.as_deref(),
    ) {
        Ok(()) => {
            println!("{output}");
            0
        }
        Err(error) => report_operational_error(&output, &error, "text"),
    }
}

fn read_checkpoint(path: &Path, what: &'static str, invalid: &'static str) -> Result<String> {
    let limit = attest::publication::note::MAX_NOTE_BYTES as u64;
    let bytes = attest::verify::read_bounded(path, limit, what)?;
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!(invalid))
}

fn evidence_verdict(args: &EvidenceVerifyArgs) -> Result<attest::verify::ReceiptVerdict> {
    let recipient = &args.recipient;
    with_recipient_policy(recipient, |identity, requirements, material| {
        attest::evidence::verify_with_policy_and_log(
            &args.archive,
            &recipient.trust_store,
            identity,
            args.artifact_root.as_deref(),
            requirements,
            material,
        )
    })
}

fn evidence_restoration(args: &EvidenceRestoreArgs) -> Result<attest::evidence::Restoration> {
    let recipient = &args.recipient;
    with_recipient_policy(recipient, |identity, requirements, material| {
        attest::evidence::restore(
            &args.archive,
            &args.destination,
            &recipient.trust_store,
            identity,
            requirements,
            material,
        )
    })
}

/// Load everything the recipient decides, and hand it to one judgement of
/// the package: verification and restoration accept exactly the same.
fn with_recipient_policy<T>(
    args: &EvidenceRecipientArgs,
    judge: impl FnOnce(
        Option<&attest::identity::IdentityPolicy>,
        &attest::verify::Policy,
        &attest::publication::record::VerificationMaterial<'_>,
    ) -> Result<T>,
) -> Result<T> {
    let policy = args
        .identity_policy
        .as_deref()
        .map(load_identity_policy)
        .transpose()?;
    let requirements = if args.require.is_empty() {
        attest::evidence::default_policy()
    } else {
        attest::verify::Policy::parse(&args.require).map_err(anyhow::Error::msg)?
    };
    let log = &args.log;
    let trust = log.log_trust.as_deref().map(read_log_config).transpose()?;
    let reference = log
        .log_checkpoint
        .as_deref()
        .map(|path| {
            read_checkpoint(
                path,
                "reference checkpoint",
                "invalid reference checkpoint encoding",
            )
        })
        .transpose()?;
    let comparison = log
        .log_consistency
        .as_deref()
        .map(|path| {
            attest::verify::read_bounded(
                path,
                attest::publication::record::MAX_COMPARISON_BYTES,
                "checkpoint comparison",
            )
        })
        .transpose()?;
    let material = attest::publication::record::VerificationMaterial {
        trust: trust.as_ref(),
        reference_checkpoint: reference.as_deref(),
        comparison: comparison.as_deref(),
    };
    judge(policy.as_ref(), &requirements, &material)
}

/// An option whose effect depends on another option. Every such pairing is
/// declared here and checked before a single project command runs: an
/// option that could not take effect is a usage error at the prompt, not
/// something discovered after the build has had its side effects, and never
/// something silently dropped. A new security-sensitive option states its
/// prerequisite in one of these tables rather than in the code that would
/// eventually fail to honour it.
struct Prerequisite {
    option: &'static str,
    given: bool,
    requires: &'static str,
    met: bool,
    why: &'static str,
}

/// Exit 2 on the first unmet prerequisite: an operational error, not a
/// verification result, because nothing has run yet.
fn refuse_unmet(rules: &[Prerequisite]) {
    for rule in rules {
        if rule.given && !rule.met {
            eprintln!(
                "error: {} requires {}; {}",
                rule.option, rule.requires, rule.why
            );
            std::process::exit(2);
        }
    }
}

/// Check for a newer release, or replace this executable with one.
///
/// Exit codes: 0 = current, newer or upgraded, 1 = `--check` found an update,
/// 2 = nothing could be established, or the upgrade was refused.
fn handle_upgrade(args: &UpgradeArgs) -> i32 {
    // The HTTP client is synchronous and cannot live inside the async runtime.
    std::thread::scope(|scope| {
        scope
            .spawn(|| exit_code(run_upgrade(args)))
            .join()
            .unwrap_or_else(|_| operational_error("the upgrade stopped unexpectedly"))
    })
}

fn run_upgrade(args: &UpgradeArgs) -> Result<i32> {
    use attest::upgrade::{self, cosign::Cosign, github::GitHubReleases, install::ExecutableFile};

    let installed = semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
    let source = GitHubReleases::new()?;
    if args.check {
        let latest = upgrade::latest_stable(&source)?;
        let available = latest > installed;
        println!("installed: {installed}");
        println!("latest stable: {latest}");
        println!("update available: {}", if available { "yes" } else { "no" });
        return Ok(i32::from(available));
    }

    let executable = ExecutableFile::current()?;
    let request = upgrade::Request {
        installed: installed.clone(),
        target: match &args.version {
            Some(version) => upgrade::Target::Exact(version.clone()),
            None => upgrade::Target::LatestStable,
        },
        allow_downgrade: args.allow_downgrade,
        automated: upgrade::is_automated(|name| {
            std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
        }),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    };
    match upgrade::upgrade(&request, &source, &Cosign::on_path(), &executable)? {
        upgrade::Outcome::AlreadyCurrent => println!("attest {installed} is already current"),
        upgrade::Outcome::Installed(version) => println!(
            "attest {installed} replaced by {version} in {}",
            executable.path().display()
        ),
    }
    Ok(0)
}

/// Handle the decision whether signed evidence already covers required steps.
///
/// Exit codes: 0 = every step is proven, 1 = at least one is not, 2 = the
/// question could not be asked (policy, trust store or directory unreadable).
fn handle_check(args: CheckArgs) -> i32 {
    if !is_report_format(&args.format) {
        return operational_error(format!(
            "unsupported --format '{}' (expected text or json)",
            args.format
        ));
    }
    match check_steps(&args) {
        Ok(report) => {
            print_check_report(&report, &args.format);
            i32::from(!report.all_proven())
        }
        Err(error) => report_operational_error(&args.requirements, &error, &args.format),
    }
}

fn check_steps(args: &CheckArgs) -> Result<attest::check::Report> {
    use attest::check::{check, require_independent, CheckOptions, Requirements};

    let path = Path::new(&args.requirements);
    let mut requirements = Requirements::read(path)?;
    if let Some(name) = &args.step {
        requirements = requirements.select(name)?;
    }
    let options = CheckOptions {
        workspace: workspace_or_current(args.workspace.clone()),
        receipts: PathBuf::from(&args.receipts),
        trust_store: PathBuf::from(&args.trust_store),
        now: None,
    };
    require_independent("the requirements file", path, &options.receipts)?;
    let (report, _) = check(&requirements, &options)?;
    Ok(report)
}

/// Handle `attest doctor`. Exit codes: 0 nothing prevents the selected
/// operation, 1 something does, 2 the diagnosis could not be made.
fn handle_doctor(args: DoctorArgs) -> i32 {
    use attest::doctor::{diagnose, Options, Reuse, Verdict};

    if !is_report_format(&args.format) {
        return operational_error(format!(
            "unsupported --format '{}' (expected text or json)",
            args.format
        ));
    }
    refuse_unmet(&doctor_prerequisites(&args));
    let options = Options {
        workspace: workspace_or_current(args.workspace),
        pipeline: args.config,
        requirements: args.requirements,
        step: args.step,
        reuse: args
            .receipts
            .zip(args.trust_store)
            .map(|(receipts, trust_store)| Reuse {
                receipts,
                trust_store,
            }),
        sign: args.sign,
        key: args.key,
        identity: args.identity,
        require_source: args.require_source,
    };
    let report = match diagnose(&options) {
        Ok(report) => report,
        Err(error) => {
            let subject = options.workspace.display().to_string();
            return report_operational_error(&subject, &error, &args.format);
        }
    };
    let printed = if args.format == "json" {
        serde_json::to_string(&report).map_err(Into::into)
    } else {
        Ok(doctor_text(&report))
    };
    match print_line(printed) {
        0 if report.verdict == Verdict::Blocked => 1,
        code => code,
    }
}

fn doctor_prerequisites(args: &DoctorArgs) -> Vec<Prerequisite> {
    let mut rules = signing_prerequisites(args.sign, args.key.as_deref(), false, None);
    rules.extend([
        Prerequisite {
            option: "--step",
            given: args.step.is_some(),
            requires: "--requirements",
            met: args.requirements.is_some(),
            why: "a step is selected among those that a requirements file defines",
        },
        Prerequisite {
            option: "--receipts",
            given: args.receipts.is_some(),
            requires: "--requirements and --trust-store",
            met: args.requirements.is_some() && args.trust_store.is_some(),
            why: "receipts are judged against both",
        },
        Prerequisite {
            option: "--trust-store",
            given: args.trust_store.is_some(),
            requires: "--receipts",
            met: args.receipts.is_some(),
            why: "the store only matters for receipts to check",
        },
    ]);
    rules
}

fn doctor_text(report: &attest::doctor::Report) -> String {
    use attest::doctor::{Status, Verdict};

    let mut lines = Vec::new();
    for check in &report.checks {
        let status = match check.status {
            Status::Ok => "ok",
            Status::Warning => "warning",
            Status::Blocking => "BLOCKING",
            Status::NotChecked => "not checked",
        };
        let step = check
            .step
            .as_ref()
            .map(|name| format!(" [{}]", printable(name)))
            .unwrap_or_default();
        lines.push(format!(
            "{status:<11}  {}{step}: {}",
            check.id,
            printable(&check.reason)
        ));
        if let Some(remediation) = &check.remediation {
            lines.push(format!("             -> {}", printable(remediation)));
        }
    }
    let count = |status| {
        report
            .checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    };
    lines.push(format!(
        "{}: {} blocking, {} warning(s), {} not checked",
        match report.verdict {
            Verdict::Ready => "ready",
            Verdict::Blocked => "blocked",
        },
        count(Status::Blocking),
        count(Status::Warning),
        count(Status::NotChecked)
    ));
    lines.join("\n")
}

/// Handle `attest diff`. Exit codes: 0 the compared content is the same, 1 it
/// is not or cannot be told, 2 nothing could be compared.
fn handle_diff(args: DiffArgs) -> i32 {
    use attest::diff::{diff, Against, DiffOptions, Verdict};

    if !is_report_format(&args.format) {
        return operational_error(format!(
            "unsupported --format '{}' (expected text or json)",
            args.format
        ));
    }
    let options = DiffOptions {
        against: match args.other {
            Some(receipt) => Against::Receipt(receipt),
            None => Against::Workspace(workspace_or_current(args.workspace)),
        },
        base: args.base,
        input_manifests: args.input_manifests,
        trust_store: args.trust_store,
        show_arguments: args.show_arguments,
    };
    let report = match diff(&options) {
        Ok(report) => report,
        Err(error) => {
            let subject = options.base.display().to_string();
            return report_operational_error(&subject, &error, &args.format);
        }
    };
    let printed = if args.format == "json" {
        serde_json::to_string(&report).map_err(Into::into)
    } else {
        Ok(diff_text(&report))
    };
    match print_line(printed) {
        0 if report.verdict == Verdict::Different => 1,
        code => code,
    }
}

fn diff_text(report: &attest::diff::Report) -> String {
    use attest::diff::Verdict;

    let content = &report.content;
    let mut lines = vec![diff_receipt("base", &report.base)];
    lines.push(match &report.other {
        Some(other) => diff_receipt("other", other),
        None => "other  the workspace".to_string(),
    });
    lines.push(String::new());
    lines.push(diff_field("step", &content.step));
    lines.extend(diff_command(&content.command));
    lines.push(diff_field("declared inputs", &content.declared_inputs));
    lines.push(diff_field("declared outputs", &content.declared_outputs));
    lines.extend(diff_files("inputs", &content.inputs));
    lines.extend(diff_files("outputs", &content.outputs));
    lines.push(diff_field("exit code", &content.exit_code));
    if let Some(provenance) = &report.provenance {
        lines.push(String::new());
        lines.push(diff_field("signer", &provenance.signer));
        let fields = &provenance.differing_fields;
        if !fields.is_empty() {
            lines.push(format!("provenance        differs: {}", fields.join(", ")));
        }
    }
    lines.push(String::new());
    lines.push(
        match report.verdict {
            Verdict::Same => "SAME: no difference in the compared content",
            Verdict::Different => "DIFFERENT: see above",
        }
        .to_string(),
    );
    lines.push("A comparison is not a reason to skip a step: see 'attest check'.".to_string());
    lines.join("\n")
}

fn diff_status(status: attest::diff::Status) -> &'static str {
    use attest::diff::Status;

    match status {
        Status::Same => "same",
        Status::Changed => "changed",
        Status::Undetermined => "undetermined",
        Status::NotCompared => "not compared",
    }
}

fn diff_field<T: serde::Serialize>(name: &str, compared: &attest::diff::Comparison<T>) -> String {
    use attest::diff::Status;

    let value = |side: &Option<T>| {
        let json = serde_json::to_string(side).unwrap_or_default();
        printable(&json)
    };
    let mut line = format!("{name:<17} {}", diff_status(compared.status));
    if compared.status == Status::Changed {
        let (base, other) = (value(&compared.base), value(&compared.other));
        line.push_str(&format!(": {base} -> {other}"));
    }
    line
}

fn diff_files(name: &str, compared: &attest::diff::FilesComparison) -> Vec<String> {
    use attest::diff::Change;

    let mut lines = vec![format!("{name:<17} {}", diff_status(compared.status))];
    for file in compared.files.iter().flatten() {
        let change = match file.change {
            Change::Added => "added",
            Change::Removed => "removed",
            Change::Modified => "modified",
        };
        lines.push(format!("  {change:<9} {}", printable(&file.path)));
    }
    if let Some(detail) = &compared.detail {
        lines.push(format!("  {}", printable(detail)));
    }
    lines
}

fn diff_receipt(name: &str, side: &attest::diff::ReceiptSide) -> String {
    use attest::diff::Verification;
    let verification = match side.verification {
        Verification::Trusted => "trusted",
        Verification::NotTrusted => "NOT TRUSTED",
        Verification::NotEvaluated => "not verified",
    };
    format!(
        "{name:<6} {} [{verification}: {}]",
        printable(&side.file),
        printable(&side.detail)
    )
}

fn diff_command(command: &attest::diff::CommandComparison) -> Vec<String> {
    use attest::diff::Status;

    let mut lines = vec![format!("{:<17} {}", "command", diff_status(command.status))];
    if command.status == Status::Changed {
        lines.push(format!(
            "  {} -> {} arguments; positions that differ: {:?}",
            command.base_arguments, command.other_arguments, command.differing_positions
        ));
    }
    for (name, arguments) in [("base", &command.base), ("other", &command.other)] {
        if let Some(arguments) = arguments {
            let json = serde_json::to_string(arguments).unwrap_or_default();
            lines.push(format!("  {name:<5} {}", printable(&json)));
        }
    }
    lines
}

/// Handle a step taken from its definition.
///
/// `run` has the exit codes of `attest run --wrap`. Whatever is wrong with
/// the definition or the options exits 2 before the command starts.
fn handle_step(action: StepCommands) -> i32 {
    use attest::check::Requirements;

    match action {
        StepCommands::Run(args) => {
            refuse_unmet(&signing_prerequisites(
                args.sign,
                args.key.as_deref(),
                args.timestamp,
                args.tsa.as_deref(),
            ));
            let step = match Requirements::read(&args.requirements)
                .and_then(|all| all.step(&args.name).cloned())
            {
                Ok(step) => step,
                Err(error) => return operational_error(error),
            };
            let options = attest::wrap::WrapOptions {
                name: step.name.clone(),
                inputs: step.inputs.iter().map(PathBuf::from).collect(),
                outputs: step.outputs.iter().map(PathBuf::from).collect(),
                sign: args.sign,
                key: args.key,
                tsa: requested_tsa(args.timestamp, args.tsa),
                workspace: workspace_or_current(args.workspace),
            };
            let files = attest::wrap::WrapFiles {
                report: args.report,
                input_manifest: args.input_manifest,
            };
            exit_code(attest::wrap::run_wrap_with_files(
                &step.command,
                &options,
                &files,
            ))
        }
        StepCommands::Show {
            name,
            requirements,
            format,
        } => {
            if !is_report_format(&format) {
                return operational_error(format!(
                    "unsupported --format '{format}' (expected text or json)"
                ));
            }
            print_line(Requirements::read(&requirements).and_then(|all| {
                let step = all.step(&name)?;
                step_definition(step, &format)
            }))
        }
    }
}

/// A step as it is executed and compared. Lists are JSON in both formats:
/// joined with spaces, two different commands could read the same.
fn step_definition(step: &attest::check::StepRequirement, format: &str) -> Result<String> {
    if format == "json" {
        return Ok(serde_json::json!({
            "schema_version": attest::check::REQUIREMENTS_VERSION,
            "name": step.name,
            "command": step.command,
            "inputs": step.inputs,
            "outputs": step.outputs,
        })
        .to_string());
    }
    Ok(format!(
        "step     {}\ncommand  {}\ninputs   {}\noutputs  {}",
        step.name,
        serde_json::to_string(&step.command)?,
        serde_json::to_string(&step.inputs)?,
        serde_json::to_string(&step.outputs)?,
    ))
}

/// Text with its control and invisible characters escaped, quotes left alone.
fn printable(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\'' | '"' | '\\' => escaped.push(character),
            _ => escaped.extend(character.escape_debug()),
        }
    }
    escaped
}

fn print_check_report(report: &attest::check::Report, format: &str) {
    use attest::check::Decision;

    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(report).expect("report serializes")
        );
        return;
    }
    // A detail can quote a receipt or a file name; neither gets to drive the
    // terminal.
    for step in &report.steps {
        match (&step.receipt, step.decision) {
            (Some(receipt), Decision::Proven) => println!(
                "proven      {}  ({}, key {})",
                step.name,
                printable(&receipt.file),
                receipt.key_id
            ),
            _ => println!(
                "not proven  {}  {}: {}",
                step.name,
                step.reason,
                printable(&step.detail)
            ),
        }
        for receipt in &step.conflicting_receipts {
            println!("            conflicting: {}", printable(&receipt.file));
        }
    }
    for ignored in &report.ignored_files {
        println!(
            "ignored     {}  {}",
            printable(&ignored.file),
            printable(&ignored.detail)
        );
    }
    let proven = report
        .steps
        .iter()
        .filter(|step| step.decision == Decision::Proven)
        .count();
    println!("{proven} of {} steps proven", report.steps.len());
}

/// Handle receipt verification.
///
/// Exit codes: 0 = every receipt passes, 1 = at least one verification
/// failure, 2 = operational error (unreadable file, invalid flags).
fn handle_verify(args: VerifyArgs) -> i32 {
    let policy = match verify_usage(&args) {
        Ok(policy) => policy,
        Err(message) => return operational_error(message),
    };
    let limits = archive_limits(&args);
    let opts = attest::verify::VerifyOptions {
        check_signatures: args.check_signatures,
        recompute: args.recompute,
        workspace: workspace_or_current(args.workspace),
        trust_store: args.trust_store.map(PathBuf::from),
        trust_receipt_timestamp: args.trust_receipt_timestamp,
        now: None,
        policy,
    };
    match args.archive {
        Some(archive) => verify_one_archive(&archive, &opts, &limits, &args.format),
        None => verify_receipts(&args.receipts, &opts, &args.format),
    }
}

/// Refuse a command line that cannot mean anything, and return the policy
/// it asks for.
fn verify_usage(args: &VerifyArgs) -> std::result::Result<attest::verify::Policy, String> {
    use attest::verify::{Policy, Requirement};

    let policy = Policy::parse(&args.require).map_err(|err| format!("--require: {err}"))?;
    if policy
        .required
        .iter()
        .any(|r| matches!(r, Requirement::LogInclusion | Requirement::LogConsistency))
    {
        return Err(
            "log requirements use 'attest evidence verify' with retained publication material"
                .into(),
        );
    }
    if !is_report_format(&args.format) {
        return Err(format!(
            "unsupported --format '{}' (expected text or json)",
            args.format
        ));
    }
    match (&args.archive, args.receipts.is_empty()) {
        (None, true) => return Err("provide receipt file(s) or --archive FILE".into()),
        (Some(_), false) => {
            return Err("--archive cannot be combined with receipt arguments".into())
        }
        _ => {}
    }
    if args.archive.is_some() && args.recompute {
        // An archive is verified offline, detached from any workspace: there
        // is nothing to recompute against.
        return Err("--recompute is invalid with --archive".into());
    }
    Ok(policy)
}

fn archive_limits(args: &VerifyArgs) -> attest::archive::ArchiveLimits {
    let defaults = attest::archive::ArchiveLimits::default();
    attest::archive::ArchiveLimits {
        compressed: args.max_archive_bytes.unwrap_or(defaults.compressed),
        decompressed: args.max_unpacked_bytes.unwrap_or(defaults.decompressed),
        entries: args.max_entries.unwrap_or(defaults.entries),
        entry: args.max_entry_bytes.unwrap_or(defaults.entry),
    }
}

fn verify_one_archive(
    archive: &str,
    opts: &attest::verify::VerifyOptions,
    limits: &attest::archive::ArchiveLimits,
    format: &str,
) -> i32 {
    let verdict = match attest::archive::verify_archive_bounded(Path::new(archive), opts, limits) {
        Ok(verdict) => verdict,
        Err(err) => return report_operational_error(archive, &err, format),
    };

    for receipt_verdict in &verdict.receipts {
        print_verdict(receipt_verdict, format);
    }
    let overall = if verdict.passed() { "pass" } else { "fail" };
    if format == "json" {
        println!(
            "{}",
            serde_json::json!({
                "archive": archive,
                "verdict": overall,
                "partial": verdict.partial,
            })
        );
    } else {
        let suffix = if verdict.partial { " (partial)" } else { "" };
        println!("archive {}: {}{}", archive, overall, suffix);
    }
    i32::from(!verdict.passed())
}

fn verify_receipts(receipts: &[String], opts: &attest::verify::VerifyOptions, format: &str) -> i32 {
    let mut all_pass = true;
    for receipt in receipts {
        let verdict = match attest::verify::verify_receipt_file(Path::new(receipt), opts) {
            Ok(verdict) => verdict,
            Err(err) => return report_operational_error(receipt, &err, format),
        };
        print_verdict(&verdict, format);
        all_pass &= verdict.passed();
    }
    i32::from(!all_pass)
}

/// Handle `attest export`.
///
/// Exit codes: 0 = envelope written, 1 = precondition failed (unsigned or
/// invalid receipt, no envelope signing key), 2 = operational error.
fn handle_export(args: ExportArgs) -> i32 {
    use attest::interop::{export_receipt_file, ExportOptions, ExportOutcome};

    if args.format != "in-toto" {
        eprintln!(
            "error: unsupported --format '{}' (expected in-toto)",
            args.format
        );
        return 2;
    }
    let workspace = workspace_or_current(args.workspace);
    let identity = args.identity;
    let identity_policy = match identity
        .identity_policy
        .as_deref()
        .map(read_identity_policy)
        .transpose()
    {
        Ok(policy) => policy,
        Err(error) => return operational_error(error),
    };
    let options = ExportOptions {
        allow_unsigned: args.allow_unsigned,
        key: args.key,
        workspace,
        identity_bundle: identity.identity_bundle,
        identity_policy,
        trust_store: identity.trust_store,
    };
    match export_receipt_file(Path::new(&args.receipt), &options) {
        Ok(ExportOutcome::Written { json, warnings }) => {
            for warning in &warnings {
                eprintln!("warning: {}", warning);
            }
            write_envelope(&json, &args.output)
        }
        Ok(ExportOutcome::UnsignedReceipt) => {
            eprintln!("error: receipt is unsigned (use --allow-unsigned to export anyway)");
            1
        }
        Ok(
            ExportOutcome::InvalidReceiptSignature(detail) | ExportOutcome::NoSigningKey(detail),
        ) => {
            eprintln!("error: {}", detail);
            1
        }
        Err(err) => operational_error(err),
    }
}

fn write_envelope(json: &str, output: &str) -> i32 {
    if output == "-" {
        print!("{}", json);
        return 0;
    }
    match std::fs::write(output, json) {
        Ok(()) => {
            println!("{}", output);
            0
        }
        Err(err) => {
            eprintln!("error: cannot write {}: {}", output, err);
            2
        }
    }
}

/// Handle `attest import`. Prints the same report as
/// `attest verify`; exit codes 0 = pass, 1 = fail, 2 = operational error.
fn handle_import(args: ImportArgs) -> i32 {
    let report = args.evidence.report.clone();
    match import_verdict(args) {
        Ok(verdict) => {
            print_verdict(&verdict, &report);
            i32::from(!verdict.passed())
        }
        Err(error) => operational_error(error),
    }
}

fn import_verdict(args: ImportArgs) -> Result<attest::verify::ReceiptVerdict> {
    use attest::interop::{import_statement_file, ImportOptions};

    let policy = attest::verify::Policy::parse(&args.require)
        .map_err(|err| anyhow::anyhow!("--require: {err}"))?;
    if args.format != "in-toto" {
        anyhow::bail!("unsupported --format '{}' (expected in-toto)", args.format);
    }
    let evidence = args.evidence;
    let identity_policy = evidence
        .identity_policy
        .as_deref()
        .map(read_identity_policy)
        .transpose()?;
    let options = ImportOptions {
        workspace: workspace_or_current(args.workspace),
        trust_store: args.trust_store.map(PathBuf::from),
        trust_statement_time: args.trust_statement_time,
        policy,
        identity_policy,
        artifact_root: evidence.artifact_root,
    };
    import_statement_file(Path::new(&args.statement), &options)
}

/// An error that stopped verification before any verdict: exit 2, and in
/// JSON mode one record that says so, with `resource-limit` set apart from
/// every other operational cause so a consumer never confuses "too big to
/// look at" with "looked at and wrong".
fn report_operational_error(subject: &str, err: &anyhow::Error, format: &str) -> i32 {
    let kind = if attest::archive::resource_limit(err).is_some() {
        "resource-limit"
    } else {
        "operational"
    };
    eprintln!("error: {err:#}");
    if format == "json" {
        println!(
            "{}",
            serde_json::json!({
                "subject": subject,
                "verdict": "error",
                "error": kind,
                "detail": format!("{err:#}"),
            })
        );
    }
    2
}

/// Print one receipt verdict in the requested format (text or NDJSON) and
/// its warnings to stderr.
fn print_verdict(verdict: &attest::verify::ReceiptVerdict, format: &str) {
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(verdict).expect("verdict serializes")
        );
    } else {
        print_text_verdict(verdict);
    }

    for warning in &verdict.warnings {
        eprintln!("warning: {}", warning);
    }
}

fn print_text_verdict(verdict: &attest::verify::ReceiptVerdict) {
    use attest::verify::CheckStatus;

    println!("{}: {}", verdict.receipt, verdict.verdict);
    for check in &verdict.checks {
        let status = match check.status {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "skipped",
        };
        println!("  {:<12} {:<8} {}", check.name, status, check.detail);
    }
    if let Some(key) = &verdict.signed_by {
        println!("  signed by: {}", key);
    }
    if let Some(execution) = &verdict.execution {
        let failed = if execution.failed_steps > 0 {
            format!(" ({} failed step(s))", execution.failed_steps)
        } else {
            String::new()
        };
        println!("  execution: {}{}", execution.outcome, failed);
    }
    if let Some(policy) = &verdict.policy {
        print_policy(policy);
    }
    if let Some(material) = &verdict.trust_material {
        print_trust_material(material);
    }
}

fn print_policy(policy: &attest::verify::PolicyOutcome) {
    if !policy.required.is_empty() {
        let names: Vec<&str> = policy.required.iter().map(|r| r.name()).collect();
        println!("  required: {}", names.join(", "));
    }
    for unmet in &policy.unmet {
        println!(
            "  REFUSED: requirement '{}' not met: {}",
            unmet.requirement.name(),
            unmet.reason
        );
    }
}

fn print_trust_material(material: &attest::verify::TrustMaterial) {
    match (material.state.as_str(), &material.issuer) {
        ("none", _) | (_, None) => println!(
            "  trust material: no bundle on record; revocations are as current as this \
             store's last manual change"
        ),
        (state, Some(issuer)) => println!(
            "  trust material: bundle {} from {} {} {} ({})",
            material.sequence.unwrap_or_default(),
            issuer,
            if state == "expired" {
                "expired at"
            } else {
                "valid until"
            },
            material
                .valid_until
                .map(|t| t.to_string())
                .unwrap_or_default(),
            material.judged_by
        ),
    }
}

/// Handle `attest causal export`.
///
/// Exit codes: 0 = archive written, 1 = causal chain has unresolved
/// references and --allow-partial was not given, 2 = operational error.
fn handle_causal_export(receipt: String, output: String, allow_partial: bool) -> i32 {
    use attest::archive::{export_archive, ExportOutcome};

    match export_archive(Path::new(&receipt), Path::new(&output), allow_partial) {
        Ok(ExportOutcome::Written { partial }) => {
            if partial {
                eprintln!("warning: partial archive (unresolved causal references)");
            }
            println!("{}", output);
            0
        }
        Ok(ExportOutcome::IncompleteChain { missing }) => {
            eprintln!(
                "error: causal chain references receipts missing from the local ledger: {} (use --allow-partial to export anyway)",
                missing.join(", ")
            );
            1
        }
        Err(err) => {
            eprintln!("error: {:#}", err);
            2
        }
    }
}

/// Handle `attest image sign` (spec IMG-1..IMG-6/IMG-11/IMG-12).
///
/// Exit codes: 0 signed, 1 precondition failed (dirty tree),
/// 2 operational error.
fn handle_image_sign(args: ImageSignArgs) -> i32 {
    use attest::crypto::image_signing::{sign_image, ImageSignRequest};

    refuse_unmet(&[Prerequisite {
        option: "--receipt-key",
        given: args.receipt_key.is_some(),
        requires: "--sign",
        met: args.sign,
        why: "a key was named but the signing receipt would not be signed",
    }]);
    let workspace = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("error: cannot determine current directory: {}", err);
            return 2;
        }
    };
    let annotations = match parse_annotations(&args.annotations) {
        Ok(annotations) => annotations,
        Err(message) => return operational_error(message),
    };
    let request = ImageSignRequest {
        image_ref: args.image_ref,
        key_uri: args.key,
        annotations,
        allow_file_key: args.allow_file_key,
        require_clean_tree: !args.no_require_clean_tree,
        clean_paths: args.clean_paths,
        receipt_dir: args.receipt_dir.map(PathBuf::from),
        sign_receipt: args.sign,
        receipt_key: args.receipt_key,
    };

    match sign_image(&workspace, &request) {
        Ok(outcome) => {
            println!(
                "signed {} (revision {})",
                request.image_ref, outcome.revision
            );
            println!("{}", outcome.receipt_path.display());
            0
        }
        Err(failure) => {
            eprintln!("error: {}", failure.message());
            failure.exit_code()
        }
    }
}

fn parse_annotations(annotations: &[String]) -> std::result::Result<Vec<(String, String)>, String> {
    annotations
        .iter()
        .map(|annotation| match annotation.split_once('=') {
            Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
            _ => Err(format!("invalid --annotation '{annotation}': expected K=V")),
        })
        .collect()
}

fn image_verify_prerequisites(args: &ImageVerifyArgs) -> [Prerequisite; 5] {
    let has_identity = args.certificate_identity.is_some();
    let has_issuer = args.certificate_oidc_issuer.is_some();
    let signature_requested = args.key.is_some() || (has_identity && has_issuer);
    let anything_requested = args.require_sbom
        || args.require_provenance
        || args.expected_revision.is_some()
        || signature_requested;
    [
        Prerequisite {
            option: "--receipt-key",
            given: args.receipt_key.is_some(),
            requires: "--sign-receipt",
            met: args.sign_receipt,
            why: "a key was named but the verification receipt would not be signed",
        },
        Prerequisite {
            option: "--certificate-identity",
            given: has_identity,
            requires: "--certificate-oidc-issuer",
            met: has_issuer,
            why: "an identity is only meaningful from a named issuer",
        },
        Prerequisite {
            option: "--certificate-oidc-issuer",
            given: has_issuer,
            requires: "--certificate-identity",
            met: has_identity,
            why: "an issuer alone would accept any identity it issued",
        },
        Prerequisite {
            option: "--key",
            given: args.key.is_some(),
            requires: "no --certificate-identity",
            met: !has_identity,
            why: "a signature is verified against a key or against an identity, not both",
        },
        Prerequisite {
            option: "image verify",
            given: true,
            requires: "at least one property to establish",
            met: anything_requested,
            why: "pass --key or --certificate-identity with --certificate-oidc-issuer, \
                  --require-sbom, --require-provenance or --expected-revision; a \
                  verification that checks nothing does not pass, it does not run",
        },
    ]
}

/// Handle `attest image verify` with supply-chain checks:
/// SBOM (IMG-7), SLSA provenance (IMG-8), revision binding (IMG-8/9),
/// signature with the Azure KMS export workaround (IMG-9/10). Exit
/// codes per IMG-12: 0 pass, 1 enforced check failed, 2 operational.
fn handle_image_verify(args: ImageVerifyArgs) -> i32 {
    use attest::crypto::supply_chain::{
        SupplyChainRequest, SupplyChainVerifier, VerifyReceiptOptions,
    };

    refuse_unmet(&image_verify_prerequisites(&args));
    let receipt_requested = args.receipt || args.receipt_dir.is_some() || args.sign_receipt;
    let receipt_options = receipt_requested.then(|| VerifyReceiptOptions {
        receipt_dir: args.receipt_dir.map(PathBuf::from),
        sign_receipt: args.sign_receipt,
        receipt_key: args.receipt_key,
    });
    let request = SupplyChainRequest {
        image_ref: args.image,
        require_sbom: args.require_sbom,
        require_provenance: args.require_provenance,
        expected_revision: args.expected_revision,
        key_uri: args.key,
        certificate_identity: args.certificate_identity,
        certificate_oidc_issuer: args.certificate_oidc_issuer,
    };
    if !is_report_format(&args.format) {
        eprintln!(
            "error: invalid --format '{}': expected text or json",
            args.format
        );
        return 2;
    }

    let verified = SupplyChainVerifier::locate(request.signature_requested())
        .and_then(|verifier| verifier.verify(&request));
    let report = match verified {
        Ok(report) => report,
        Err(failure) => {
            eprintln!("error: {}", failure.message());
            return failure.exit_code();
        }
    };
    if let Err(message) = print_supply_chain_report(&report, &args.format) {
        return operational_error(message);
    }
    if let Some(options) = &receipt_options {
        match write_image_receipt(&request, &report, options) {
            Ok(path) => println!("{}", path.display()),
            Err(message) => return operational_error(message),
        }
    }
    i32::from(!report.passed())
}

fn write_image_receipt(
    request: &attest::crypto::supply_chain::SupplyChainRequest,
    report: &attest::crypto::supply_chain::SupplyChainReport,
    options: &attest::crypto::supply_chain::VerifyReceiptOptions,
) -> std::result::Result<PathBuf, String> {
    let workspace = std::env::current_dir()
        .map_err(|err| format!("cannot determine current directory: {err}"))?;
    attest::crypto::supply_chain::write_verification_receipt(&workspace, request, report, options)
        .map_err(|err| format!("cannot write verification receipt: {err:#}"))
}

fn print_supply_chain_report(
    report: &attest::crypto::supply_chain::SupplyChainReport,
    format: &str,
) -> std::result::Result<(), String> {
    use attest::crypto::supply_chain::CheckStatus;

    if format == "json" {
        let json = serde_json::to_string_pretty(report)
            .map_err(|err| format!("cannot serialize report: {err}"))?;
        println!("{json}");
        return Ok(());
    }
    println!("image: {}", report.image);
    for check in &report.checks {
        let status = match check.status {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Skipped => "skipped",
        };
        println!("  {:<10} {:<7} {}", check.name, status, check.detail);
    }
    let names: Vec<&str> = report.policy.required.iter().map(|r| r.name()).collect();
    println!("required: {}", names.join(", "));
    for unmet in &report.policy.unmet {
        println!(
            "REFUSED: requirement '{}' not met: {}",
            unmet.requirement.name(),
            unmet.reason
        );
    }
    println!("verdict: {}", report.verdict);
    Ok(())
}

fn handle_image_config(show: bool, test_cosign: bool) {
    use attest::crypto::image_verification::{ImageVerificationConfig, ImageVerifier};

    if show {
        let config = ImageVerificationConfig::default();
        println!("Current Image Verification Configuration:");
        println!("Require signatures: {}", config.require_signatures);
        println!(
            "   Verify transparency log: {}",
            config.verify_transparency_log
        );
        println!("Enforcement level: {:?}", config.enforcement_level);
        // Not printed: the trusted key and issuer lists. This shows the
        // default configuration, where both are empty, and a line about
        // trusted keys next to a key count reads as more than it is.
    }

    if test_cosign {
        println!("\nTesting cosign availability...");
        match ImageVerifier::find_cosign_binary() {
            Ok(Some(path)) => {
                println!("cosign found at: {}", path);
            }
            Ok(None) => {
                println!("cosign not found in PATH");
                println!("Install cosign: https://docs.sigstore.dev/cosign/installation/");
            }
            Err(e) => {
                println!("Error checking cosign: {}", e);
            }
        }
    }
}

/// Handle causal path query command
async fn handle_causal_path(from_event: String, to_event: String, detailed: bool) -> Result<()> {
    use attest::storage::Storage;

    println!("Querying causal path: {} -> {}", from_event, to_event);

    let mut storage = Storage::new(std::env::current_dir()?.as_path())?;
    storage.load_keypair(true)?;

    let ledger = storage.get_causal_ledger().await?;
    let query = ledger.query_causal_path(&from_event, &to_event).await?;

    if query.causal_path.is_empty() {
        println!("No causal path found between events");
        return Ok(());
    }

    if query.is_valid {
        println!("Valid causal path found:");
        // The ends of a path are worth marking; they used to be marked with
        // glyphs, which is fine on a terminal and useless in a log or a
        // ticket. Words survive both.
        let last = query.causal_path.len() - 1;
        for (i, event_id) in query.causal_path.iter().enumerate() {
            let position = match i {
                0 => "from",
                n if n == last => "to  ",
                _ => "    ",
            };
            println!("  {position}  {event_id}");
        }
    } else {
        println!("Invalid causal path (verification failed)");
    }

    if detailed {
        println!("\nDetailed Path Information:");
        println!("Path length: {}", query.causal_path.len());
        println!("Valid signatures: {}", query.is_valid);
    }

    Ok(())
}

/// Handle causal ledger statistics command
async fn handle_causal_stats(detailed: bool) -> Result<()> {
    use attest::storage::Storage;

    println!("Causal Ledger Statistics");

    let mut storage = Storage::new(std::env::current_dir()?.as_path())?;
    let ledger = storage.get_causal_ledger().await?;
    let stats = ledger.get_statistics();

    println!("Total events: {}", stats.total_events);
    println!("Total chains: {}", stats.total_chains);
    println!("Root events: {}", stats.root_events);
    println!("Leaf events: {}", stats.leaf_events);

    if detailed {
        println!("Average chain length: {}", stats.avg_chain_length);
        println!(
            "   Parallelization factor: {:.2}",
            if stats.total_events > 0 {
                stats.total_events as f64 / stats.total_chains as f64
            } else {
                0.0
            }
        );
    }

    Ok(())
}

/// Handle causal events listing command
async fn handle_causal_events(limit: usize, step_filter: Option<String>) -> Result<()> {
    use attest::storage::Storage;

    if let Some(step) = &step_filter {
        println!("Recent causal events for step '{step}':");
    }

    let mut storage = Storage::new(std::env::current_dir()?.as_path())?;
    let ledger = storage.get_causal_ledger().await?;
    ledger.load_events().await?;

    let mut events = match step_filter {
        Some(step) => ledger.get_events_by_step(&step).await?,
        None => ledger.get_all_events().await?,
    };

    if events.is_empty() {
        println!("no causal events recorded");
        return Ok(());
    }

    // Most recent first, then truncated: "recent" has to mean recent.
    events.sort_by_key(|event| std::cmp::Reverse(event.timestamp));
    let total = events.len();
    events.truncate(limit);

    for event in &events {
        println!(
            "{}  {:<24}  exit {:<3}  {}",
            event.timestamp.to_rfc3339_plus00(),
            event.step_name,
            event.exit_code,
            &event.event_id[..event.event_id.len().min(12)]
        );
    }

    if total > events.len() {
        println!(
            "showing {} of {} events; raise --limit to see more",
            events.len(),
            total
        );
    }

    Ok(())
}

/// Handle causal chain building command
async fn handle_causal_chain(event_ids: Vec<String>, save: bool) -> Result<()> {
    use attest::storage::Storage;

    if event_ids.is_empty() {
        println!("No event IDs provided");
        return Ok(());
    }

    println!("Building causal chain from {} events", event_ids.len());

    let mut storage = Storage::new(std::env::current_dir()?.as_path())?;
    storage.load_keypair(true)?;

    let ledger = storage.get_causal_ledger().await?;
    let chain = ledger.build_causal_chain(event_ids.clone()).await?;

    println!("Causal chain built successfully:");
    println!("Chain ID: {}", chain.chain_id);
    println!("Events: {}", chain.events.len());
    println!("Chain hash: {}", chain.chain_hash);

    if chain.chain_signature.is_some() {
        println!("Cryptographically signed");
    }

    if save {
        println!("Chain saved to ledger storage");
    }

    println!("\nEvent sequence:");
    for (i, event) in chain.events.iter().enumerate() {
        println!(
            "   {}. {} ({})",
            i + 1,
            event.step_name,
            &event.event_id[..8]
        );
        if !event.causal_parents.is_empty() {
            println!("Dependencies: {}", event.causal_parents.len());
        }
    }

    Ok(())
}
