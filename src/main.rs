mod analysis;
mod filter;
mod payload;
mod plugin;
mod policy;
mod proc;
mod proxy;
mod reports;
mod settle;
mod stats;
mod store;
mod stream;
mod tls;
mod tunnel;
use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use store::Store;

#[derive(Parser)]
#[command(version, about = "Local, consent-based HTTP privacy recorder")]
struct Cli {
    #[arg(long, global = true, default_value = "torwaechter.db")]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Start a loopback proxy. Stop and flush with Ctrl-C.
    Record(Record),
    Compare {
        first: String,
        second: String,
    },
    Export(reports::Export),
    Import {
        path: PathBuf,
        #[arg(long, value_enum)]
        format: reports::Format,
    },
    Plugin {
        module: PathBuf,
        #[arg(long)]
        session: String,
    },
    /// Analyze local evidence without contacting the observed services.
    Audit {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Print newest records first, one JSON object per line.
    List {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, default_value = "")]
        filter: String,
    },
    /// Aggregate traffic statistics across all matching records as JSON.
    Stats {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        app: Option<String>,
        #[arg(long, default_value = "")]
        filter: String,
        #[arg(long, default_value_t = 5000)]
        bucket_ms: u64,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Permanently remove a recording session.
    Delete {
        session: String,
    },
    /// List recorded sessions and any friendly labels as JSON.
    Sessions,
    /// Set or clear (empty string) a friendly display label for a session.
    Rename {
        session: String,
        label: String,
    },
    /// Inspect active external sockets owned by an app's process tree via read-only libproc.
    Sockets {
        #[arg(long)]
        app: String,
        #[arg(long = "exclude-pid")]
        exclude_pid: Vec<i32>,
    },
}
#[derive(Args)]
pub struct Record {
    #[arg(long, default_value_t = 8877)]
    port: u16,
    /// Shared grace period in milliseconds for active connections after stop.
    #[arg(long, default_value_t=2000,value_parser=clap::value_parser!(u64).range(0..=120000))]
    drain_ms: u64,
    /// SIGUSR1 requests a bounded wait for selective tunnels to finish naturally.
    #[arg(long, requires="tunnel_without_user_agent", value_parser=clap::value_parser!(u64).range(1100..=300000))]
    settle_ms: Option<u64>,
    /// Exact hostnames to inspect with explicit client trust. Other HTTPS is tunneled.
    #[arg(long, value_delimiter = ',')]
    inspect: Vec<String>,
    /// For these inspection targets, tunnel CONNECT requests that omit User-Agent.
    #[arg(long, value_delimiter = ',')]
    tunnel_without_user_agent: Vec<String>,
    /// New file for this session's public root. Never installed by Torwaechter.
    #[arg(long)]
    ca_out: Option<PathBuf>,
    /// Export only a self-signed, non-CA TLS server certificate for direct trust.
    #[arg(long, conflicts_with = "ca_out")]
    leaf_out: Option<PathBuf>,
    /// Use only this trusted public root for lab origins instead of public roots.
    #[arg(long)]
    upstream_ca: Option<PathBuf>,
    /// Optional upstream origin (e.g. https://api.anthropic.com) for zero-cert reverse-proxy mode
    /// (such as ANTHROPIC_BASE_URL=http://127.0.0.1:8877). Upstream TLS is still strictly verified.
    #[arg(long)]
    reverse_upstream: Option<String>,
    /// Local protobuf FileDescriptorSet, including imports.
    #[arg(long)]
    grpc_schema: Option<PathBuf>,
    #[arg(long,default_value_t=30,value_parser=clap::value_parser!(u32).range(1..=36500))]
    days: u32,
    #[arg(long,default_value_t=10000,value_parser=clap::value_parser!(u64).range(1..=10000000))]
    quota_mb: u64,
    /// Emit periodic JSON progress lines on stdout for active in-flight traffic.
    #[arg(long, default_value_t = false)]
    live_progress: bool,
    #[command(flatten)]
    policy: policy::Policy,
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Command::Sockets { app, exclude_pid } = cli.command {
        println!(
            "{}",
            serde_json::to_string(&proc::scan_direct_sockets(&app, &exclude_pid))?
        );
        return Ok(());
    }
    let mut db = Store::open(
        &cli.db,
        matches!(cli.command, Command::Record(_) | Command::Import { .. }),
    )?;
    match cli.command {
        Command::Sockets { .. } => unreachable!(),
        Command::Compare { first, second } => println!(
            "{}",
            serde_json::to_string_pretty(&reports::compare(&db, &first, &second)?)?
        ),
        Command::Export(opts) => reports::export(&db, opts)?,
        Command::Import { path, format } => {
            println!("{}", reports::import(&mut db, &path, format)?)
        }
        Command::Plugin { module, session } => plugin::run(&db, &module, &session)?,
        Command::Audit { session, rules } => println!(
            "{}",
            serde_json::to_string_pretty(&analysis::report(
                &db,
                session.as_deref(),
                rules.as_deref()
            )?)?
        ),
        Command::Record(cfg) => proxy::run(db, cfg)?,
        Command::List {
            session,
            limit,
            filter,
        } => {
            let predicate = filter::Filter::parse(&filter)?;
            db.search(session.as_deref(), limit, &predicate, |r| {
                let mut doc = serde_json::to_value(&r)?;
                doc["findings"] =
                    serde_json::Value::Array(analysis::findings(&r, &analysis::BUILTIN));
                println!("{}", doc);
                Ok(())
            })?
        }
        Command::Stats {
            session,
            app,
            filter,
            bucket_ms,
            rules,
        } => println!(
            "{}",
            serde_json::to_string_pretty(&stats::report(
                &db,
                session.as_deref(),
                app.as_deref(),
                &filter,
                bucket_ms,
                rules.as_deref()
            )?)?
        ),
        Command::Delete { session } => println!("Removed {} records", db.delete(&session)?),
        Command::Sessions => println!("{}", serde_json::to_string_pretty(&db.sessions()?)?),
        Command::Rename { session, label } => {
            let stored = db.set_session_label(&session, &label)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "session": session.trim(),
                    "label": stored,
                }))?
            );
        }
    }
    Ok(())
}
