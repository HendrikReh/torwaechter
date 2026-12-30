mod analysis;
mod filter;
mod plugin;
mod policy;
mod proxy;
mod reports;
mod store;
mod stream;
mod tls;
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
    /// Permanently remove a recording session.
    Delete {
        session: String,
    },
}
#[derive(Args)]
pub struct Record {
    #[arg(long, default_value_t = 8877)]
    port: u16,
    /// Exact hostnames to inspect with explicit client trust. Other HTTPS is tunneled.
    #[arg(long, value_delimiter = ',')]
    inspect: Vec<String>,
    /// New file for this session's public root. Never installed by Torwaechter.
    #[arg(long)]
    ca_out: Option<PathBuf>,
    /// Use only this trusted public root for lab origins instead of public roots.
    #[arg(long)]
    upstream_ca: Option<PathBuf>,
    #[arg(long,default_value_t=30,value_parser=clap::value_parser!(u32).range(1..=36500))]
    days: u32,
    #[arg(long,default_value_t=10000,value_parser=clap::value_parser!(u64).range(1..=10000000))]
    quota_mb: u64,
    #[command(flatten)]
    policy: policy::Policy,
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut db = Store::open(
        &cli.db,
        matches!(cli.command, Command::Record(_) | Command::Import { .. }),
    )?;
    match cli.command {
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
            let mut printed = 0;
            db.visit(
                session.as_deref(),
                if filter.is_empty() { limit } else { u32::MAX },
                |r| {
                    if printed >= limit || !predicate.matches(&r) {
                        return Ok(());
                    }
                    printed += 1;
                    let mut doc = serde_json::to_value(&r)?;
                    doc["findings"] =
                        serde_json::Value::Array(analysis::findings(&r, &analysis::BUILTIN));
                    println!("{}", doc);
                    Ok(())
                },
            )?
        }
        Command::Delete { session } => println!("Removed {} records", db.delete(&session)?),
    }
    Ok(())
}
