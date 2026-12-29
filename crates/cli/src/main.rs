use clap::{Parser, Subcommand};
use ingall_core::{
    Direction, FlowContext, IpcCommand, IpcRequestEnvelope, IpcResponseEnvelope, Protocol,
    RuleAction, RuleMatch, RuleScope, API_VERSION,
};
use std::net::IpAddr;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

#[derive(Debug, Parser)]
#[command(name = "ingall", version, about = "Ingall Firewall CLI")]
struct Cli {
    #[cfg_attr(unix, arg(long, default_value = "/tmp/ingalld.sock"))]
    #[cfg_attr(windows, arg(long, default_value = r"\\.\pipe\ingalld"))]
    socket: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show daemon status, capabilities, and active policy summary
    Status,
    /// Run a health & policy verification probe against ingalld
    Probe,
    /// List known applications or toggle app isolation
    Apps {
        #[arg(long)]
        isolate: Option<String>,
        #[arg(long)]
        unisolate: Option<String>,
    },
    /// Manage firewall rules
    Rules {
        #[command(subcommand)]
        action: Option<RuleSubcommand>,
    },
    /// View or clear blocked alert events
    Alerts {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        clear: bool,
    },
    /// List host listening ports
    Ports,
    /// Show hourly bandwidth usage
    Usage {
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// Inspect native OS firewall inventory & coexistence state
    NativeFirewall,
    /// Engage or disengage Panic Killswitch
    Panic {
        /// on | off
        state: String,
    },
    /// List currently active flows
    Flows,
    /// List pending interactive ask prompts
    Prompts,
    /// Run deterministic Threat Sweep heuristics
    Sweep,
    /// Export current settings and rules as JSON
    Export,
    /// Inspect rule mutation journal
    Journal {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Inspect daemon diagnostics and redacted recent logs
    Diagnostics,
    /// Dry-run a flow against the compiled policy
    DryRun {
        #[arg(long)]
        ip: IpAddr,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long, default_value = "outbound")]
        dir: String,
        #[arg(long)]
        app_id: Option<String>,
        #[arg(long)]
        host: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum RuleSubcommand {
    List,
    Add {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 50)]
        priority: i32,
        #[arg(long, default_value = "block")]
        action: String,
        #[arg(long, default_value = "outbound")]
        dir: String,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long)]
        cidr: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        app_id: Option<String>,
    },
    Toggle {
        id: String,
        state: String,
    },
    Delete {
        id: String,
    },
}

async fn send_ipc(
    socket: &PathBuf,
    command: IpcCommand,
) -> Result<IpcResponseEnvelope, Box<dyn std::error::Error>> {
    let req = IpcRequestEnvelope {
        api_version: API_VERSION.to_string(),
        request_id: "cli-1".to_string(),
        command,
    };

    #[cfg(unix)]
    {
        let stream = UnixStream::connect(socket).await.map_err(|e| {
            format!(
                "Failed to connect to ingalld at {} (is ingalld running?): {e}",
                socket.display()
            )
        })?;
        roundtrip(stream, req).await
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        let name = socket.to_string_lossy().to_string();
        let name = if name.starts_with(r"\\.\pipe\") {
            name
        } else {
            format!(r"\\.\pipe\{name}")
        };
        let stream = ClientOptions::new().open(&name).map_err(|e| {
            format!("Failed to connect to ingalld at {name} (is ingalld running?): {e}")
        })?;
        roundtrip(stream, req).await
    }
}

async fn roundtrip<S>(
    stream: S,
    req: IpcRequestEnvelope,
) -> Result<IpcResponseEnvelope, Box<dyn std::error::Error>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut encoded = serde_json::to_string(&req)?;
    encoded.push('\n');
    write_half.write_all(encoded.as_bytes()).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let resp: IpcResponseEnvelope = serde_json::from_str(line.trim())?;
    Ok(resp)
}

fn parse_proto(s: &str) -> Protocol {
    match s.to_ascii_lowercase().as_str() {
        "udp" => Protocol::Udp,
        "any" => Protocol::Any,
        _ => Protocol::Tcp,
    }
}

fn parse_dir(s: &str) -> Direction {
    match s.to_ascii_lowercase().as_str() {
        "inbound" => Direction::Inbound,
        "both" => Direction::Both,
        _ => Direction::Outbound,
    }
}

fn parse_action(s: &str) -> RuleAction {
    match s.to_ascii_lowercase().as_str() {
        "allow" => RuleAction::Allow,
        "ask" => RuleAction::Ask,
        _ => RuleAction::Block,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let cmd = match cli.command {
        Commands::Status | Commands::Probe => IpcCommand::GetStatus,
        Commands::Apps { isolate, unisolate } => {
            if let Some(app_id) = isolate {
                IpcCommand::SetAppIsolation {
                    app_id,
                    isolated: true,
                }
            } else if let Some(app_id) = unisolate {
                IpcCommand::SetAppIsolation {
                    app_id,
                    isolated: false,
                }
            } else {
                IpcCommand::ListApps
            }
        }
        Commands::Rules { action } => match action.unwrap_or(RuleSubcommand::List) {
            RuleSubcommand::List => IpcCommand::ListRules,
            RuleSubcommand::Add {
                name,
                priority,
                action,
                dir,
                domain,
                ip,
                cidr,
                port,
                app_id,
            } => {
                let scope = if domain.is_some() {
                    RuleScope::Domain
                } else if cidr.is_some() {
                    RuleScope::Cidr
                } else if ip.is_some() {
                    RuleScope::Ip
                } else if app_id.is_some() {
                    RuleScope::App
                } else if port.is_some() {
                    RuleScope::Port
                } else {
                    RuleScope::Global
                };
                IpcCommand::CreateRule {
                    name,
                    priority,
                    scope,
                    action: parse_action(&action),
                    direction: parse_dir(&dir),
                    match_criteria: RuleMatch {
                        app_id,
                        domain,
                        ip,
                        cidr,
                        port,
                        ..Default::default()
                    },
                }
            }
            RuleSubcommand::Toggle { id, state } => IpcCommand::ToggleRule {
                rule_id: id,
                enabled: state.eq_ignore_ascii_case("on") || state.eq_ignore_ascii_case("true"),
            },
            RuleSubcommand::Delete { id } => IpcCommand::DeleteRule { rule_id: id },
        },
        Commands::Alerts { limit, clear } => {
            if clear {
                IpcCommand::ClearAlerts
            } else {
                IpcCommand::ListAlerts { limit }
            }
        }
        Commands::Ports => IpcCommand::ListPorts,
        Commands::Usage { hours } => IpcCommand::ListUsage { hours },
        Commands::NativeFirewall => IpcCommand::GetNativeFirewall,
        Commands::Panic { state } => IpcCommand::SetPanic {
            enabled: state.eq_ignore_ascii_case("on") || state.eq_ignore_ascii_case("true"),
        },
        Commands::Flows => IpcCommand::ListActiveFlows,
        Commands::Prompts => IpcCommand::ListPendingPrompts,
        Commands::Sweep => IpcCommand::RunThreatSweep,
        Commands::Export => IpcCommand::ExportPolicy,
        Commands::Journal { limit } => IpcCommand::ListJournal { limit },
        Commands::Diagnostics => IpcCommand::GetDiagnostics,
        Commands::DryRun {
            ip,
            port,
            proto,
            dir,
            app_id,
            host,
        } => IpcCommand::DryRunFlow {
            flow: FlowContext {
                flow_id: "dry-run".into(),
                direction: parse_dir(&dir),
                protocol: parse_proto(&proto),
                dest_ip: ip,
                dest_port: port,
                dest_host: host,
                country: None,
                pid: std::process::id(),
                ppid: 1,
                app_id,
                bundle_id: None,
                ancestor_app_ids: vec![],
                is_loopback: ip.is_loopback(),
                is_dhcp_ndp: false,
            },
        },
    };

    let resp = send_ipc(&cli.socket, cmd).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    if !resp.ok {
        std::process::exit(1);
    }
    Ok(())
}
