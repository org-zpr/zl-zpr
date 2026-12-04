use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(version = build_info::build_version!(), about = "This program controls the RPC calls to the ZPR Packet Handler\nRun without a command to enter CLI mode", long_about = None)]
pub struct CmdlineArgs {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Path to the Packet Handler's management socket. Default: the per-user
    /// socket for your uid when a server answers there, else the shared
    /// socket (zipline#39).
    #[arg(long, short = 'p')]
    pub socket: Option<PathBuf>,
}

#[derive(Parser, Debug)]
#[command(multicall = true)]
pub struct CliCommand {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    Echo,
    /// Display or reset counters
    Counters {
        #[arg(long, short = 'r')]
        /// Reset counters
        reset: bool,
    },
    #[command(arg_required_else_help = true)]
    /// Connect to the Packet Handler for periodic counter updates
    Watch {
        #[arg(required = true)]
        /// How frequently to receive updates
        interval: u64,
    },
    #[command(arg_required_else_help = true)]
    /// Start performance sampling (currently not functional)
    PerfSample {
        #[arg(required = true)]
        /// How long the sampling should run
        duration: u64,

        #[arg(required = true)]
        /// How frequently packets should be injected
        frequency: u64,
    },
    /// Set up or tear down packet captures
    Capture(CaptureArgs),
    /// Change link state
    Link(LinkArgs),
    /// Show the visas this Zode holds (never their key material)
    Visa(VisaArgs),
    /// Change the log level of a Zode
    /// Format: logging [<level>=<target>]*
    /// There must be at least level, target pair
    /// The options for targets are:
    ///     all, capture, datapath, flow_mgmt, link_state,
    ///     mgmt_events, net_os, peer_mgmt, reporting, rpc,
    ///     startup, visa_mgmt, zdp
    /// The options for levels are:
    ///     OFF, ERROR, WARN, INFO, DEBUG, TRACE
    Logging {
        #[arg(required = true, value_delimiter = ' ', num_args = 1.., value_parser = parse_key_val, verbatim_doc_comment)]
        logs: Vec<(String, String)>,
    },
    /// Exit the CLI
    Quit,
    /// Print the TUN interface ph uses and its ZPR address(es).
    ///
    /// Line 1 is the interface name (e.g. `tun0`, or the kernel-assigned
    /// `utun7` on macOS); each further line is one ZPR address confirmed on
    /// that interface.
    Tun,
    /// Log this Zode in (you, on this machine), authenticating
    /// interactively, then exit reporting the outcome.
    ///
    /// The login lasts until it expires, because nothing is left to renew
    /// it silently; use `auth-agent` for that.
    ///
    /// For scripts and CI: it blocks until the login succeeds or fails and
    /// says which through its exit code (2 declined, 3 timeout, 4 IdP
    /// unreachable, 5 visa service rejected the token, 6 policy denied).
    #[command(verbatim_doc_comment)]
    Connect {
        /// Print authentication URLs instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Log this Zode in and stay resident serving its authentication
    /// requests. This is how a human logs in.
    ///
    /// The browser opens once, and the process then runs until interrupted
    /// (Ctrl-C). `login-status` reports the login and its expiry.
    ///
    /// Keeping this process resident is what makes silent renewal happen:
    /// when a renewal comes due, the packet handler asks this agent for a
    /// fresh credential and it is served from the refresh token held in
    /// memory, with no browser. If the visa service drops the login (a
    /// reconnect or restart), it asks you to log in again.
    ///
    /// Under sudo, pass --no-browser and paste the printed URL into your own
    /// browser: a root process cannot usefully open one.
    #[command(verbatim_doc_comment)]
    AuthAgent {
        /// Print authentication URLs instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Log out the user logged in on this Zode. The machine stays connected.
    Logout,
    /// Show who is logged in on this Zode: the state, the identity
    /// provider, the time left, whether an auth agent is registered, and
    /// the last failure.
    LoginStatus,
    /// Debug: run the OIDC relying-party login flow standalone and print the
    /// resulting id_token to stdout
    #[command(hide = true, arg_required_else_help = true)]
    OidcLogin {
        /// OIDC issuer URL
        #[arg(long)]
        issuer: String,
        /// OAuth client id
        #[arg(long)]
        client_id: String,
        /// OAuth client secret (confidential clients only)
        #[arg(long)]
        client_secret: Option<String>,
        /// Scopes to request (comma-separated)
        #[arg(long, value_delimiter = ',', default_value = "openid")]
        scopes: Vec<String>,
        /// Nonce to bind into the id_token
        #[arg(long)]
        nonce: String,
        /// Print the authorization URL instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
}

#[derive(Debug, Args)]
#[command(flatten_help = true)]
pub struct CaptureArgs {
    #[command(subcommand)]
    pub command: CaptureCommands,
}

#[derive(Debug, Subcommand)]
pub enum CaptureCommands {
    /// Set a capture file
    SetFile {
        #[arg(required = true)]
        file_path: String,
    },
    /// Close a capture file
    CloseFile,
    /// Set a BPF to filter captured packets
    SetProgram {
        #[arg(required = true, default_value = "link[0] == 1 or link[0] == 0")]
        program: String,
    },
    /// Delete any set BPF
    DeleteProgram,
    /// Flush any outstanding packets to the capture file
    FlushFile,
    #[command(arg_required_else_help = true)]
    /// Create a temporary packet capture
    Sequence {
        file_path: String,
        /// Duration in seconds
        duration: u64,
        #[arg(default_value = "link[0] == 1 or link[0] == 0")]
        program: String,
    },
}

#[derive(Debug, Args)]
#[command(flatten_help = true)]
pub struct LinkArgs {
    #[command(subcommand)]
    pub command: LinkCommands,
}

#[derive(Debug, Subcommand)]
pub enum LinkCommands {
    /// Show the Zode links by peer, then the refused ones; `--connections`
    /// lists every connection, and an ID shows one connection
    Show {
        id: Option<u32>,
        /// List every connection by link ID instead
        #[arg(long, conflicts_with = "id")]
        connections: bool,
    },
    /// Start a link
    Start { id: u32 },
    /// Stop a link
    Stop { id: u32 },
    /// Reset a link
    Reset { id: u32 },
}

#[derive(Debug, Args)]
#[command(flatten_help = true)]
pub struct VisaArgs {
    #[command(subcommand)]
    pub command: VisaCommands,
}

#[derive(Debug, Subcommand)]
pub enum VisaCommands {
    /// Show one line per held visa, or one visa in detail
    Show { id: Option<u64> },
}

fn parse_key_val(s: &str) -> Result<(String, String), String> {
    let key_val: Vec<&str> = s.split("=").collect();
    match key_val.len() {
        2 => {
            return Ok((key_val[0].to_string(), key_val[1].to_uppercase()));
        }
        1 => {
            return Ok(("all".to_string(), key_val[0].to_uppercase()));
        }
        _ => Err(format!("Invalid key-value pair")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `auth-agent --no-browser` must parse, setting the flag
    /// (zipline#20).
    #[test]
    fn auth_agent_accepts_no_browser_flag() {
        let parsed = CmdlineArgs::try_parse_from(["ph-cli", "auth-agent", "--no-browser"]);
        match parsed {
            Ok(CmdlineArgs {
                command: Some(Commands::AuthAgent { no_browser }),
                ..
            }) => {
                assert!(no_browser);
            }
            other => panic!("auth-agent should accept --no-browser: {other:?}"),
        }
    }

    /// Without the flag, `auth-agent` still parses with the flag defaulting
    /// off.
    #[test]
    fn auth_agent_parses_without_no_browser_flag() {
        let parsed = CmdlineArgs::try_parse_from(["ph-cli", "auth-agent"]);
        match parsed {
            Ok(CmdlineArgs {
                command: Some(Commands::AuthAgent { no_browser }),
                ..
            }) => {
                assert!(!no_browser, "--no-browser must default off");
            }
            other => panic!("auth-agent without --no-browser should parse: {other:?}"),
        }
    }

    /// `ph-cli tun` parses to `Commands::Tun` (zipline#202).
    #[test]
    fn tun_subcommand_parses() {
        let parsed = CmdlineArgs::try_parse_from(["ph-cli", "tun"]);
        assert!(
            matches!(
                parsed,
                Ok(CmdlineArgs {
                    command: Some(Commands::Tun),
                    ..
                })
            ),
            "`ph-cli tun` should parse to Commands::Tun: {parsed:?}"
        );
    }

    /// zl-zipline#234: `connect` and `auth-agent` take no link id (they
    /// log the Zode in), so a link id is refused; `link configure` is gone.
    #[test]
    fn connect_and_auth_agent_take_no_link_id() {
        for args in [
            vec!["ph-cli", "connect"],
            vec!["ph-cli", "connect", "--no-browser"],
            vec!["ph-cli", "auth-agent"],
            vec!["ph-cli", "auth-agent", "--no-browser"],
        ] {
            let parsed = CmdlineArgs::try_parse_from(&args).expect("parses");
            assert!(
                matches!(
                    parsed.command,
                    Some(Commands::Connect { .. } | Commands::AuthAgent { .. })
                ),
                "{args:?}"
            );
        }
        for args in [
            vec!["ph-cli", "connect", "3"],
            vec!["ph-cli", "auth-agent", "3"],
            vec!["ph-cli", "link", "configure", "3"],
        ] {
            assert!(CmdlineArgs::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    /// zl-zipline#233: `logout` and `login-status` parse.
    #[test]
    fn logout_and_login_status_parse() {
        assert!(matches!(
            CmdlineArgs::try_parse_from(["ph-cli", "logout"])
                .unwrap()
                .command,
            Some(Commands::Logout)
        ));
        assert!(matches!(
            CmdlineArgs::try_parse_from(["ph-cli", "login-status"])
                .unwrap()
                .command,
            Some(Commands::LoginStatus)
        ));
    }

    /// zl-zipline#321: `link show` parses by peer (no argument), with
    /// `--connections`, and with a link ID; `--connections` takes no ID.
    #[test]
    fn link_show_parses_by_peer_connections_and_id() {
        for (args, want_id, want_connections) in [
            (vec!["ph-cli", "link", "show"], None, false),
            (vec!["ph-cli", "link", "show", "--connections"], None, true),
            (vec!["ph-cli", "link", "show", "3"], Some(3), false),
        ] {
            match CmdlineArgs::try_parse_from(&args).map(|parsed| parsed.command) {
                Ok(Some(Commands::Link(LinkArgs {
                    command: LinkCommands::Show { id, connections },
                }))) => {
                    assert_eq!(id, want_id, "{args:?}");
                    assert_eq!(connections, want_connections, "{args:?}");
                }
                other => panic!("{args:?} should parse to link show: {other:?}"),
            }
        }
        assert!(
            CmdlineArgs::try_parse_from(["ph-cli", "link", "show", "3", "--connections"]).is_err()
        );
    }

    /// zl-zipline#321: `visa show` parses with and without a visa ID.
    #[test]
    fn visa_show_parses_with_and_without_an_id() {
        for (args, want) in [
            (vec!["ph-cli", "visa", "show"], None),
            (vec!["ph-cli", "visa", "show", "7000"], Some(7000)),
        ] {
            match CmdlineArgs::try_parse_from(&args).map(|parsed| parsed.command) {
                Ok(Some(Commands::Visa(VisaArgs {
                    command: VisaCommands::Show { id },
                }))) => assert_eq!(id, want, "{args:?}"),
                other => panic!("{args:?} should parse to visa show: {other:?}"),
            }
        }
        assert!(CmdlineArgs::try_parse_from(["ph-cli", "visa", "show", "x"]).is_err());
    }
}
