//! `toolweir oauth login`.

use std::io::IsTerminal;
use std::process::{Command, ExitCode, Stdio};

use tw_gateway::ServersFile;
use tw_model::ServerName;
use tw_secrets::Vault;

use crate::cli::{escape_control, note};

/// Runs until the user has logged in to `server`, or could not.
pub(crate) async fn login(
    servers: ServersFile,
    server: &ServerName,
    vault: &Vault,
) -> anyhow::Result<ExitCode> {
    tw_gateway::login(servers, server, vault, |url| {
        note(&format!(
            "Log in to {server} in a browser. It then answers this command."
        ));
        println!("{}", escape_control(url));
        // Without a terminal nobody sits in front of this machine's browser.
        if std::io::stdout().is_terminal() && !open_browser(url) {
            note("No browser could be started; open the URL above.");
        }
    })
    .await?;
    println!("logged in to {server}");
    Ok(ExitCode::SUCCESS)
}

fn open_browser(url: &str) -> bool {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}
