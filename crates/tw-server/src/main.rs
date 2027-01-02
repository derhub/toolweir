//! The `toolweir` command line.

mod approve;
mod cli;
mod daemon;
mod doctor;
mod files;
mod home;
mod http;
mod import;
mod mcp;
mod oauth;
mod own;
mod purge;
mod runs;
mod script;
mod scripts;
mod search;
mod secret;
mod terminal;
mod validate;
mod wake;

use std::process::ExitCode;

use clap::Parser;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match cli::run(cli::Cli::parse()).await {
        Ok(code) => code,
        Err(err) => {
            cli::note(&format!(
                "toolweir: {}",
                cli::escape_control(&format!("{err:#}"))
            ));
            ExitCode::FAILURE
        }
    }
}
