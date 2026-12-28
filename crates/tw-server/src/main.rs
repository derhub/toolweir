//! `tw`: the CLI of the toolweir event core. Until cutover it lives beside the legacy
//! `toolweir` binary and shares no code or data with it.

mod approve;
mod cli;
mod http;
mod mcp;
mod oauth;
mod own;
mod purge;
mod runs;
mod script;
mod scripts;
mod search;
mod wake;

use std::process::ExitCode;

use clap::Parser;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match cli::run(cli::Cli::parse()).await {
        Ok(code) => code,
        Err(err) => {
            cli::note(&format!("tw: {}", cli::escape_control(&format!("{err:#}"))));
            ExitCode::FAILURE
        }
    }
}
