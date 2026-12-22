//! `tw`: the CLI of the toolweir event core. Until cutover it lives beside the legacy
//! `toolweir` binary and shares no code or data with it.

mod approve;
mod cli;

use std::process::ExitCode;

use clap::Parser;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match cli::run(cli::Cli::parse()).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("tw: {}", cli::escape_control(&format!("{err:#}")));
            ExitCode::FAILURE
        }
    }
}
