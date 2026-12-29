//! `toolweir doctor`: whether toolweir could work as it is configured. It lists the tools of
//! every server and calls none, settles no call of an earlier run, and shows no secret.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use tw_gateway::Gateway;
use tw_model::{DigestKey, MasterKey, SecretName};
use tw_secrets::{Vault, VaultError, hint};
use tw_store::Store;

use crate::approve::TerminalApprover;
use crate::cli::{Paths, open_store, store_path, vault_of};
use crate::own::own_paths;
use crate::validate::{Config, Report, check_config, counted};

pub(crate) async fn doctor(paths: &Paths, as_json: bool) -> Result<ExitCode> {
    let mut report = Report::default();
    if let Some(config) = check_config(paths, &mut report) {
        check_live(paths, config, &mut report).await?;
    }
    report.print(as_json)
}

async fn check_live(paths: &Paths, config: Config, report: &mut Report) -> Result<()> {
    let vault = vault_of(paths, config.secrets)?;
    // Holds the store a gateway needs when there is none to open.
    let scratch = tempfile::tempdir().context("cannot make a temporary directory")?;
    let opened = if store_path(paths).exists() {
        let opened = open_store(paths, &vault);
        report.keep("store", opened, |_| "opens with its keys".to_owned())
    } else {
        report.note(
            "store",
            "none yet; the first command that needs one makes it",
        );
        None
    };
    let (store, key) = match opened {
        Some(opened) => opened,
        None => scratch_store(scratch.path())?,
    };
    let own = own_paths(paths, &config.servers, vault.varlock())?;
    let names: Vec<_> = config.servers.servers.keys().cloned().collect();
    let approver = Box::new(TerminalApprover { preapproved: false });
    let gateway = Gateway::new(
        store,
        config.servers,
        config.policy,
        key,
        vault,
        approver,
        own,
    )?;

    report.add(
        "secrets",
        check_secrets(gateway.vault(), &gateway.secret_names()),
    );
    let catalog = gateway.catalog().await;
    for server in &names {
        let failure = catalog.unavailable.iter().find(|(name, _)| name == server);
        let tools = catalog.tools.iter().filter(|tool| tool.server == *server);
        report.add(
            format!("server {server}"),
            match failure {
                Some((_, reason)) => Err(anyhow!(reason.clone())),
                None => Ok(counted(tools.count(), "tool")),
            },
        );
    }
    Ok(())
}

/// An empty store in `directory` with keys nobody keeps.
fn scratch_store(directory: &Path) -> Result<(Store, DigestKey)> {
    let mut keys = [[0; 32]; 2];
    for key in &mut keys {
        getrandom::fill(key).map_err(|err| anyhow!("random source failed: {err}"))?;
    }
    let (master, digest) = (
        MasterKey::from_bytes(keys[0]),
        DigestKey::from_bytes(keys[1]),
    );
    let store = Store::open(&directory.join("tw.db"), &master, &digest)?;
    Ok((store, digest))
}

/// Whether each of `names` has a value. Those varlock provides are asked for at once.
fn check_secrets(vault: &Vault, names: &BTreeSet<SecretName>) -> Result<String> {
    let mapped = match vault.varlock() {
        Some(_) => vault.configured_names(),
        None => BTreeSet::new(),
    };
    vault
        .known_values(&mapped)
        .map_err(|(name, err)| anyhow!("{name}: {err}"))?;
    let mut missing = Vec::new();
    for name in names.difference(&mapped) {
        match vault.resolve(name) {
            Ok(_) => {}
            Err(VaultError::NotSet(name) | VaultError::NotSetInHome { name, .. }) => {
                missing.push(name.to_string());
            }
            Err(err) => bail!("{name}: {err}"),
        }
    }
    if !missing.is_empty() {
        let home = vault.home().map_or_else(String::new, |home| {
            format!(
                " (secrets are kept per home; this is {})",
                hint::quoted(home)
            )
        });
        bail!("not set: {}{home}", missing.join(", "));
    }
    Ok(match names.len() {
        0 => "none named".to_owned(),
        count => format!("{count} named, each has a value"),
    })
}
