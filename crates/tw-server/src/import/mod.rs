//! `toolweir import-mcp`: the servers of another MCP client's configuration, appended to
//! `servers.toml`. A credential in it goes to the vault and a variable becomes a reference to
//! a secret. An entry that cannot be carried over whole is skipped with its reason. No value
//! of the file is shown but what would be written to `servers.toml`.

mod detect;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use detect::Found;
use serde::Serialize;
use serde_json::{Map, Value};
use tw_gateway::{ConfigError, ServersFile};
use tw_model::{SecretName, ServerName};
use tw_secrets::{MIN_SECRET_LEN, Resolved, Vault, VaultError};

use crate::cli::{escape_control, escape_keeping_layout, note, read_optional};
use crate::files;

/// Keys of an entry that change how its server runs and that `servers.toml` has nothing for.
const UNSUPPORTED: [&str; 3] = ["cwd", "envFile", "headersHelper"];
/// Headers `servers.toml` refuses because the transport sets them itself, the same for any server.
const TRANSPORT_HEADERS: [&str; 2] = ["accept", "content-type"];
/// Variables an editor sets itself; no secret can stand for them.
const EDITOR_VARIABLES: [&str; 4] = [
    "workspaceFolder",
    "workspaceFolderBasename",
    "userHome",
    "pathSeparator",
];

/// One `[servers.<name>]` table.
#[derive(Serialize)]
struct Table {
    transport: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
}

/// The secrets the imported servers refer to.
#[derive(Default, Clone)]
struct Secrets {
    /// Credentials the file holds.
    values: BTreeMap<SecretName, String>,
    /// Variables the client would fill in, by the secret that stands for each.
    variables: BTreeMap<SecretName, String>,
}

#[derive(Default)]
struct Plan {
    /// The text of each server's table.
    servers: BTreeMap<ServerName, String>,
    secrets: Secrets,
    skipped: Vec<(String, String)>,
    left_out: Vec<(ServerName, String)>,
    /// The values of each server that `servers.toml` gets as they are.
    plain: Vec<(ServerName, String)>,
}

pub(crate) fn import(
    source: &Path,
    servers_path: &Path,
    vault: &Vault,
    is_applied: bool,
) -> anyhow::Result<ExitCode> {
    let failed = || format!("failed to read {}", source.display());
    let text = fs::read_to_string(source).with_context(failed)?;
    let config: Value = serde_json::from_str(&text).with_context(failed)?;
    let entries = ["mcpServers", "mcp"]
        .iter()
        .find_map(|key| config.get(key)?.as_object());
    let Some(entries) = entries else {
        bail!("the file has neither an \"mcpServers\" nor an \"mcp\" object");
    };
    let old = read_optional(servers_path)?;
    let existing = ServersFile::parse(&old)?;
    let plan = plan(entries, &existing, vault)?;
    let added = plan.servers.values().cloned().collect::<Vec<_>>();
    let added = added.join("\n");
    let new = appended(&old, &added);
    let is_whole = ServersFile::parse(&new)
        .is_ok_and(|new| new.servers.len() == existing.servers.len() + plan.servers.len());
    if !is_whole {
        bail!(
            "servers.toml cannot be appended to; write its servers as [servers.<name>] tables first"
        );
    }
    for (name, reason) in &plan.skipped {
        note(&escape_control(&format!("Skipped {name}: {reason}")));
    }
    for (server, keys) in &plan.left_out {
        note(&escape_control(&format!("Left out of {server}: {keys}")));
    }
    if is_applied {
        for (name, value) in &plan.secrets.values {
            vault.set_secret(name, value)?;
            note(&format!("Stored secret {name}"));
        }
        if !plan.servers.is_empty() {
            files::replace(servers_path, &new)?;
        }
        for server in plan.servers.keys() {
            println!("added {server}");
        }
    } else {
        print!("{}", escape_keeping_layout(&added));
        for (server, values) in &plan.plain {
            note(&escape_control(&format!(
                "Stays plain text in {server}: {values}"
            )));
        }
        for name in plan.secrets.values.keys() {
            note(&format!("Would store secret {name}"));
        }
    }
    note_variables(&plan.secrets, vault)?;
    if !is_applied {
        note(
            "Nothing is written yet. Look for credentials left in the text above, then run it again with --apply.",
        );
        return Ok(ExitCode::SUCCESS);
    }
    if !plan.servers.is_empty() {
        note("Look for credentials left in the servers added to servers.toml.");
    }
    if !plan.secrets.values.is_empty() {
        note("The imported file still holds the values of the stored secrets.");
    }
    Ok(ExitCode::SUCCESS)
}

fn note_variables(secrets: &Secrets, vault: &Vault) -> anyhow::Result<()> {
    for name in secrets.variables.keys() {
        note(&match held(vault, name)? {
            Held::Nothing => {
                let set = vault.command(&format!("secret set {name}"));
                format!("Not set yet: {}", escape_control(&set))
            }
            Held::Value(_) | Held::Mapped => {
                format!("Uses secret {name}, which already has a value")
            }
        });
    }
    Ok(())
}

/// `added` after `old`, whose text and comments stay as they are.
fn appended(old: &str, added: &str) -> String {
    let gap = match old {
        "" => "",
        _ if old.ends_with('\n') => "\n",
        _ => "\n\n",
    };
    format!("{old}{gap}{added}")
}

/// What the vault has for a name.
enum Held {
    Nothing,
    Value(String),
    /// `secrets.toml` names where its value comes from.
    Mapped,
}

fn held(vault: &Vault, name: &SecretName) -> Result<Held, VaultError> {
    if vault.configured_names().contains(name) {
        return Ok(Held::Mapped);
    }
    match vault.resolve(name) {
        Ok(Resolved::Value(value)) => Ok(Held::Value(value.expose().to_owned())),
        Ok(Resolved::Placeholder(_)) => Ok(Held::Mapped),
        Err(VaultError::NotSet(_) | VaultError::NotSetInHome { .. }) => Ok(Held::Nothing),
        Err(err) => Err(err),
    }
}

fn plan(
    entries: &Map<String, Value>,
    existing: &ServersFile,
    vault: &Vault,
) -> anyhow::Result<Plan> {
    let mut plan = Plan::default();
    for (raw, entry) in entries {
        let converted = server_name(raw, entry, existing, &plan).and_then(|server| {
            let mut entry = Entry::new(&server, entry, plan.secrets.clone())?;
            let text = entry.table_text()?;
            let plain = entry.plain.iter();
            let plain: Vec<_> = plain
                .map(|(kind, names)| format!("{kind} {}", names.join(", ")))
                .collect();
            let (secrets, left_out) = (entry.secrets, entry.left_out.join(", "));
            Ok((server, text, secrets, left_out, plain.join("; ")))
        });
        let (server, text, secrets, left_out, plain) = match converted {
            Ok(converted) => converted,
            Err(reason) => {
                plan.skipped.push((raw.clone(), reason));
                continue;
            }
        };
        if let Some(reason) = conflict(&secrets, vault)? {
            plan.skipped.push((raw.clone(), reason));
            continue;
        }
        if !left_out.is_empty() {
            plan.left_out.push((server.clone(), left_out));
        }
        if !plain.is_empty() {
            plan.plain.push((server.clone(), plain));
        }
        plan.secrets = secrets;
        plan.servers.insert(server, text);
    }
    Ok(plan)
}

/// Why the credentials cannot be stored: a value the user keeps is never replaced.
fn conflict(secrets: &Secrets, vault: &Vault) -> Result<Option<String>, VaultError> {
    for (name, value) in &secrets.values {
        match held(vault, name)? {
            Held::Value(held) if held != *value => {
                return Ok(Some(format!("secret {name} already has another value")));
            }
            Held::Mapped => return Ok(Some(format!("secrets.toml already maps {name}"))),
            Held::Value(_) | Held::Nothing => {}
        }
    }
    Ok(None)
}

fn server_name(
    raw: &str,
    entry: &Value,
    existing: &ServersFile,
    plan: &Plan,
) -> Result<ServerName, String> {
    let mut name: String = raw
        .chars()
        .filter_map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9' | '_') => Some(c),
            '-' | '.' | ' ' => Some('_'),
            _ => None,
        })
        .collect();
    name = name.trim_start_matches('_').to_owned();
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert_str(0, "mcp_");
    }
    name.truncate(64);
    let server = ServerName::parse(name).map_err(|_| "its name has no letter or digit a-z, 0-9")?;
    let runs = entry.get("command").and_then(Value::as_str);
    let program = runs.and_then(|command| Path::new(command).file_name());
    if server.as_str() == "toolweir" || program.is_some_and(|program| program == "toolweir") {
        return Err("it is toolweir itself".to_owned());
    }
    if existing.servers.contains_key(&server) {
        return Err(format!("servers.toml already has {server}"));
    }
    if plan.servers.contains_key(&server) {
        return Err(format!("another server took the name {server}"));
    }
    Ok(server)
}

/// One server of the client's file on its way into a [`Table`]. The secrets are those of the
/// servers before it and its own, so an entry that fails leaves none behind.
struct Entry<'a> {
    server: &'a ServerName,
    keys: &'a Map<String, Value>,
    secrets: Secrets,
    left_out: Vec<String>,
    /// The names of the values kept as they are, or the arguments themselves, by kind.
    plain: BTreeMap<&'static str, Vec<String>>,
}

impl<'a> Entry<'a> {
    fn new(server: &'a ServerName, entry: &'a Value, secrets: Secrets) -> Result<Self, String> {
        Ok(Self {
            server,
            keys: entry.as_object().ok_or("it is not an object")?,
            secrets,
            left_out: Vec::new(),
            plain: BTreeMap::new(),
        })
    }

    /// The table as text, which `servers.toml` was found to accept.
    fn table_text(&mut self) -> Result<String, String> {
        let table = self.table()?;
        let server = BTreeMap::from([(self.server.as_str(), table)]);
        let text = toml::to_string_pretty(&BTreeMap::from([("servers", server)]))
            .map_err(|err| err.to_string())?;
        ServersFile::parse(&text).map_err(|ConfigError::Parse { message, .. }| message)?;
        Ok(text)
    }

    fn table(&mut self) -> Result<Table, String> {
        let is = |key: &str, value: bool| self.keys.get(key) == Some(&Value::Bool(value));
        if is("enabled", false) || is("disabled", true) {
            return Err("it is disabled".to_owned());
        }
        if let Some(key) = UNSUPPORTED.iter().find(|key| self.keys.contains_key(**key)) {
            return Err(format!("toolweir has nothing for its {key}"));
        }
        let kind = self.keys.get("type").or_else(|| self.keys.get("transport"));
        let is_http = match kind.and_then(Value::as_str) {
            Some("stdio" | "local") => false,
            Some("http" | "streamable-http" | "streamableHttp" | "remote") => true,
            Some("sse") => return Err("the sse transport is not supported".to_owned()),
            Some(_) => return Err("its type is not one toolweir knows".to_owned()),
            None => !self.keys.contains_key("command"),
        };
        let used: &[&str] = if is_http {
            &["url", "headers"]
        } else {
            &["command", "args", "env", "environment"]
        };
        let common = ["type", "transport", "enabled", "disabled"];
        let left_out = self.keys.keys().map(String::as_str);
        self.left_out = left_out
            .filter(|key| !used.contains(key) && !common.contains(key))
            .map(str::to_owned)
            .collect();
        if is_http { self.http() } else { self.stdio() }
    }

    fn stdio(&mut self) -> Result<Table, String> {
        let mut words = match self.keys.get("command") {
            Some(Value::String(command)) => vec![command.clone()],
            Some(command) => texts(command, "its command")?,
            None => return Err("it has no command".to_owned()),
        };
        if words.is_empty() {
            return Err("its command is empty".to_owned());
        }
        let command = words.remove(0);
        let has_variable = pieces(&command, "its command")?
            .iter()
            .any(|piece| matches!(piece, Piece::Variable(_)));
        if has_variable || detect::has_secret(&command) {
            return Err("its command has a credential or a variable".to_owned());
        }
        if let Some(args) = self.keys.get("args") {
            words.extend(texts(args, "an argument")?);
        }
        let mut args = Vec::with_capacity(words.len());
        for (at, word) in words.iter().enumerate() {
            let before = at.checked_sub(1).and_then(|at| words.get(at));
            let carried = self.carry("an argument", word, |text, _| {
                detect::in_arg(text, before.map(String::as_str))
            })?;
            self.note_plain("args", &format!("{word:?}"), word, &carried);
            args.push(carried);
        }
        let mut env = BTreeMap::new();
        for (key, text) in self
            .pairs("env")?
            .into_iter()
            .chain(self.pairs("environment")?)
        {
            let value = self.carry(&key, &text, |text, is_filled| {
                detect::in_env(&key, text, is_filled)
            })?;
            self.note_plain("env", &key, &text, &value);
            env.insert(key, value);
        }
        Ok(Table {
            transport: "stdio",
            command: Some(command),
            args,
            url: None,
            env,
            headers: BTreeMap::new(),
        })
    }

    fn http(&mut self) -> Result<Table, String> {
        let keys = self.keys;
        let url = keys.get("url").and_then(Value::as_str);
        let url = self.url(url.ok_or("it has no command and no url")?)?;
        let mut headers = BTreeMap::new();
        for (key, text) in self.pairs("headers")? {
            if TRANSPORT_HEADERS.contains(&key.to_ascii_lowercase().as_str()) {
                self.left_out.push(format!("header {key}"));
                continue;
            }
            let value = self.carry(&key, &text, |text, _| detect::in_header(&key, text))?;
            self.note_plain("headers", &key, &text, &value);
            headers.insert(key, value);
        }
        Ok(Table {
            transport: "http",
            command: None,
            args: Vec::new(),
            url: Some(url),
            env: BTreeMap::new(),
            headers,
        })
    }

    /// `url` with a reference for each credential and variable in its query.
    fn url(&mut self, url: &str) -> Result<String, String> {
        const ELSEWHERE: &str = "its url has a credential or a variable outside of the query";
        let is_plain = |text: &str| {
            let has_variable = text.contains("${") || text.contains("{env:");
            !has_variable && !detect::has_secret(text)
        };
        let (base, query) = match url.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (url, None),
        };
        let has_login = detect::url_has_credentials(url);
        if has_login || base.contains('#') || !is_plain(base) {
            return Err(ELSEWHERE.to_owned());
        }
        let Some(query) = query else {
            return Ok(url.to_owned());
        };
        let mut carried = Vec::new();
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=').filter(|(key, _)| is_plain(key)) else {
                if !is_plain(pair) {
                    return Err(ELSEWHERE.to_owned());
                }
                carried.push(pair.to_owned());
                continue;
            };
            let decoded: String = url::form_urlencoded::parse(format!("v={value}").as_bytes())
                .map(|(_, value)| value)
                .collect();
            let text = self.carry("a query value of its url", &decoded, |text, _| {
                detect::in_query(key, text)
            })?;
            self.note_plain("query", key, &decoded, &text);
            if text == decoded {
                carried.push(pair.to_owned());
                continue;
            }
            // Text beside a reference would have to be encoded again.
            if !text.starts_with("${") || text.find('}') != Some(text.len() - 1) {
                return Err("a query value of its url mixes text and a variable".to_owned());
            }
            carried.push(format!("{key}={text}"));
        }
        Ok(format!("{base}?{}", carried.join("&")))
    }

    fn pairs(&self, key: &str) -> Result<Vec<(String, String)>, String> {
        let Some(values) = self.keys.get(key) else {
            return Ok(Vec::new());
        };
        let values = values
            .as_object()
            .ok_or_else(|| format!("its {key} is not an object"))?;
        let pairs = values.iter().map(|(name, value)| {
            let value = scalar(value).ok_or_else(|| format!("{name} is not a text"))?;
            Ok((name.clone(), value))
        });
        pairs.collect()
    }

    /// Remembers that the value `text` of `name` was `carried` over as it is.
    fn note_plain(&mut self, kind: &'static str, name: &str, text: &str, carried: &str) {
        if !text.is_empty() && text == carried {
            self.plain.entry(kind).or_default().push(name.to_owned());
        }
    }

    /// `text` with a reference for the credential `find` sees in it, or for its variables.
    /// `find` gets the text without its variables, and whether there were any.
    fn carry(
        &mut self,
        label: &str,
        text: &str,
        find: impl for<'t> Fn(&'t str, bool) -> Option<Found<'t>>,
    ) -> Result<String, String> {
        let pieces = pieces(text, label)?;
        let literal: String = pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => text,
                Piece::Variable(_) => "",
            })
            .collect();
        let has_variables = pieces.len() > 1 || matches!(pieces[..], [Piece::Variable(_)]);
        let found = find(&literal, has_variables);
        match found.filter(|found| !detect::is_fixed_word(found.value)) {
            Some(_) if has_variables => {
                Err(format!("{label} holds both a credential and a variable"))
            }
            Some(found) if found.value.len() < MIN_SECRET_LEN => {
                Err(format!("{label} is too short to be kept as a secret"))
            }
            Some(found) => {
                let name = self.secret_name(&found.hint)?;
                let carried = format!("{}{}", found.kept, reference(&name));
                self.secrets.values.insert(name, found.value.to_owned());
                Ok(carried)
            }
            None => pieces
                .into_iter()
                .map(|piece| match piece {
                    Piece::Text(text) => Ok(text.to_owned()),
                    Piece::Variable(name) => self.variable(name),
                })
                .collect(),
        }
    }

    /// An unused name for a credential of this server that is for `hint`.
    fn secret_name(&self, hint: &str) -> Result<SecretName, String> {
        let hint: String = hint
            .chars()
            .map(|c| match c.to_ascii_lowercase() {
                c if c.is_ascii_alphanumeric() => c,
                _ => '_',
            })
            .collect();
        let hint = Some(hint.trim_matches('_')).filter(|hint| !hint.is_empty());
        let hint = hint.unwrap_or("secret");
        let scope = format!("{}_", self.server);
        let mut base = match hint.starts_with(&scope) {
            true => hint.to_owned(),
            false => format!("{scope}{hint}"),
        };
        // Leaves room for a number within the 64 bytes of a name.
        base.truncate(58);
        let numbered = (2..).map(|n: u32| format!("{base}_{n}"));
        let names = std::iter::once(base.clone()).chain(numbered);
        let taken: BTreeSet<&str> = (self.secrets.values.keys())
            .chain(self.secrets.variables.keys())
            .map(SecretName::as_str)
            .collect();
        let name = names
            .into_iter()
            .find(|name| !taken.contains(name.as_str()));
        SecretName::parse(name.unwrap_or_default()).map_err(|err| err.to_string())
    }

    /// The reference that stands for the variable `name`, the same one for every server.
    fn variable(&mut self, name: &str) -> Result<String, String> {
        let secret = SecretName::parse(name.to_ascii_lowercase())
            .map_err(|_| "a variable it uses has a name no secret can have")?;
        let other = self.secrets.variables.get(&secret);
        if other.is_some_and(|other| other != name) || self.secrets.values.contains_key(&secret) {
            return Err(format!("two values would share the secret name {secret}"));
        }
        let reference = reference(&secret);
        self.secrets.variables.insert(secret, name.to_owned());
        Ok(reference)
    }
}

fn reference(name: &SecretName) -> String {
    format!("${{secret:{name}}}")
}

enum Piece<'a> {
    Text(&'a str),
    Variable(&'a str),
}

/// `text` cut at its `${VAR}`, `${env:VAR}` and `{env:VAR}`. The error names it `label`.
fn pieces<'a>(text: &'a str, label: &str) -> Result<Vec<Piece<'a>>, String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    let opened = |rest: &'a str| {
        let opens = ["${", "{env:", "{file:"];
        let found = opens
            .iter()
            .filter_map(|open| Some((rest.find(open)?, *open)));
        found.min()
    };
    while let Some((at, open)) = opened(rest) {
        let after = &rest[at + open.len()..];
        let named = after.split_once('}').filter(|_| open != "{file:");
        let named = named.map(|(name, after)| (name.strip_prefix("env:").unwrap_or(name), after));
        let is_variable = |name: &str| {
            let is_word = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            !name.is_empty() && is_word && !EDITOR_VARIABLES.contains(&name)
        };
        let Some((name, after)) = named.filter(|(name, _)| is_variable(name)) else {
            let form = if open == "${" { "${...}" } else { "{...}" };
            return Err(format!(
                "{label} uses {form} in a way that cannot be carried over"
            ));
        };
        if at > 0 {
            pieces.push(Piece::Text(&rest[..at]));
        }
        pieces.push(Piece::Variable(name));
        rest = after;
    }
    if !rest.is_empty() {
        pieces.push(Piece::Text(rest));
    }
    Ok(pieces)
}

fn texts(list: &Value, label: &str) -> Result<Vec<String>, String> {
    let list = list
        .as_array()
        .map(|list| list.iter().map(scalar).collect());
    list.flatten()
        .ok_or_else(|| format!("{label} is not a text"))
}

/// The text a client would pass for a value that is neither a list nor an object.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}
