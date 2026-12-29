//! Finds credentials in the text of an MCP client's configuration, by the name a value has
//! and by the shape of the value itself. It cannot know every kind of credential.

use tw_secrets::MIN_SECRET_LEN;

/// Text a client keeps in front of a credential in an `Authorization` header, in any case.
const SCHEMES: [&str; 3] = ["Bearer ", "Basic ", "token "];

/// Words of configurations and scripts. As a secret, each would block every script with it.
const FIXED_WORDS: [&str; 16] = [
    "0",
    "1",
    "true",
    "false",
    "on",
    "off",
    "yes",
    "no",
    "null",
    "none",
    "nil",
    "undefined",
    "enabled",
    "disabled",
    "default",
    "auto",
];

/// Last words of names that measure or switch what the words before them name.
const SETTINGS: [&str; 38] = [
    "AGE",
    "BITS",
    "BUDGET",
    "BYTES",
    "COUNT",
    "DAYS",
    "DELAY",
    "DURATION",
    "ENABLED",
    "EXPIRATION",
    "EXPIRE",
    "EXPIRES",
    "EXPIRY",
    "HOURS",
    "INDEX",
    "INTERVAL",
    "ITERATIONS",
    "LEN",
    "LENGTH",
    "LIFETIME",
    "LIMIT",
    "MAX",
    "MILLISECONDS",
    "MIN",
    "MINUTES",
    "MS",
    "PORT",
    "RETRIES",
    "ROTATION",
    "ROUNDS",
    "SECONDS",
    "SECS",
    "SIZE",
    "THRESHOLD",
    "TIMEOUT",
    "TTL",
    "VERSION",
    "WINDOW",
];

/// Units a number of such a setting may end in.
const UNITS: [&str; 16] = [
    "b", "d", "days", "h", "hours", "hr", "k", "kb", "m", "mb", "min", "minutes", "ms", "s", "sec",
    "w",
];

/// Words of header names that mean a credential, besides those [`is_sensitive`] knows. In a
/// variable or an argument they often do not, unless its value is a number.
const HEADER_CREDENTIALS: [&str; 14] = [
    "CSRF",
    "HMAC",
    "JWT",
    "LICENCE",
    "LICENSE",
    "LOGIN",
    "OTP",
    "PIN",
    "SESSION",
    "SESSIONID",
    "SID",
    "SIG",
    "SIGNATURE",
    "XSRF",
];

/// Words that mean a credential in the name of a header only. Elsewhere they name too much else.
const HEADER_ACCESS: [&str; 13] = [
    "ACCESS",
    "ACCESSCODE",
    "CODE",
    "CREDS",
    "INVITATION",
    "INVITE",
    "INVITECODE",
    "MFA",
    "MNEMONIC",
    "PHRASE",
    "PINCODE",
    "SEED",
    "TOTP",
];

/// Last words of names that describe what a word of [`HEADER_ACCESS`] is about, as in
/// `X-Access-Level` and `Access-Control-Request-Method`.
const LABELS: [&str; 14] = [
    "CONTROL", "FORMAT", "HEADERS", "LANG", "LANGUAGE", "LEVEL", "METHOD", "METHODS", "MODE",
    "ORIGIN", "POLICY", "SCOPE", "STATUS", "TYPE",
];

/// What a `CODE` is of when it is no credential, as in `X-Country-Code`.
const CODE_KINDS: [&str; 14] = [
    "AREA", "COUNTRY", "CURRENCY", "ERROR", "EXIT", "HTTP", "LANG", "LANGUAGE", "LOCALE", "POSTAL",
    "REGION", "SOURCE", "STATUS", "ZIP",
];

/// Last words of header names whose value names tools, `get_file_contents`, which scripts call.
const TOOL_NAMES: [&str; 4] = ["TOOL", "TOOLS", "TOOLSET", "TOOLSETS"];

/// Fewest letters of a word, and fewest such words, that are taken for a passphrase.
const MIN_PHRASE_WORD: usize = 3;
const MIN_PHRASE: usize = 3;

/// Longest run of letters that is taken for a word, and most digits taken for a date or version.
const MAX_WORD: usize = 15;
const MAX_DIGITS: usize = 8;

const TOKEN_PREFIXES: [&str; 18] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xapp-",
    "AKIA",
    "AIza",
    "npm_",
    "hf_",
];

/// A credential in a text: what stands before it and stays, what it is for, and itself.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Found<'a> {
    pub(super) kept: &'a str,
    pub(super) hint: String,
    pub(super) value: &'a str,
}

/// The credential in the environment variable `key`. With `is_filled`, `text` lacks the
/// variables the client puts in, so the address of a host may be left with a sensitive name.
pub(super) fn in_env<'a>(key: &str, text: &'a str, is_filled: bool) -> Option<Found<'a>> {
    let is_address = is_filled && is_plain_url(text, true);
    let is_named = is_sensitive(key, text) && has_literal(text) && !is_address;
    (is_named || has_secret(text)).then_some(Found {
        kept: "",
        hint: key.to_owned(),
        value: text,
    })
}

/// The credential in the header `key`. Any value but an ordinary one is, if the name means a
/// credential. Under another name, one that is too short or made of [plain words](is_wording)
/// is not, nor is a number of few digits. Several words are, as a [passphrase](is_passphrase).
pub(super) fn in_header<'a>(key: &str, text: &'a str) -> Option<Found<'a>> {
    let (kept, value) = split_scheme(text);
    let words = words(key);
    let is_access = text.len() >= MIN_SECRET_LEN && names_access(&words);
    let has_word = || (words.iter()).any(|word| HEADER_CREDENTIALS.contains(&word.as_str()));
    let is_phrase = || is_passphrase(text) && !TOOL_NAMES.contains(&last_word(&words));
    let looks_secret = || !kept.is_empty() || has_secret(text) || !is_wording(text) || is_phrase();
    let is_credential = is_access
        || is_sensitive(key, text)
        || text.len() >= MIN_SECRET_LEN && (has_word() || looks_secret());
    let is_long_number =
        is_quantity(text) && count_digits(text) > MAX_DIGITS && !is_setting(&words);
    let is_plain = is_fixed_word(text) || is_ordinary(key, text) && !is_long_number && !is_access;
    (has_literal(text) && !is_plain && is_credential).then_some(Found {
        kept,
        hint: key.to_owned(),
        value,
    })
}

/// The credential in the query value `key` of a URL.
pub(super) fn in_query<'a>(key: &str, text: &'a str) -> Option<Found<'a>> {
    let is_named = is_sensitive(key, text) && has_literal(text);
    (is_named || has_secret(text)).then_some(Found {
        kept: "",
        hint: key.to_owned(),
        value: text,
    })
}

/// The credential in one argument, which follows the argument `before`. A `--flag=`, `KEY=` or
/// `Header:` in front of it is kept. That of a header is found as [`in_header`] does.
pub(super) fn in_arg<'a>(text: &'a str, before: Option<&str>) -> Option<Found<'a>> {
    let whole = |hint: &str| Found {
        kept: "",
        hint: hint.to_owned(),
        value: text,
    };
    let flag = before.filter(|before| is_secret_flag(before, text));
    if let Some(flag) = flag.filter(|_| !text.starts_with('-') && has_literal(text)) {
        return Some(whole(flag));
    }
    if let Some((name, value)) = split_header(text, before) {
        return in_header(name, value).map(|found| Found {
            kept: &text[..text.len() - found.value.len()],
            ..found
        });
    }
    let is_header = text.starts_with("-H") || before.is_some_and(ends_with_header_flag);
    let Some((prefix, name, value)) = split_assignment(text, is_header) else {
        return has_secret(text).then(|| whole("arg"));
    };
    let is_named = is_sensitive(name, value);
    if !(is_named && has_literal(value) || has_secret(value) || has_secret(text)) {
        return None;
    }
    let (scheme, value) = split_scheme(value);
    if !(is_named || prefix.starts_with('-')) || value.contains(char::is_whitespace) {
        return Some(whole("arg"));
    }
    Some(Found {
        kept: &text[..prefix.len() + scheme.len()],
        hint: name.to_owned(),
        value,
    })
}

/// Whether `value`, the argument after `arg`, is a credential.
fn is_secret_flag(arg: &str, value: &str) -> bool {
    arg.starts_with('-') && !arg.contains(['=', ' ']) && is_sensitive(arg, value)
}

pub(super) fn has_secret(text: &str) -> bool {
    url_has_credentials(text)
        || has_sensitive_assignment(text)
        || has_known_token(text)
        || text
            .strip_prefix("Bearer ")
            .is_some_and(|token| !token.trim().is_empty())
}

fn split_scheme(text: &str) -> (&str, &str) {
    let starts_with = |scheme: &&str| {
        let start = text.get(..scheme.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    };
    let scheme = SCHEMES.into_iter().find(starts_with);
    text.split_at(scheme.map_or(0, str::len))
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Whether what follows `text` is a header, as after `-H`, `--header=` or `--header '`.
fn ends_with_header_flag(text: &str) -> bool {
    let text = text.trim_end_matches([' ', '=', '"', '\'']);
    let flag = text.rsplit(|c| !is_name_char(c)).next().unwrap_or_default();
    flag == "-H" || flag.starts_with("--") && flag.to_ascii_lowercase().ends_with("header")
}

/// The name and the value of the header in an argument: `-HName: value`, `--header=Name: value`,
/// or `Name: value` after a header flag. An address (`tcp://host`) is no header, and what follows
/// a flag that itself means a credential is one as a whole.
fn split_header<'a>(text: &'a str, before: Option<&str>) -> Option<(&'a str, &'a str)> {
    let is_flag = |flag: &str| {
        flag.starts_with("--") && flag.chars().all(is_name_char) && ends_with_header_flag(flag)
    };
    let inline = text
        .split_once('=')
        .filter(|(flag, rest)| is_flag(flag) && !is_secret_flag(flag, rest));
    let header = match (text.strip_prefix("-H"), inline) {
        (Some(rest), _) | (None, Some((_, rest))) => rest,
        _ if before.is_some_and(ends_with_header_flag) => text,
        _ => return None,
    };
    let header = header.trim_start_matches(' ');
    let (name, rest) = header.split_at(header.find(|c| !is_name_char(c))?);
    let value = rest.strip_prefix(':')?;
    let is_header = !name.is_empty() && !name.starts_with('-') && !value.starts_with("//");
    is_header.then(|| (name, value.trim_start_matches(' ')))
}

/// Splits `NAME=value` or `Name: value` into the prefix, the name and the value. The space is
/// asked for unless `is_header`: `name:value` can be an image or an address too.
fn split_assignment(text: &str, is_header: bool) -> Option<(&str, &str, &str)> {
    let (name, rest) = text.split_at(text.find(|c| !is_name_char(c))?);
    let value = match rest.strip_prefix(':') {
        Some(value) if is_header || value.starts_with(' ') => value.trim_start_matches(' '),
        _ => rest.strip_prefix('=')?,
    };
    (!name.is_empty()).then(|| (&text[..text.len() - value.len()], name, value))
}

/// Whether `text` holds more than the name of an authorization scheme.
fn has_literal(text: &str) -> bool {
    let text = text.trim();
    let is_scheme = |scheme: &str| scheme.trim_end().eq_ignore_ascii_case(text);
    !text.is_empty() && !SCHEMES.into_iter().any(is_scheme)
}

pub(super) fn url_has_credentials(text: &str) -> bool {
    text.match_indices("://").any(|(at, sep)| {
        let scheme = text[..at]
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '+'))
            .next()
            .unwrap_or_default();
        let rest = text[at + sep.len()..]
            .split(char::is_whitespace)
            .next()
            .unwrap_or_default();
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let Some((userinfo, _)) = authority.rsplit_once('@') else {
            // An unencoded `/`, `?` or `#` in a password ends the authority early.
            let port = authority.split_once(':').map(|(_, port)| port);
            return rest.contains('@')
                && port.is_some_and(|port| port.bytes().any(|b| !b.is_ascii_digit()));
        };
        match userinfo.split_once(':') {
            Some((_, password)) => !password.is_empty(),
            // A bare HTTP userinfo is a token; elsewhere it is a username.
            None => scheme.contains("http") && !userinfo.is_empty(),
        }
    })
}

/// Finds `password=x`, `?token=x`, `"secret": "x"`, `Api-Key: x` and `-H Api-Key:x` anywhere in
/// `text`.
fn has_sensitive_assignment(text: &str) -> bool {
    text.match_indices(['=', ':']).any(|(at, sep)| {
        let tail = &text[at + 1..];
        let named = text[..at].trim_end_matches(['"', '\'']);
        let name = named
            .rsplit(|c| !is_name_char(c))
            .next()
            .unwrap_or_default();
        let is_header =
            || name.starts_with("-H") || ends_with_header_flag(&named[..named.len() - name.len()]);
        if sep == ":" && !tail.starts_with([' ', '"', '\'']) && !is_header() {
            return false;
        }
        let value = tail.trim_start_matches([' ', '"', '\'']);
        let quote = tail
            .trim_start_matches(' ')
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''));
        let ends = |c: char| quote.map_or(c.is_whitespace(), |quote| c == quote);
        let word = value.split(ends).next().unwrap_or_default();
        is_sensitive(name, word) && !value.starts_with([';', '&', ',']) && has_literal(value)
    })
}

fn has_known_token(text: &str) -> bool {
    text.split(|c| !is_name_char(c)).any(|word| {
        word.starts_with("eyJ") && word.matches('.').count() == 2
            || TOKEN_PREFIXES.iter().any(|prefix| {
                word.strip_prefix(prefix).is_some_and(|rest| {
                    rest.len() >= 12 && rest.contains(|c: char| c.is_ascii_digit())
                })
            })
    })
}

/// Whether `value` is a word that is never kept as a secret, whatever its name.
pub(super) fn is_fixed_word(value: &str) -> bool {
    let word = value.trim_matches([' ', '"', '\'']);
    FIXED_WORDS
        .iter()
        .any(|fixed| fixed.eq_ignore_ascii_case(word))
}

/// Whether `value` is plain text for `name`: a fixed word, or a number, with a unit or not, or
/// short text whose name is not clearly that of a credential.
fn is_ordinary(name: &str, value: &str) -> bool {
    let is_weak = is_quantity(value) || value.len() < MIN_SECRET_LEN;
    is_fixed_word(value) || is_weak && !names_credential(name, value)
}

fn is_number(text: &str) -> bool {
    let is_part = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-' | '+');
    text.chars().all(is_part) && text.parse::<f64>().is_ok()
}

fn is_quantity(text: &str) -> bool {
    let number = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = &text[number.len()..];
    let is_unit = |known: &str| known.eq_ignore_ascii_case(unit);
    is_number(number) && (unit.is_empty() || UNITS.into_iter().any(is_unit))
}

/// Whether `text` reads as words, a date or a version: `issues,pull_requests`, `2022-11-28`. A
/// credential of nothing but letters does too, if each run of them is short and in one case.
fn is_wording(text: &str) -> bool {
    let separators = [' ', ',', ';', '.', '/', '_', '-'];
    let is_word = |part: &str| {
        let number = part.strip_prefix(['v', 'V']).unwrap_or(part);
        let has_one_case = part.bytes().skip(1).all(|b| b.is_ascii_lowercase())
            || part.bytes().all(|b| b.is_ascii_uppercase());
        let is_letters = part.bytes().all(|b| b.is_ascii_alphabetic());
        number.bytes().all(|b| b.is_ascii_digit())
            || is_letters && has_one_case && part.len() <= MAX_WORD
    };
    count_digits(text) <= MAX_DIGITS && text.split(separators).all(is_word)
}

/// Whether `text` reads as several words chosen as a password: `correct horse battery staple`,
/// also with `-`, `_` or `.` between them. Items of a list with commas are settings unless they
/// have spaces inside, and `a/b` without spaces is a path or a media type.
fn is_passphrase(text: &str) -> bool {
    let items: Vec<_> = text
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    let is_list = items.len() > 1;
    let is_phrase = |item: &&str| {
        let is_word = |part: &&str| {
            part.len() >= MIN_PHRASE_WORD && part.bytes().all(|b| b.is_ascii_alphabetic())
        };
        let parts = item.split(|c: char| !c.is_ascii_alphanumeric());
        let is_setting = !item.contains(' ') && (is_list || item.contains('/'));
        !is_setting && parts.filter(is_word).count() >= MIN_PHRASE
    };
    items.iter().any(is_phrase)
}

fn count_digits(text: &str) -> usize {
    text.bytes().filter(u8::is_ascii_digit).count()
}

/// The last of `words` that is not the `IN` or `AT` of `TOKEN_EXPIRES_IN`.
fn last_word(words: &[String]) -> &str {
    let is_last = |word: &&String| !matches!(word.as_str(), "IN" | "AT");
    words.iter().rfind(is_last).map_or("", String::as_str)
}

/// Whether a name of these `words` measures or switches something.
fn is_setting(words: &[String]) -> bool {
    SETTINGS.contains(&last_word(words))
}

/// Whether a header name of these `words` has one of [`HEADER_ACCESS`] and is not about it only.
fn names_access(words: &[String]) -> bool {
    let is_kind = |at: usize| at > 0 && CODE_KINDS.contains(&words[at - 1].as_str());
    let is_access = |(at, word): (usize, &String)| {
        HEADER_ACCESS.contains(&word.as_str()) && !(word == "CODE" && is_kind(at))
    };
    let is_about = is_setting(words) || LABELS.contains(&last_word(words));
    !is_about && words.iter().enumerate().any(is_access)
}

/// Whether a whole word of `name` says that a number or short text is a credential, as in
/// `DB_PASSWORD` but not in `MAX_TOKENS`. [`is_sensitive`] looks for parts of words too.
fn names_credential(name: &str, value: &str) -> bool {
    let words = words(name);
    if is_setting(&words) {
        return false;
    }
    let last = last_word(&words);
    // `PGPASSWORD` and `GITHUBTOKEN` end in one too.
    let is_credential = |word: &String| {
        let ends = [
            "TOKEN",
            "SECRET",
            "PASSWORD",
            "PASSWD",
            "PASSPHRASE",
            "PASSCODE",
            "APIKEY",
        ];
        let whole = [
            "KEY",
            "PWD",
            "PAT",
            "SIG",
            "CREDENTIAL",
            "CREDENTIALS",
            "AUTHORIZATION",
        ];
        ends.iter().any(|end| word.ends_with(end)) || whole.contains(&word.as_str())
    };
    // `MAX_TOKEN` counts them, but a `MAX_API_KEY` is the key of something called Max.
    let is_limit = matches!(words.first().map(String::as_str), Some("MAX" | "MIN"));
    if is_limit && last == "TOKEN" && is_number(value) {
        return words.iter().filter(|word| is_credential(word)).count() > 1;
    }
    // `REQUIRE_AUTH=1` and `BYPASS=1` are switches.
    let is_switch = is_number(value) && value.len() < MIN_SECRET_LEN;
    let ends = ["AUTH", "PASS", "KEY", "COOKIE", "BEARER"];
    // `AUTH_CODE=482913` and `SESSION_ID=482913` are credentials, `SESSION_ID=1` is not.
    let means_one = |word: &String| {
        let word = word.as_str();
        ends.contains(&word) || HEADER_CREDENTIALS.contains(&word)
    };
    words.iter().any(is_credential)
        || !is_switch && ends.iter().any(|end| last.ends_with(end))
        || !is_limit && value.len() >= MIN_SECRET_LEN && words.iter().any(means_one)
}

/// The words of `MAX_TOKENS`, `--max-tokens`, `maxTokens` or `-HMax-Tokens2`, in upper case and
/// without a number at the end.
fn words(name: &str) -> Vec<String> {
    let name = name.strip_prefix("-H").unwrap_or(name);
    let mut spaced = String::with_capacity(name.len());
    let mut was_lower = false;
    for c in name.chars() {
        if was_lower && c.is_ascii_uppercase() {
            spaced.push(' ');
        }
        was_lower = c.is_ascii_lowercase();
        spaced.push(if c.is_ascii_alphanumeric() { c } else { ' ' });
    }
    spaced
        .split_whitespace()
        .map(|word| word.trim_end_matches(|c: char| c.is_ascii_digit()))
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

/// Whether `value` is a credential by its `name`, that of a variable, flag, header or field. A
/// name that says where a credential is (`TOKEN_FILE`) excuses only a value that is plainly a
/// place. The address of a webhook is itself a credential.
fn is_sensitive(name: &str, value: &str) -> bool {
    if is_ordinary(name, value) {
        return false;
    }
    let upper = name
        .trim_start_matches('-')
        .to_ascii_uppercase()
        .replace('-', "_");
    let ends_with = |suffixes: &[&str]| suffixes.iter().any(|suffix| upper.ends_with(suffix));
    let is_named = [
        "TOKEN",
        "SECRET",
        "KEY",
        "PASSWORD",
        "PASS",
        "PWD",
        "AUTH",
        "CREDENTIAL",
        "BEARER",
        "COOKIE",
    ]
    .iter()
    .any(|needle| upper.contains(needle));
    // Too short to look for inside of a word.
    let has_word = upper.split('_').any(|word| word == "PAT");
    // An ordinary number was let go above, so the name of this one means a credential.
    let is_number = value.len() >= MIN_SECRET_LEN && value.bytes().all(|b| b.is_ascii_digit());
    let is_credential = is_named || has_word || upper == "SIG" || is_number;

    let is_webhook = upper.contains("WEBHOOK");
    let is_url = ends_with(&["URL", "ENDPOINT"]);
    let is_path = ends_with(&["PATH"]);
    let is_webhook_address = is_webhook && (is_url || is_path || value.contains('/'));
    if !is_credential && !is_webhook_address {
        return false;
    }
    if ends_with(&["TYPE"]) {
        return is_opaque(value);
    }
    let is_file = ends_with(&["FILE", "DIR"]) || is_path && !is_webhook;
    let is_plain = is_file && is_plain_path(value)
        || (is_file || is_url || !is_credential) && is_plain_url(value, false);
    !is_plain
}

/// Whether `text` is a rooted path of a file with no part that looks like a credential. Any
/// other path cannot be told from one.
fn is_plain_path(text: &str) -> bool {
    let has_drive = text.starts_with(|c: char| c.is_ascii_alphabetic());
    let path = match text.get(1..2) {
        Some(":") if has_drive => &text[2..],
        _ => text.trim_start_matches(['~', '.']),
    };
    let is_separator = |c| matches!(c, '/' | '\\');
    path.starts_with(is_separator)
        && !path[1..].starts_with(is_separator)
        && path
            .split(is_separator)
            .all(|part| part.chars().all(is_name_char) && !is_opaque(part))
}

/// Whether `text` is the address of a host and nothing more. With `is_filled` it lacks the
/// variables the client puts in, which leaves `:@` of a login and `key=` of a query.
fn is_plain_url(text: &str, is_filled: bool) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let authority = match authority.rsplit_once('@') {
        Some(("" | ":", host)) if is_filled => host,
        _ => authority,
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port),
        _ => (authority, ""),
    };
    let tail = tail.strip_prefix('/').unwrap_or(tail);
    let is_empty_query = |query: &str| query.split('&').all(|pair| pair.ends_with('='));
    scheme.chars().all(is_name_char)
        && host
            .chars()
            .all(|c| is_name_char(c) || matches!(c, '[' | ']' | ':'))
        && port.bytes().all(|b| b.is_ascii_digit())
        && (tail.is_empty() || is_filled && tail.strip_prefix('?').is_some_and(is_empty_query))
}

/// Whether `word` looks random rather than like a name.
fn is_opaque(word: &str) -> bool {
    let has = |is: fn(&char) -> bool| word.chars().any(|c| is(&c));
    let is_mixed = has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase);
    word.len() >= 16 && (is_mixed || has(char::is_ascii_digit))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_found_by_name_and_by_shape() {
        let secrets = [
            "postgres://u:pw@db/x",
            "https://token@api.example/",
            "postgres://u:p/w@db/x",
            "Server=db;Password=x",
            "{\"secret\": \"x\"}",
            "Api-Key: x",
            "run ghp_abcdefghijk1",
            "eyJhbGci.eyJzdWIi.c2ln",
            "Bearer x",
        ];
        let plain = [
            "postgres://user@db/x",
            "https://api.example:8080/a@b",
            "ghp_docs",
            "TOKEN_FILE=/run/x",
            "Password=;User=x",
            "Bearer ",
            "debug",
        ];

        assert_eq!(secrets.map(has_secret), [true; 9]);
        assert_eq!(plain.map(has_secret), [false; 7]);
    }

    #[test]
    fn a_header_argument_needs_no_space_after_its_colon() {
        let found =
            |text, before| in_arg(text, before).map(|found| (found.kept, found.hint, found.value));

        assert_eq!(
            [
                found("Authorization:Bearer opaque", Some("--header")),
                found("X-Api-Key:v1", Some("-H")),
                found("X-Api-Key:  v2", Some("-H")),
                found("X-Team:Bearer opaque", Some("-H")),
                found("--header=X-Api-Key:v3", None),
                found("-HX-Api-Key:v4", None),
                found("curl -H X-Api-Key:v5 x", Some("-c")),
                found("curl -H 'X-Api-Key:v6' x", Some("-c")),
                found("Accept:text/html", Some("-H")),
                found("tcp://127.0.0.1:2375", Some("-H")),
                found("registry/token-server:1.2", Some("run")),
                found("token-server:1.2", Some("run")),
            ],
            [
                Some((
                    "Authorization:Bearer ",
                    "Authorization".to_owned(),
                    "opaque"
                )),
                Some(("X-Api-Key:", "X-Api-Key".to_owned(), "v1")),
                Some(("X-Api-Key:  ", "X-Api-Key".to_owned(), "v2")),
                Some(("X-Team:Bearer ", "X-Team".to_owned(), "opaque")),
                Some(("--header=X-Api-Key:", "X-Api-Key".to_owned(), "v3")),
                Some(("-HX-Api-Key:", "X-Api-Key".to_owned(), "v4")),
                Some(("", "arg".to_owned(), "curl -H X-Api-Key:v5 x")),
                Some(("", "arg".to_owned(), "curl -H 'X-Api-Key:v6' x")),
                None,
                None,
                None,
                None,
            ]
        );
    }

    #[test]
    fn only_a_name_with_a_colon_after_a_header_flag_is_a_header() {
        let found =
            |text, before| in_arg(text, before).map(|found| (found.kept, found.hint, found.value));

        assert_eq!(
            [
                found("-H X-Code: opaque", None),
                found("--extra-header=X-Code: opaque", None),
                found("X-Code://opaque", Some("-H")),
                found("X-Code=opaque", Some("-H")),
                found("-Host=db.example:5432", None),
                found("--verbose:h7k2opaque", Some("--header")),
                found("--mode=X-Code: opaque", None),
                found("X-Code: opaque", Some("--mode")),
                found("--auth-header=X-Mode: full", None),
                found("X-Mode: full", Some("--auth-header")),
            ],
            [
                Some(("-H X-Code: ", "X-Code".to_owned(), "opaque")),
                Some(("--extra-header=X-Code: ", "X-Code".to_owned(), "opaque")),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(("", "arg".to_owned(), "--auth-header=X-Mode: full")),
                Some(("", "--auth-header".to_owned(), "X-Mode: full")),
            ]
        );
    }

    #[test]
    fn a_name_means_the_same_in_the_environment_and_in_an_argument() {
        let names = [
            "MYSQL_PWD",
            "AZURE_PAT",
            "AZURE_DEVOPS_EXT_PAT",
            "API_KEY",
            "PAT",
            "TOKEN_FILE",
            "SSH_KEY_PATH",
            "WEBHOOK_URL",
            "WEBHOOK_ID",
            "PATH",
            "FILE_PATTERN",
            "LOG_LEVEL",
        ];

        let in_env = names.map(|name| in_env(name, "opaque", false).is_some());
        let in_arg = names.map(|name| in_arg(&format!("{name}=opaque"), None).is_some());

        let secret = [
            true, true, true, true, true, true, true, true, false, false, false, false,
        ];
        assert_eq!((in_env, in_arg), (secret, secret));
    }

    #[test]
    fn a_name_that_says_where_a_credential_is_excuses_only_a_plain_place() {
        let secrets = [
            (
                "WEBHOOK_SECRET_URL",
                "https://hooks.example/services/T0/B0/opaque",
            ),
            (
                "SLACK_WEBHOOK_URL",
                "https://hooks.example/services/T0/B0/opaque",
            ),
            ("SLACK_WEBHOOK", "https://hooks.example/services/opaque"),
            ("WEBHOOK_PATH", "/services/opaque"),
            ("TOKEN_URL", "https://api.example/?code=opaque"),
            ("TOKEN_URL", "https://api.example?opaque"),
            ("TOKEN_URL", "https://api.example/#opaque"),
            ("TOKEN_URL", "https://opaque@api.example"),
            ("TOKEN_URL", "ssh://opaque@api.example"),
            ("TOKEN_URL", "https://api.example:opaque"),
            ("TOKEN_URL", "/services/opaque"),
            ("TOKEN_ENDPOINT", "opaque"),
            ("SECRET_PATH", "opaque"),
            ("SECRET_PATH", "/9j/4AAQSkZJRgABAQAAAQ"),
            ("SECRET_PATH", "//hooks.example/opaque"),
            ("SECRET_PATH", "/run/x opaque"),
            ("KEY_DIR", "opaque"),
            ("TOKEN_TYPE", "a1b2c3d4e5f6a7b8"),
        ];
        let plain = [
            ("TOKEN_FILE", "/run/secrets/token"),
            ("SSH_KEY_PATH", "~/.ssh/id_ed25519"),
            ("KEY_DIR", "./keys"),
            ("KEY_PATH", "C:\\keys\\my.pem"),
            ("WEBHOOK_SECRET_FILE", "/run/secrets/hook"),
            ("TOKEN_URL", "https://api.example"),
            ("TOKEN_ENDPOINT", "http://127.0.0.1:8080/"),
            ("TOKEN_URL", "http://[::1]:8080"),
            ("WEBHOOK_URL", "https://hooks.example/"),
            ("WEBHOOK_PORT", "8080"),
            ("AUTH_TYPE", "oauth2"),
        ];
        let is_found = |(name, text): (&str, &str)| {
            let flag = format!("--{}", name.to_ascii_lowercase().replace('_', "-"));
            [
                in_env(name, text, false).is_some(),
                in_query(name, text).is_some(),
                in_arg(&format!("{name}={text}"), None).is_some(),
                in_arg(text, Some(&flag)).is_some(),
                has_secret(&format!("run {name}='{text}'")),
            ]
        };

        assert_eq!(secrets.map(is_found), [[true; 5]; 18]);
        assert_eq!(plain.map(is_found), [[false; 5]; 11]);
    }

    #[test]
    fn an_address_with_variables_is_plain_when_nothing_else_is_in_it() {
        // What is left of the text once its variables are taken out.
        let texts = [
            "https:///",
            "https://api.example/?key=",
            "https://:@api.example",
            "https:///services/opaque",
            "https://api.example/?key=&code=opaque",
            "https://api.example/?opaque",
            "https://opaque:@api.example",
        ];

        let found = texts.map(|text| in_env("API_KEY_URL", text, true).is_some());

        assert_eq!(found, [false, false, false, true, true, true, true]);
    }

    #[test]
    fn what_stands_before_the_credential_of_an_argument_is_kept() {
        let found =
            |text, flag| in_arg(text, flag).map(|found| (found.kept, found.hint, found.value));

        assert_eq!(
            [
                found("--api-key=v1", None),
                found("API_KEY=v2", None),
                found("--header=Bearer v3", None),
                found("Authorization: Bearer v4", None),
                found("--header=X-Key: v5", None),
                found("v6", Some("--token")),
                found("--verbose", Some("--token")),
                found("--mode=full", None),
            ],
            [
                Some(("--api-key=", "--api-key".to_owned(), "v1")),
                Some(("API_KEY=", "API_KEY".to_owned(), "v2")),
                Some(("--header=Bearer ", "--header".to_owned(), "v3")),
                Some(("Authorization: Bearer ", "Authorization".to_owned(), "v4")),
                Some(("--header=X-Key: ", "X-Key".to_owned(), "v5")),
                Some(("", "--token".to_owned(), "v6")),
                None,
                None,
            ]
        );
    }

    #[test]
    fn a_header_is_a_credential_unless_it_is_plain_words_or_too_short() {
        let found =
            |key, text| in_header(key, text).map(|found| (found.kept, found.hint, found.value));

        assert_eq!(
            [
                found("Authorization", "Basic dTpw"),
                found("X-Org", "acme"),
                found("X-Org", "42"),
                found("X-Org", "h7k2"),
                found("X-Api-Key", "42"),
                found("X-Api-Key", "acme"),
                found("X-Org", ""),
            ],
            [
                Some(("Basic ", "Authorization".to_owned(), "dTpw")),
                None,
                None,
                Some(("", "X-Org".to_owned(), "h7k2")),
                Some(("", "X-Api-Key".to_owned(), "42")),
                Some(("", "X-Api-Key".to_owned(), "acme")),
                None,
            ]
        );
    }

    #[test]
    fn a_header_with_a_harmless_name_is_a_credential_by_its_value() {
        let plain = [
            ("X-Mode", "full"),
            ("X-Log", "info"),
            ("X-MCP-Toolsets", "issues"),
            ("X-MCP-Toolsets", "issues,pull_requests, repos"),
            ("X-GitHub-Api-Version", "2022-11-28"),
            ("X-Region", "eu-west-1"),
            ("X-Stage", "Production"),
            ("X-Api-Level", "v12"),
            ("X-Org", "ACME"),
            ("Accept-Language", "en-US"),
            ("User-Agent", "my-client/1.0"),
            ("X-Token-Expires-In", "3600"),
        ];
        let secrets = [
            ("X-Mode", "hunter2"),
            ("X-Mode", "Bearer opaque"),
            ("X-Mode", "bearer opaque"),
            ("X-Mode", "ghp_abcdefghijk1"),
            ("X-Mode", "https://u:pw@api.example"),
            ("X-Mode", "550e8400-e29b-41d4-a716-446655440000"),
            ("X-Mode", "dGhpcyBpcyBh"),
            ("X-Mode", "qwertyuiopasdfgh"),
            ("X-Mode", "admin:opaque"),
            ("X-Mode", "1234-5678-9012"),
            ("Authorization", "opaque"),
            ("Proxy-Authorization", "opaque"),
            ("Cookie", "opaque"),
            ("X-Auth", "opaque"),
            ("X-Secret", "opaque"),
            ("X-Session", "opaque"),
            ("X-Session-Id", "opaque"),
            ("X-Signature", "opaque"),
            ("X-Hub-Signature-256", "opaque"),
            ("X-CSRF", "opaque"),
            ("X-Jwt", "opaque"),
        ];

        assert_eq!(
            plain.map(|(key, text)| in_header(key, text)),
            [const { None }; 12]
        );
        assert_eq!(
            secrets.map(|(key, text)| in_header(key, text).is_some()),
            [true; 21]
        );
    }

    #[test]
    fn a_header_named_after_a_way_in_is_a_credential_whatever_its_words() {
        let secrets = [
            ("X-Access", "opaque"),
            ("X-Access", "482913"),
            ("X-Access-Code", "opaque"),
            ("X-Access-Id", "opaque"),
            ("X-Code", "opaque"),
            ("X-Invite-Code", "opaque"),
            ("X-Passcode", "opaque"),
            ("X-Pin", "opaque"),
            ("X-Pincode", "opaque"),
            ("X-Invite", "opaque"),
            ("X-Invite", "482913"),
            ("inviteCode", "opaque"),
            ("X-Invitation", "opaque"),
            ("X-Seed", "opaque"),
            ("X-Seed-Phrase", "opaque"),
            ("X-Mnemonic", "opaque"),
            ("X-Passphrase", "opaque"),
            ("X-Creds", "opaque"),
            ("X-TOTP", "opaque"),
            ("X-MFA", "opaque"),
        ];
        let plain = [
            ("Accept-Encoding", "gzip, deflate, br"),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "content-type"),
            ("X-Access-Level", "read"),
            ("X-Access-Mode", "full"),
            ("X-Access", "true"),
            ("X-Access", "abc"),
            ("X-Country-Code", "Denmark"),
            ("X-Language-Code", "english"),
            ("X-Currency-Code", "euro"),
            ("X-Zip-Code", "90210"),
            ("X-Status-Code", "2000"),
            ("X-Claude-Code-Version", "2.1.0"),
            ("X-Invite-Expires-In", "3600"),
            ("X-Encoder", "fast"),
            ("X-Accessibility", "high"),
        ];

        assert_eq!(
            secrets.map(|(key, text)| in_header(key, text).is_some()),
            [true; 20]
        );
        assert_eq!(
            plain.map(|(key, text)| in_header(key, text)),
            [const { None }; 16]
        );
    }

    #[test]
    fn several_words_in_a_header_are_a_credential_unless_they_list_settings() {
        let secrets = [
            ("X-Team", "correct horse battery staple"),
            ("X-Team", "correct-horse-battery"),
            ("X-Team", "correct_horse_battery_staple"),
            ("X-Team", "correct.horse.battery.staple"),
            ("X-Team", "Correct-Horse-Battery-7"),
            ("X-Team", "correct horse battery/staple"),
            ("X-Team", "correct horse battery staple,"),
            ("X-Team", "correct-horse-battery,"),
            ("X-Team", "issues, correct horse battery staple"),
        ];
        let plain = [
            (
                "X-MCP-Toolsets",
                "issues,pull_requests, repos, code_security",
            ),
            ("X-MCP-Features", "get_file_contents, create_pull_request"),
            ("X-MCP-Tools", "get_file_contents"),
            ("X-Region", "us-gov-west-1"),
            ("X-Org", "Acme Corp"),
            ("X-Media", "application/vnd.github.raw"),
            ("X-Project", "acme/platform/api"),
        ];

        assert_eq!(
            secrets.map(|(key, text)| in_header(key, text).is_some()),
            [true; 9]
        );
        assert_eq!(
            plain.map(|(key, text)| in_header(key, text)),
            [const { None }; 7]
        );
    }

    #[test]
    fn the_names_of_a_way_in_mean_nothing_outside_of_headers() {
        let names = ["ACCESS", "INVITE_CODE", "SEED"];

        let found = names.map(|name| {
            ["opaque", "482913"].map(|text| {
                [
                    in_env(name, text, false).is_some(),
                    in_query(name, text).is_some(),
                    in_arg(&format!("{name}={text}"), None).is_some(),
                ]
            })
        });

        assert_eq!(found, [[[false; 3]; 2]; 3]);
    }

    /// Whether each way to give `name` the value `text` finds a credential.
    fn found_everywhere(name: &str, text: &str) -> [bool; 6] {
        let flag = format!("--{}", name.to_ascii_lowercase().replace('_', "-"));
        [
            in_env(name, text, false).is_some(),
            in_header(name, text).is_some(),
            in_query(name, text).is_some(),
            in_arg(&format!("{flag}={text}"), None).is_some(),
            in_arg(text, Some(&flag)).is_some(),
            has_secret(&format!("run {name}='{text}'")),
        ]
    }

    #[test]
    fn a_fixed_word_is_a_credential_under_no_name() {
        let words = [
            "true",
            "false",
            "True",
            "FALSE",
            "on",
            "off",
            "yes",
            "no",
            "null",
            "none",
            "undefined",
            "enabled",
            "disabled",
            "default",
            "\"true\"",
            " true ",
        ];

        for name in ["X_MCP_READONLY", "TOKENIZERS_PARALLELISM", "API_TOKEN"] {
            let found = words.map(|word| found_everywhere(name, word));
            assert_eq!(found, [[false; 6]; 16], "{name}");
        }
    }

    #[test]
    fn a_number_is_a_credential_only_when_a_whole_word_of_its_name_says_so() {
        let plain = [
            ("TOKENIZERS_COUNT", "1234"),
            ("MAX_TOKENS", "800"),
            ("MAX_TOKENS", "32000"),
            ("maxTokens", "32000"),
            ("AUTH_ENABLED", "1"),
            ("REQUIRE_AUTH", "1"),
            ("TOKEN_LIMIT", "4096"),
            ("PASSWORD_MIN_LENGTH", "12"),
            ("KEYBOARD_DELAY", "-0.25"),
            ("AUTH_MODE", "jwt"),
            ("TOKEN_TTL", "30s"),
            ("BYPASS", "1"),
            ("HOTKEY", "1"),
            ("TOKEN_EXPIRES_IN", "3600"),
            ("TOKEN_EXPIRES_IN", "31536000"),
            ("tokenExpiresIn", "3600"),
            ("TOKEN_EXPIRES_AT", "1767225600"),
            ("TOKEN_EXPIRATION", "3600"),
            ("TOKEN_EXPIRATION", "15min"),
            ("TOKEN_REFRESH_INTERVAL", "3600s"),
            ("TOKEN_TIMEOUT_MS", "30000"),
            ("MAX_TOKEN", "4096"),
            ("MAX_OUTPUT_TOKEN", "4096"),
            ("SSH_KEY_BITS", "4096"),
            ("KEY_VERSION", "2024"),
            ("USE_API_KEY", "1"),
            ("USE_API_KEY", "0"),
        ];
        let secrets = [
            ("PASSWORD", "12345678"),
            ("PGPASSWORD", "12345678"),
            ("DB_PASSWORD_PROD", "12345678"),
            ("API_KEY", "12345678"),
            ("apiKey", "12345678"),
            ("accessToken", "12345678"),
            ("CLIENT_SECRET", "12345678"),
            ("REDIS_AUTH", "12345678"),
            ("DB_PASS", "12345678"),
            ("AZURE_PAT", "12345678"),
            ("PASSWORD_2", "12345678"),
            ("PASSWORD2", "12345678"),
            ("SSH_PASSPHRASE", "12345678"),
            ("PASSCODE", "1234"),
            ("SSHPASS", "12345678"),
            ("accesskey", "12345678"),
            ("API_KEY", "42"),
            ("MAX_TOKENS", "opaque"),
            ("AUTH_ENABLED", "opaque"),
            ("PASSWORD_SIGN_IN", "12345678"),
            ("EXPIRES_TOKEN", "12345678"),
            ("MAX_API_KEY", "12345678"),
            ("MAX_PASSWORD", "12345678"),
            ("MAX_TOKEN", "opaque"),
            ("TOKEN_EXPIRATION", "opaque"),
            ("KEY_VERSION", "h7k2opaque"),
            ("PASSWORD", "3600s"),
            ("API_KEY", "10"),
        ];

        assert_eq!(
            plain.map(|(name, text)| found_everywhere(name, text)),
            [[false; 6]; 27]
        );
        assert_eq!(
            secrets.map(|(name, text)| found_everywhere(name, text)),
            [[true; 6]; 28]
        );
    }

    #[test]
    fn a_number_does_not_hide_a_name_that_means_a_credential() {
        let secrets = [
            ("X-Pin", "482913"),
            ("X-Pin", "4829"),
            ("X-Session-Id", "482913"),
            ("X-OTP", "482913"),
            ("X-Csrf", "482913"),
            ("X-Login", "482913"),
            ("X-License", "482913"),
            ("X-Signature", "482913"),
            ("X-Sig", "482913"),
            ("X-Auth-Code", "482913"),
            ("X-Api-Key", "482913"),
            ("PIN", "482913"),
            ("USER_PIN", "482913"),
            ("OTP_CODE", "482913"),
            ("sessionId", "482913"),
            ("SID", "482913"),
        ];
        let plain = [
            ("SESSION_TIMEOUT", "3600"),
            ("SESSION_TTL", "3600s"),
            ("JWT_EXPIRES_IN", "3600"),
            ("LOGIN_PORT", "8080"),
            ("MAX_SESSION", "1000"),
            ("GPIO_PIN", "17"),
            ("SESSION", "true"),
            ("SPINNER", "482913"),
        ];

        assert_eq!(
            secrets.map(|(name, text)| found_everywhere(name, text)),
            [[true; 6]; 16]
        );
        assert_eq!(
            plain.map(|(name, text)| found_everywhere(name, text)),
            [[false; 6]; 8]
        );
    }

    #[test]
    fn a_number_in_a_header_that_says_nothing_is_text_only_if_it_is_short() {
        let texts = [
            ("X-Account", "12345678"),
            ("X-Wait", "3600s"),
            ("X-Token-Expires-In", "3600"),
            ("X-Token-Expires-At", "1767225600000"),
            ("X-Account", "123456789"),
            ("X-Account", "12345678901234567890"),
            ("X-Account", "123456789s"),
            ("X-Pin", "4829d"),
        ];

        let found = texts.map(|(key, text)| in_header(key, text).is_some());

        assert_eq!(found, [false, false, false, false, true, true, true, true]);
    }
}
