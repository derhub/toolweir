//! `toolweir secret set`: takes a value without showing it.

use std::io::Read;
use std::process::ExitCode;

use tw_model::SecretName;
use tw_secrets::Vault;
use zeroize::Zeroizing;

pub(crate) fn set(vault: &Vault, name: &SecretName) -> anyhow::Result<ExitCode> {
    let value = read_secret_value(name)?;
    vault.set_secret(name, &value)?;
    println!("secret {name} set");
    Ok(ExitCode::SUCCESS)
}

/// One line from a terminal with echo off, or all of piped stdin without its final
/// newline.
fn read_secret_value(name: &SecretName) -> anyhow::Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    if let Some(_echo_off) = EchoOff::on_terminal()? {
        eprint!("value for secret {name}: ");
        std::io::stdin().read_line(&mut value)?;
        eprintln!();
    } else {
        std::io::stdin().read_to_string(&mut value)?;
    }
    let trimmed = value.trim_end_matches(['\n', '\r']).len();
    value.truncate(trimmed);
    Ok(value)
}

/// Terminal echo turned off until drop.
struct EchoOff {
    #[cfg(unix)]
    saved: libc::termios,
}

impl EchoOff {
    #[cfg(unix)]
    fn on_terminal() -> anyhow::Result<Option<Self>> {
        // SAFETY: isatty and tcgetattr only read the state of fd 0 into `saved`.
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) != 1 {
                return Ok(None);
            }
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut saved) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut quiet = saved;
            quiet.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Some(Self { saved }))
        }
    }

    #[cfg(not(unix))]
    fn on_terminal() -> anyhow::Result<Option<Self>> {
        Ok(None)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the attributes tcgetattr returned for the same fd.
        #[cfg(unix)]
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.saved);
        }
    }
}
