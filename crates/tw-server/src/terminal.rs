//! Keeps input that was typed or pasted before a question from answering it. Only Unix terminals
//! can be asked for waiting input; elsewhere nothing is discarded or reported.

use std::io;

/// A paste reaches the terminal in parts when it is larger than the terminal's input queue.
#[cfg(unix)]
const PASTE_GAP_MS: libc::c_int = 50;

/// Discards the input waiting on the terminal, until no more arrives.
#[cfg(unix)]
pub(crate) fn discard_input() -> io::Result<()> {
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        flush_input()?;
        if !more_lines_waiting() {
            // An unfinished line is not reported as waiting.
            return flush_input();
        }
        if Instant::now() > deadline {
            return Err(io::Error::other("input keeps arriving on the terminal"));
        }
    }
}

#[cfg(unix)]
fn flush_input() -> io::Result<()> {
    // SAFETY: tcflush takes no pointers and only drops what is queued on fd 0.
    if unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the terminal holds another whole line, or gets one within [`PASTE_GAP_MS`].
#[cfg(unix)]
pub(crate) fn more_lines_waiting() -> bool {
    let mut stdin = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll gets one valid pollfd and its count. A closed terminal sets other bits too.
    unsafe { libc::poll(&mut stdin, 1, PASTE_GAP_MS) == 1 && stdin.revents == libc::POLLIN }
}

/// One line from the terminal itself, past whatever `io::stdin` has buffered.
#[cfg(unix)]
pub(crate) fn read_line() -> io::Result<String> {
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsFd;

    let terminal = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut line = String::new();
    BufReader::new(terminal).read_line(&mut line)?;
    Ok(line)
}

#[cfg(not(unix))]
pub(crate) fn discard_input() -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn more_lines_waiting() -> bool {
    false
}

#[cfg(not(unix))]
pub(crate) fn read_line() -> io::Result<String> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line)
}
