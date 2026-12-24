//! Commands that answer questions about Bedrock code in a few lines, so that a reader does not
//! have to open whole files: where a symbol is, what uses it, what it does, what resembles it.

/// Print a line. Output that nobody reads any more, as after `| head`, is dropped.
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

mod commands;
mod describe;
mod fingerprint;
mod graph;
mod index;
mod search;
mod symbol;
mod tokens;
mod verify;
mod walk;
mod workspace;

pub use commands::{is_command, run, USAGE};
