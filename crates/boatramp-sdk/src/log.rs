//! `log` — structured guest logging through `wasi:logging` (captured by the host per invocation;
//! off-host it goes to stderr).
//!
//! ```ignore
//! boatramp_sdk::log::info("order created");
//! ```

/// A log level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Critical,
}

/// Log `message` at `level` under `context` (a free-form category, e.g. the module).
pub fn log(level: Level, context: &str, message: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::raw::wasi::logging::logging as w;
        let l = match level {
            Level::Trace => w::Level::Trace,
            Level::Debug => w::Level::Debug,
            Level::Info => w::Level::Info,
            Level::Warn => w::Level::Warn,
            Level::Error => w::Level::Error,
            Level::Critical => w::Level::Critical,
        };
        w::log(l, context, message);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        eprintln!("[{level:?}] {context}: {message}");
    }
}

/// `trace`.
pub fn trace(message: &str) {
    log(Level::Trace, "", message);
}

/// `debug`.
pub fn debug(message: &str) {
    log(Level::Debug, "", message);
}

/// `info`.
pub fn info(message: &str) {
    log(Level::Info, "", message);
}

/// `warn`.
pub fn warn(message: &str) {
    log(Level::Warn, "", message);
}

/// `error`.
pub fn error(message: &str) {
    log(Level::Error, "", message);
}
