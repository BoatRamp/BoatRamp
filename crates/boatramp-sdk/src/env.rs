//! `env` — the handler's environment (`wasi:cli/environment`: the route's `env` table and resolved
//! secrets). Off-host it reads the process environment, so the same code runs in unit tests.

use crate::error::{Error, Result};

/// The value of `name`, if set.
#[must_use]
pub fn get(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The value of `name`, or an internal error naming the missing variable.
pub fn require(name: &str) -> Result<String> {
    get(name).ok_or_else(|| Error::internal(format!("environment variable `{name}` is not set")))
}

/// `name` parsed as `T` (`Ok(None)` when unset; an error when set but unparseable).
pub fn parse<T: std::str::FromStr>(name: &str) -> Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    get(name)
        .map(|v| {
            v.parse::<T>()
                .map_err(|e| Error::internal(format!("environment variable `{name}`: {e}")))
        })
        .transpose()
}
