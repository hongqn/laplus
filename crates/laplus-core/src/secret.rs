//! [`Secret`]: a value that came out of 1Password (or output that may hold
//! one). The type is the guard for "values never reach prompts, the audit log
//! or logs": it has no `Display` and no `Serialize`, and its `Debug` prints
//! nothing of the value. Getting at the value takes an explicit
//! [`Secret::expose`], which is easy to find in review. The only serialization
//! is in `wire`, where values travel from the daemon to the shim.

use std::fmt;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// The value. Only for handing it to where it is meant to go (the agent's
    /// stdout, an environment variable, a rendered file), never for display.
    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn into_exposed(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_nothing_of_the_value() {
        let s = Secret::new("hunter2".to_owned());
        assert_eq!(format!("{s:?}"), "Secret(…)");
        assert_eq!(format!("{:?}", Some(&s)), "Some(Secret(…))");
        assert_eq!(s.expose(), "hunter2");
    }
}
