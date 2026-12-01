//! One owned transition reservation, with no waiting request queue or held mutex.
use crate::core::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
pub(super) struct Mutations(AtomicBool);
pub(super) struct Mutation<'a>(&'a Mutations);
impl Mutations {
    pub(super) fn enter(&self) -> Result<Mutation<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Error::Exhausted)?;
        Ok(Mutation(self))
    }
}
impl Drop for Mutation<'_> {
    fn drop(&mut self) {
        self.0.0.store(false, Ordering::Release);
    }
}
