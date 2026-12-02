use knightbus_core::{Error, Result};
use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex},
};

// Lifecycle traffic has its own capacity. Payload saturation must not prevent
// cancellation, release or the supervisor's shutdown handshake.
const DATA_CAPACITY: usize = super::wire::MAX_REQUESTS;
const CONTROL_CAPACITY: usize = super::wire::MAX_REQUESTS + 4 * super::wire::MAX_DEVICES;
struct State<T> {
    entries: VecDeque<(T, bool)>,
    data: usize,
    control: usize,
    closed: bool,
}
pub(crate) struct Queue<T> {
    state: Mutex<State<T>>,
    ready: Condvar,
}
impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                entries: VecDeque::new(),
                data: 0,
                control: 0,
                closed: false,
            }),
            ready: Condvar::new(),
        }
    }
}
impl<T> Queue<T> {
    pub(crate) fn push(&self, value: T, control: bool) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::Internal)?;
        if state.closed {
            return Err(Error::Unavailable);
        }
        let (count, limit) = if control {
            (&mut state.control, CONTROL_CAPACITY)
        } else {
            (&mut state.data, DATA_CAPACITY)
        };
        if *count == limit {
            return Err(Error::Exhausted);
        }
        *count += 1;
        // Preserve submission/cancellation order while reserving admission for
        // lifecycle messages. A cancellation must never overtake its submit.
        state.entries.push_back((value, control));
        self.ready.notify_one();
        Ok(())
    }
    pub(crate) fn pop(&self) -> Option<T> {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some((value, control)) = state.entries.pop_front() {
                if control {
                    state.control -= 1;
                } else {
                    state.data -= 1;
                }
                return Some(value);
            }
            if state.closed {
                return None;
            }
            state = self.ready.wait(state).unwrap();
        }
    }
    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        self.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saturated_data_does_not_block_cancellation_or_shutdown() {
        let queue = Queue::default();
        for value in 0..DATA_CAPACITY {
            queue.push(value, false).unwrap();
        }
        assert_eq!(queue.push(0, false), Err(Error::Exhausted));
        queue.push(DATA_CAPACITY, true).unwrap();
        queue.close();
        for value in 0..DATA_CAPACITY {
            assert_eq!(queue.pop(), Some(value));
        }
        assert_eq!(queue.pop(), Some(DATA_CAPACITY));
        assert_eq!(queue.pop(), None);
        assert_eq!(queue.push(0, true), Err(Error::Unavailable));
    }
}
