//! A single deadline and cancellation signal for a multi-step network operation.
#![forbid(unsafe_code)]
use knightbus_core::{
    Error, Result,
    diagnostics::{self, FailurePhase},
};
use std::{
    io,
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const CANCELLATION_POLL_INTERVAL: Duration = Duration::from_millis(10);
const POLL_CAPACITY: usize = 2;

/// Borrowed operation scope; progress never extends its deadline.
pub struct Operation<'a> {
    deadline: Instant,
    cancelled: &'a dyn Fn() -> bool,
    poll_cancellation: bool,
}
impl<'a> Operation<'a> {
    /// Bound all connection and bootstrap stages with the same clock and signal.
    pub fn new(deadline: Instant, cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            deadline,
            cancelled,
            poll_cancellation: true,
        }
    }
    /// The caller has registered a wake on the same poller before publishing
    /// cancellation. Keep checking the signal without periodic timer sampling.
    pub(crate) fn notified(deadline: Instant, cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            deadline,
            cancelled,
            poll_cancellation: false,
        }
    }
    /// A deadline-only operation can wait for socket readiness without polling.
    pub fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            cancelled: &|| false,
            poll_cancellation: false,
        }
    }
    /// Fail before starting more work, including native publication.
    pub fn check(&self) -> Result<()> {
        if (self.cancelled)() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    /// Arbitrary cancellation predicates retain a 10 ms sampling fallback.
    pub(crate) fn wait(&self) -> Result<Duration> {
        self.check()?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        Ok(if self.poll_cancellation {
            remaining.min(CANCELLATION_POLL_INTERVAL)
        } else {
            remaining
        })
    }
    /// Interrupted waits retry against the original operation deadline and
    /// cancellation signal, never a renewed relative timeout.
    pub(crate) fn poll(&self, poll: &mut mio::Poll, events: &mut mio::Events) -> Result<()> {
        self.poll_with(|duration| poll.poll(events, Some(duration)))
    }
    fn poll_with(&self, mut poll: impl FnMut(Duration) -> io::Result<()>) -> Result<()> {
        loop {
            match poll(self.wait()?) {
                Ok(()) => return self.check(),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(diagnostics::io_failure(
                        FailurePhase::SocketWait,
                        &error,
                        Error::Unavailable,
                    ));
                }
            }
        }
    }
    /// Connect without blocking the worker for the OS's TCP timeout.
    pub fn connect(&self, address: SocketAddr) -> Result<TcpStream> {
        self.check()?;
        let mut socket = mio::net::TcpStream::connect(address).map_err(|error| {
            diagnostics::io_failure(FailurePhase::SocketConnect, &error, Error::Unavailable)
        })?;
        let mut poll = mio::Poll::new().map_err(|error| {
            diagnostics::io_failure(FailurePhase::SocketSetup, &error, Error::Unavailable)
        })?;
        let mut events = mio::Events::with_capacity(POLL_CAPACITY);
        poll.registry()
            .register(&mut socket, mio::Token(0), mio::Interest::WRITABLE)
            .map_err(|error| {
                diagnostics::io_failure(FailurePhase::SocketSetup, &error, Error::Unavailable)
            })?;
        loop {
            self.poll(&mut poll, &mut events)?;
            self.check()?;
            if let Some(error) = socket.take_error().map_err(|error| {
                diagnostics::io_failure(FailurePhase::SocketSetup, &error, Error::Unavailable)
            })? {
                return Err(diagnostics::io_failure(
                    FailurePhase::SocketConnect,
                    &error,
                    Error::Unavailable,
                ));
            }
            if socket.peer_addr().is_ok() {
                poll.registry().deregister(&mut socket).map_err(|error| {
                    diagnostics::io_failure(FailurePhase::SocketSetup, &error, Error::Unavailable)
                })?;
                return Ok(socket.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    const TEST_TIMEOUT: Duration = Duration::from_millis(20);

    #[test]
    fn notified_operations_do_not_sample_but_still_check_cancellation() {
        let cancelled = Cell::new(false);
        let predicate = || cancelled.get();
        let operation = Operation::notified(Instant::now() + Duration::from_secs(2), &predicate);
        assert!(operation.wait().unwrap() > Duration::from_secs(1));
        assert_eq!(
            operation.poll_with(|_| {
                cancelled.set(true);
                Ok(())
            }),
            Err(Error::Cancelled)
        );
        assert_eq!(operation.wait(), Err(Error::Cancelled));
    }

    #[test]
    fn interrupted_polls_retry_without_renewing_the_deadline() {
        let operation = Operation::until(Instant::now() + TEST_TIMEOUT);
        let mut waits = Vec::new();
        assert_eq!(
            operation.poll_with(|duration| {
                waits.push(duration);
                if waits.len() < 3 {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            }),
            Ok(())
        );
        assert_eq!(waits.len(), 3);
        assert!(waits.windows(2).all(|pair| pair[1] <= pair[0]));

        let operation = Operation::until(Instant::now() + TEST_TIMEOUT);
        let mut calls = 0;
        assert_eq!(
            operation.poll_with(|duration| {
                calls += 1;
                std::thread::sleep(duration);
                Err(io::ErrorKind::Interrupted.into())
            }),
            Err(Error::Deadline)
        );
        assert_eq!(calls, 1);
    }

    #[test]
    fn interrupted_polls_still_observe_cancellation_and_real_failures() {
        let calls = Cell::new(0);
        let cancelled = || calls.get() == 2;
        let operation = Operation::new(Instant::now() + TEST_TIMEOUT, &cancelled);
        assert_eq!(
            operation.poll_with(|_| {
                calls.set(calls.get() + 1);
                Err(io::ErrorKind::Interrupted.into())
            }),
            Err(Error::Cancelled)
        );
        assert_eq!(calls.get(), 2);
        let operation = Operation::until(Instant::now() + TEST_TIMEOUT);
        assert_eq!(
            operation.poll_with(|_| Err(io::ErrorKind::BrokenPipe.into())),
            Err(Error::Unavailable)
        );
    }
}
