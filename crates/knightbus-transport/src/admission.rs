//! Bounded pre-authentication work on the listener's poller; no handshake threads.
#![forbid(unsafe_code)]
use crate::{
    Stream,
    control::{Rate, TIMEOUT},
    security::{Channel, Identity, Peers},
};
use knightbus_core::{Error, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_HANDSHAKES: usize = 8;
const MAX_PER_SOURCE: usize = 2;
const MAX_SOURCES: usize = 64;
// Silent slots expire promptly; progress never extends the total TLS deadline.
const STALLED_HANDSHAKE: Duration = Duration::from_secs(1);
const SOURCE_RETENTION: Duration = Duration::from_secs(30);
// Listener tokens occupy zero and one. Handshake entries can share a wake token:
// each wake drives at most MAX_HANDSHAKES bounded TLS steps.
const HANDSHAKE: mio::Token = mio::Token(2);

struct Pending {
    stream: Stream,
    source: IpAddr,
    channel: Channel,
    started: Instant,
    progressed: Instant,
    interest: mio::Interest,
}
#[derive(Default)]
pub(crate) struct Handshakes {
    pending: VecDeque<Pending>,
    sources: BTreeMap<IpAddr, (Rate, Instant)>,
    global_rate: Rate,
    peers: Option<Arc<Peers>>,
    configs: Option<[Arc<rustls::ServerConfig>; 2]>,
}
impl Handshakes {
    pub fn refresh(&mut self, identity: &Identity, peers: &Arc<Peers>) -> Result<()> {
        self.refresh_with(peers, |channel| peers.server_config(identity, channel))
    }
    fn refresh_with(
        &mut self,
        peers: &Arc<Peers>,
        mut build: impl FnMut(Channel) -> Result<Arc<rustls::ServerConfig>>,
    ) -> Result<()> {
        if self
            .peers
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, peers))
        {
            return Ok(());
        }
        self.configs = if peers.identities().next().is_none() {
            None
        } else {
            Some([build(Channel::Usb)?, build(Channel::Control)?])
        };
        self.peers = Some(peers.clone());
        Ok(())
    }
    pub fn insert(
        &mut self,
        channel: Channel,
        stream: TcpStream,
        registry: &mio::Registry,
    ) -> Result<()> {
        let source = stream.peer_addr().map_err(|_| Error::Unavailable)?.ip();
        self.admit_source(source, Instant::now())?;
        if self.pending.iter().filter(|p| p.source == source).count() >= MAX_PER_SOURCE {
            return Err(Error::Exhausted);
        }
        // New arrivals never evict an admitted, progressing handshake.
        // Expiry is handled by advance, bounded by the listener housekeeping.
        if self.pending.len() >= MAX_HANDSHAKES {
            return Err(Error::Exhausted);
        }
        let configs = self.configs.as_ref().ok_or(Error::Denied)?;
        let config = configs[usize::from(channel == Channel::Control)].clone();
        let mut stream = Stream::start_accept(stream, config)?;
        let interest = mio::Interest::READABLE | mio::Interest::WRITABLE;
        registry
            .register(&mut stream.socket, HANDSHAKE, interest)
            .map_err(|_| Error::Unavailable)?;
        self.pending.push_back(Pending {
            stream,
            source,
            channel,
            started: Instant::now(),
            progressed: Instant::now(),
            interest,
        });
        Ok(())
    }
    fn admit_source(&mut self, source: IpAddr, now: Instant) -> Result<()> {
        self.global_rate.admit_at(now)?;
        self.sources
            .retain(|_, (_, seen)| now.saturating_duration_since(*seen) < SOURCE_RETENTION);
        // Unknown sources share the global bucket when the history table is
        // full. They cannot evict known histories or reset depleted buckets.
        if !self.sources.contains_key(&source) && self.sources.len() < MAX_SOURCES {
            self.sources.insert(source, (Rate::new(), now));
        }
        if let Some((rate, seen)) = self.sources.get_mut(&source) {
            *seen = now;
            rate.admit_at(now)?;
        }
        Ok(())
    }
    pub fn advance(
        &mut self,
        registry: &mio::Registry,
        peers: &Peers,
    ) -> (Vec<(Channel, Stream)>, u64) {
        let mut authenticated = Vec::new();
        let mut failures = 0;
        for _ in 0..self.pending.len() {
            let mut pending = self.pending.pop_front().unwrap();
            let result = if pending.started.elapsed() >= TIMEOUT
                || pending.progressed.elapsed() >= STALLED_HANDSHAKE
            {
                Err(Error::Deadline)
            } else {
                pending.stream.authenticate(peers, pending.channel)
            };
            match result {
                Ok((false, progress)) => {
                    if progress {
                        pending.progressed = Instant::now();
                    }
                    let interest = if pending.stream.pending_write() {
                        mio::Interest::READABLE | mio::Interest::WRITABLE
                    } else {
                        mio::Interest::READABLE
                    };
                    if pending.interest != interest {
                        if registry
                            .reregister(&mut pending.stream.socket, HANDSHAKE, interest)
                            .is_err()
                        {
                            failures += 1;
                            continue;
                        }
                        pending.interest = interest;
                    }
                    self.pending.push_back(pending);
                }
                result => {
                    let _ = registry.deregister(&mut pending.stream.socket);
                    if result.is_ok() {
                        authenticated.push((pending.channel, pending.stream));
                    } else {
                        failures += 1;
                    }
                }
            }
        }
        (authenticated, failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn unchanged_peer_snapshot_reuses_tls_configs_and_new_snapshots_rebuild() {
        let identity = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let mut peers = Peers::default();
        peers
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let peers = Arc::new(peers);
        let mut handshakes = Handshakes::default();
        handshakes.refresh(&identity, &peers).unwrap();
        let config = handshakes.configs.as_ref().unwrap()[0].clone();
        handshakes.refresh(&identity, &peers).unwrap();
        assert!(Arc::ptr_eq(
            &config,
            &handshakes.configs.as_ref().unwrap()[0]
        ));
        assert!(Arc::ptr_eq(&peers, handshakes.peers.as_ref().unwrap()));
        handshakes
            .refresh(&identity, &Arc::new(Peers::default()))
            .unwrap();
        assert!(handshakes.configs.is_none());
    }

    #[test]
    fn failed_tls_refresh_keeps_both_configs_and_does_not_publish_new_trust() {
        let identity = Identity::generate().unwrap();
        let first = Identity::generate().unwrap();
        let mut peers = Peers::default();
        peers
            .pair(first.certificate().to_vec(), first.peer())
            .unwrap();
        let old = Arc::new(peers.clone());
        let mut handshakes = Handshakes::default();
        handshakes.refresh(&identity, &old).unwrap();
        let configs = handshakes.configs.clone().unwrap();
        let second = Identity::generate().unwrap();
        peers.revoke(first.peer());
        peers
            .pair(second.certificate().to_vec(), second.peer())
            .unwrap();
        let replacement = Arc::new(peers);
        assert_eq!(
            handshakes.refresh_with(&replacement, |channel| {
                if channel == Channel::Control {
                    return Err(Error::Unavailable);
                }
                replacement.server_config(&identity, channel)
            }),
            Err(Error::Unavailable)
        );
        assert!(Arc::ptr_eq(handshakes.peers.as_ref().unwrap(), &old));
        for (before, after) in configs.iter().zip(handshakes.configs.as_ref().unwrap()) {
            assert!(Arc::ptr_eq(before, after));
        }
        handshakes.refresh(&identity, &replacement).unwrap();
        assert!(Arc::ptr_eq(
            handshakes.peers.as_ref().unwrap(),
            &replacement
        ));
    }

    #[test]
    fn full_handshake_pool_preserves_admitted_connections() {
        let identity = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let mut peers = Peers::default();
        peers
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let mut handshakes = Handshakes::default();
        handshakes
            .refresh(&identity, &Arc::new(peers.clone()))
            .unwrap();
        let poll = mio::Poll::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        for index in 0..=MAX_HANDSHAKES {
            clients.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (stream, _) = listener.accept().unwrap();
            let result = handshakes.insert(Channel::Usb, stream, poll.registry());
            if index == MAX_HANDSHAKES {
                assert_eq!(result, Err(Error::Exhausted));
                break;
            }
            result.unwrap();
            // Model distinct sources without requiring extra host interfaces.
            handshakes.pending.back_mut().unwrap().source =
                IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, index as u8));
        }
        assert_eq!(handshakes.pending.len(), MAX_HANDSHAKES);
        assert_eq!(
            handshakes.pending.front().unwrap().source,
            IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 0))
        );
        // A stalled first slot expires without discarding its progressing peers.
        handshakes.pending.front_mut().unwrap().progressed = Instant::now() - STALLED_HANDSHAKE;
        let (_, failures) = handshakes.advance(poll.registry(), &peers);
        assert_eq!(failures, 1);
        assert_eq!(handshakes.pending.len(), MAX_HANDSHAKES - 1);
    }

    #[test]
    fn source_churn_preserves_history_and_global_rate_bounds_unknown_sources() {
        let mut handshakes = Handshakes::default();
        let start = Instant::now();
        // Fill rate histories without wall-clock waits.
        for index in 0..MAX_SOURCES {
            let source = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, index as u8));
            handshakes.sources.insert(source, (Rate::new(), start));
        }
        let first = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 0));
        while handshakes
            .sources
            .get_mut(&first)
            .unwrap()
            .0
            .admit_at(start)
            .is_ok()
        {}
        let unknown = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        handshakes.admit_source(unknown, start).unwrap();
        assert_eq!(handshakes.sources.len(), MAX_SOURCES);
        assert_eq!(handshakes.admit_source(first, start), Err(Error::Exhausted));
        while handshakes.admit_source(unknown, start).is_ok() {}
        assert_eq!(
            handshakes.admit_source(unknown, start),
            Err(Error::Exhausted)
        );
        handshakes
            .admit_source(unknown, start + SOURCE_RETENTION)
            .unwrap();
        assert!(handshakes.sources.contains_key(&unknown));
        assert!(handshakes.sources.len() < MAX_SOURCES);
    }

    #[test]
    fn silent_handshakes_are_bounded_per_source_and_expire() {
        let identity = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let mut peers = Peers::default();
        peers
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let mut handshakes = Handshakes::default();
        handshakes
            .refresh(&identity, &Arc::new(peers.clone()))
            .unwrap();
        let poll = mio::Poll::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        for index in 0..=MAX_PER_SOURCE {
            clients.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (stream, _) = listener.accept().unwrap();
            let result = handshakes.insert(Channel::Usb, stream, poll.registry());
            assert_eq!(
                result,
                if index < MAX_PER_SOURCE {
                    Ok(())
                } else {
                    Err(Error::Exhausted)
                }
            );
        }
        assert_eq!(handshakes.pending.len(), MAX_PER_SOURCE);
        let (ready, failed) = handshakes.advance(poll.registry(), &peers);
        assert!(ready.is_empty());
        assert_eq!(failed, 0);
        for pending in &mut handshakes.pending {
            pending.started = Instant::now() - TIMEOUT;
        }
        let (ready, failed) = handshakes.advance(poll.registry(), &peers);
        assert!(ready.is_empty());
        assert_eq!(failed as usize, MAX_PER_SOURCE);
        assert!(handshakes.pending.is_empty());
    }
}
