//! Bounded pre-authentication work on the listener's poller; no handshake threads.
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
    time::Instant,
};

const MAX_HANDSHAKES: usize = 8;
const MAX_PER_SOURCE: usize = 2;
const MAX_SOURCES: usize = 64;
// Listener tokens occupy zero and one. Handshake entries can share a wake token:
// each wake drives at most MAX_HANDSHAKES bounded TLS steps.
const HANDSHAKE: mio::Token = mio::Token(2);

struct Pending {
    stream: Stream,
    source: IpAddr,
    channel: Channel,
    started: Instant,
    interest: mio::Interest,
}
#[derive(Default)]
pub(crate) struct Handshakes {
    pending: VecDeque<Pending>,
    sources: BTreeMap<IpAddr, (Rate, Instant)>,
    peers: Option<Peers>,
    configs: Option<[Arc<rustls::ServerConfig>; 2]>,
}
impl Handshakes {
    pub fn refresh(&mut self, identity: &Identity, peers: &Peers) -> Result<()> {
        if self.peers.as_ref() == Some(peers) {
            return Ok(());
        }
        self.configs = if peers.identities().next().is_none() {
            None
        } else {
            Some([
                peers.server_config(identity, Channel::Usb)?,
                peers.server_config(identity, Channel::Control)?,
            ])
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
        if !self.sources.contains_key(&source) && self.sources.len() >= MAX_SOURCES {
            let oldest = self
                .sources
                .iter()
                .min_by_key(|(_, (_, time))| *time)
                .map(|(ip, _)| *ip)
                .unwrap();
            self.sources.remove(&oldest);
        }
        let (rate, last) = self
            .sources
            .entry(source)
            .or_insert_with(|| (Rate::new(), Instant::now()));
        *last = Instant::now();
        rate.admit()?;
        if self.pending.iter().filter(|p| p.source == source).count() >= MAX_PER_SOURCE {
            return Err(Error::Exhausted);
        }
        let configs = self.configs.as_ref().ok_or(Error::Denied)?;
        let config = configs[usize::from(channel == Channel::Control)].clone();
        let mut stream = Stream::start_accept(stream, config)?;
        let interest = mio::Interest::READABLE | mio::Interest::WRITABLE;
        registry
            .register(&mut stream.socket, HANDSHAKE, interest)
            .map_err(|_| Error::Unavailable)?;
        if self.pending.len() == MAX_HANDSHAKES {
            let mut oldest = self.pending.pop_front().unwrap();
            let _ = registry.deregister(&mut oldest.stream.socket);
        }
        self.pending.push_back(Pending {
            stream,
            source,
            channel,
            started: Instant::now(),
            interest,
        });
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
            let result = if pending.started.elapsed() >= TIMEOUT {
                Err(Error::Deadline)
            } else {
                pending.stream.authenticate(peers, pending.channel)
            };
            match result {
                Ok(false) => {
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
    fn full_handshake_pool_evicts_the_oldest_connection() {
        let identity = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let mut peers = Peers::default();
        peers
            .pair(peer.certificate().to_vec(), peer.peer())
            .unwrap();
        let mut handshakes = Handshakes::default();
        handshakes.refresh(&identity, &peers).unwrap();
        let poll = mio::Poll::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        for index in 0..=MAX_HANDSHAKES {
            clients.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (stream, _) = listener.accept().unwrap();
            handshakes
                .insert(Channel::Usb, stream, poll.registry())
                .unwrap();
            // Model distinct sources without requiring extra host interfaces.
            handshakes.pending.back_mut().unwrap().source =
                IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, index as u8));
        }
        assert_eq!(handshakes.pending.len(), MAX_HANDSHAKES);
        assert_eq!(
            handshakes.pending.front().unwrap().source,
            IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))
        );
        use std::io::Read;
        clients[0].set_read_timeout(Some(TIMEOUT)).unwrap();
        assert_eq!(clients[0].read(&mut [0]).unwrap(), 0);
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
        handshakes.refresh(&identity, &peers).unwrap();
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
