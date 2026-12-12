//! End-to-end tests of the post-quantum P2P layer through litep2p's public API.
//!
//! Every connection runs Noise `XXhfs` (X25519 + ML-KEM-768 + HQC-3) followed by
//! ML-DSA-87 identity frames bound to the final handshake hash
//! (`docs/design/M2-pq-p2p.md`).

use futures::StreamExt;
use litep2p::{
    Litep2p, Litep2pEvent, PeerId,
    config::ConfigBuilder,
    crypto::mldsa::{Keypair, SecretKey},
    protocol::libp2p::ping::{Config as PingConfig, PingEvent},
    transport::{tcp::config::Config as TcpConfig, websocket::config::Config as WsConfig},
    types::multiaddr::{Multiaddr, Protocol},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const T: Duration = Duration::from_secs(20);

fn keypair(seed: u8) -> Keypair {
    Keypair::from(SecretKey::try_from_bytes([seed; 32]).unwrap())
}

fn tcp_node(
    seed: u8,
) -> (
    Litep2p,
    Box<dyn futures::Stream<Item = PingEvent> + Send + Unpin>,
) {
    let (ping, events) = PingConfig::default();
    let config = ConfigBuilder::new()
        .with_keypair(keypair(seed))
        .with_libp2p_ping(ping)
        .with_tcp(TcpConfig {
            listen_addresses: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            ..Default::default()
        })
        .build();
    (Litep2p::new(config).unwrap(), events)
}

/// The node's TCP listen address without the trailing `/p2p/<PeerId>`.
fn tcp_addr(node: &Litep2p) -> Multiaddr {
    let mut address = node
        .listen_addresses()
        .find(|a| a.iter().any(|p| matches!(p, Protocol::Tcp(_))))
        .unwrap()
        .clone();
    if let Some(Protocol::P2p(_)) = address.iter().last() {
        address.pop();
    }
    address
}

/// Drive both nodes until each reports an established connection; return the remote PeerIds.
async fn connect(a: &mut Litep2p, b: &mut Litep2p, address: Multiaddr) -> (PeerId, PeerId) {
    a.dial_address(address).await.unwrap();
    let (mut peer_a, mut peer_b) = (None, None);
    timeout(T, async {
        while peer_a.is_none() || peer_b.is_none() {
            tokio::select! {
                Some(event) = a.next_event() => match event {
                    Litep2pEvent::ConnectionEstablished { peer, .. } => peer_a = Some(peer),
                    Litep2pEvent::DialFailure { address, error } =>
                        panic!("dial to {address} failed: {error:?}"),
                    _ => {}
                },
                Some(event) = b.next_event() => if let Litep2pEvent::ConnectionEstablished { peer, .. } = event {
                    peer_b = Some(peer);
                },
            }
        }
    })
    .await
    .expect("connection established in time");
    (peer_a.unwrap(), peer_b.unwrap())
}

#[tokio::test]
async fn two_nodes_connect_with_ml_dsa_peer_ids_and_exchange_data() {
    let (mut a, mut pings_a) = tcp_node(1);
    let (mut b, _pings_b) = tcp_node(2);

    let id_a = keypair(1).public().to_peer_id();
    let id_b = keypair(2).public().to_peer_id();
    assert_eq!(*a.local_peer_id(), id_a);
    assert!(id_a.to_base58().starts_with("Qm"), "{id_a}");
    // Same PeerId as qv-pq-p2p computes (used by the node's `p2p-peer-id` tool).
    let qv = qv_pq_p2p::identity::IdentityKeypair::from_seed(&[1; 32]);
    assert_eq!(id_a.to_bytes(), qv.peer_id().to_vec());

    let address = tcp_addr(&b).with(Protocol::P2p(id_b.into()));
    let (remote_of_a, remote_of_b) = connect(&mut a, &mut b, address).await;
    assert_eq!(remote_of_a, id_b);
    assert_eq!(remote_of_b, id_a);

    // Application data flows over the post-handshake transport (the identity frames
    // consumed exactly one transport frame per side).
    let ping = timeout(T, async {
        loop {
            tokio::select! {
                event = pings_a.next() => if let Some(PingEvent::Ping { peer, .. }) = event { break peer },
                _ = a.next_event() => {},
                _ = b.next_event() => {},
            }
        }
    })
    .await
    .expect("ping in time");
    assert_eq!(ping, id_b);
}

#[tokio::test]
async fn websocket_transport_is_post_quantum_too() {
    let ws = |seed: u8| {
        let (ping, _) = PingConfig::default();
        Litep2p::new(
            ConfigBuilder::new()
                .with_keypair(keypair(seed))
                .with_libp2p_ping(ping)
                .with_websocket(WsConfig {
                    listen_addresses: vec!["/ip4/127.0.0.1/tcp/0/ws".parse().unwrap()],
                    ..Default::default()
                })
                .build(),
        )
        .unwrap()
    };
    let (mut a, mut b) = (ws(3), ws(4));
    let address = b.listen_addresses().next().unwrap().clone();
    let (remote_of_a, remote_of_b) = connect(&mut a, &mut b, address).await;
    assert_eq!(remote_of_a, keypair(4).public().to_peer_id());
    assert_eq!(remote_of_b, keypair(3).public().to_peer_id());
}

/// Dialing a PeerId the remote does not hold fails with `PeerIdMismatch`: the PeerId is
/// bound to the ML-DSA-87 key that signed the identity frame.
#[tokio::test]
async fn dialing_the_wrong_peer_id_fails() {
    let (mut a, _) = tcp_node(5);
    let (mut b, _) = tcp_node(6);
    let real = *b.local_peer_id();
    let wrong = keypair(7).public().to_peer_id();
    let address = tcp_addr(&b).with(Protocol::P2p(wrong.into()));
    assert_eq!(a.add_known_address(wrong, std::iter::once(address)), 1);
    a.dial(&wrong).await.unwrap();
    let mismatch = timeout(T, async {
        loop {
            tokio::select! {
                Some(event) = a.next_event() => match event {
                    Litep2pEvent::ListDialFailures { errors } => break errors,
                    Litep2pEvent::DialFailure { address, error } => break vec![(address, error)],
                    Litep2pEvent::ConnectionEstablished { peer, .. } =>
                        panic!("connected to {peer} while dialing {wrong}"),
                    _ => {}
                },
                _ = b.next_event() => {},
            }
        }
    })
    .await
    .expect("dial result in time");
    assert_eq!(mismatch.len(), 1);
    match &mismatch[0].1 {
        litep2p::error::DialError::NegotiationError(
            litep2p::error::NegotiationError::PeerIdMismatch(expected, found),
        ) => {
            assert_eq!(*expected, wrong);
            assert_eq!(*found, real);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// multistream-select frame: varint length ‖ line.
fn ms(line: &str) -> Vec<u8> {
    let mut out = vec![(line.len() + 1) as u8];
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    out
}

/// A classical libp2p peer (`Noise_XX_25519_ChaChaPoly_SHA256`, 32-byte first message) is
/// dropped and never becomes a connection.
#[tokio::test]
async fn classical_libp2p_peer_is_rejected() {
    let (mut b, _) = tcp_node(8);
    let addr = tcp_addr(&b);
    let port = addr
        .iter()
        .find_map(|p| {
            if let Protocol::Tcp(port) = p {
                Some(port)
            } else {
                None
            }
        })
        .unwrap();

    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(&[ms("/multistream/1.0.0"), ms("/noise")].concat())
            .await
            .unwrap();
        // Read the two multistream confirmations.
        let mut buf = vec![0u8; 64];
        let mut got = Vec::new();
        while !got.ends_with(b"/noise\n") {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed during multistream-select");
            got.extend_from_slice(&buf[..n]);
        }
        // Classical Noise XX first message: a bare 32-byte X25519 ephemeral key.
        s.write_all(&32u16.to_be_bytes()).await.unwrap();
        s.write_all(&[0x42; 32]).await.unwrap();
        s.flush().await.unwrap();
        // The listener must close the connection instead of answering.
        let mut rest = Vec::new();
        timeout(T, s.read_to_end(&mut rest))
            .await
            .expect("listener closes")
            .ok();
        rest.len()
    });

    let established = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Litep2pEvent::ConnectionEstablished { .. }) = b.next_event().await {
                break;
            }
        }
    })
    .await;
    assert!(established.is_err(), "a classical peer became a connection");
    assert_eq!(
        client.await.unwrap(),
        0,
        "listener answered a classical handshake"
    );
}

/// A man in the middle that flips one bit of the responder's handshake message
/// (inside the 10 KB KEM ciphertext) breaks the connection on both sides.
#[tokio::test]
async fn tampering_in_the_handshake_breaks_the_connection() {
    let (mut a, _) = tcp_node(9);
    let (mut b, _) = tcp_node(10);
    let b_port = tcp_addr(&b)
        .iter()
        .find_map(|p| {
            if let Protocol::Tcp(port) = p {
                Some(port)
            } else {
                None
            }
        })
        .unwrap();

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut from_a, _) = proxy.accept().await.unwrap();
        let mut to_b = TcpStream::connect(("127.0.0.1", b_port)).await.unwrap();
        let (mut ar, mut aw) = from_a.split();
        let (mut br, mut bw) = to_b.split();
        let up = tokio::io::copy(&mut ar, &mut bw);
        let down = async {
            // Flip a bit 4 KB into the listener -> dialer stream: past multistream-select
            // (< 100 bytes), inside message 2 (~10 KB, mostly the KEM ciphertext).
            let mut seen = 0usize;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = br.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if seen <= 4096 && 4096 < seen + n {
                    buf[4096 - seen] ^= 0x01;
                }
                seen += n;
                aw.write_all(&buf[..n]).await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let _ = tokio::join!(up, down);
    });

    let address: Multiaddr = format!("/ip4/127.0.0.1/tcp/{proxy_port}")
        .parse::<Multiaddr>()
        .unwrap()
        .with(Protocol::P2p((*b.local_peer_id()).into()));
    a.dial_address(address).await.unwrap();
    let outcome = timeout(T, async {
        loop {
            tokio::select! {
                Some(event) = a.next_event() => match event {
                    Litep2pEvent::DialFailure { .. } => break "failed",
                    Litep2pEvent::ConnectionEstablished { .. } => break "established",
                    _ => {}
                },
                Some(event) = b.next_event() => if let Litep2pEvent::ConnectionEstablished { .. } = event {
                    break "established";
                },
            }
        }
    })
    .await
    .expect("dial result in time");
    assert_eq!(outcome, "failed");
}
