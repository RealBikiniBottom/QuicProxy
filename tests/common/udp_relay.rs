use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

pub struct UdpRelay {
    pub addr: SocketAddr,
    pub client_ports: Arc<Mutex<HashSet<u16>>>,
    pub packets_from_client: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub struct LossyRelay {
    pub addr: SocketAddr,
    pub armed: Arc<AtomicBool>,
    pub dropped_c2s: Arc<AtomicUsize>,
    pub dropped_s2c: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl Drop for LossyRelay {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn spawn_forward_relay(server: SocketAddr) -> UdpRelay {
    spawn_relay(server).await
}

pub async fn spawn_lossy_relay(
    server: SocketAddr,
    min_payload_len: usize,
    drop_per_dir: usize,
) -> LossyRelay {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let dropped_c2s = Arc::new(AtomicUsize::new(0));
    let dropped_s2c = Arc::new(AtomicUsize::new(0));
    let armed_bg = armed.clone();
    let dropped_c2s_bg = dropped_c2s.clone();
    let dropped_s2c_bg = dropped_s2c.clone();
    let handle = tokio::spawn(async move {
        let mut last_client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65535];
        while let Ok((len, src)) = sock.recv_from(&mut buf).await {
            if src == server {
                if armed_bg.load(Ordering::SeqCst)
                    && len >= min_payload_len
                    && dropped_s2c_bg.load(Ordering::SeqCst) < drop_per_dir
                {
                    dropped_s2c_bg.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                if let Some(client) = last_client {
                    let _ = sock.send_to(&buf[..len], client).await;
                }
            } else {
                last_client = Some(src);
                if armed_bg.load(Ordering::SeqCst)
                    && len >= min_payload_len
                    && dropped_c2s_bg.load(Ordering::SeqCst) < drop_per_dir
                {
                    dropped_c2s_bg.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                let _ = sock.send_to(&buf[..len], server).await;
            }
        }
    });
    LossyRelay {
        addr,
        armed,
        dropped_c2s,
        dropped_s2c,
        handle,
    }
}

async fn spawn_relay(server: SocketAddr) -> UdpRelay {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let client_ports = Arc::new(Mutex::new(HashSet::new()));
    let packets_from_client = Arc::new(AtomicUsize::new(0));
    let ports = client_ports.clone();
    let packets = packets_from_client.clone();
    let handle = tokio::spawn(async move {
        let mut last_client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65535];
        while let Ok((len, src)) = sock.recv_from(&mut buf).await {
            if src == server {
                if let Some(client) = last_client {
                    let _ = sock.send_to(&buf[..len], client).await;
                }
            } else {
                last_client = Some(src);
                ports.lock().unwrap().insert(src.port());
                packets.fetch_add(1, Ordering::SeqCst);
                let _ = sock.send_to(&buf[..len], server).await;
            }
        }
    });
    UdpRelay {
        addr,
        client_ports,
        packets_from_client,
        handle,
    }
}

pub fn reserve_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}
