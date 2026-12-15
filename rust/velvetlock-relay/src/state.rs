use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use velvetlock_crypto::wire::{read_tcp_frame, write_tcp_frame, Frame, ACK_ERR, ACK_OK, ACK_QUEUED};
use velvetlock_crypto::{onion_unwrap, zeroize, KeyPair, OnionLayer};

use crate::ws::TransportWriter;

const DEFAULT_TTL_SECS: u32 = 86_400;
const MAX_TTL_SECS: u32 = 7 * 86_400;

struct Subscriber {
    conn_id: u64,
    writer: Arc<Mutex<TransportWriter>>,
}

struct QueuedMessage {
    msg_id: u64,
    timestamp_ms: u64,
    expires_at: Instant,
    blob: Vec<u8>,
}

impl Drop for QueuedMessage {
    fn drop(&mut self) {
        zeroize(&mut self.blob);
    }
}

struct DeadDropEntry {
    expires_at: Instant,
    blob: Vec<u8>,
}

impl Drop for DeadDropEntry {
    fn drop(&mut self) {
        zeroize(&mut self.blob);
    }
}

/// Shared zero-knowledge in-memory router state across TCP and WebSocket clients.
pub struct RelayState {
    relay_kp: KeyPair,
    next_conn_id: AtomicU64,
    next_msg_id: AtomicU64,
    subscribers: Mutex<HashMap<[u8; 32], Vec<Subscriber>>>,
    offline_queue: Mutex<HashMap<[u8; 32], Vec<QueuedMessage>>>,
    deaddrops: Mutex<HashMap<[u8; 32], DeadDropEntry>>,
    bundles: Mutex<HashMap<[u8; 32], ([u8; 32], [u8; 32])>>,
}

impl RelayState {
    pub fn new(relay_kp: KeyPair) -> Self {
        Self {
            relay_kp,
            next_conn_id: AtomicU64::new(1),
            next_msg_id: AtomicU64::new(1),
            subscribers: Mutex::new(HashMap::new()),
            offline_queue: Mutex::new(HashMap::new()),
            deaddrops: Mutex::new(HashMap::new()),
            bundles: Mutex::new(HashMap::new()),
        }
    }

    pub fn relay_pub(&self) -> [u8; 32] {
        self.relay_kp.pub_key
    }

    pub fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_msg_id(&self) -> u64 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed)
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn clamp_ttl(ttl_secs: u32) -> Duration {
        let secs = if ttl_secs == 0 {
            DEFAULT_TTL_SECS
        } else {
            ttl_secs.min(MAX_TTL_SECS)
        };
        Duration::from_secs(secs as u64)
    }

    /// Purge all expired offline blobs and dead-drops (zeroizing dropped blobs).
    pub fn purge_expired(&self) {
        let now = Instant::now();
        if let Ok(mut q) = self.offline_queue.lock() {
            q.retain(|_, list| {
                list.retain(|m| m.expires_at > now);
                !list.is_empty()
            });
        }
        if let Ok(mut d) = self.deaddrops.lock() {
            d.retain(|_, entry| entry.expires_at > now);
        }
    }

    /// Remove a disconnected client from all subscribed mailboxes.
    pub fn unregister_conn(&self, conn_id: u64) {
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|_, list| {
                list.retain(|s| s.conn_id != conn_id);
                !list.is_empty()
            });
        }
    }

    /// Deliver `blob` to live subscribers of `dest_mailbox_id`, or store in offline queue with TTL.
    /// Returns `(msg_id, status)` where `status` is `ACK_OK` (0) or `ACK_QUEUED` (1).
    fn deliver_or_queue(&self, dest_mailbox_id: [u8; 32], ttl_secs: u32, blob: Vec<u8>) -> (u64, u8) {
        let msg_id = self.alloc_msg_id();
        let timestamp_ms = Self::now_ms();

        // Snapshot live subscribers without holding lock during socket I/O
        let targets: Vec<(u64, Arc<Mutex<TransportWriter>>)> = {
            if let Ok(subs) = self.subscribers.lock() {
                subs.get(&dest_mailbox_id)
                    .map(|list| list.iter().map(|s| (s.conn_id, Arc::clone(&s.writer))).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        };

        let mut delivered = false;
        let mut dead_conns = Vec::new();
        if !targets.is_empty() {
            let deliver_frame = Frame::Deliver {
                msg_id,
                timestamp_ms,
                blob: blob.clone(),
            };
            for (cid, writer) in targets {
                let ok = match writer.lock() {
                    Ok(mut w) => w.send_vl1_frame(&deliver_frame).is_ok(),
                    Err(_) => false,
                };
                if ok {
                    delivered = true;
                } else {
                    dead_conns.push(cid);
                }
            }
        }

        if !dead_conns.is_empty() {
            if let Ok(mut subs) = self.subscribers.lock() {
                if let Some(list) = subs.get_mut(&dest_mailbox_id) {
                    list.retain(|s| !dead_conns.contains(&s.conn_id));
                    if list.is_empty() {
                        subs.remove(&dest_mailbox_id);
                    }
                }
            }
        }

        if delivered {
            let mut scrub = blob;
            zeroize(&mut scrub);
            return (msg_id, ACK_OK);
        }

        // Queue in-memory with TTL expiry
        let expires_at = Instant::now() + Self::clamp_ttl(ttl_secs);
        if let Ok(mut q) = self.offline_queue.lock() {
            let now = Instant::now();
            let list = q.entry(dest_mailbox_id).or_default();
            list.retain(|m| m.expires_at > now);
            list.push(QueuedMessage {
                msg_id,
                timestamp_ms,
                expires_at,
                blob,
            });
        }
        (msg_id, ACK_QUEUED)
    }

    /// Dispatch one VL1 wire frame from either TCP or WebSocket transport.
    pub fn handle_frame(
        &self,
        conn_id: u64,
        writer: &Arc<Mutex<TransportWriter>>,
        frame: Frame,
    ) {
        match frame {
            Frame::Register { mailbox_id } => {
                if let Ok(mut subs) = self.subscribers.lock() {
                    let list = subs.entry(mailbox_id).or_default();
                    if !list.iter().any(|s| s.conn_id == conn_id) {
                        list.push(Subscriber {
                            conn_id,
                            writer: Arc::clone(writer),
                        });
                    }
                }

                // Immediately flush any non-expired queued offline messages
                let pending = {
                    if let Ok(mut q) = self.offline_queue.lock() {
                        q.remove(&mailbox_id).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                };
                let now = Instant::now();
                let mut requeue = Vec::new();
                for msg in pending {
                    if msg.expires_at <= now {
                        continue;
                    }
                    let deliver = Frame::Deliver {
                        msg_id: msg.msg_id,
                        timestamp_ms: msg.timestamp_ms,
                        blob: msg.blob.clone(),
                    };
                    let sent = match writer.lock() {
                        Ok(mut w) => w.send_vl1_frame(&deliver).is_ok(),
                        Err(_) => false,
                    };
                    if !sent {
                        requeue.push(msg);
                    }
                }
                if !requeue.is_empty() {
                    if let Ok(mut q) = self.offline_queue.lock() {
                        q.entry(mailbox_id).or_default().extend(requeue);
                    }
                }
            }

            Frame::Send {
                dest_mailbox_id,
                ttl_secs,
                blob,
            } => {
                let (msg_id, status) = self.deliver_or_queue(dest_mailbox_id, ttl_secs, blob);
                let ack = Frame::Ack { msg_id, status };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&ack);
                }
            }

            Frame::Ack { .. } => {
                // Client delivery ACKs are accepted cleanly as no-op.
            }

            Frame::Ping { nonce } => {
                let pong = Frame::Pong { nonce };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&pong);
                }
            }

            Frame::DeadDropPut {
                drop_hash,
                ttl_secs,
                blob,
            } => {
                let expires_at = Instant::now() + Self::clamp_ttl(ttl_secs);
                if let Ok(mut d) = self.deaddrops.lock() {
                    d.insert(drop_hash, DeadDropEntry { expires_at, blob });
                }
                let ack = Frame::Ack {
                    msg_id: 0,
                    status: ACK_OK,
                };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&ack);
                }
            }

            Frame::DeadDropGet { drop_hash } => {
                // Burn-on-pickup: immediately remove and zeroize after first retrieval!
                let now = Instant::now();
                let removed = if let Ok(mut d) = self.deaddrops.lock() {
                    d.remove(&drop_hash)
                } else {
                    None
                };

                let resp = match removed {
                    Some(entry) if entry.expires_at > now => {
                        let data = entry.blob.clone();
                        // `entry` drops here and zeroizes its internal buffer
                        drop(entry);
                        Frame::DeadDropData { blob: Some(data) }
                    }
                    _ => Frame::DeadDropData { blob: None },
                };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&resp);
                }
            }

            Frame::RelayInfoReq => {
                self.purge_expired();
                let active_mailboxes = self
                    .subscribers
                    .lock()
                    .map(|s| s.len() as u32)
                    .unwrap_or(0);
                let queued_blobs = self
                    .offline_queue
                    .lock()
                    .map(|q| q.values().map(|v| v.len() as u32).sum())
                    .unwrap_or(0);
                let resp = Frame::RelayInfoResp {
                    relay_pub: self.relay_kp.pub_key,
                    active_mailboxes,
                    queued_blobs,
                };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&resp);
                }
            }

            Frame::PublishBundle {
                mailbox_id,
                ik_pub,
                spk_pub,
            } => {
                if let Ok(mut b) = self.bundles.lock() {
                    b.insert(mailbox_id, (ik_pub, spk_pub));
                }
                let ack = Frame::Ack {
                    msg_id: 0,
                    status: ACK_OK,
                };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&ack);
                }
            }

            Frame::FetchBundle { mailbox_id } => {
                let bundle = self
                    .bundles
                    .lock()
                    .ok()
                    .and_then(|b| b.get(&mailbox_id).copied());
                let resp = Frame::BundleResp { bundle };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&resp);
                }
            }

            Frame::OnionSend { blob } => {
                let ack = match onion_unwrap(&self.relay_kp.priv_key, &self.relay_kp.pub_key, &blob)
                {
                    Ok(OnionLayer::Deliver {
                        dest_mailbox,
                        inner_blob,
                    }) => {
                        let (msg_id, status) =
                            self.deliver_or_queue(dest_mailbox, DEFAULT_TTL_SECS, inner_blob);
                        Frame::Ack { msg_id, status }
                    }
                    Ok(OnionLayer::Forward {
                        next_addr,
                        inner_blob,
                    }) => forward_onion_hop(&next_addr, inner_blob),
                    Err(_) => Frame::Ack {
                        msg_id: 0,
                        status: ACK_ERR,
                    },
                };
                if let Ok(mut w) = writer.lock() {
                    let _ = w.send_vl1_frame(&ack);
                }
            }

            // Server-to-client frame types received unexpectedly from a client: ignore
            Frame::Deliver { .. }
            | Frame::Pong { .. }
            | Frame::DeadDropData { .. }
            | Frame::RelayInfoResp { .. }
            | Frame::BundleResp { .. } => {}
        }
    }
}

fn forward_onion_hop(next_addr: &str, inner_blob: Vec<u8>) -> Frame {
    let stream_res = TcpStream::connect(next_addr);
    let mut stream = match stream_res {
        Ok(s) => s,
        Err(_) => {
            return Frame::Ack {
                msg_id: 0,
                status: ACK_ERR,
            }
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let fwd = Frame::OnionSend { blob: inner_blob };
    if write_tcp_frame(&mut stream, &fwd).is_err() {
        return Frame::Ack {
            msg_id: 0,
            status: ACK_ERR,
        };
    }

    match read_tcp_frame(&mut stream) {
        Ok(ack @ Frame::Ack { .. }) => ack,
        _ => Frame::Ack {
            msg_id: 0,
            status: ACK_ERR,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use velvetlock_crypto::{onion_wrap, OnionLayer};

    fn make_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (client, server)
    }

    #[test]
    fn test_relay_offline_queue_deaddrop_bundle_and_onion() {
        let kp = KeyPair::generate().unwrap();
        let relay_pub = kp.pub_key;
        let state = RelayState::new(kp);

        let (mut c1, s1) = make_tcp_pair();
        let w1 = Arc::new(Mutex::new(TransportWriter::Tcp(s1)));
        let cid1 = state.alloc_conn_id();

        let mbox_bob = [0x22u8; 32];

        // 1. Offline SEND -> queued ACK
        state.handle_frame(
            cid1,
            &w1,
            Frame::Send {
                dest_mailbox_id: mbox_bob,
                ttl_secs: 60,
                blob: b"offline-blob".to_vec(),
            },
        );
        match read_tcp_frame(&mut c1).unwrap() {
            Frame::Ack { msg_id, status } => {
                assert!(msg_id >= 1);
                assert_eq!(status, ACK_QUEUED);
            }
            other => panic!("expected queued ACK, got {other:?}"),
        }

        // 2. RELAY_INFO_REQ reflects 1 queued blob
        state.handle_frame(cid1, &w1, Frame::RelayInfoReq);
        match read_tcp_frame(&mut c1).unwrap() {
            Frame::RelayInfoResp {
                relay_pub: rp,
                active_mailboxes,
                queued_blobs,
            } => {
                assert_eq!(rp, relay_pub);
                assert_eq!(active_mailboxes, 0);
                assert_eq!(queued_blobs, 1);
            }
            other => panic!("expected RelayInfoResp, got {other:?}"),
        }

        // 3. Bob registers -> immediately receives flushed offline blob
        let (mut c_bob, s_bob) = make_tcp_pair();
        let w_bob = Arc::new(Mutex::new(TransportWriter::Tcp(s_bob)));
        let cid_bob = state.alloc_conn_id();
        state.handle_frame(
            cid_bob,
            &w_bob,
            Frame::Register {
                mailbox_id: mbox_bob,
            },
        );
        match read_tcp_frame(&mut c_bob).unwrap() {
            Frame::Deliver { blob, .. } => assert_eq!(blob, b"offline-blob"),
            other => panic!("expected Deliver, got {other:?}"),
        }

        // 4. Live ONION_SEND delivers immediately to Bob
        let onion_blob = onion_wrap(
            &relay_pub,
            &OnionLayer::Deliver {
                dest_mailbox: mbox_bob,
                inner_blob: b"onion-inner".to_vec(),
            },
        )
        .unwrap();
        state.handle_frame(cid1, &w1, Frame::OnionSend { blob: onion_blob });
        match read_tcp_frame(&mut c1).unwrap() {
            Frame::Ack { status, .. } => assert_eq!(status, ACK_OK),
            other => panic!("expected ACK_OK, got {other:?}"),
        }
        match read_tcp_frame(&mut c_bob).unwrap() {
            Frame::Deliver { blob, .. } => assert_eq!(blob, b"onion-inner"),
            other => panic!("expected Deliver, got {other:?}"),
        }

        // 5. DeadDrop PUT + burn-on-pickup GET (second GET must return None)
        let drop_hash = [0x77u8; 32];
        state.handle_frame(
            cid1,
            &w1,
            Frame::DeadDropPut {
                drop_hash,
                ttl_secs: 60,
                blob: b"burn-me".to_vec(),
            },
        );
        assert!(matches!(read_tcp_frame(&mut c1).unwrap(), Frame::Ack { status: ACK_OK, .. }));

        state.handle_frame(cid1, &w1, Frame::DeadDropGet { drop_hash });
        assert_eq!(
            read_tcp_frame(&mut c1).unwrap(),
            Frame::DeadDropData {
                blob: Some(b"burn-me".to_vec())
            }
        );

        state.handle_frame(cid1, &w1, Frame::DeadDropGet { drop_hash });
        assert_eq!(
            read_tcp_frame(&mut c1).unwrap(),
            Frame::DeadDropData { blob: None }
        );

        // 6. Publish & fetch bundle
        let ik = [0x11u8; 32];
        let spk = [0x33u8; 32];
        state.handle_frame(
            cid1,
            &w1,
            Frame::PublishBundle {
                mailbox_id: mbox_bob,
                ik_pub: ik,
                spk_pub: spk,
            },
        );
        assert!(matches!(read_tcp_frame(&mut c1).unwrap(), Frame::Ack { status: ACK_OK, .. }));
        state.handle_frame(
            cid1,
            &w1,
            Frame::FetchBundle {
                mailbox_id: mbox_bob,
            },
        );
        assert_eq!(
            read_tcp_frame(&mut c1).unwrap(),
            Frame::BundleResp {
                bundle: Some((ik, spk))
            }
        );

        // 7. PING -> PONG
        state.handle_frame(cid1, &w1, Frame::Ping { nonce: 0xdeadbeef });
        assert_eq!(
            read_tcp_frame(&mut c1).unwrap(),
            Frame::Pong { nonce: 0xdeadbeef }
        );

        state.unregister_conn(cid_bob);
    }
}
