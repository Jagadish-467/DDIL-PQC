use clap::Parser;
use ddil_transport::wire::{MsgType, ShardPacket, peek_header};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

#[derive(Debug, Parser)]
#[command(name = "ddil-impair", about = "Deterministic DDIL UDP impairment & E2 shard-injection proxy")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:9100")]
    listen: SocketAddr,

    #[arg(long, default_value = "127.0.0.1:9000")]
    target: SocketAddr,

    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// Independent random packet drop probability [0.0, 1.0].
    #[arg(long, default_value_t = 0.0)]
    loss: f64,

    /// Probability of entering a burst loss event per packet [0.0, 1.0].
    #[arg(long, default_value_t = 0.0)]
    burst_prob: f64,

    /// Number of consecutive packets dropped when a burst triggers.
    #[arg(long, default_value_t = 0)]
    burst_len: usize,

    /// Base one-way delay in ms.
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,

    /// Uniform random jitter +/- ms.
    #[arg(long, default_value_t = 0)]
    jitter_ms: u64,

    /// Bandwidth cap in kilobits per second (0 = unlimited).
    #[arg(long, default_value_t = 0)]
    rate_kbps: u64,

    /// Inject `N` corrupted shards whenever a ShardPacket passes (E2 attack simulation).
    #[arg(long, default_value_t = 0)]
    inject_corrupt_shards: usize,

    /// Blackout window start offset from start (ms), 0 = disabled.
    #[arg(long, default_value_t = 0)]
    blackout_after_ms: u64,

    /// Blackout duration (ms).
    #[arg(long, default_value_t = 0)]
    blackout_duration_ms: u64,
}

struct ImpairState {
    rng: ChaCha8Rng,
    burst_remaining: usize,
    next_tx_slot: Instant,
    injected_sessions: std::collections::HashSet<([u8; 8], u8)>,
    first_packet_at: Option<Instant>,
}

impl ImpairState {
    fn should_drop(
        &mut self,
        loss: f64,
        burst_prob: f64,
        burst_len: usize,
        blackout_after_ms: u64,
        blackout_duration_ms: u64,
    ) -> bool {
        if blackout_duration_ms > 0 {
            let start = *self.first_packet_at.get_or_insert_with(Instant::now);
            let elapsed = start.elapsed().as_millis() as u64;
            if elapsed >= blackout_after_ms
                && elapsed < blackout_after_ms.saturating_add(blackout_duration_ms)
            {
                return true;
            }
        }
        if self.burst_remaining > 0 {
            self.burst_remaining -= 1;
            return true;
        }
        if burst_prob > 0.0 && burst_len > 0 && self.rng.random::<f64>() < burst_prob {
            self.burst_remaining = burst_len.saturating_sub(1);
            return true;
        }
        loss > 0.0 && self.rng.random::<f64>() < loss
    }

    fn compute_delay(&mut self, base_ms: u64, jitter_ms: u64, rate_kbps: u64, bytes: usize) -> Duration {
        let jitter = if jitter_ms > 0 {
            self.rng.random_range(0..=jitter_ms)
        } else {
            0
        };
        let mut total = Duration::from_millis(base_ms + jitter);
        if rate_kbps > 0 {
            let now = Instant::now();
            let tx_time = Duration::from_secs_f64((bytes as f64 * 8.0) / (rate_kbps as f64 * 1000.0));
            let base_slot = self.next_tx_slot.max(now);
            let finish = base_slot + tx_time;
            self.next_tx_slot = finish;
            total += base_slot.saturating_duration_since(now);
        }
        total
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let sock = Arc::new(UdpSocket::bind(args.listen).await?);
    let backend = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    backend.connect(args.target).await?;

    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let state = Arc::new(Mutex::new(ImpairState {
        rng: ChaCha8Rng::seed_from_u64(args.seed),
        burst_remaining: 0,
        next_tx_slot: Instant::now(),
        injected_sessions: std::collections::HashSet::new(),
        first_packet_at: None,
    }));

    let c2s_sock = sock.clone();
    let c2s_backend = backend.clone();
    let c2s_client = client_addr.clone();
    let c2s_state = state.clone();

    let h1 = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        while let Ok((len, src)) = c2s_sock.recv_from(&mut buf).await {
            *c2s_client.lock().await = Some(src);
            let pkt = buf[..len].to_vec();
            let (drop_it, delay) = {
                let mut st = c2s_state.lock().await;
                let d = st.should_drop(
                    args.loss,
                    args.burst_prob,
                    args.burst_len,
                    args.blackout_after_ms,
                    args.blackout_duration_ms,
                );
                let del = st.compute_delay(args.delay_ms, args.jitter_ms, args.rate_kbps, pkt.len());
                (d, del)
            };
            if drop_it {
                continue;
            }
            let b = c2s_backend.clone();
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = b.send(&pkt).await;
            });
        }
    });

    let s2c_sock = sock.clone();
    let s2c_backend = backend.clone();
    let s2c_client = client_addr.clone();
    let s2c_state = state.clone();

    let h2 = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        while let Ok(len) = s2c_backend.recv(&mut buf).await {
            let Some(dest) = *s2c_client.lock().await else {
                continue;
            };
            let pkt = buf[..len].to_vec();

            // Active E2 shard injection on first genuine ShardPacket seen per (session_id, flight_id)
            if args.inject_corrupt_shards > 0
                && let Ok((MsgType::Shard, sid)) = peek_header(&pkt)
                && let Ok(parsed) = ShardPacket::from_bytes(&pkt)
            {
                let should_inject = {
                    let mut st = s2c_state.lock().await;
                    st.injected_sessions.insert((sid, parsed.flight_id))
                };
                if should_inject {
                    for idx in 0..args.inject_corrupt_shards {
                        let mut evil = parsed.clone();
                        evil.shard_idx = (idx % 10) as u8;
                        evil.shard_bytes[0] ^= 0xff;
                        if let Some(last) = evil.shard_bytes.last_mut() {
                            *last ^= 0xaa;
                        }
                        if let Ok(evil_bytes) = evil.to_bytes() {
                            let _ = s2c_sock.send_to(&evil_bytes, dest).await;
                        }
                    }
                }
            }

            let (drop_it, delay) = {
                let mut st = s2c_state.lock().await;
                let d = st.should_drop(
                    args.loss,
                    args.burst_prob,
                    args.burst_len,
                    args.blackout_after_ms,
                    args.blackout_duration_ms,
                );
                let del = st.compute_delay(args.delay_ms, args.jitter_ms, args.rate_kbps, pkt.len());
                (d, del)
            };
            if drop_it {
                continue;
            }
            let s = s2c_sock.clone();
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = s.send_to(&pkt, dest).await;
            });
        }
    });

    let _ = tokio::signal::ctrl_c().await;
    h1.abort();
    h2.abort();
    Ok(())
}
