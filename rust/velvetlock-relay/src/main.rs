mod http;
mod sha1;
mod state;
mod ws;

use std::env;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use velvetlock_crypto::wire::read_tcp_frame;
use velvetlock_crypto::{hex_decode_array, hex_encode, KeyPair};

use crate::http::{handle_http_or_ws, HttpConfig};
use crate::state::RelayState;
use crate::ws::TransportWriter;

struct Args {
    tcp_port: u16,
    ws_port: u16,
    web_dir: PathBuf,
    fridge_dir: PathBuf,
    spec_dir: PathBuf,
    relay_key: Option<[u8; 32]>,
}

fn parse_args() -> Result<Args, String> {
    let mut tcp_port: u16 = 7777;
    let mut ws_port: u16 = 8080;
    let mut web_dir = PathBuf::from("/home/yqloss/Projects/AISLOP/web");
    let mut fridge_dir = PathBuf::from("/home/yqloss/Projects/AISLOP/fridge");
    let mut spec_dir = PathBuf::from("/home/yqloss/Projects/AISLOP/spec");
    let mut relay_key: Option<[u8; 32]> = None;

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--tcp-port" => {
                let v = it.next().ok_or("missing value for --tcp-port")?;
                tcp_port = v.parse().map_err(|_| format!("invalid --tcp-port: {v}"))?;
            }
            "--ws-port" => {
                let v = it.next().ok_or("missing value for --ws-port")?;
                ws_port = v.parse().map_err(|_| format!("invalid --ws-port: {v}"))?;
            }
            "--web-dir" => {
                let v = it.next().ok_or("missing value for --web-dir")?;
                web_dir = PathBuf::from(v);
            }
            "--fridge-dir" => {
                let v = it.next().ok_or("missing value for --fridge-dir")?;
                fridge_dir = PathBuf::from(v);
            }
            "--spec-dir" => {
                let v = it.next().ok_or("missing value for --spec-dir")?;
                spec_dir = PathBuf::from(v);
            }
            "--relay-key" => {
                let v = it.next().ok_or("missing value for --relay-key")?;
                let k = hex_decode_array::<32>(&v)
                    .map_err(|_| "invalid --relay-key (expected 64 hex chars)".to_string())?;
                relay_key = Some(k);
            }
            "--help" | "-h" => {
                println!(
                    "velvetlock-relay --tcp-port 7777 --ws-port 8080 --web-dir <dir> --fridge-dir <dir> [--spec-dir <dir>] [--relay-key <hex64>]"
                );
                process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(Args {
        tcp_port,
        ws_port,
        web_dir,
        fridge_dir,
        spec_dir,
        relay_key,
    })
}

fn handle_tcp_client(mut stream: TcpStream, state: Arc<RelayState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let write_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let conn_id = state.alloc_conn_id();
    let writer = Arc::new(Mutex::new(TransportWriter::Tcp(write_stream)));

    while let Ok(frame) = read_tcp_frame(&mut stream) {
        state.handle_frame(conn_id, &writer, frame);
    }

    state.unregister_conn(conn_id);
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    };

    let relay_kp = match args.relay_key {
        Some(k) => KeyPair::from_private(k),
        None => match KeyPair::generate() {
            Ok(kp) => kp,
            Err(e) => {
                eprintln!("failed to generate relay keypair: {e}");
                process::exit(1);
            }
        },
    };

    let relay_pub_hex = hex_encode(&relay_kp.pub_key);
    let state = Arc::new(RelayState::new(relay_kp));
    let http_cfg = Arc::new(HttpConfig {
        web_dir: args.web_dir,
        fridge_dir: args.fridge_dir,
        spec_dir: args.spec_dir,
    });

    let tcp_listener = match TcpListener::bind(("0.0.0.0", args.tcp_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind TCP port {}: {e}", args.tcp_port);
            process::exit(1);
        }
    };
    let ws_listener = match TcpListener::bind(("0.0.0.0", args.ws_port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind WS/HTTP port {}: {e}", args.ws_port);
            process::exit(1);
        }
    };

    // Minimal zero-knowledge startup banner (never logs plaintext, mailboxes, or peers)
    println!(
        "VelvetLock Blind Relay (VL1) listening | tcp=0.0.0.0:{} | ws+http=0.0.0.0:{} | relay_pub={} | zero_logs=true",
        args.tcp_port, args.ws_port, relay_pub_hex
    );

    // Periodic expired-TTL sweeper thread
    {
        let sweeper_state = Arc::clone(&state);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(30));
            sweeper_state.purge_expired();
        });
    }

    // Spawn TCP listener thread
    let tcp_state = Arc::clone(&state);
    let tcp_handle = thread::spawn(move || {
        for stream in tcp_listener.incoming().flatten() {
            let st = Arc::clone(&tcp_state);
            thread::spawn(move || handle_tcp_client(stream, st));
        }
    });

    // Serve HTTP + WebSocket on main thread
    for stream in ws_listener.incoming().flatten() {
        let st = Arc::clone(&state);
        let cfg = Arc::clone(&http_cfg);
        thread::spawn(move || handle_http_or_ws(stream, st, cfg));
    }

    let _ = tcp_handle.join();
}
