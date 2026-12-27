use embassy_executor::Spawner;
use smoltcp::iface::SocketSet;
use smoltcp::socket::udp;
use smoltcp::wire::IpAddress;
use smoltcp::wire::Ipv4Address;
use std::env;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use tailbone_client::Auth;
use tailbone_client::ClientConfig;
use tailbone_proto::Clock;
use tailbone_proto::DiscoPrivate;
use tailbone_proto::MachinePrivate;
use tailbone_proto::NodePrivate;
use tailbone_proto::PeerTable;
use tailbone_smoltcp::AuthPoll;
use tailbone_smoltcp::ControlConnect;
use tailbone_smoltcp::StdClock;
use tailbone_smoltcp::StdIoError;
use tailbone_smoltcp::StdRng;
use tailbone_smoltcp::StdTlsConnector;
use tailbone_smoltcp::StdTlsStream;
use tailbone_smoltcp::StdUdpTransport;
use tailbone_smoltcp::TailboneNode;
use wg_proto::AllowedIp;
use wg_proto::Duration as WgDuration;
use wg_proto::ManagedSlice;
use wg_proto::SoftwareCrypto;
use wg_proto::Tunnel;

type Node = TailboneNode<'static, StdTlsStream, SoftwareCrypto, 16, 4, 8, 16>;

fn usage() -> ! {
    eprintln!(
        "Usage: std-smoltcp <control_url> <preauth_key> <hostname> [echo_port] [ping_ip:port]"
    );
    eprintln!("\nPass '-' as the key for interactive browser login.");
    eprintln!(
        "\nCreate a key with: docker exec headscale headscale preauthkeys create --user 1 --reusable"
    );
    std::process::exit(1);
}

fn bad_arg<T>(name: &str, value: &str) -> T {
    eprintln!("invalid {name}: {value:?}");
    usage()
}

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        usage();
    }

    let control_url = &args[1];
    let auth_key = &args[2];
    let hostname = &args[3];
    if control_url.is_empty() || auth_key.is_empty() || hostname.is_empty() {
        usage();
    }

    let echo_port: u16 = match args.get(4) {
        Some(s) => s.parse().unwrap_or_else(|_| bad_arg("echo_port", s)),
        None => 7777,
    };
    let ping_target: Option<(Ipv4Addr, u16)> = args.get(5).map(|s| match s.rsplit_once(':') {
        Some((ip, port)) => match (ip.parse(), port.parse()) {
            (Ok(ip), Ok(port)) => (ip, port),
            _ => bad_arg("ping_ip:port", s),
        },
        None => bad_arg("ping_ip:port", s),
    });

    let mut rng = StdRng::new();
    let mut crypto = SoftwareCrypto;
    let machine_key = MachinePrivate::generate(&mut rng);
    let node_key = NodePrivate::generate(&mut rng);
    let disco_key = DiscoPrivate::generate(&mut rng);

    let allowed_pool: &'static mut [AllowedIp] =
        Box::leak(vec![AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0); 16 * 4].into_boxed_slice());
    let (peers, wg_peers) = PeerTable::<16, 8>::init::<_, 4, 32>(
        &mut crypto,
        &node_key,
        allowed_pool,
        Some(WgDuration::from_secs(25)),
    )
    .expect("init peer slots");
    let wg_peers = Box::leak(Box::new(wg_peers));
    let tunnel = Tunnel::new(SoftwareCrypto, node_key.0.clone(), ManagedSlice::Borrowed(wg_peers));

    let mut udp = StdUdpTransport::bind(SocketAddr::from(([0, 0, 0, 0], 0))).expect("bind udp");
    let clock = StdClock::new();
    let mut connector = StdTlsConnector::new();
    let auth = if auth_key == "-" { Auth::Interactive } else { Auth::PreAuthKey(auth_key) };
    let mut cfg = ClientConfig::new(control_url, hostname, auth, machine_key, node_key, disco_key);
    let platform = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    cfg.os = "tailbone";
    cfg.os_version = &platform;
    cfg.ipn_version = concat!("tailbone-", env!("CARGO_PKG_VERSION"));

    let control = match Node::connect_control(&mut connector, &crypto, &mut rng, &cfg).await {
        Ok(ControlConnect::Authorized(c)) => c,
        Ok(ControlConnect::Rejected(msg)) => {
            eprintln!("registration rejected: {msg}");
            std::process::exit(1);
        }
        Ok(ControlConnect::Pending(mut pending)) => {
            eprintln!("approve this node at: {}", pending.auth_url());
            loop {
                match pending.poll::<StdIoError>(&cfg, &mut crypto).await {
                    Ok(AuthPoll::Pending) => clock.sleep(WgDuration::from_secs(2)).await,
                    Ok(AuthPoll::Authorized(c)) => break c,
                    Ok(AuthPoll::Rejected(msg)) => {
                        eprintln!("registration rejected: {msg}");
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("poll auth: {e:?}");
                        clock.sleep(WgDuration::from_secs(2)).await;
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("connect to control plane: {e:?}");
            std::process::exit(1);
        }
    };
    let mut node = match Node::finish(
        control,
        &mut connector,
        &mut udp,
        &clock,
        crypto,
        &mut rng,
        &cfg,
        tunnel,
        peers,
    )
    .await
    {
        Ok(node) => node,
        Err(e) => {
            eprintln!("connect to control plane: {e:?}");
            std::process::exit(1);
        }
    };

    println!(
        "Connected as {hostname}: ip={:?}, derp={:?}, peers={}",
        node.self_node.ipv4(),
        node.derp.as_ref().map(|d| d.region_id()),
        node.peers.iter().count()
    );

    let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
    let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
    let mut sock = udp::Socket::new(rx, tx);
    sock.bind(echo_port).expect("bind inner udp");

    let mut sockets = SocketSet::new(vec![]);
    let udp_handle = sockets.add(sock);

    // The first ping is dropped while the WireGuard handshake completes, so retry
    // until the peer answers.
    let mut next_ping = Some(clock.now());
    let mut ping_answered = false;
    loop {
        if let Some((ip, port)) = ping_target
            && !ping_answered
            && next_ping.is_some_and(|t| clock.now() >= t)
        {
            let s = sockets.get_mut::<udp::Socket>(udp_handle);
            let dst = (IpAddress::Ipv4(Ipv4Address::from_octets(ip.octets())), port);
            let _ = s.send_slice(b"ping from tailbone", dst);
            next_ping = Some(clock.now().saturating_add(WgDuration::from_secs(2)));
            println!("Sent UDP ping to {ip}:{port}");
        }

        node.step(&mut sockets, &mut udp, &clock, &mut rng, WgDuration::from_millis(20)).await;

        let s = sockets.get_mut::<udp::Socket>(udp_handle);
        if let Ok((data, meta)) = s.recv() {
            println!("RX from {}: {:?}", meta.endpoint, String::from_utf8_lossy(data));
            if ping_target.is_some() {
                ping_answered = true;
            } else {
                let copy = data.to_vec();
                let _ = s.send_slice(&copy, meta.endpoint);
            }
        }
    }
}
