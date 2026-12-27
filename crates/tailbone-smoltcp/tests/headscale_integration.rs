#![cfg(feature = "std")]

use embassy_futures::block_on;
use embassy_futures::join::join;
use smoltcp::iface::SocketSet;
use smoltcp::socket::icmp;
use smoltcp::socket::tcp;
use smoltcp::socket::udp;
use smoltcp::wire::IpAddress;
use smoltcp::wire::Ipv4Address;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::TcpListener;
use std::net::TcpStream as OsTcpStream;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration as StdDuration;
use std::time::Instant as StdInstant;
use tailbone_client::Auth;
use tailbone_client::ClientConfig;
use tailbone_proto::Clock;
use tailbone_proto::DiscoPrivate;
use tailbone_proto::MachinePrivate;
use tailbone_proto::NodePrivate;
use tailbone_proto::PeerTable;
use tailbone_smoltcp::StdClock;
use tailbone_smoltcp::StdTcpConnector;
use tailbone_smoltcp::StdTcpStream;
use tailbone_smoltcp::StdUdpTransport;
use tailbone_smoltcp::TailboneNode;
use wg_proto::AllowedIp;
use wg_proto::Duration as WgDuration;
use wg_proto::ManagedSlice;
use wg_proto::Random;
use wg_proto::RandomError;
use wg_proto::SoftwareCrypto;
use wg_proto::Tunnel;

const HEADSCALE_IMAGE: &str = "ghcr.io/juanfont/headscale:latest";

fn free_tcp_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

struct HeadscaleFixture {
    container_name: String,
    temp_dir: PathBuf,
    control_url: String,
    preauth_key: String,
}

impl HeadscaleFixture {
    fn start(tag: &str) -> Self {
        let http_port = free_tcp_port();
        let stun_port = free_udp_port();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let container_name = format!("tailbone-hs-{tag}-{pid}-{nanos}");
        let temp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-headscale")
            .join(&container_name);
        let cfg_dir = temp_dir.join("etc");
        let data_dir = temp_dir.join("lib");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let config_yaml = format!(
            r#"server_url: http://127.0.0.1:{http_port}
listen_addr: 0.0.0.0:{http_port}
unix_socket: /tmp/headscale.sock
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: "headscale"
    region_name: "Headscale Embedded DERP"
    stun_listen_addr: "0.0.0.0:{stun_port}"
    private_key_path: /var/lib/headscale/derp_server_private.key
    ipv4: 127.0.0.1
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
  base_domain: example.local
log:
  level: debug
"#
        );
        std::fs::write(cfg_dir.join("config.yaml"), config_yaml).unwrap();

        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &container_name,
                "-p",
                &format!("127.0.0.1:{http_port}:{http_port}"),
                "-p",
                &format!("127.0.0.1:{stun_port}:{stun_port}/udp"),
                "-v",
                &format!("{}:/etc/headscale", cfg_dir.canonicalize().unwrap().display()),
                "-v",
                &format!("{}:/var/lib/headscale", data_dir.canonicalize().unwrap().display()),
                HEADSCALE_IMAGE,
                "serve",
            ])
            .output()
            .expect("failed to launch docker");
        assert!(
            status.status.success(),
            "docker run failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let mut fixture = Self {
            container_name,
            temp_dir,
            control_url: format!("http://127.0.0.1:{http_port}"),
            preauth_key: String::new(),
        };

        // Wait until Headscale HTTP /health returns 200.
        let deadline = StdInstant::now() + StdDuration::from_secs(20);
        let addr: SocketAddr = format!("127.0.0.1:{http_port}").parse().unwrap();
        loop {
            if let Ok(mut s) = OsTcpStream::connect_timeout(&addr, StdDuration::from_millis(200)) {
                use std::io::Read as _;
                use std::io::Write as _;
                let _ = s.set_read_timeout(Some(StdDuration::from_millis(500)));
                let req = format!(
                    "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n"
                );
                if s.write_all(req.as_bytes()).is_ok() {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf)
                        && n > 0
                        && String::from_utf8_lossy(&buf[..n]).contains("200")
                    {
                        break;
                    }
                }
            }
            if StdInstant::now() >= deadline {
                let logs = fixture.logs();
                panic!("headscale failed to start on {addr}:\n{logs}");
            }
            std::thread::sleep(StdDuration::from_millis(100));
        }

        // Create user and reusable preauth key.
        let out = fixture.exec(&["users", "create", "iot"]);
        assert!(
            out.status.success(),
            "users create failed: {}\nlogs:\n{}",
            String::from_utf8_lossy(&out.stderr),
            fixture.logs()
        );

        let out =
            fixture.exec(&["preauthkeys", "create", "--user", "1", "--reusable", "-o", "json"]);
        assert!(
            out.status.success(),
            "preauthkeys create failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let key = extract_json_string(&stdout, "key")
            .unwrap_or_else(|| panic!("no 'key' field in preauthkey output: {stdout}"));

        fixture.preauth_key = key;
        fixture
    }

    fn exec(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", &self.container_name, "headscale"]);
        cmd.args(args);
        cmd.output().expect("docker exec failed")
    }

    fn logs(&self) -> String {
        let out = Command::new("docker").args(["logs", &self.container_name]).output();
        match out {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => format!("failed to fetch logs: {e}"),
        }
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.container_name]).output();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

type TestNode = TailboneNode<'static, StdTcpStream, SoftwareCrypto, 8, 4, 8, 8>;

/// Deterministic xorshift64* generator for tests only.
///
/// Production code must use `tailbone_smoltcp::StdRng`, which is backed by the
/// OS CSPRNG. This is intentionally local to the test suite so it cannot be
/// mistaken for a secure randomness source.
struct TestRng(u64);

impl TestRng {
    fn from_seed(seed: u64) -> Self {
        Self(seed | 1)
    }
}

impl Random for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        for chunk in dest.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let val = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_node(
    control_url: &str,
    preauth_key: &str,
    hostname: &str,
    seed: u64,
    allow_direct: bool,
    allow_derp: bool,
    advertise_local_udp: bool,
    persistent_keepalive: Option<WgDuration>,
) -> (Box<TestNode>, StdUdpTransport, StdClock, TestRng) {
    let mut rng = TestRng::from_seed(seed);
    let mut crypto = SoftwareCrypto;
    let machine_key = MachinePrivate::generate(&mut rng);
    let node_key = NodePrivate::generate(&mut rng);
    let disco_key = DiscoPrivate::generate(&mut rng);

    let allowed_pool: &'static mut [AllowedIp] =
        Box::leak(vec![AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0); 8 * 4].into_boxed_slice());
    let (peers, wg_peers) = PeerTable::<8, 8>::init::<_, 4, 32>(
        &mut crypto,
        &node_key,
        allowed_pool,
        persistent_keepalive,
    )
    .unwrap();
    let wg_peers = Box::leak(Box::new(wg_peers));
    let tunnel = Tunnel::new(SoftwareCrypto, node_key.0.clone(), ManagedSlice::Borrowed(wg_peers));

    let mut udp = StdUdpTransport::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    if !advertise_local_udp {
        // Bind on 0.0.0.0 so local_addr() returns None (forces DERP first, then DISCO upgrade!).
        udp = StdUdpTransport::bind(SocketAddr::from(([0, 0, 0, 0], 0))).unwrap();
    }
    let clock = StdClock::new();
    let mut connector = StdTcpConnector;

    let mut cfg = ClientConfig::new(
        control_url,
        hostname,
        Auth::PreAuthKey(preauth_key),
        machine_key,
        node_key,
        disco_key,
    );
    cfg.allow_direct = allow_direct;
    cfg.allow_derp = allow_derp;

    let node = TestNode::connect_boxed(
        &mut connector,
        &mut udp,
        &clock,
        SoftwareCrypto,
        &mut rng,
        &cfg,
        tunnel,
        peers,
    )
    .await
    .expect("TailboneNode::connect failed");

    (node, udp, clock, rng)
}

fn make_udp_socket(port: u16) -> udp::Socket<'static> {
    let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
    let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
    let mut sock = udp::Socket::new(rx, tx);
    sock.bind(port).unwrap();
    sock
}

fn make_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
    let tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
    tcp::Socket::new(rx, tx)
}

fn to_smol_v4(ip: Ipv4Addr) -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_octets(ip.octets()))
}

#[test]
fn headscale_direct_udp_tcp_and_ping() {
    let hs = HeadscaleFixture::start("direct");

    block_on(async {
        let keepalive = Some(WgDuration::from_secs(25));
        let (mut node_a, mut udp_a, clock_a, mut rng_a) = spawn_node(
            &hs.control_url,
            &hs.preauth_key,
            "node-a",
            0x1001,
            true,
            true,
            true,
            keepalive,
        )
        .await;
        let (mut node_b, mut udp_b, clock_b, mut rng_b) = spawn_node(
            &hs.control_url,
            &hs.preauth_key,
            "node-b",
            0x2002,
            true,
            true,
            true,
            keepalive,
        )
        .await;

        let ip_a = node_a.self_node.ipv4().expect("node A should have Tailscale IPv4");
        let ip_b = node_b.self_node.ipv4().expect("node B should have Tailscale IPv4");
        assert_ne!(ip_a, ip_b);
        assert_eq!(ip_a.octets()[0], 100);
        assert_eq!(ip_b.octets()[0], 100);

        let nodes_out = hs.exec(&["nodes", "list"]);
        let nodes_txt = String::from_utf8_lossy(&nodes_out.stdout);
        assert!(nodes_txt.contains("node-a"), "node-a missing:\n{nodes_txt}");
        assert!(nodes_txt.contains("node-b"), "node-b missing:\n{nodes_txt}");

        let mut sockets_a = SocketSet::new(vec![]);
        let udp_h_a = sockets_a.add(make_udp_socket(7001));
        let tcp_h_a = sockets_a.add(make_tcp_socket());

        let mut sockets_b = SocketSet::new(vec![]);
        let udp_h_b = sockets_b.add(make_udp_socket(7002));
        let mut tcp_srv = make_tcp_socket();
        tcp_srv.listen(8002).unwrap();
        let tcp_h_b = sockets_b.add(tcp_srv);

        // Wait for both nodes to receive each other in their PeerTable.
        let step_wait = WgDuration::from_millis(15);
        for _ in 0..100 {
            if node_a.peers.find_by_node_key(&node_b.router.local_node_pub).is_some()
                && node_b.peers.find_by_node_key(&node_a.router.local_node_pub).is_some()
            {
                break;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;
        }
        assert!(node_a.peers.find_by_node_key(&node_b.router.local_node_pub).is_some());
        assert!(node_b.peers.find_by_node_key(&node_a.router.local_node_pub).is_some());

        // 1. UDP echo through Headscale-configured WireGuard + smoltcp.
        let udp_msg = b"hello tailbone udp via headscale!";
        let mut got_udp_echo = false;
        let mut last_send = 0usize;
        for iter in 0..200 {
            if iter == 0 || (iter - last_send) >= 25 {
                let s = sockets_a.get_mut::<udp::Socket>(udp_h_a);
                let _ = s.send_slice(udp_msg, (to_smol_v4(ip_b), 7002));
                last_send = iter;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;

            let sb = sockets_b.get_mut::<udp::Socket>(udp_h_b);
            if let Ok((data, meta)) = sb.recv() {
                let copy = data.to_vec();
                let _ = sb.send_slice(&copy, meta.endpoint);
            }
            let sa = sockets_a.get_mut::<udp::Socket>(udp_h_a);
            if let Ok((data, _)) = sa.recv() {
                assert_eq!(data, udp_msg);
                got_udp_echo = true;
                break;
            }
        }
        assert!(got_udp_echo, "UDP echo over Headscale tailnet timed out");

        // 2. TCP echo through Headscale-configured WireGuard + smoltcp.
        {
            let cx = node_a.iface.context();
            sockets_a
                .get_mut::<tcp::Socket>(tcp_h_a)
                .connect(cx, (to_smol_v4(ip_b), 8002), 40001)
                .unwrap();
        }
        let tcp_msg = b"hello tailbone tcp stream!";
        let mut tcp_sent = false;
        let mut tcp_received = Vec::new();
        for _ in 0..250 {
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;

            let sa = sockets_a.get_mut::<tcp::Socket>(tcp_h_a);
            if !tcp_sent && sa.can_send() {
                sa.send_slice(tcp_msg).unwrap();
                tcp_sent = true;
            }
            if sa.can_recv() {
                let _ = sa.recv(|buf| {
                    tcp_received.extend_from_slice(buf);
                    (buf.len(), ())
                });
            }

            let sb = sockets_b.get_mut::<tcp::Socket>(tcp_h_b);
            if sb.can_recv() && sb.can_send() {
                let mut echoed = Vec::new();
                let _ = sb.recv(|buf| {
                    echoed.extend_from_slice(buf);
                    (buf.len(), ())
                });
                if !echoed.is_empty() {
                    let _ = sb.send_slice(&echoed);
                }
            }

            if tcp_received == tcp_msg {
                break;
            }
        }
        assert_eq!(tcp_received.as_slice(), tcp_msg, "TCP echo over Headscale tailnet failed");

        // 3. ICMP echo reply to a plain `ping`, answered by smoltcp on node A.
        let mut icmp_sock = icmp::Socket::new(
            icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 256]),
            icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 256]),
        );
        icmp_sock.bind(icmp::Endpoint::Ident(0x4242)).unwrap();
        let icmp_h = sockets_b.add(icmp_sock);

        let request = icmp_echo_request(0x4242, 1, b"pong?");
        let mut got_reply = false;
        for iter in 0..100 {
            if iter == 0 || iter % 20 == 0 {
                let _ = sockets_b
                    .get_mut::<icmp::Socket>(icmp_h)
                    .send_slice(&request, to_smol_v4(ip_a));
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;

            let mut buf = [0u8; 64];
            if let Ok((n, _)) = sockets_b.get_mut::<icmp::Socket>(icmp_h).recv_slice(&mut buf) {
                assert_eq!(buf[0], 0, "expected an ICMP echo reply");
                assert_eq!(&buf[8..n], b"pong?");
                got_reply = true;
                break;
            }
        }
        assert!(got_reply, "no ICMP echo reply over the tunnel");
    });
}

fn icmp_echo_request(ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![8, 0, 0, 0];
    p.extend_from_slice(&ident.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(payload);
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        let word = if pair.len() == 2 {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], 0])
        };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn headscale_derp_relay_only() {
    let hs = HeadscaleFixture::start("derp");

    block_on(async {
        let keepalive = Some(WgDuration::from_secs(25));
        let (mut node_a, mut udp_a, clock_a, mut rng_a) = spawn_node(
            &hs.control_url,
            &hs.preauth_key,
            "derp-a",
            0x3003,
            false,
            true,
            false,
            keepalive,
        )
        .await;
        let (mut node_b, mut udp_b, clock_b, mut rng_b) = spawn_node(
            &hs.control_url,
            &hs.preauth_key,
            "derp-b",
            0x4004,
            false,
            true,
            false,
            keepalive,
        )
        .await;

        assert!(node_a.derp.is_some(), "node A must connect to Headscale embedded DERP");
        assert!(node_b.derp.is_some(), "node B must connect to Headscale embedded DERP");

        let ip_b = node_b.self_node.ipv4().unwrap();
        let mut sockets_a = SocketSet::new(vec![]);
        let udp_h_a = sockets_a.add(make_udp_socket(7101));
        let mut sockets_b = SocketSet::new(vec![]);
        let udp_h_b = sockets_b.add(make_udp_socket(7102));

        let step_wait = WgDuration::from_millis(15);
        for _ in 0..100 {
            if node_a.peers.find_by_node_key(&node_b.router.local_node_pub).is_some()
                && node_b.peers.find_by_node_key(&node_a.router.local_node_pub).is_some()
            {
                break;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;
        }

        let msg = b"wireguard relayed strictly over headscale DERP!";
        let mut got_echo = false;
        let mut last_send = 0usize;
        for iter in 0..250 {
            if iter == 0 || (iter - last_send) >= 25 {
                let _ = sockets_a
                    .get_mut::<udp::Socket>(udp_h_a)
                    .send_slice(msg, (to_smol_v4(ip_b), 7102));
                last_send = iter;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;

            let sb = sockets_b.get_mut::<udp::Socket>(udp_h_b);
            if let Ok((data, meta)) = sb.recv() {
                let copy = data.to_vec();
                let _ = sb.send_slice(&copy, meta.endpoint);
            }
            let sa = sockets_a.get_mut::<udp::Socket>(udp_h_a);
            if let Ok((data, _)) = sa.recv() {
                assert_eq!(data, msg);
                got_echo = true;
                break;
            }
        }
        assert!(got_echo, "DERP-relayed WireGuard echo timed out");
        assert!(!node_a.peer_has_direct_path(&node_b.router.local_node_pub, clock_a.now()));
        assert!(!node_b.peer_has_direct_path(&node_a.router.local_node_pub, clock_b.now()));
    });
}

#[test]
fn headscale_disco_upgrades_derp_to_direct() {
    let hs = HeadscaleFixture::start("disco");

    block_on(async {
        // Both nodes start with allow_direct=true + allow_derp=true.
        // Because neither initially has a verified direct path, initial traffic uses DERP
        // and triggers DISCO CallMeMaybe + Ping/Pong, upgrading both to direct UDP.
        // Disable persistent keepalive so the setup loop does not initiate a handshake
        // (and therefore DISCO probes) before the test sends traffic.
        let (mut node_a, mut udp_a, clock_a, mut rng_a) =
            spawn_node(&hs.control_url, &hs.preauth_key, "disco-a", 0x5005, true, true, true, None)
                .await;
        let (mut node_b, mut udp_b, clock_b, mut rng_b) =
            spawn_node(&hs.control_url, &hs.preauth_key, "disco-b", 0x6006, true, true, true, None)
                .await;

        assert!(node_a.derp.is_some());
        assert!(node_b.derp.is_some());

        let ip_b = node_b.self_node.ipv4().unwrap();
        let mut sockets_a = SocketSet::new(vec![]);
        let udp_h_a = sockets_a.add(make_udp_socket(7201));
        let mut sockets_b = SocketSet::new(vec![]);
        let udp_h_b = sockets_b.add(make_udp_socket(7202));

        let step_wait = WgDuration::from_millis(15);
        for _ in 0..100 {
            if node_a.peers.find_by_node_key(&node_b.router.local_node_pub).is_some()
                && node_b.peers.find_by_node_key(&node_a.router.local_node_pub).is_some()
            {
                break;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;
        }

        // Neither peer has an active direct path yet before DISCO/traffic.
        assert!(!node_a.peer_has_direct_path(&node_b.router.local_node_pub, clock_a.now()));
        assert!(!node_b.peer_has_direct_path(&node_a.router.local_node_pub, clock_b.now()));

        let msg = b"upgrade via disco!";
        let mut got_echo = false;
        let mut last_send = 0usize;
        for iter in 0..250 {
            if iter == 0 || (iter - last_send) >= 20 {
                let _ = sockets_a
                    .get_mut::<udp::Socket>(udp_h_a)
                    .send_slice(msg, (to_smol_v4(ip_b), 7202));
                last_send = iter;
            }
            join(
                node_a.step(&mut sockets_a, &mut udp_a, &clock_a, &mut rng_a, step_wait),
                node_b.step(&mut sockets_b, &mut udp_b, &clock_b, &mut rng_b, step_wait),
            )
            .await;

            let sb = sockets_b.get_mut::<udp::Socket>(udp_h_b);
            if let Ok((data, meta)) = sb.recv() {
                let copy = data.to_vec();
                let _ = sb.send_slice(&copy, meta.endpoint);
            }
            let sa = sockets_a.get_mut::<udp::Socket>(udp_h_a);
            if let Ok((data, _)) = sa.recv() {
                assert_eq!(data, msg);
                got_echo = true;
            }
            if got_echo
                && node_a.peer_has_direct_path(&node_b.router.local_node_pub, clock_a.now())
                && node_b.peer_has_direct_path(&node_a.router.local_node_pub, clock_b.now())
            {
                break;
            }
        }
        assert!(got_echo, "echo failed during DISCO upgrade");
        assert!(
            node_a.peer_has_direct_path(&node_b.router.local_node_pub, clock_a.now()),
            "node A did not upgrade to direct UDP via DISCO"
        );
        assert!(
            node_b.peer_has_direct_path(&node_a.router.local_node_pub, clock_b.now()),
            "node B did not upgrade to direct UDP via DISCO"
        );
    });
}
