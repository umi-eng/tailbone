//! Integration test that walks a sanitized real `MapResponse` captured from a
//! Headscale/Tailscale control server.
//!
//! The fixture lives alongside this test as `netmap-example.json` and has
//! been scrubbed of identifiers, keys, addresses, hostnames, endpoints, and
//! user data.

use tailbone_json::JsonReader;

const NETMAP: &[u8] = include_bytes!("netmap-example.json");

fn read_string_array(r: &mut JsonReader<'_>) -> Vec<String> {
    r.expect_array().unwrap();
    let mut out = Vec::new();
    let mut first = true;
    while r.next_array_elem(&mut first).unwrap() {
        out.push(r.read_string::<512>().unwrap().to_string());
    }
    out
}

fn parse_services(r: &mut JsonReader<'_>) {
    r.expect_array().unwrap();
    let mut first = true;
    while r.next_array_elem(&mut first).unwrap() {
        r.expect_object().unwrap();
        let mut kfirst = true;
        while let Some(key) = r.next_object_key(&mut kfirst).unwrap() {
            match key {
                "Proto" => {
                    let _ = r.raw_string().unwrap();
                }
                "Port" => {
                    let _ = r.read_u64().unwrap();
                }
                other => panic!("unexpected service key: {other}"),
            }
        }
    }
}

fn parse_hostinfo(r: &mut JsonReader<'_>, idx: usize) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut saw_hostname = false;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Hostname" => {
                saw_hostname = true;
                assert_eq!(r.raw_string().unwrap(), format!("node{idx}").as_str());
            }
            "OS" => {
                assert!(!r.raw_string().unwrap().is_empty());
            }
            "Services" => {
                if !r.is_null() {
                    parse_services(r);
                }
            }
            "sshHostKeys" => {
                if !r.is_null() {
                    let keys = read_string_array(r);
                    assert!(!keys.is_empty());
                    for k in keys {
                        assert!(k.starts_with("ssh-ed25519 "));
                    }
                }
            }
            "RequestTags" | "RoutableIPs" => {
                if !r.is_null() {
                    let _ = read_string_array(r);
                }
            }
            other => panic!("unexpected hostinfo key: {other}"),
        }
    }
    assert!(saw_hostname);
}

fn parse_cap_map(r: &mut JsonReader<'_>) {
    r.expect_object().unwrap();
    let mut first = true;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "tailnet-display-name" => {
                assert_eq!(read_string_array(r), vec!["example.com".to_string()]);
            }
            "tailnet.maxKeyDuration" => {
                r.expect_array().unwrap();
                let mut ef = true;
                while r.next_array_elem(&mut ef).unwrap() {
                    let _ = r.read_u64().unwrap();
                }
            }
            _ => r.skip_value().unwrap(),
        }
    }
}

fn parse_node(r: &mut JsonReader<'_>, idx: usize) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut saw_id = false;
    let mut saw_name = false;
    let mut saw_key = false;
    let mut saw_addresses = false;
    let mut saw_hostinfo = false;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "ID" => {
                saw_id = true;
                assert_eq!(r.read_u64().unwrap(), 1_000_000_000_000_000 + idx as u64);
            }
            "StableID" => {
                let s = r.raw_string().unwrap();
                assert_eq!(s.len(), 17);
                assert!(s.starts_with('n'));
            }
            "Name" => {
                saw_name = true;
                let s = r.raw_string().unwrap();
                assert!(s.starts_with(&format!("node{idx}.")));
                assert!(s.ends_with(".example.ts.net."));
            }
            "User" => assert_eq!(r.read_u64().unwrap(), 1_000_000_000_000_001),
            "Key" => {
                saw_key = true;
                let s = r.raw_string().unwrap();
                assert!(s.starts_with("nodekey:"));
                assert_eq!(s.len(), "nodekey:".len() + 64);
            }
            "KeyExpiry" | "Created" | "LastSeen" => {
                assert!(r.raw_string().unwrap().ends_with('Z'));
            }
            "DiscoKey" => {
                let s = r.raw_string().unwrap();
                assert!(s.starts_with("discokey:"));
                assert_eq!(s.len(), "discokey:".len() + 64);
            }
            "Addresses" => {
                saw_addresses = true;
                let addrs = read_string_array(r);
                assert_eq!(addrs.len(), 2);
                assert!(addrs[0].ends_with("/32"));
                assert!(addrs[1].ends_with("/128"));
            }
            "AllowedIPs" => {
                if !r.is_null() {
                    assert_eq!(read_string_array(r).len(), 2);
                }
            }
            "Endpoints" => {
                let eps = read_string_array(r);
                assert!(!eps.is_empty());
                for ep in eps {
                    assert!(ep.contains(":41641"));
                }
            }
            "DERP" => {
                assert!(r.raw_string().unwrap().starts_with("127.3.3.40:"));
            }
            "Hostinfo" => {
                saw_hostinfo = true;
                parse_hostinfo(r, idx);
            }
            "Cap" => {
                let _ = r.read_u64().unwrap();
            }
            "Tags" => {
                if !r.is_null() {
                    let _ = read_string_array(r);
                }
            }
            "Online" => {
                let _ = r.read_bool().unwrap();
            }
            "MachineAuthorized" => {
                assert!(r.read_bool().unwrap());
            }
            "CapMap" => parse_cap_map(r),
            other => panic!("unexpected node key: {other}"),
        }
    }
    assert!(saw_id && saw_name && saw_key && saw_addresses && saw_hostinfo);
}

fn parse_derp_node(r: &mut JsonReader<'_>) {
    r.expect_object().unwrap();
    let mut first = true;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Name" | "HostName" | "IPv4" | "IPv6" => {
                let _ = r.raw_string().unwrap();
            }
            "RegionID" => {
                let _ = r.read_u64().unwrap();
            }
            "CanPort80" | "STUNOnly" => {
                let _ = r.read_bool().unwrap();
            }
            other => panic!("unexpected derp node key: {other}"),
        }
    }
}

fn parse_derp_region(r: &mut JsonReader<'_>) -> usize {
    r.expect_object().unwrap();
    let mut first = true;
    let mut node_count = 0;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "RegionID" => {
                let _ = r.read_u64().unwrap();
            }
            "RegionCode" | "RegionName" => {
                let _ = r.raw_string().unwrap();
            }
            "Latitude" | "Longitude" => r.skip_value().unwrap(),
            "Nodes" => {
                r.expect_array().unwrap();
                let mut nf = true;
                while r.next_array_elem(&mut nf).unwrap() {
                    node_count += 1;
                    parse_derp_node(r);
                }
            }
            other => panic!("unexpected derp region key: {other}"),
        }
    }
    node_count
}

fn parse_derp_map(r: &mut JsonReader<'_>) -> (usize, usize) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut regions = 0;
    let mut nodes = 0;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Regions" => {
                r.expect_object().unwrap();
                let mut rfirst = true;
                while r.next_object_key(&mut rfirst).unwrap().is_some() {
                    regions += 1;
                    nodes += parse_derp_region(r);
                }
            }
            other => panic!("unexpected derp map key: {other}"),
        }
    }
    (regions, nodes)
}

fn parse_dns_config(r: &mut JsonReader<'_>) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut saw_domains = false;
    let mut saw_cert_domains = false;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Routes" => {
                r.expect_object().unwrap();
                let mut rf = true;
                while let Some(route_key) = r.next_object_key(&mut rf).unwrap() {
                    assert!(route_key == "example.ts.net." || route_key == "ts.net.");
                    if r.is_null() {
                        continue;
                    }
                    r.expect_array().unwrap();
                    let mut af = true;
                    while r.next_array_elem(&mut af).unwrap() {
                        r.expect_object().unwrap();
                        let mut of = true;
                        while let Some(ok) = r.next_object_key(&mut of).unwrap() {
                            match ok {
                                "Addr" => {
                                    let _ = r.raw_string().unwrap();
                                }
                                other => panic!("unexpected route addr key: {other}"),
                            }
                        }
                    }
                }
            }
            "Domains" => {
                saw_domains = true;
                assert_eq!(read_string_array(r), vec!["example.ts.net".to_string()]);
            }
            "Proxied" => assert!(r.read_bool().unwrap()),
            "CertDomains" => {
                saw_cert_domains = true;
                assert_eq!(read_string_array(r), vec!["node1.example.ts.net".to_string()]);
            }
            "ExitNodeFilteredSet" => {
                let set = read_string_array(r);
                assert!(set.contains(&".ts.net".to_string()));
            }
            other => panic!("unexpected dns config key: {other}"),
        }
    }
    assert!(saw_domains && saw_cert_domains);
}

fn parse_packet_filter(r: &mut JsonReader<'_>) {
    r.expect_array().unwrap();
    let mut first = true;
    let mut rules = 0;
    while r.next_array_elem(&mut first).unwrap() {
        rules += 1;
        r.expect_object().unwrap();
        let mut of = true;
        while let Some(key) = r.next_object_key(&mut of).unwrap() {
            match key {
                "SrcIPs" => {
                    let _ = read_string_array(r);
                }
                "DstPorts" => {
                    r.expect_array().unwrap();
                    let mut df = true;
                    while r.next_array_elem(&mut df).unwrap() {
                        r.expect_object().unwrap();
                        let mut pf = true;
                        while let Some(pk) = r.next_object_key(&mut pf).unwrap() {
                            match pk {
                                "IP" => {
                                    let _ = r.raw_string().unwrap();
                                }
                                "Ports" => {
                                    r.expect_object().unwrap();
                                    let mut qf = true;
                                    while let Some(qk) = r.next_object_key(&mut qf).unwrap() {
                                        match qk {
                                            "First" | "Last" => {
                                                let _ = r.read_u64().unwrap();
                                            }
                                            other => panic!("unexpected ports key: {other}"),
                                        }
                                    }
                                }
                                other => panic!("unexpected dst port key: {other}"),
                            }
                        }
                    }
                }
                other => panic!("unexpected packet filter key: {other}"),
            }
        }
    }
    assert_eq!(rules, 1);
}

fn parse_user_profiles(r: &mut JsonReader<'_>) {
    r.expect_array().unwrap();
    let mut first = true;
    let mut count = 0;
    while r.next_array_elem(&mut first).unwrap() {
        count += 1;
        r.expect_object().unwrap();
        let mut of = true;
        while let Some(key) = r.next_object_key(&mut of).unwrap() {
            match key {
                "ID" => assert_eq!(r.read_u64().unwrap(), 1_000_000_000_000_001),
                "LoginName" => assert_eq!(r.raw_string().unwrap(), "user@example.com"),
                "DisplayName" => assert_eq!(r.raw_string().unwrap(), "Example User"),
                "ProfilePicURL" => {
                    assert_eq!(r.raw_string().unwrap(), "https://example.com/avatar.png");
                }
                other => panic!("unexpected user profile key: {other}"),
            }
        }
    }
    assert_eq!(count, 1);
}

fn parse_ssh_policy(r: &mut JsonReader<'_>) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut saw_rules = false;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "rules" => {
                saw_rules = true;
                r.expect_array().unwrap();
                let mut rf = true;
                let mut principal_count = 0;
                while r.next_array_elem(&mut rf).unwrap() {
                    r.expect_object().unwrap();
                    let mut of = true;
                    while let Some(rk) = r.next_object_key(&mut of).unwrap() {
                        match rk {
                            "principals" => {
                                r.expect_array().unwrap();
                                let mut pf = true;
                                while r.next_array_elem(&mut pf).unwrap() {
                                    principal_count += 1;
                                    r.expect_object().unwrap();
                                    let mut qf = true;
                                    while let Some(qk) = r.next_object_key(&mut qf).unwrap() {
                                        match qk {
                                            "nodeIP" => {
                                                let ip = r.raw_string().unwrap();
                                                assert!(
                                                    ip.starts_with("100.64.0.")
                                                        || ip.starts_with("fd7a:115c:a1e0::")
                                                );
                                            }
                                            other => panic!("unexpected principal key: {other}"),
                                        }
                                    }
                                }
                            }
                            "sshUsers" => {
                                r.expect_object().unwrap();
                                let mut sf = true;
                                while r.next_object_key(&mut sf).unwrap().is_some() {
                                    let _ = r.raw_string().unwrap();
                                }
                            }
                            "action" => {
                                r.expect_object().unwrap();
                                let mut af = true;
                                while let Some(ak) = r.next_object_key(&mut af).unwrap() {
                                    match ak {
                                        "holdAndDelegate" => {
                                            let _ = r.raw_string().unwrap();
                                        }
                                        other => panic!("unexpected action key: {other}"),
                                    }
                                }
                            }
                            other => panic!("unexpected ssh rule key: {other}"),
                        }
                    }
                }
                assert_eq!(principal_count, 18);
            }
            other => panic!("unexpected ssh policy key: {other}"),
        }
    }
    assert!(saw_rules);
}

fn parse_dial_plan(r: &mut JsonReader<'_>) {
    r.expect_object().unwrap();
    let mut first = true;
    let mut saw_candidates = false;
    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Candidates" => {
                saw_candidates = true;
                r.expect_array().unwrap();
                let mut cf = true;
                let mut count = 0;
                while r.next_array_elem(&mut cf).unwrap() {
                    count += 1;
                    r.expect_object().unwrap();
                    let mut of = true;
                    while let Some(ck) = r.next_object_key(&mut of).unwrap() {
                        match ck {
                            "IP" => {
                                let _ = r.raw_string().unwrap();
                            }
                            "DialTimeoutSec" | "Priority" => {
                                let _ = r.read_u64().unwrap();
                            }
                            "DialStartDelaySec" => r.skip_value().unwrap(),
                            other => panic!("unexpected candidate key: {other}"),
                        }
                    }
                }
                assert!(count > 0);
            }
            other => panic!("unexpected dial plan key: {other}"),
        }
    }
    assert!(saw_candidates);
}

#[test]
fn parses_real_netmap_response() {
    let mut r = JsonReader::new(NETMAP);
    r.expect_object().unwrap();

    let mut first = true;
    let mut seen_node = false;
    let mut seen_derp = false;
    let mut seen_peers = false;
    let mut seen_dns = false;
    let mut seen_domain = false;
    let mut seen_packet_filter = false;
    let mut seen_users = false;
    let mut seen_ssh = false;
    let mut seen_dial_plan = false;
    let mut seen_auto_update = false;
    let mut seen_control_time = false;

    let mut peer_count = 0usize;
    let mut region_count = 0usize;
    let mut derp_node_count = 0usize;

    while let Some(key) = r.next_object_key(&mut first).unwrap() {
        match key {
            "Node" => {
                seen_node = true;
                parse_node(&mut r, 1);
            }
            "DERPMap" => {
                seen_derp = true;
                let (regions, nodes) = parse_derp_map(&mut r);
                region_count = regions;
                derp_node_count = nodes;
            }
            "PeersChanged" => {
                seen_peers = true;
                r.expect_array().unwrap();
                let mut first_elem = true;
                while r.next_array_elem(&mut first_elem).unwrap() {
                    peer_count += 1;
                    parse_node(&mut r, peer_count + 1);
                }
            }
            "DNSConfig" => {
                seen_dns = true;
                parse_dns_config(&mut r);
            }
            "Domain" => {
                seen_domain = true;
                assert_eq!(r.raw_string().unwrap(), "example.com");
            }
            "PacketFilter" => {
                seen_packet_filter = true;
                parse_packet_filter(&mut r);
            }
            "UserProfiles" => {
                seen_users = true;
                parse_user_profiles(&mut r);
            }
            "SSHPolicy" => {
                seen_ssh = true;
                parse_ssh_policy(&mut r);
            }
            "ControlDialPlan" => {
                seen_dial_plan = true;
                parse_dial_plan(&mut r);
            }
            "DefaultAutoUpdate" => {
                seen_auto_update = true;
                assert!(!r.read_bool().unwrap());
            }
            "ControlTime" => {
                seen_control_time = true;
                assert_eq!(r.raw_string().unwrap(), "2026-01-01T00:00:00Z");
            }
            other => panic!("unexpected top-level key: {other}"),
        }
    }

    assert!(seen_node && seen_derp && seen_peers && seen_dns && seen_domain);
    assert!(seen_packet_filter && seen_users && seen_ssh && seen_dial_plan);
    assert!(seen_auto_update && seen_control_time);
    assert_eq!(peer_count, 8);
    assert!(region_count > 0);
    assert!(derp_node_count > 0);
}
