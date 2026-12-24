use tailbone_proto::DiscoPrivate;
use tailbone_proto::MachinePrivate;
use tailbone_proto::MachinePublic;
use tailbone_proto::NodePrivate;
use tailbone_proto::control::DEFAULT_CAPABILITY_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlUrl<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls: bool,
}

impl<'a> ControlUrl<'a> {
    pub fn parse(url: &'a str) -> Option<Self> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else {
            (false, url.strip_prefix("http://")?)
        };
        let authority = rest.split('/').next()?;
        if authority.is_empty() {
            return None;
        }
        let default_port = if tls { 443 } else { 80 };
        if let Some(bracket_end) = authority.find(']') {
            let host = authority.get(1..bracket_end)?;
            let after = authority.get(bracket_end + 1..)?;
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>().ok()?
            } else if after.is_empty() {
                default_port
            } else {
                return None;
            };
            Some(Self { host, port, tls })
        } else if let Some((host, port_str)) = authority.rsplit_once(':') {
            let port = port_str.parse::<u16>().ok()?;
            Some(Self { host, port, tls })
        } else {
            Some(Self { host: authority, port: default_port, tls })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth<'a> {
    PreAuthKey(&'a str),
    Interactive,
}

#[derive(Clone)]
pub struct ClientConfig<'a> {
    pub control_url: &'a str,
    pub server_key: Option<MachinePublic>,
    pub machine_key: MachinePrivate,
    pub node_key: NodePrivate,
    pub disco_key: DiscoPrivate,
    pub auth: Auth<'a>,
    pub hostname: &'a str,
    pub os: &'a str,
    /// Reported to the control plane as `Hostinfo.OSVersion` (e.g. the kernel
    /// version or board/firmware revision). Shown next to the OS in the admin UI.
    pub os_version: &'a str,
    /// Reported to the control plane as `Hostinfo.IPNVersion`. Shown as the
    /// client version in the admin UI.
    pub ipn_version: &'a str,
    pub capability_version: u16,
    pub ephemeral: bool,
    /// Port of the node's PeerAPI HTTP server, advertised to the control plane
    /// via `Hostinfo.Services` so peers can reach it with `tailscale ping --peerapi`.
    /// Zero disables advertisement.
    pub peerapi_port: u16,
    /// Whether to also advertise a `peerapi6` service. Only enable when the node
    /// actually serves PeerAPI over IPv6.
    pub peerapi_ipv6: bool,
    pub allow_direct: bool,
    pub allow_derp: bool,
    pub derp_tls_override: Option<bool>,
}

impl<'a> ClientConfig<'a> {
    pub fn new(
        control_url: &'a str,
        hostname: &'a str,
        auth: Auth<'a>,
        machine_key: MachinePrivate,
        node_key: NodePrivate,
        disco_key: DiscoPrivate,
    ) -> Self {
        Self {
            control_url,
            server_key: None,
            machine_key,
            node_key,
            disco_key,
            auth,
            hostname,
            os: "tailbone",
            os_version: "",
            ipn_version: concat!("tailbone-", env!("CARGO_PKG_VERSION")),
            capability_version: DEFAULT_CAPABILITY_VERSION,
            ephemeral: false,
            peerapi_port: 0,
            peerapi_ipv6: false,
            allow_direct: true,
            allow_derp: true,
            derp_tls_override: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_control_urls() {
        assert_eq!(
            ControlUrl::parse("https://controlplane.tailscale.com"),
            Some(ControlUrl { host: "controlplane.tailscale.com", port: 443, tls: true })
        );
        assert_eq!(
            ControlUrl::parse("http://127.0.0.1:8080/"),
            Some(ControlUrl { host: "127.0.0.1", port: 8080, tls: false })
        );
        assert_eq!(
            ControlUrl::parse("http://[::1]:8080"),
            Some(ControlUrl { host: "::1", port: 8080, tls: false })
        );
    }
}
