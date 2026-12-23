use std::net::SocketAddr;
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Route {
    pub source: SocketAddr,
    pub target: SocketAddr,
}

#[cfg(test)]
pub fn udp_packet(route: Route, data: &[u8]) -> Option<Vec<u8>> {
    let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (route.source, route.target) else {
        return None;
    };
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64)
        .udp(src.port(), dst.port())
        .write(&mut packet, data)
        .ok()?;
    Some(packet)
}
