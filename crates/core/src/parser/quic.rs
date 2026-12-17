use pnet::packet::{Packet, ip::IpNextHeaderProtocols, ipv4::Ipv4Packet, udp::UdpPacket};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct QuicFlags {

}

#[derive(Deserialize, Serialize, Debug, Default)]
pub struct QuicPacket {

}

pub fn is_quic_packet(p: &Ipv4Packet) -> bool {
    let proto = p.get_next_level_protocol();

    match proto {
        IpNextHeaderProtocols::Udp => {
            let udp = UdpPacket::new(p.payload()).unwrap();
            let port = udp.get_destination();

            if port == 443 {
                return true;
            }

            false;
        }
        _ => {
            false;
        }
    }

    false
}

impl Packet for QuicPacket {
    fn packet(&self) -> &[u8] {
        todo!()
    }

    fn payload(&self) -> &[u8] {
        todo!()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_is_quic() {
    
    }
}