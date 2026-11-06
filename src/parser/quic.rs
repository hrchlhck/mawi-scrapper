use pnet::packet::Packet;

pub struct QuicPacket {

}

impl Packet for QuicPacket {
    fn packet(&self) -> &[u8] {
        todo!()
    }

    fn payload(&self) -> &[u8] {
        todo!()
    }
}

