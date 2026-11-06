use pnet::packet::tcp::TcpPacket;
use serde::Serialize;
use std::array::IntoIter;

#[derive(Debug, Default, Eq, PartialEq, Clone, Copy, Serialize)]
pub struct FlagCounter {
    cwr: usize,
    ece: usize,
    psh: usize,
    urg: usize,
    rst: usize,
    ack: usize,
    syn: usize,
    fin: usize,
}

impl FlagCounter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(&mut self, p: TcpPacket) {
        self.cwr += (p.get_flags() >> 7 & 1) as usize;
        self.ece += (p.get_flags() >> 6 & 1) as usize;
        self.urg += (p.get_flags() >> 5 & 1) as usize;
        self.ack += (p.get_flags() >> 4 & 1) as usize;
        self.psh += (p.get_flags() >> 3 & 1) as usize;
        self.rst += (p.get_flags() >> 2 & 1) as usize;
        self.syn += (p.get_flags() >> 1 & 1) as usize;
        self.fin += (p.get_flags() & 1) as usize;
    }

    pub fn iter(&self) -> IntoIter<(&'static str, usize), 8> {
        [
            ("cwr", self.cwr),
            ("ece", self.ece),
            ("psh", self.psh),
            ("urg", self.urg),
            ("rst", self.rst),
            ("ack", self.ack),
            ("syn", self.syn),
            ("fin", self.fin),
        ]
        .into_iter()
    }
}
