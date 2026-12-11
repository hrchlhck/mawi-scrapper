use std::{fmt, net::Ipv4Addr as Ipv4AddrStd};

use pnet::packet::ip::IpNextHeaderProtocol;
use serde::{Deserialize, Serialize};

use crate::parser::PacketCounter;

pub struct PacketCounterWrapper(PacketCounter);

#[derive(Clone, Copy, Hash, Eq, Debug, PartialEq, Serialize)]
pub struct Ipv4Addr(pub Ipv4AddrStd);

impl PacketCounterWrapper {
    pub fn new() -> Self {
        Self(PacketCounter::new())
    }
    pub fn counter(&self) -> PacketCounter {
        self.0.clone()
    }

    pub fn inc(&mut self, k: IpNextHeaderProtocol) {
        let current_val = match self.0.get(&k) {
            Some(v) => *v + 1,
            None => 1,
        };

        self.0.insert(k, current_val);
    }
}

impl fmt::Display for PacketCounterWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for k in self.0.keys() {
            write!(f, "{}: {}\n", k.to_string(), self.0.get(k).unwrap())?
        }
        Ok(())
    }
}

impl Default for Ipv4Addr {
    fn default() -> Self {
        Self(Ipv4AddrStd::UNSPECIFIED)
    }
}

impl From<Ipv4Addr> for Ipv4AddrStd {
    fn from(addr: Ipv4Addr) -> Self {
        addr.0
    }
}

impl Into<Ipv4Addr> for Ipv4AddrStd {
    fn into(self) -> Ipv4Addr {
        Ipv4Addr(self)
    }
}
