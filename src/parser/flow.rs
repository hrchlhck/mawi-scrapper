use pcap_parser::LegacyPcapBlock;
use pnet::packet::{Packet, PacketSize};
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::{Ipv4, Ipv4Packet};
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;
use serde::{Serialize, ser::{SerializeStruct, Serializer}};

use core::fmt;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::Ipv4Addr;

use super::flag_counter::FlagCounter;

type PacketCounter = HashMap<IpNextHeaderProtocol, usize>;
pub struct PacketCounterWrapper(PacketCounter);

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

#[derive(Debug, Eq, Clone, Copy)]
pub struct FlowInfo {
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,

    pub flag_counts: FlagCounter,

    pub num_packets: usize,
    pub bytes: usize,
    pub hdr_bytes: usize,
    pub flow_duration: u64,
}

impl Serialize for FlowInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("FlowInfo", 16)?;
        
        state.serialize_field("saddr", &self.saddr)?;
        state.serialize_field("daddr", &self.daddr)?;
        state.serialize_field("sport", &self.sport)?;
        state.serialize_field("dport", &self.dport)?;
        state.serialize_field("proto", &self.proto)?;

        for (k, v) in self.flag_counts.iter() {
            state.serialize_field(k, &v).unwrap();
        }

        state.serialize_field("num_packets", &self.num_packets)?;
        state.serialize_field("bytes", &self.bytes)?;
        state.serialize_field("hdr_bytes", &self.hdr_bytes)?;

        state.end()
    }
}

impl FlowInfo {
    pub fn new(packet: &Ipv4Packet) -> Self {
        let mut proto = packet.get_next_level_protocol();
        let (mut sport, mut dport) = (0, 0);

        if packet.payload().len() > 0 {
            (sport, dport) = match proto {
                IpNextHeaderProtocols::Tcp => {
                    if let Some(tcp_packet) = TcpPacket::new(packet.payload()) {
                        (tcp_packet.get_source(), tcp_packet.get_destination())
                    } else {
                        (0, 0)
                    }
                },
                IpNextHeaderProtocols::Udp => {
                    if let Some(udp_packet) = UdpPacket::new(packet.payload()) {
                        (udp_packet.get_source(), udp_packet.get_destination())
                    } else {
                        (0, 0)
                    }
                },
                _ => (0, 0),
            };
        }

        Self {
            saddr: packet.get_source(),
            daddr: packet.get_destination(),
            sport,
            dport,
            proto: proto.0,
            flag_counts: FlagCounter::new(),
            num_packets: 0,
            hdr_bytes: 0,
            bytes: 0,
            flow_duration: 0,
        }
    }

    pub fn default() -> Self {
        Self {
            saddr: Ipv4Addr::UNSPECIFIED,
            daddr: Ipv4Addr::UNSPECIFIED,
            sport: 0,
            dport: 0,
            proto: IpNextHeaderProtocols::Hopopt.0,
            flag_counts: FlagCounter::new(),
            num_packets: 0,
            hdr_bytes: 0,
            bytes: 0,
            flow_duration: 0,
        }
    }

    pub fn update(&mut self, p: &Ipv4Packet) {
        match self.saddr | self.daddr {
            Ipv4Addr::UNSPECIFIED => {
                self.saddr = p.get_source();
                self.daddr = p.get_destination();
            },
            _ => {}
        }
        
        self.proto = p.get_next_level_protocol().0;
        match self.proto {
            6 => {
                let tcp = TcpPacket::new(p.payload()).unwrap();

                self.sport = tcp.get_source();
                self.dport = tcp.get_destination();
            },
            17 => {
                let udp = UdpPacket::new(p.payload()).unwrap();

                self.sport = udp.get_source();
                self.dport = udp.get_destination();
            }
            _ => {}
        }

        self.bytes += p.get_total_length() as usize;
        self.hdr_bytes += p.get_header_length() as usize;
        self.num_packets += 1;

        if p.get_next_level_protocol() == IpNextHeaderProtocols::Tcp && p.payload().len() > 0 {
            self.flag_counts.inc(TcpPacket::new(p.payload()).unwrap());
        }
    }

    /// Returns the flow duration in seconds since POSIX epoch
    pub fn get_duration(&self, header: LegacyPcapBlock) -> u64 {
        let secs = header.ts_sec;
        let usecs = header.ts_usec;

        ((secs) + ((usecs) / 1_000_000)) as u64
    }

    pub fn id(&self) -> u64
    where
        Self: Hash,
    {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }
}

impl PartialEq for FlowInfo {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Hash for FlowInfo {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.saddr.hash(state);
        self.daddr.hash(state);
        self.sport.hash(state);
        self.dport.hash(state);
        self.proto.hash(state);
    }
}
