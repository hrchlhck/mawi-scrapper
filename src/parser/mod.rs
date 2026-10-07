use pcap_parser::PcapError;
use pcap_parser::pcap::{LegacyPcapReader, PcapHeader};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{LegacyPcapBlock, PcapBlockOwned};

use pnet::packet::Packet;
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::{Ipv4, Ipv4Packet};
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;

use core::fmt;
use std::collections::HashMap;
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::Ipv4Addr;
use std::ops::Add;
use std::process::Output;

type PacketCounter = HashMap<IpNextHeaderProtocol, usize>;
pub struct PacketCounterWrapper(PacketCounter);

impl PacketCounterWrapper {
    pub fn counter(&self) -> PacketCounter {
        self.0.clone()
    }

    pub fn inc(&mut self, k: IpNextHeaderProtocol) {
        let current_val = match self.0.get(&k) {
            Some(v) => *v + 1,
            None => 1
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

#[derive(Debug, Default, Eq, PartialEq, Clone, Copy)]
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
}

#[derive(Debug, Eq, PartialEq,  Clone, Copy)]
pub struct FlowInfo {
    saddr: Ipv4Addr,
    daddr: Ipv4Addr,
    sport: u16,
    dport: u16,
    proto: IpNextHeaderProtocol,
    flag_counts: FlagCounter,
    num_packets: usize,
    bytes: usize,
    hdr_bytes: usize,
}

impl FlowInfo {
    pub fn new(packet: &Ipv4Packet) -> Self {
        let mut proto = packet.get_next_level_protocol();
        let (mut sport, mut dport) = (0, 0);

        if packet.payload().len() > 0 {
            (sport, dport) = match proto {
                IpNextHeaderProtocols::Tcp => {
                    let p = TcpPacket::new(packet.payload()).unwrap();
                    (p.get_source(), p.get_destination())
                }
                IpNextHeaderProtocols::Udp => {
                    let p = UdpPacket::new(packet.payload()).unwrap();
                    (p.get_source(), p.get_destination())
                }
                _ => (0, 0)
            };
        }

        Self {
            saddr: packet.get_source(),
            daddr: packet.get_destination(),
            sport,
            dport,
            proto,
            flag_counts: FlagCounter::new(),
            num_packets: 0,
            hdr_bytes: 0,
            bytes: 0,
        }
    }

    pub fn update(&mut self, p: Ipv4Packet) {
        self.bytes += p.get_total_length() as usize;
        self.hdr_bytes += p.get_header_length() as usize;
        self.num_packets += 1;
        
        if p.get_next_level_protocol() == IpNextHeaderProtocols::Tcp && p.payload().len() > 0 {
            self.flag_counts.inc(TcpPacket::new(p.payload()).unwrap());
        }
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

impl Hash for FlowInfo {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.saddr.hash(state);
        self.daddr.hash(state);
        self.sport.hash(state);
        self.dport.hash(state);
        self.proto.hash(state);
    }
}

fn increment<K, V>(h: &mut HashMap<K, V>, k: K)
where
    K: Eq + Hash + std::fmt::Debug,
    V: Add<Output = V> + From<usize> + Into<usize> + Clone + std::fmt::Debug,
{
    let current_val: V = match h.get(&k) {
        Some(v) => v.clone() + V::from(1usize),
        None => 1.into(),
    };
    h.insert(k, current_val);
}

pub fn parse_file(f: File, count: usize) -> (PacketCounterWrapper, HashMap<FlowInfo, FlowInfo>) {
    let mut reader = LegacyPcapReader::new(65536, f).expect("PcapNGReader");
    let mut counter: PacketCounter = PacketCounter::new();
    let mut counter = PacketCounterWrapper(counter);

    let mut unique: HashMap<FlowInfo, FlowInfo> = HashMap::new();
    let mut blocks_read: usize = 0;
    let has_break = count != 0;

    loop {
        match reader.next() {
            Ok((offset, _block)) => {
                match _block {
                    PcapBlockOwned::LegacyHeader(_hdr) => {}
                    PcapBlockOwned::Legacy(_b) => {
                        // Skipping L2
                        let data = &_b.data[14..];

                        let ip = Ipv4Packet::new(data).unwrap();
                        let mut flow_info = FlowInfo::new(&ip);

                        counter.inc(ip.get_next_level_protocol());

                        match unique.get_mut(&flow_info) {
                            Some(fi) => fi.update(ip),
                            None => {
                                flow_info.update(ip);
                                unique.insert(flow_info, flow_info);
                            }
                        };

                        blocks_read += 1;

                        if has_break && blocks_read == count {
                            return (counter, unique);
                        }
                    }
                    PcapBlockOwned::NG(_) => unreachable!(),
                }

                reader.consume(offset);
            }
            Err(PcapError::Eof) => {
                return (counter, unique);
            }
            Err(PcapError::Incomplete(_)) => {
                reader.refill().unwrap();
            }
            Err(e) => panic!("error while reading: {:?}", e),
        }
    }
}
