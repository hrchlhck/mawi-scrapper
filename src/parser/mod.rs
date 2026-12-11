pub mod flag_counter;
pub mod flow;
pub mod quic;
pub mod serialize;
pub mod wrappers;
pub mod utils;

use log::{debug, error, info};

use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::Ipv4Packet;

use pcap_parser::pcap::LegacyPcapReader;
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{LegacyPcapBlock, PcapBlockOwned};
use pcap_parser::{Linktype, PcapError};

use std::collections::{HashMap, HashSet};
use std::collections::hash_map::Entry;
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::{Add, Index};

use flow::FlowInfo;
use wrappers::PacketCounterWrapper;

type PacketCounter = HashMap<IpNextHeaderProtocol, usize>;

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

pub fn parse_file(f: &File, count: usize, total_size: usize) -> (PacketCounterWrapper, Vec<FlowInfo>) {
    let has_break = count != 0;

    let mut reader = LegacyPcapReader::new(65536, f).expect("PcapNGReader");
    let mut counter: PacketCounterWrapper = PacketCounterWrapper::new();

    let mut flow_idx: HashMap<u64, usize> = HashMap::new();
    let mut flow_refs: Vec<FlowInfo> = Vec::new();

    let mut blocks_read: usize = 0;
    let mut i: usize = 0;
    let mut icmp_count = 0;
    let mut header = Linktype::NULL;

    'outer_loop: loop {
        match reader.next() {
            Ok((offset, _block)) => {
                'outer: {
                    match _block {
                        PcapBlockOwned::LegacyHeader(_hdr) => {
                            header = _hdr.network;
                        }

                        PcapBlockOwned::Legacy(block) => {
                            blocks_read += 1;

                            // Ignores if pkt is None and keeps reading the PCAP file
                            let Some(pkt) = to_ipv4_packet(&block, header) else {
                                break 'outer;
                            };

                            let mut flow_info = FlowInfo::new(&pkt);
                            let id = FlowInfo::id_from_packet(&pkt);

                            match flow_idx.entry(id) {
                                Entry::Occupied(entry) => {
                                    flow_refs[*entry.get()].update(&pkt);
                                }

                                Entry::Vacant(entry) => {
                                    let mut flow_info = FlowInfo::new(&pkt);
                                    flow_info.update(&pkt);
                                    entry.insert(flow_refs.len());
                                    flow_refs.push(flow_info);
                                }
                            }

                            if pkt.get_next_level_protocol() == IpNextHeaderProtocols::Icmp {
                                icmp_count += 1;
                            }

                            if has_break && blocks_read == count {
                                debug!("Finished parsing");
                                break 'outer_loop;
                            }
                        }
                        PcapBlockOwned::NG(_) => unreachable!(),
                    }
                }
                reader.consume(offset);
            }
            Err(PcapError::Eof) => {
                debug!("Finished parsing");
                break;
            }
            Err(PcapError::Incomplete(_)) => {
                reader.refill().unwrap();
            }
            Err(e) => error!("error while reading: {:?}", e),
        }
    }

    info!("ICMP Count: {icmp_count}");
    return (counter, flow_refs);
}

fn is_raw_ip(data: &[u8]) -> bool {
    let frame = EthernetPacket::new(data).unwrap();

    println!("{}", frame.get_ethertype());
    frame.get_ethertype() == EtherTypes::Ipv4
}

fn process_block<'a>(block: LegacyPcapBlock<'a>, linktype: Linktype) -> Option<Vec<u8>> {
    let mut ret = None;

    match linktype {
        Linktype::ETHERNET | Linktype::RAW => ret = Some(block.data.to_vec()),
        _ => {}
    }

    ret
}

/// Converts a PCAP block to an IPv4 packet. It is important to note that the function IGNORES ipv6 packets.
fn to_ipv4_packet<'a>(block: &LegacyPcapBlock<'a>, linktype: Linktype) -> Option<Ipv4Packet<'a>> {
    let mut ret: Option<Ipv4Packet<'a>> = None;

    match linktype {
        Linktype::ETHERNET => {
            let version_bytes: &[u8] = &block.data[12..14];
            let version = u16::from_be_bytes([version_bytes[0], version_bytes[1]]);
            // println!("{:02X?}", &block.data[..block.data.len().min(20)]);
            if version == EtherTypes::Ipv4.0 {
                return Ipv4Packet::new(&block.data[14..]);
            }
        }

        Linktype::RAW => {
            ret = Ipv4Packet::new(&block.data);
        }

        _ => {}
    }

    ret
}

fn get_id(pkt: &Ipv4Packet) -> u64 {
    let mut h = DefaultHasher::default();

    let x = format!(
        "{}{}{}",
        pkt.get_source(),
        pkt.get_destination(),
        pkt.get_next_level_protocol()
    );

    x.hash(&mut h);

    h.finish() as u64
}

#[cfg(test)]
mod test {
    use std::fs::OpenOptions;

    use pcap_parser::{Linktype, PcapBlock::NG};
    use pnet::packet::{
        icmp::IcmpPacket,
        ip::{IpNextHeaderProtocol, IpNextHeaderProtocols},
    };

    use super::*;

    #[test]
    fn test_read_forward() {
        let f = OpenOptions::new().read(true).open("dump.raw.pcap").unwrap();
        let mut reader = LegacyPcapReader::new(65536, f).expect("PcapNGReader");
        let mut header = Linktype::NULL;
        let mut temp: HashMap<u64, Vec<(Ipv4Packet, u32)>> = HashMap::new();

        loop {
            match reader.next() {
                Ok((offset, block)) => {
                    'outer: {
                        match block {
                            PcapBlockOwned::NG(_) => {}
                            PcapBlockOwned::LegacyHeader(hdr) => {
                                header = hdr.network;
                            }
                            PcapBlockOwned::Legacy(bytes) => {
                                // Ignores if pkt is None and keeps reading the PCAP file
                                let Some(pkt) = to_ipv4_packet(&bytes, header) else {
                                    break 'outer;
                                };
                                let mut flow_info = FlowInfo::new(&pkt);

                                println!("{:?}", pkt.packet());

                                let v = (
                                    Ipv4Packet::owned(pkt.packet().to_vec()).unwrap(),
                                    FlowInfo::get_duration(bytes),
                                );
                                temp.entry(flow_info.id()).or_default().push(v);
                            }
                        }
                    }
                    reader.consume(offset);
                }

                Err(PcapError::Eof) => {
                    debug!("Finished parsing");
                    break;
                }

                Err(PcapError::Incomplete(_)) => {
                    reader.refill().unwrap();
                }

                Err(_) => {}
            }
        }
    }
}
