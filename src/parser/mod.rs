pub mod flow;
pub mod serialize;
pub mod quic;
pub mod flag_counter;

use log::{info, error, debug};

use pnet::packet::Packet;
use pnet::packet::ethernet::EthernetPacket;
use pnet::packet::ipv4::Ipv4Packet;

use pcap_parser::PcapError;
use pcap_parser::pcap::{LegacyPcapReader, PcapHeader};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{LegacyPcapBlock, PcapBlockOwned};

use core::fmt;
use std::collections::HashMap;
use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::Ipv4Addr;
use std::ops::Add;
use std::process::Output;

use flag_counter::FlagCounter;
use flow::{FlowInfo, PacketCounterWrapper};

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

fn aggregate(h: &HashMap<u64, Vec<Ipv4Packet>>) -> Vec<FlowInfo> {
    let mut ret: Vec<FlowInfo> = Vec::new();

    for flows in h.values() {
        let mut fi = FlowInfo::default();
        
        for flow in flows {
            fi.update(&flow);
        }

        ret.push(fi);
    }

    ret
}

pub fn parse_file(f: File, count: usize) -> (PacketCounterWrapper, Vec<FlowInfo>) {
    let mut reader = LegacyPcapReader::new(65536, f).expect("PcapNGReader");
    let mut counter: PacketCounterWrapper = PacketCounterWrapper::new();

    let mut temp: HashMap<u64, Vec<Ipv4Packet>> = HashMap::new();

    let mut blocks_read: usize = 0;
    let has_break = count != 0;

    loop {
        match reader.next() {
            Ok((offset, _block)) => {
                match _block {
                    PcapBlockOwned::LegacyHeader(_hdr) => {},
                    PcapBlockOwned::Legacy(_b) => {
                        let data = &_b.data[14..];
                        let ip = Ipv4Packet::new(data).unwrap();
                        let mut flow_info = FlowInfo::new(&ip);

                        counter.inc(ip.get_next_level_protocol());

                        temp.entry(flow_info.id())
                            .or_default()
                            .push(Ipv4Packet::owned(ip.packet().to_vec()).unwrap());

                        blocks_read += 1;

                        if has_break && blocks_read == count {
                            debug!("Finished parsing");
                            break;
                        }
                    }
                    PcapBlockOwned::NG(_) => unreachable!(),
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

    return (counter, aggregate(&temp))
}
