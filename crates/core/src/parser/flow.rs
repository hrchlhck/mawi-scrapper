use fields::GetFields;

use pcap_parser::LegacyPcapBlock;
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::{Ipv4, Ipv4Packet};
use pnet::packet::tcp::TcpPacket;
use pnet::packet::udp::UdpPacket;

use pnet::packet::{Packet, PacketSize};
use serde::Deserialize;
use serde::{
    Serialize,
    ser::{SerializeStruct, Serializer},
};

use core::fmt;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::Ipv4Addr as IPV4STD;

use log::info;

use crate::parser::iat::IAT;
use crate::parser::flag_counter::FlagCounter;
use crate::parser::wrappers::Ipv4Addr;

#[derive(Debug, PartialEq, Clone, Copy, Default)]
enum Direction {
    #[default]
    FORWARD,
    BACKWARD,
}

/// Struct to represent a network flow in the `NetFlow v5` format.
#[derive(Debug, PartialEq, Clone, Copy, Default, Serialize, GetFields)]
pub struct FlowInfo {
    #[skip]
    #[serde(skip)]
    pub flow_id: u64,

    #[skip]
    #[serde(skip)]
    flow_direction: Direction,

    pub saddr: Ipv4Addr,
    pub sport: u16,
    pub daddr: Ipv4Addr,
    pub dport: u16,
    pub proto: u8,

    pub num_packets: u64,
    pub bytes: u64,
    pub hdr_bytes: u64,
    pub flow_duration_us: u64,
    pub mean_packet_size: f32,
    pub std_packet_size: f32,
    pub iat_mean: f32,
    pub iat_std: f32,
    pub iat_max: f32,
    pub iat_min: f32,

    #[nested]
    pub global_flags: FlagCounter,

    // Forward
    pub forward_packets: u64,
    pub forward_bytes: u64,
    pub forward_header_bytes: u64,
    pub forward_packets_length_max: u64,
    pub forward_packets_length_min: u64,
    pub forward_packets_length_mean: f32,
    pub forward_packets_length_std: f32,
    pub forward_iat_mean: f32,
    pub forward_iat_std: f32,
    pub forward_iat_max: f32,
    pub forward_iat_min: f32,
    
    #[nested]
    pub forward_flags: FlagCounter,
    
    // Backward
    pub backward_packets: u64,
    pub backward_bytes: u64,
    pub backward_header_bytes: u64,
    pub backward_packets_length_max: u64,
    pub backward_packets_length_min: u64,
    pub backward_packets_length_mean: f32,
    pub backward_packets_length_std: f32,
    pub backward_iat_mean: f32,
    pub backward_iat_std: f32,
    pub backward_iat_max: f32,
    pub backward_iat_min: f32,
    
    #[nested]
    pub backward_flags: FlagCounter,

    #[skip]
    #[serde(skip)]
    first_timestamp_us: Option<u64>,

    #[skip]
    #[serde(skip)]
    pub flow_iat: IAT,

    #[skip]
    #[serde(skip)]
    pub forward_flow_iat: IAT,

    #[skip]
    #[serde(skip)]
    pub backward_flow_iat: IAT,
}

/// Implementations for FlowInfo
impl FlowInfo {
    /// Creates a new flow given an Ipv4 packet.
    pub fn new(packet: &Ipv4Packet) -> Self {
        let mut proto = packet.get_next_level_protocol();
        let (mut sport, mut dport) = (0, 0);

        let (sport, dport) = extract_ports(packet).unwrap_or((0, 0));

        let mut r = Self::default();

        r.proto = proto.0;
        r.saddr = packet.get_source().into();
        r.daddr = packet.get_destination().into();
        r.flow_id = Self::id_from_packet(&packet);

        r
    }

    pub fn id(&self) -> u64 {
        self.flow_id
    }

    /// Updates the flow fields given an Ipv4 packet. The size metrics considers only the L3 and above. The L2 bytes are NOT considered.
    pub fn update(&mut self, p: &Ipv4Packet, timestamp_us: u64) {
        match self.saddr.0 | self.daddr.0 {
            IPV4STD::UNSPECIFIED => {
                self.saddr = p.get_source().into();
                self.daddr = p.get_destination().into();
            }
            _ => {}
        }

        self.proto = p.get_next_level_protocol().0;
        if self.sport == 0 && self.dport == 0 {
            if let Some((sport, dport)) = extract_ports(p) {
                self.sport = sport;
                self.dport = dport;
            }
        }

        let first_ts = *self.first_timestamp_us.get_or_insert(timestamp_us);
        self.flow_duration_us = timestamp_us.saturating_sub(first_ts);
        self.flow_iat.record(timestamp_us);
        self.iat_mean = self.flow_iat.mean();
        self.iat_std = self.flow_iat.std();
        self.iat_max = self.flow_iat.max();
        self.iat_min = self.flow_iat.min();

        self.flow_direction = if p.get_source() == self.saddr.0 {
            Direction::FORWARD
        } else {
            Direction::BACKWARD
        };

        let pkt_len: u64 = p.get_total_length() as u64;

        if self.flow_direction == Direction::FORWARD {
            self.forward_flow_iat.record(timestamp_us);
            self.forward_packets += 1;
            self.forward_bytes += pkt_len as u64;
            self.forward_header_bytes += (p.get_header_length() as u64);

            if pkt_len > self.forward_packets_length_max {
                self.forward_packets_length_max = pkt_len;
            }

            if pkt_len < self.forward_packets_length_min {
                self.forward_packets_length_min = pkt_len;
            }

            self.forward_packets_length_mean =
                self.forward_bytes as f32 / self.forward_packets as f32;
            self.forward_packets_length_std = self.get_std(
                self.forward_packets,
                self.forward_packets_length_mean,
                pkt_len as f32,
            );
            self.forward_iat_mean = self.forward_flow_iat.mean();
            self.forward_iat_std = self.forward_flow_iat.std();
            self.forward_iat_max = self.forward_flow_iat.max();
            self.forward_iat_min = self.forward_flow_iat.min();
        } else {
            self.backward_flow_iat.record(timestamp_us);
            self.backward_packets += 1;
            self.backward_bytes += pkt_len;
            self.backward_header_bytes += (p.get_header_length() as u64);

            if pkt_len > self.backward_packets_length_max {
                self.backward_packets_length_max = pkt_len;
            }

            if pkt_len < self.backward_packets_length_min {
                self.backward_packets_length_min = pkt_len;
            }
            self.backward_packets_length_mean =
                self.backward_bytes as f32 / self.backward_packets as f32;
            self.backward_packets_length_std = self.get_std(
                self.backward_packets,
                self.backward_packets_length_mean,
                pkt_len as f32,
            );

            self.backward_iat_mean = self.backward_flow_iat.mean();
            self.backward_iat_std = self.backward_flow_iat.std();
            self.backward_iat_max = self.backward_flow_iat.max();
            self.backward_iat_min = self.backward_flow_iat.min();
        }

        self.update_flags(p, self.flow_direction);
        self.bytes += pkt_len;
        self.hdr_bytes += p.get_header_length() as u64;
        self.num_packets += 1;
        self.mean_packet_size = self.bytes as f32 / self.num_packets as f32;
        self.std_packet_size = self.get_std(self.num_packets, self.mean_packet_size, pkt_len as f32);
        self.global_flags = self.forward_flags + self.backward_flags;
    }

    fn update_flags(&mut self, p: &Ipv4Packet, flow_direction: Direction) {
        if p.get_next_level_protocol() == IpNextHeaderProtocols::Tcp {
            if let Some(l4) = get_l4_slice(p) {
                if let Some(tcp) = TcpPacket::new(l4) {
                    if flow_direction == Direction::FORWARD {
                        self.forward_flags.inc(tcp);
                    } else {
                        self.backward_flags.inc(tcp);
                    }
                }
            }
        }
    }

    /// Returns the flow duration in microseconds since POSIX epoch
    pub fn get_duration_us(header: &LegacyPcapBlock) -> u64 {
        let secs = header.ts_sec as u64;
        let usecs = header.ts_usec as u64;

        secs * 1_000_000 + usecs
    }

    pub fn is_forward_packet(&self, p: &Ipv4Packet) -> bool {
        self.saddr.0 == p.get_source()
    }

    fn get_std(&self, mut counter: u64, mut mean: f32, value: f32) -> f32 {
        counter += 1;
        let delta1 = value - mean;
        mean += delta1 / counter as f32;
        let delta2 = value - mean;
        (delta1 * delta2) / (counter - 1) as f32
    }

    /// Generates an unique ID for each flow. It considers the following info:
    /// - Source address
    /// - Destination address
    /// - Source port
    /// - Destination port
    /// - Protocol
    /// Based on: https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicPacketInfo.java
    pub fn id_from_packet(p: &Ipv4Packet) -> u64 {
        let mut hasher = DefaultHasher::new();

        let (sport, dport) = extract_ports(p).unwrap_or((0, 0));
        let src = (p.get_source(), sport);
        let dst = (p.get_destination(), dport);

        let (first, second) = if src <= dst { (src, dst) } else { (dst, src) };

        first.hash(&mut hasher);
        second.hash(&mut hasher);
        p.get_next_level_protocol().0.hash(&mut hasher);

        hasher.finish()
    }
}

fn get_l4_slice<'a>(p: &'a Ipv4Packet<'a>) -> Option<&'a [u8]> {
    // Fragments without tcp/udp headers
    if p.get_fragment_offset() > 0 {
        return None;
    }

    let raw = p.packet();
    let ihl_bytes = (p.get_header_length() as usize) * 4;

    if raw.len() <= ihl_bytes {
        return None;
    }

    let total_len = p.get_total_length() as usize;
    let end = if total_len == 0 {
        raw.len()
    } else {
        total_len.min(raw.len())
    };

    if end <= ihl_bytes {
        return None;
    }

    Some(&raw[ihl_bytes..end])
}

fn extract_ports(p: &Ipv4Packet) -> Option<(u16, u16)> {
    let l4 = get_l4_slice(p)?;
    match p.get_next_level_protocol() {
        IpNextHeaderProtocols::Tcp => {
            let tcp = TcpPacket::new(l4)?;
            Some((tcp.get_source(), tcp.get_destination()))
        }
        IpNextHeaderProtocols::Udp => {
            let udp = UdpPacket::new(l4)?;
            Some((udp.get_source(), udp.get_destination()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_flow_eq() {
        let flow1 = FlowInfo::default();
        let flow2 = FlowInfo::default();

        assert_eq!(flow1, flow2);
    }

    #[test]
    fn test_flow_not_eq() {
        let flow1 = FlowInfo::default();
        let mut flow2 = FlowInfo::default();

        flow2.dport = 443;

        assert_ne!(flow1.id(), flow2.id());
    }

    #[test]
    fn test_flow_id() {
        let flow1 = FlowInfo::default();
        let mut flow2 = FlowInfo::default();

        assert_eq!(flow1.id(), flow2.id());
    }

    #[test]
    fn test_id_from_packet() {
        let mut flow1 = FlowInfo::default();
        flow1.saddr = Ipv4Addr(IPV4STD::new(100, 118, 34, 227));
        flow1.daddr = Ipv4Addr(IPV4STD::new(100, 118, 15, 73));
        flow1.proto = 1;
        flow1.sport = 0;
        flow1.dport = 0;

        let p = Ipv4Packet::new(&[
            69, 0, 0, 84, 67, 10, 0, 0, 64, 1, 60, 135, 100, 118, 34, 227, 100, 118, 15, 73, 8, 0,
            90, 121, 114, 23, 0, 0, 106, 254, 90, 8, 0, 13, 123, 88, 8, 9, 10, 11, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37,
            38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
        ])
        .unwrap();

        assert_eq!(FlowInfo::id_from_packet(&p), flow1.id());
    }
}
