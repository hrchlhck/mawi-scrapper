use fields::GetFields;
use pnet::packet::tcp::TcpPacket;
use serde::{Deserialize, Serialize, ser::SerializeStruct};
use std::{array::IntoIter, ops::{Add, AddAssign}};

#[derive(Debug, Default, Hash, Eq, PartialEq, Clone, Copy, GetFields)]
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

    /// Increments the flags given a TCP packet. The flags are extracted within the method.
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

    /// Turns the `FlagCounter` into an iterator of a tuple `(field name, count)`.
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

impl Serialize for FlagCounter {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("FlagCounter", 8)?;
        for (k, v) in self.iter() {
            state.serialize_field(k, &v).unwrap();
        }

        state.end()
    }
}

impl AddAssign for FlagCounter {
    fn add_assign(&mut self, rhs: Self) {
        self.cwr += rhs.cwr; 
        self.ece += rhs.ece;
        self.urg += rhs.urg;
        self.ack += rhs.ack;
        self.psh += rhs.psh;
        self.rst += rhs.rst;
        self.syn += rhs.syn;
        self.fin += rhs.fin;
    }
}

impl Add for FlagCounter {
    type Output = FlagCounter;

    fn add(self, rhs: Self) -> Self::Output {
        FlagCounter {
            cwr: self.cwr + rhs.cwr,
            ece: self.ece + rhs.ece,
            urg: self.urg + rhs.urg,
            ack: self.ack + rhs.ack,
            psh: self.psh + rhs.psh,
            rst: self.rst + rhs.rst,
            syn: self.syn + rhs.syn,
            fin: self.fin + rhs.fin,
        }
    }
}

#[cfg(test)]
/// Test module for `flag_counter.rs`
mod test {
    use super::*;

    #[test]
    fn test_empty_flag_counter() {
        let result = FlagCounter::new();
        assert_eq!(
            result,
            FlagCounter {
                cwr: 0,
                urg: 0,
                syn: 0,
                ack: 0,
                psh: 0,
                rst: 0,
                fin: 0,
                ece: 0
            }
        )
    }

    #[test]
    fn test_into_iter() {
        let result = FlagCounter::new().iter();
        let desired = [
            ("cwr", 0),
            ("ece", 0),
            ("psh", 0),
            ("urg", 0),
            ("rst", 0),
            ("ack", 0),
            ("syn", 0),
            ("fin", 0),
        ];

        for (i, val) in result.enumerate() {
            let got = val;
            let desired_val = desired[i];

            assert_eq!(got, desired_val);
        }
    }

    #[test]
    fn test_sum_flags() {
        let mut f1 = FlagCounter::new();
        let mut f2 = FlagCounter::new();

        f1.cwr = 1;
        f2.cwr = 2;

        assert_eq!(f1 + f2, FlagCounter{cwr: 3, ece: 0, psh: 0, urg: 0, rst: 0, ack: 0, syn: 0, fin: 0})
    }
}
