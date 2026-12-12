use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, error};
use pcap_parser::PcapBlockOwned;
use pcap_parser::{LegacyPcapReader, PcapError, traits::PcapReaderIterator};

use std::fs::File;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub fn count_frames(f: &File, count: usize) -> usize {
    let mut reader = LegacyPcapReader::new(65536, f).expect("PCAPNGReader");
    let mut n: usize = 0;
    loop {
        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(_) => {}
                    PcapBlockOwned::Legacy(_) => {
                        n += 1;

                        if count == n {
                            return n;
                        }
                    }
                    _ => {}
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

    n
}

#[cfg(test)]
mod test {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn test_pcap_size() {
        let f1 = OpenOptions::new().read(true).open("dump.raw.pcap").unwrap();
        let f2 = OpenOptions::new()
            .read(true)
            .open("ether_dump1.pcap")
            .unwrap();
        assert_eq!(count_frames(&f1, 20), 10);
        assert_eq!(count_frames(&f2, 20), 16);
    }
}
