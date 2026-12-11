use indicatif::{ProgressBar, ProgressStyle};
use log::{error, debug};
use pcap_parser::PcapBlockOwned;
use pcap_parser::{LegacyPcapReader, PcapError, traits::PcapReaderIterator};

use std::fs::File;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;


pub fn count_frames(f: &File, count: usize, num_workers: usize) -> usize {
    let mut reader = LegacyPcapReader::new(65536, f).expect("PCAPNGReader");
    let mut senders = Vec::with_capacity(num_workers);
    let mut handles = Vec::with_capacity(num_workers);

    for nn in 0..num_workers {
        let (tx, rx) = mpsc::channel::<usize>();
        senders.push(tx);

        handles.push(thread::spawn(move || {
            let mut local_count: usize = 0;
            for _ in rx {
                local_count += 1;
            }
            local_count
        }));
    }

    let mut dispatched: usize = 0;
    loop {

        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(_) => {}
                    PcapBlockOwned::Legacy(_) => {
                        let worker_idx = dispatched % num_workers;

                        senders[worker_idx]
                                .send(offset)
                                .expect("worker thread disconnected unexpectedly");
    
                        dispatched += 1;
                    }
                    _ => {}
                }

                reader.consume(offset);
            },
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

    drop(senders);

    let total_frames: usize = handles
        .into_iter()
        .map(|h| h.join().expect("worker thread panicked"))
        .sum();

    total_frames
}

#[cfg(test)]
mod test {
    use std::fs::OpenOptions;
    use super::*;

    #[test]
    fn test_pcap_size() {
        let f1 = OpenOptions::new().read(true).open("dump.raw.pcap").unwrap();
        let f2 = OpenOptions::new().read(true).open("ether_dump1.pcap").unwrap();
        assert_eq!(count_frames(&f1, 20, 4), 10);
        assert_eq!(count_frames(&f2, 20, 4), 16);
    }
}