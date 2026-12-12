use crate::parser;
use crate::parser::utils::count_frames;
use crate::scrapper::{create_path, run};

use clap::{Parser, Subcommand};
use log::info;
use std::io::Seek;
use std::{path::PathBuf, sync::Arc};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

pub trait Execute {
    fn execute(&self);
}

#[derive(Debug, Clone, Subcommand)]
pub enum Program {
    Scrapper {
        /// Base URL for the MAWI pcap files
        #[arg(
            short,
            long,
            default_value = "https://mawi.wide.ad.jp/mawi/samplepoint-F",
            required = false
        )]
        base_url: String,

        /// Base output path for saving the PCAP files
        #[arg(short = 'o', long, required = true)]
        base_output_path: String,

        /// Download first day of every month of a year
        #[arg(short = 'A', long, default_value_t = false)]
        whole_year: bool,

        /// Year of the data
        #[arg(short, long)]
        year: u16,

        /// Month of the data
        #[arg(short, long, required = false, required_if_eq("whole_year", "false"))]
        month: Option<u8>,

        /// Day number
        #[arg(short, long, default_value = None, required = false)]
        day: Option<u8>,
    },

    PcapParser {
        /// Path of the PCAP file
        #[arg(short = 'i')]
        pcap_path: PathBuf,

        /// Count of packets to be read. If zero, then all packets will be read
        #[arg(short = 'c', long = "count", default_value_t = 0)]
        count: usize,

        /// Path of the csv file
        #[arg(short = 'o')]
        output_path: PathBuf,

        /// Number of workers. Default: 4
        #[arg(short = 'n', default_value_t = 4)]
        workers: usize,
    },
}

impl Program {
    pub fn format(inst: &Program) -> Option<(String, String)> {
        match inst {
            Program::PcapParser {
                pcap_path,
                count,
                output_path,
                workers,
            } => None,
            Program::Scrapper {
                base_url,
                base_output_path,
                year,
                month,
                day,
                whole_year,
            } => {
                let new_base_path: String = create_path(base_output_path);

                let m = month.unwrap();
                match day {
                    Some(d) => Some((
                        format!("{base_url}/{year}/{year}{m:02}{d:02}1400.pcap.gz"),
                        format!("{new_base_path}/{year}_{m:02}_{d:02}.pcap.gz"),
                    )),
                    None => Some((
                        format!("{base_url}/{year}/{year}{m:02}011400.pcap.gz"),
                        format!("{new_base_path}/{year}_{m:02}.pcap.gz"),
                    )),
                }
            }
        }
    }

    pub fn format_custom(
        base_url: Arc<String>,
        base_path: Arc<String>,
        year: u16,
        month: u8,
        day: Option<u8>,
    ) -> (String, String) {
        let new_base_path: String = create_path(&base_path);
        match day {
            Some(d) => (
                format!("{base_url}/{year}/{year}{month:02}{d:02}1400.pcap.gz"),
                format!("{new_base_path}/{year}_{month:02}_{d:02}.pcap.gz"),
            ),
            None => (
                format!("{base_url}/{year}/{year}{month:02}011400.pcap.gz"),
                format!("{new_base_path}/{year}_{month:02}.pcap.gz"),
            ),
        }
    }
}

/// Program to download and parse PCAP files from MAWILab
#[derive(Parser, Debug)]
#[command(version="0.1.0", about, long_about = None)]
#[command(author = "Pedro Rocha Horchulhack <pedro@prhrck.com>")]
pub struct CLI {
    #[arg(short, long)]
    verbose: bool,

    /// Type of program
    #[command(subcommand)]
    program: Program,

    #[arg(short, long, default_value_t = 4, required = false)]
    max_threads: usize,
}

impl CLI {
    pub fn program(&self) -> Program {
        self.program.clone()
    }

    pub fn num_threads(&self) -> usize {
        self.max_threads
    }
}

impl Execute for CLI {
    fn execute(&self) {
        match self.program() {
            Program::Scrapper {
                base_url,
                base_output_path,
                whole_year,
                year,
                month,
                day,
            } => {
                let mut url: String = String::new();
                let mut output_path: String = String::new();
                let runtime = Runtime::new().expect("Error while creating runtime");
                runtime.block_on(async {
                    if whole_year {
                        let bu: Arc<String> = Arc::new(base_url.clone());
                        let bo: Arc<String> = Arc::new(base_output_path.clone());
                        let mut handles: Vec<JoinHandle<()>> = Vec::new();

                        for month in 1..=12 {
                            let bu1 = bu.clone();
                            let bo1 = bo.clone();
                            let url: String;
                            let output_path: String;
                            (url, output_path) =
                                Program::format_custom(bu1, bo1, year, month as u8, day);
                            let t = tokio::spawn(async move {
                                let _ = run(url, output_path).await;
                            });

                            handles.push(t);
                        }

                        for h in handles {
                            let _ = h.await;
                        }
                    } else {
                        (url, output_path) = Program::format(&self.program()).unwrap();
                        let _ = run(url, output_path).await;
                    }
                });
            }

            Program::PcapParser {
                pcap_path,
                count,
                output_path,
                workers,
            } => {
                let mut file = std::fs::File::open(&pcap_path).expect("Error opening file");
                let n = count_frames(&file, count);

                file.seek(std::io::SeekFrom::Start(0));

                info!(
                    "Number of frames from {}: {}",
                    pcap_path.to_str().unwrap(),
                    n
                );
                let (_, flow_info) = parser::parse_file(&file, count, n);

                parser::serialize::serialize(output_path, flow_info);
            }
        }
    }
}
