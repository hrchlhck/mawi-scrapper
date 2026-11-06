use std::{collections::HashMap, fs::OpenOptions, path::PathBuf};

use csv::Writer;

use super::flow::FlowInfo;
use super::flag_counter::FlagCounter;

pub fn serialize(output_path: PathBuf, data: Vec<FlowInfo>) {
    if let Ok(mut w) = Writer::from_path(&output_path) {
        for v in data {
            w.serialize(v).unwrap();
        }

        w.flush().unwrap();
        return;
    } else if let Err(e) = Writer::from_path(&output_path) {
        eprintln!("Unable to read file: {e}");
    }
}
