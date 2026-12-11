use std::{collections::HashMap, fs::OpenOptions, path::PathBuf};

use csv::{Writer, WriterBuilder};
use log::error;

use super::flag_counter::FlagCounter;
use super::flow::FlowInfo;

pub fn serialize(output_path: PathBuf, data: Vec<FlowInfo>) {
    let mut wtr = WriterBuilder::new();
    if data.is_empty() {
        error!("Cannot serialize an empty vector.");
        return;
    }

    if let Ok(mut w) = wtr.has_headers(false).from_path(&output_path) {
        // Writing headers
        w.write_record(data[0].get_fields()).unwrap();

        for v in data {
            w.serialize(v).unwrap();
        }

        w.flush().unwrap();
        return;
    } else if let Err(e) = wtr.from_path(&output_path) {
        error!("Unable to read file: {e}");
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::serialize;
    use crate::parser::flow::FlowInfo;

    #[test]
    fn test_macro() {
        let fi = FlowInfo::default();
        for field in fi.get_fields() {
            println!("{field}");
        }
    }
}
