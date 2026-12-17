use std::{collections::HashMap, fs::OpenOptions, path::PathBuf};

use csv::{Writer, WriterBuilder};
use log::{error, info};

use super::flag_counter::FlagCounter;
use super::flow::FlowInfo;

pub fn serialize(output_path: PathBuf, data: Vec<FlowInfo>) {
    let mut wtr = WriterBuilder::new();
    if data.is_empty() {
        error!("Cannot serialize an empty vector.");
        return;
    }
    let mut invalid_flows: usize = 0;
    let total = data.len();

    if let Ok(mut w) = wtr.has_headers(false).from_path(&output_path) {
        // Writing headers
        let fields = data[0].get_fields().collect::<Vec<String>>();
        w.write_record(fields).unwrap();

        for v in data {
            if v.num_packets == 1 {
                invalid_flows += 1;
                continue;
            }

            w.serialize(v).unwrap();
        }

        w.flush().unwrap();
        info!(
            "Finished! Ignored {invalid_flows} ({:.2}%) flows",
            (invalid_flows as f32 / total as f32) * 100.0
        );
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
