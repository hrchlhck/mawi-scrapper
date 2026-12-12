use serde::{Deserialize, Serialize};

/// Struct to track the IaT between packets in a `FlowInfo` struct
#[derive(Deserialize, Serialize, Default, PartialEq, Debug, Clone, Copy)]
pub struct IAT {
    last_ts_us: Option<u64>,
    count: u64,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl IAT {
    /// Saves the timestamp (microseconds) of a packet
    /// First packet defines only the initial reference. The following generates the IAT.
    pub fn record(&mut self, timestamp_us: u64) {
        let Some(prev_ts) = self.last_ts_us else {
            self.last_ts_us = Some(timestamp_us);
            return;
        };

        let iat = timestamp_us.saturating_sub(prev_ts) as f64;
        self.last_ts_us = Some(timestamp_us);

        if self.count == 0 {
            self.min = iat;
            self.max = iat;
        } else {
            self.min = self.min.min(iat);
            self.max = self.max.max(iat);
        }

        self.count += 1;
        let delta = iat - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = iat - self.mean;
        self.m2 += delta * delta2;
    }

    pub fn mean(&self) -> f32 {
        self.mean as f32
    }

    /// Sample STD
    pub fn std(&self) -> f32 {
        if self.count < 2 {
            0.0
        } else {
            (self.m2 / (self.count - 1) as f64).sqrt() as f32
        }
    }

    pub fn min(&self) -> f32 {
        self.min as f32
    }

    pub fn max(&self) -> f32 {
        self.max as f32
    }
}
