#![allow(warnings)]

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

use clap::Parser;

use crate::cli::Execute;
use env_logger::{Builder as LogBuilder, Env};

mod cli;
mod parser;
mod scrapper;

fn main() -> Result<(), scrapper::error::Error> {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    let e = Env::default().default_filter_or("info");
    LogBuilder::from_env(e).default_format().init();

    cli::CLI::parse().execute();

    Ok(())
}
