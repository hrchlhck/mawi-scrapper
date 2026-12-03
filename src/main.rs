#![allow(warnings)]

use clap::Parser;

use env_logger::{Builder as LogBuilder, Env};
use crate::cli::Execute;

mod cli;
mod parser;
mod scrapper;

fn main() -> Result<(), scrapper::error::Error> {
    let e = Env::default().default_filter_or("info");
    LogBuilder::from_env(e).default_format().init();

    cli::CLI::parse().execute();

    Ok(())
}
