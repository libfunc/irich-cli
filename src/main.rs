use clap::Parser;
use std::{
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};

mod api;
mod auth;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod bridge;
mod commands;
mod files;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn check_interrupt() -> api::Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Err(api::Error::new(9, "interrupted", "Interrupted."));
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = commands::Cli::parse();
    let result = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed))
        .map_err(|_| api::Error::local("Could not install the interrupt handler."))
        .and_then(|()| cli.execute());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error.print(cli.json);
            error.exit.into()
        }
    }
}
