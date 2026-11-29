//! Entry point: parse the command line, run, and map errors onto exit codes.

use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match poyp::cli::run(argv) {
        Ok(()) => ExitCode::from(poyp::error::Exit::Ok.code() as u8),
        Err(e) => {
            match e.exit {
                // A dry run and a withheld confirmation both stop short of a
                // request; print the reason without an `error:` prefix so a
                // script can tell them from a hard failure.
                poyp::error::Exit::Confirmation => {
                    if !e.message.is_empty() {
                        eprintln!("{}", e.message);
                    }
                }
                _ => eprintln!("error: {}", e.message),
            }
            ExitCode::from(e.exit.code() as u8)
        }
    }
}
