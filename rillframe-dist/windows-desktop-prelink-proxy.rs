// Proof-only final linker forwarding shim. No source or raw diagnostics output.
use std::{env, process::{Command, ExitCode}};

fn main() -> ExitCode {
    let (Some(python), Some(helper)) =
        (env::var_os("NSH_PRELINK_PYTHON"), env::var_os("NSH_PRELINK_HELPER"))
    else {
        return ExitCode::FAILURE;
    };
    match Command::new(python)
        .arg("-B")
        .arg(helper)
        .args(env::args_os().skip(1))
        .status()
    {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
