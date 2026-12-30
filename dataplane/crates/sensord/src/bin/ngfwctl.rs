//! ngfwctl stats --json | stats --reset | flows --csv | features --json      [--socket PATH]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket = sensord::DEFAULT_SOCKET.to_owned();
    if let Some(i) = args.iter().position(|a| a == "--socket") {
        if i + 1 < args.len() {
            socket = args.remove(i + 1);
        }
        args.remove(i);
    }
    let command = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["stats"] | ["stats", "--json"] => "stats\n",
        ["stats", "--reset"] => "reset\n",
        ["features"] | ["features", "--json"] => "features\n",
        ["flows"] | ["flows", "--csv"] => "flows\n",
        _ => {
            eprintln!("usage: ngfwctl stats [--json|--reset] | flows [--csv] | features [--json]   [--socket PATH]");
            std::process::exit(2);
        }
    };
    let ask = || -> std::io::Result<String> {
        let mut s = UnixStream::connect(&socket)?;
        s.write_all(command.as_bytes())?;
        let mut answer = String::new();
        s.read_to_string(&mut answer)?;
        Ok(answer)
    };
    match ask() {
        Ok(a) if !a.starts_with("error:") => print!("{a}"),
        Ok(a) => {
            eprint!("{a}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{socket}: {e}");
            std::process::exit(1);
        }
    }
}
