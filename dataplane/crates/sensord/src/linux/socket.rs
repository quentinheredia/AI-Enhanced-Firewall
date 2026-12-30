//! Local control socket: one command line in, one answer out. Root only.

use super::{control::Control, log};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(500);

pub fn listen(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700))?;
    }
    if UnixStream::connect(path).is_ok() {
        return Err(std::io::Error::other("another sensord is already running"));
    }
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

pub fn serve(listener: &UnixListener, control: &mut Control) -> ! {
    let mut last = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(e) = handle(stream, control) {
                    log("warn", "control_socket", &e.to_string());
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
        control.serve_delivery();
        if last.elapsed() >= TICK {
            control.tick();
            last = Instant::now();
        }
    }
}

fn handle(stream: UnixStream, control: &mut Control) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TICK))?;
    stream.set_write_timeout(Some(TICK))?;
    let mut line = String::new();
    BufReader::new((&stream).take(64)).read_line(&mut line)?;
    let answer = control
        .answer(line.trim())
        .unwrap_or_else(|e| format!("error: {e}\n"));
    (&stream).write_all(answer.as_bytes())
}
