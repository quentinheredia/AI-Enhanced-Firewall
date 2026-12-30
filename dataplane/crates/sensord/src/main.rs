//! sensord --lan IF [options]     run the sensor
//! sensord enroll --control-url URL --token-file FILE [--tls DIR] [--state DIR]
//! sensord detach [--pins DIR]    remove the programs from the kernel

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("sensord runs on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = run() {
        sensord::linux::log("critical", "startup_failed", &e.to_string());
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn run() -> sensord::linux::kernel_side::Res<()> {
    use crossbeam_queue::ArrayQueue;
    use fw_bundle::{keys::KeyRing, model::Device};
    use fw_model::tree::Limits;
    use sensord::delivery::{self, Endpoint};
    use sensord::linux::{
        self, control, hot, kernel_side, log, realtime as realtime_priority, socket,
    };
    use sensord::{features, store::Store, telemetry::Tracker};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    let mut args = std::env::args().skip(1).peekable();
    let detach = args.next_if(|a| a == "detach").is_some();
    let enroll = args.next_if(|a| a == "enroll").is_some();
    let mut token_file = None;
    let mut realtime = true;
    let mut control_url = None;
    let mut tls_dir = PathBuf::from("/etc/ngfw/tls");
    let (mut lan, mut mirror, mut group, mut edge) = (None, None, "default".to_owned(), false);
    let mut keys = PathBuf::from("/etc/ngfw/keys");
    let mut state = PathBuf::from("/var/lib/ngfw");
    let mut pins = PathBuf::from("/sys/fs/bpf/ngfw");
    let mut sock = PathBuf::from(sensord::DEFAULT_SOCKET);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--lan" => lan = Some(value()?),
            "--mirror" => mirror = Some(value()?),
            "--group" => group = value()?,
            "--keys" => keys = value()?.into(),
            "--state" => state = value()?.into(),
            "--pins" => pins = value()?.into(),
            "--socket" => sock = value()?.into(),
            "--edge" => edge = true,
            "--control-url" => control_url = Some(Endpoint::parse(&value()?)?),
            "--token-file" => token_file = Some(value()?),
            "--tls" => tls_dir = value()?.into(),
            "--no-realtime" => realtime = false,
            _ => return Err(format!("unknown option {flag}").into()),
        }
    }
    if detach {
        return kernel_side::detach(&pins);
    }

    let settings = control_url.map(|server| delivery::Settings {
        server,
        tls_dir,
        clock_file: state.join("clock"),
    });
    if enroll {
        let settings = settings.ok_or("--control-url is required")?;
        // Not an argument, because other users can see those.
        let file = token_file.ok_or("--token-file is required")?;
        let token = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
        let done = delivery::Client::new(settings, Arc::default(), None)
            .enroll(&token)
            .map_err(|e| e.to_string())?;
        log("info", "enrolled", &done);
        return Ok(());
    }

    let lan = lan.ok_or("--lan is required")?;
    let class = match (std::env::consts::ARCH, edge) {
        ("x86_64", false) => "host-x86_64",
        ("aarch64", false) => "host-arm64",
        ("mips" | "mips64", _) => "edge-mips",
        ("arm" | "aarch64", true) | ("arm", false) => "edge-arm",
        (other, _) => return Err(format!("unsupported architecture {other}").into()),
    };
    let device = Device {
        class,
        limits: if edge { Limits::EDGE } else { Limits::STANDARD },
        memory_cap: if edge { 16 << 20 } else { 256 << 20 },
        features: features::EXTRACTED,
    };

    // Everything that can fail does so before the running programs are touched.
    let release_keys = KeyRing::from_dir(&keys.join("release"))?;
    let publisher_keys = KeyRing::from_dir_or_empty(&keys.join("publisher"))?;
    let store = Store::open(&state)?;
    let mirror_ifindex = mirror
        .as_deref()
        .map(kernel_side::ifindex)
        .transpose()?
        .unwrap_or(0);
    let listener = socket::listen(&sock)?;

    let mut kernel = kernel_side::Kernel::load(&pins)?;
    let hot_maps = kernel.hot_maps()?;
    let shared = Arc::new(hot::Shared {
        judged: settings
            .is_some()
            .then(|| ArrayQueue::new(if edge { 2048 } else { 16_384 })),
        ..Default::default()
    });
    let decisions = shared.clone();
    let setup = control::Setup {
        shared: shared.clone(),
        store,
        group,
        release_keys,
        publisher_keys,
        device,
        mirror_ifindex,
    };
    let mut control = control::Control::new(kernel, setup)?;
    realtime_priority::prepare();
    std::thread::Builder::new()
        .name("tier1".into())
        .spawn(move || hot::run(hot_maps, &shared, realtime))?;
    control.start()?;
    control.kernel.attach(&lan)?;
    if let Some(settings) = settings {
        let boot = std::fs::read("/proc/sys/kernel/random/boot_id")?;
        let limit = if edge { 8192 } else { 65_536 };
        let tracker = Arc::new(Mutex::new(Tracker::new(&boot, limit)));
        let shared = Arc::new(delivery::Shared::reporting(tracker.clone()));
        let flows = control.kernel.flow_map()?;
        std::thread::Builder::new()
            .name("telemetry".into())
            .spawn(move || linux::collect(&decisions, &tracker, &flows))?;
        let (jobs, inbox) = std::sync::mpsc::sync_channel(1);
        control.set_delivery(inbox, shared.clone());
        let client = delivery::Client::new(settings, shared, Some(jobs));
        std::thread::Builder::new()
            .name("delivery".into())
            .spawn(move || client.run())?;
    }
    log("info", "running", &format!("attached to {lan} as {class}"));
    socket::serve(&listener, &mut control)
}
