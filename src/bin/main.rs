use tun2proxy::{Args, BoxError};

fn main() -> Result<(), BoxError> {
    dotenvy::dotenv().ok();
    let args = Args::parse_args();

    #[cfg(all(unix, feature = "daemonize"))]
    if args.daemonize {
        let log_directory = std::path::Path::new("/tmp").join(format!("tun2proxy-{}", std::process::id()));
        let (stdout, stderr) = create_daemon_logs(&log_directory)?;
        eprintln!("Daemon logs: {}", log_directory.display());
        let daemonize = daemonize::Daemonize::new()
            .working_directory("/tmp")
            .umask(0o077)
            .stdout(stdout)
            .stderr(stderr)
            .privileged_action(|| "Executed before drop privileges");
        let _ = daemonize.start()?;
    }

    #[cfg(all(windows, feature = "daemonize"))]
    if args.daemonize {
        tun2proxy::win_svc::start_service()?;
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let (timer_cancel_tx, timer_cancel_rx) = std::sync::mpsc::channel();
    let (res, timer_handle) = rt.block_on(async move {
        let res = main_async(args).await;
        // Start a timer to force exit after FORCE_EXIT_TIMEOUT seconds. Use a std thread
        // so the timer is not cancelled when the tokio runtime is being shut down.
        let _h = std::thread::spawn(move || {
            log::info!("Starting {:?} exit timer", tun2proxy::FORCE_EXIT_TIMEOUT);
            if timer_cancel_rx.recv_timeout(tun2proxy::FORCE_EXIT_TIMEOUT).is_err() {
                // Delay some seconds then try to exit current process if not exited yet, normally this case should not happen
                log::info!("Forcing exit now.");
                std::process::exit(-1);
            }
            log::info!("Exit timer cancelled. Exiting normally without forcing exit.");
        });

        log::info!("Runtime.block_on exiting...");
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;

        (res, _h)
    });
    drop(rt);
    let _ = timer_cancel_tx.send(());
    let _ = timer_handle.join();
    log::info!("Main function exiting normally.");
    res
}

#[cfg(all(unix, feature = "daemonize"))]
fn create_daemon_logs(directory: &std::path::Path) -> std::io::Result<(std::fs::File, std::fs::File)> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    let stdout = create_daemon_log(&directory.join("stdout.log"))?;
    let stderr = create_daemon_log(&directory.join("stderr.log"))?;
    Ok((stdout, stderr))
}

#[cfg(all(unix, feature = "daemonize"))]
fn create_daemon_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

#[cfg(all(test, unix, feature = "daemonize"))]
mod daemon_log_tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };

    fn temporary_directory() -> PathBuf {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("tun2proxy-daemon-test-{}-{timestamp}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        directory
    }

    #[test]
    fn log_files_are_private_and_existing_files_are_not_overwritten() {
        let directory = temporary_directory();
        let logs = directory.join("logs");
        let (mut stdout, stderr) = create_daemon_logs(&logs).unwrap();
        use std::io::Write;
        stdout.write_all(b"original log").unwrap();
        assert_eq!(std::fs::metadata(&logs).unwrap().permissions().mode() & 0o777, 0o700);
        for name in ["stdout.log", "stderr.log"] {
            assert_eq!(std::fs::metadata(logs.join(name)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(create_daemon_logs(&logs).is_err());
        assert!(create_daemon_log(&logs.join("stdout.log")).is_err());
        assert_eq!(std::fs::read(logs.join("stdout.log")).unwrap(), b"original log");
        drop((stdout, stderr));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn symbolic_links_cannot_redirect_daemon_logs() {
        let directory = temporary_directory();
        let victim = directory.join("victim");
        std::fs::write(&victim, b"do not truncate").unwrap();
        let link = directory.join("stdout.log");
        symlink(&victim, &link).unwrap();
        assert!(create_daemon_log(&link).is_err());
        let directory_link = directory.join("logs");
        symlink(&directory, &directory_link).unwrap();
        assert!(create_daemon_logs(&directory_link).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"do not truncate");
        std::fs::remove_dir_all(directory).unwrap();
    }
}

fn setup_logging(args: &Args) {
    let avoid_trace = match args.verbosity {
        log::LevelFilter::Trace => log::LevelFilter::Debug,
        _ => args.verbosity,
    };
    let default = format!(
        "{:?},hickory_proto=warn,ipstack={:?},netlink_proto={:?},netlink_sys={:?}",
        args.verbosity, avoid_trace, avoid_trace, avoid_trace
    );
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default)).init();
}

async fn main_async(args: Args) -> Result<(), BoxError> {
    setup_logging(&args);

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    let main_loop_handle = tokio::spawn({
        let args = args.clone();
        let shutdown_token = shutdown_token.clone();
        async move {
            #[cfg(all(target_os = "linux", feature = "unshare"))]
            if args.unshare && args.socket_transfer_fd.is_none() {
                if let Err(err) = namespace_proxy_main(args, shutdown_token).await {
                    log::error!("namespace proxy error: {err}");
                }
                return Ok(0);
            }

            unsafe extern "C" fn traffic_cb(status: *const tun2proxy::TrafficStatus, _: *mut std::ffi::c_void) {
                let status = unsafe { &*status };
                log::debug!("Traffic: ▲ {} : ▼ {}", status.tx, status.rx);
            }
            unsafe { tun2proxy::tun2proxy_set_traffic_status_callback(1, Some(traffic_cb), std::ptr::null_mut()) };

            let mtu = args.mtu;
            let ret = tun2proxy::general_run_async(args, mtu, cfg!(target_os = "macos"), shutdown_token).await;
            if let Err(err) = &ret {
                log::error!("main loop error: {err}");
            }
            ret
        }
    });

    // ctrlc2's termination feature also treats SIGHUP as exit on Unix,
    // which conflicts with route-file reload. Use only SIGINT/SIGTERM here.
    #[cfg(unix)]
    let signal_task = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        // Without a route file, retain graceful hangup termination.
        let mut hangup = if args.routes_file.is_none() {
            Some(signal(SignalKind::hangup())?)
        } else {
            None
        };
        let cancel = shutdown_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
                _ = async {
                    if let Some(ref mut stream) = hangup { stream.recv().await; }
                    else { std::future::pending::<()>().await; }
                } => {},
            }
            log::info!("Termination signal received, shutting down");
            cancel.cancel();
        })
    };
    #[cfg(not(unix))]
    let signal_task = {
        let cancel = shutdown_token.clone();
        let handler = ctrlc2::AsyncCtrlC::new(move || {
            cancel.cancel();
            true
        })?;
        tokio::spawn(async move {
            let _ = handler.await;
        })
    };
    let result = main_loop_handle.await;
    shutdown_token.cancel();
    signal_task.abort();
    let _ = signal_task.await;
    let _tasks = result??;

    Ok(())
}

#[cfg(all(target_os = "linux", feature = "unshare"))]
async fn namespace_proxy_main(
    _args: Args,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> Result<std::process::ExitStatus, tun2proxy::Error> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;

    let (socket, remote_fd) = tun2proxy::socket_transfer::create_transfer_socket_pair().await?;

    let fd = open("/proc/self/exe", OFlag::O_PATH, Mode::empty())?;

    let child = tokio::process::Command::new("unshare")
        .args("--user --map-current-user --net --mount --keep-caps --kill-child --fork".split(' '))
        .arg(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .arg("--socket-transfer-fd")
        .arg(remote_fd.as_raw_fd().to_string())
        .args(std::env::args().skip(1))
        .kill_on_drop(true)
        .spawn();

    let mut child = match child {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            log::error!("`unshare(1)` executable wasn't located in PATH.");
            log::error!("Consider installing linux utils package: `apt install util-linux`");
            log::error!("Or similar for your distribution.");
            return Err(err.into());
        }
        child => child?,
    };

    let unshare_pid = child.id().unwrap_or(0);
    log::info!("The tun proxy is running in unprivileged mode. See `namespaces(7)`.");
    log::info!("");
    log::info!("If you need to run a process that relies on root-like capabilities (e.g. `openvpn`)");
    log::info!("Use `tun2proxy-bin --unshare --setup [...] -- openvpn --config [...]`");
    log::info!("");
    log::info!("To run a new process in the created namespace (e.g. a flatpak app)");
    log::info!("Use `nsenter --preserve-credentials --user --net --mount  --target {unshare_pid} /bin/sh`");
    log::info!("");
    if let Some(pidfile) = _args.unshare_pidfile.as_ref() {
        log::info!("Writing unshare pid to {pidfile}");
        std::fs::write(pidfile, unshare_pid.to_string()).ok();
    }
    tokio::spawn(async move {
        if let Err(err) = tun2proxy::socket_transfer::process_socket_requests(&socket, shutdown_token).await {
            log::error!("namespace proxy socket request handler error: {err}");
        }
    });

    Ok(child.wait().await?)
}
