//! Reattach an authenticated tunnel without rediscovery or another login.
use crate::{
    forward,
    handshake::TunnelConfig,
    session::{self, EmptyResumeResponse, Session, Tunnel},
    tls,
};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const CHECK: Duration = Duration::from_millis(200);
const ATTEMPT: Duration = Duration::from_secs(10);
const MAX_DELAY: Duration = Duration::from_secs(30);
const MAX_EMPTY_RESUME_EOFS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PauseOutcome {
    Elapsed,
    Woken,
    Stopped,
}

fn next_delay(current: Duration) -> Duration {
    (current * 2).min(MAX_DELAY)
}

fn is_empty_resume_response(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<EmptyResumeResponse>())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::NotConnected
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::WouldBlock
            | ErrorKind::Interrupted
    ) || matches!(
        error.raw_os_error(),
        Some(
            libc::EHOSTDOWN
                | libc::ENETRESET
                | libc::ENOBUFS
                | libc::ESHUTDOWN
                | libc::EPROTOTYPE
                | libc::ENXIO
                | libc::ECANCELED
        )
    )
}

fn terminal(error: io::Error) -> io::Error {
    if session::is_session_expired(&error) {
        return error;
    }
    match error.kind() {
        ErrorKind::PermissionDenied | ErrorKind::InvalidData | ErrorKind::Unsupported => {
            io::Error::new(
                error.kind(),
                "会话、证书或隧道协议校验失败，请核对网关后重新登录",
            )
        }
        _ => error,
    }
}

fn pause(delay: Duration, stop: &AtomicBool, wake: &AtomicBool) -> PauseOutcome {
    let start = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if wake.swap(false, Ordering::Relaxed) {
            return PauseOutcome::Woken;
        }
        let remaining = delay.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return PauseOutcome::Elapsed;
        }
        std::thread::sleep(remaining.min(CHECK));
    }
    PauseOutcome::Stopped
}

/// Own the live tunnel and its interface together. The caller retains the
/// session to perform logout once, including after cancellation during a retry.
pub fn maintain<T: AsRawFd + Read + Write>(
    session: &mut Session,
    first: Tunnel,
    stop: &AtomicBool,
    auto: bool,
    open: impl FnMut(&TunnelConfig) -> io::Result<T>,
    status: impl FnMut(&'static str),
) -> io::Result<()> {
    let wake = AtomicBool::new(false);
    maintain_with_wake(session, first, stop, &wake, auto, open, status)
}

/// Like [`maintain`], additionally waking a live tunnel or backoff delay when
/// `wake` is raised after macOS sleep/wake.
pub fn maintain_with_wake<T: AsRawFd + Read + Write>(
    session: &mut Session,
    first: Tunnel,
    stop: &AtomicBool,
    wake: &AtomicBool,
    auto: bool,
    open: impl FnMut(&TunnelConfig) -> io::Result<T>,
    status: impl FnMut(&'static str),
) -> io::Result<()> {
    maintain_reporting(session, first, stop, wake, auto, open, status, |_| {})
}

// Emit fixed labels only. No gateway strings, credentials or packets.
fn drop_reason(result: &io::Result<()>) -> &'static str {
    let Err(e) = result else {
        return "DROP_CLOSE";
    };
    match e.get_ref().map(|v| v.to_string()).as_deref() {
        Some("control-empty") => return "DROP_CONTROL",
        Some("frame-type") => return "DROP_TYPE",
        Some("frame-size") => return "DROP_SIZE",
        Some("frame-ip") => return "DROP_IPV4",
        Some("reset-read") => return "DROP_READ_RESET",
        Some("reset-write") => return "DROP_WRITE_RESET",
        Some("control-wake") => return "DROP_WAKE",
        Some("device-poll" | "device-io") => return "DROP_DEVICE",
        _ => {}
    }
    match e.kind() {
        ErrorKind::ConnectionReset => "DROP_RESET",
        ErrorKind::UnexpectedEof => "DROP_EOF",
        ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => "DROP_SOCKET",
        ErrorKind::TimedOut => "DROP_TIMEOUT",
        ErrorKind::InvalidData => "DROP_DATA",
        _ => "DROP_OTHER",
    }
}

fn retry_delay(delay: Duration, online: Duration) -> Duration {
    if online >= MAX_DELAY {
        Duration::from_secs(1)
    } else {
        delay
    }
}

// Terminate the invalid stream. Only one fresh, authenticated NET_EXTEND
// exchange is attempted per incident, without accepting unknown data.
fn frame_fault(reason: &str) -> bool {
    matches!(
        reason,
        "DROP_CONTROL" | "DROP_TYPE" | "DROP_SIZE" | "DROP_IPV4"
    )
}

// Keep the device only for the first retry on an unchanged physical network.
// A different address, prefix or route set must go through normal setup.
fn reuse_device<T>(saved: &mut Option<(T, TunnelConfig)>, config: &TunnelConfig) -> Option<T> {
    saved
        .take()
        .and_then(|(d, old)| if &old == config { Some(d) } else { None })
}

#[allow(clippy::too_many_arguments)]
pub fn maintain_reporting<T: AsRawFd + Read + Write>(
    session: &mut Session,
    first: Tunnel,
    stop: &AtomicBool,
    wake: &AtomicBool,
    auto: bool,
    mut open: impl FnMut(&TunnelConfig) -> io::Result<T>,
    mut status: impl FnMut(&'static str),
    mut diagnostic: impl FnMut(&str),
) -> io::Result<()> {
    let mut saved = None;
    let mut saved_uplink = None;
    let mut frame_retry = false;
    let mut tunnel = first;
    let mut delay = Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        let mut started = Instant::now();
        let result = if auto
            && let Err(error) = SockRef::from(&tunnel.stream.sock).set_tcp_keepalive(
                &TcpKeepalive::new()
                    .with_time(Duration::from_secs(30))
                    .with_interval(Duration::from_secs(10))
                    .with_retries(3),
            ) {
            saved = None;
            drop(tunnel);
            Err(error)
        } else {
            started = Instant::now();
            let uplink = crate::utun::current_uplink();
            if uplink.is_none() || uplink != saved_uplink {
                saved = None;
            }
            let mut device = match reuse_device(&mut saved, &tunnel.config) {
                Some(d) => {
                    diagnostic("REUSE_DEVICE");
                    diagnostic(&format!("VPN_IPV4 {}", tunnel.config.address));
                    d
                }
                None => open(&tunnel.config)?,
            };
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            diagnostic(
                if SockRef::from(&tunnel.stream.sock)
                    .device_index_v4()
                    .ok()
                    .flatten()
                    .is_some()
                {
                    "PATH_SCOPED"
                } else {
                    "PATH_DEFAULT"
                },
            );
            status("ONLINE");
            let outcome = forward::pump_inner(
                &mut tunnel.stream,
                &tunnel.buffered,
                &mut device,
                stop,
                auto.then_some(wake),
                tunnel.heartbeat,
                &mut diagnostic,
            );
            delay = retry_delay(delay, started.elapsed());
            let reset = matches!(
                drop_reason(&outcome),
                "DROP_RESET" | "DROP_READ_RESET" | "DROP_WRITE_RESET"
            );
            if auto
                && delay == Duration::from_secs(1)
                && uplink.is_some()
                && (reset || frame_fault(drop_reason(&outcome)))
            {
                saved_uplink = uplink;
                saved = Some((device, tunnel.config));
            }
            drop(tunnel.stream);
            outcome
        };
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let reason = drop_reason(&result);
        if result.as_ref().is_err_and(|e| {
            e.kind() == ErrorKind::PermissionDenied && e.to_string() == "gateway-logoff"
        }) {
            return result;
        }
        diagnostic(reason);
        if started.elapsed() >= MAX_DELAY {
            frame_retry = false;
        }
        if !auto {
            return result;
        }
        if let Err(error) = result
            && !retryable(&error)
        {
            if frame_fault(reason) && !frame_retry {
                frame_retry = true;
                diagnostic("FRAME_REATTACH");
            } else {
                return Err(terminal(error));
            }
        }
        status("RECONNECTING");
        let mut empty_resume_eofs = 0u8;
        tunnel = loop {
            match pause(delay, stop, wake) {
                PauseOutcome::Stopped => return Ok(()),
                PauseOutcome::Woken => {
                    saved = None;
                    delay = Duration::from_secs(1);
                    empty_resume_eofs = 0;
                }
                PauseOutcome::Elapsed => {
                    delay = next_delay(delay);
                }
            }
            let resumed = session.resume(stop);
            if resumed.is_err() || wake.swap(false, Ordering::Relaxed) {
                saved = None;
            }
            match resumed {
                Ok(new) => {
                    break new;
                }
                Err(_) if stop.load(Ordering::Relaxed) => return Ok(()),
                Err(error) if is_empty_resume_response(&error) => {
                    empty_resume_eofs = empty_resume_eofs.saturating_add(1);
                    if empty_resume_eofs >= MAX_EMPTY_RESUME_EOFS {
                        return Err(io::Error::new(
                            ErrorKind::UnexpectedEof,
                            EmptyResumeResponse,
                        ));
                    }
                }
                Err(error) if retryable(&error) => {
                    empty_resume_eofs = 0;
                }
                Err(error) => return Err(terminal(error)),
            }
        };
    }
    Ok(())
}

// A single deadline covers TCP connect, TLS verification and NET_EXTEND.
// The established stream is handed to the nonblocking forwarding loop.
pub(crate) struct Dial<'a> {
    tcp: TcpStream,
    stop: &'a AtomicBool,
    deadline: Instant,
}

impl Dial<'_> {
    pub(crate) fn into_inner(self) -> TcpStream {
        self.tcp
    }

    fn check(&self) -> io::Result<Duration> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| ErrorKind::TimedOut.into())
    }

    fn wait(&self, events: i16) -> io::Result<()> {
        let mut fd = libc::pollfd {
            fd: self.tcp.as_raw_fd(),
            events,
            revents: 0,
        };
        loop {
            let ms = self.check()?.min(CHECK).as_millis().max(1) as i32;
            // SAFETY: the descriptor remains borrowed and fd is a single writable entry.
            let n = unsafe { libc::poll(&mut fd, 1, ms) };
            if n < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            } else if n > 0 {
                if let Some(error) = self.tcp.take_error()? {
                    return Err(error);
                }
                if fd.revents & events == 0 {
                    return Err(ErrorKind::ConnectionAborted.into());
                }
                return Ok(());
            }
        }
    }

    fn perform(
        &mut self,
        events: i16,
        mut operation: impl FnMut(&mut TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.check()?;
            match operation(&mut self.tcp) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.wait(events)?,
                result => return result,
            }
        }
    }
}

impl Read for Dial<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.perform(libc::POLLIN, |tcp| tcp.read(buf))
    }
}

impl Write for Dial<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.perform(libc::POLLOUT, |tcp| tcp.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

pub(crate) fn connect<'a>(
    gateway: SocketAddr,
    client: &tls::Client,
    stop: &'a AtomicBool,
) -> io::Result<tls::Stream<Dial<'a>>> {
    let socket = Socket::new(
        Domain::for_address(gateway),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if let Some(index) = crate::utun::gateway_scope(gateway) {
        socket.bind_device_by_index_v4(Some(index))?;
    }
    socket.set_nonblocking(true)?;
    let connected = socket.connect(&gateway.into());
    let sock = Dial {
        tcp: socket.into(),
        stop,
        deadline: Instant::now() + ATTEMPT,
    };
    if let Err(error) = connected {
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        sock.wait(libc::POLLOUT)?;
    }
    sock.tcp.set_nodelay(true)?;
    client.handshake(sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_doubles_and_caps_at_thirty_seconds() {
        let mut delay = Duration::from_secs(1);
        for expected in [1, 2, 4, 8, 16, 30, 30] {
            assert_eq!(delay.as_secs(), expected);
            delay = next_delay(delay);
        }
    }

    #[test]
    fn stalled_reconnect_read_observes_stop() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let tcp = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
        tcp.set_nonblocking(true)?;
        let (_silent_peer, _) = listener.accept()?;
        let stop = AtomicBool::new(false);
        let mut sock = Dial {
            tcp,
            stop: &stop,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(10));
                stop.store(true, Ordering::Relaxed);
            });
            let error = sock.read(&mut [0; 1]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        });
        Ok(())
    }

    #[test]
    fn stop_does_not_wait_for_backoff_and_validation_failures_are_terminal() {
        let wake = AtomicBool::new(false);
        assert_eq!(
            pause(MAX_DELAY, &AtomicBool::new(true), &wake),
            PauseOutcome::Stopped
        );
        assert_eq!(
            pause(MAX_DELAY, &AtomicBool::new(false), &AtomicBool::new(true)),
            PauseOutcome::Woken
        );
        for kind in [
            ErrorKind::InvalidData,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
        ] {
            assert!(!retryable(&kind.into()));
        }
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionRefused,
            ErrorKind::NetworkDown,
        ] {
            assert!(retryable(&kind.into()));
        }
        for errno in [
            libc::EHOSTDOWN,
            libc::ENETRESET,
            libc::ENOBUFS,
            libc::ESHUTDOWN,
            libc::EPROTOTYPE,
            libc::ENXIO,
            libc::ECANCELED,
        ] {
            assert!(retryable(&io::Error::from_raw_os_error(errno)));
        }
        let expired = terminal(io::Error::new(
            ErrorKind::InvalidData,
            session::SessionExpired,
        ));
        assert!(session::is_session_expired(&expired));
    }
}

#[cfg(test)]
#[test]
fn disconnect_categories() {
    assert_eq!(drop_reason(&Ok(())), "DROP_CLOSE");
    assert_eq!(
        drop_reason(&Err(io::Error::new(
            ErrorKind::ConnectionReset,
            "control-wake"
        ))),
        "DROP_WAKE"
    );
    assert_eq!(
        drop_reason(&Err(ErrorKind::ConnectionReset.into())),
        "DROP_RESET"
    );
    assert_eq!(
        drop_reason(&Err(io::Error::new(
            ErrorKind::ConnectionAborted,
            "device-poll"
        ))),
        "DROP_DEVICE"
    );
    assert_eq!(
        drop_reason(&Err(ErrorKind::UnexpectedEof.into())),
        "DROP_EOF"
    );
}

#[cfg(test)]
#[test]
fn reuse_requires_identical_configuration() {
    let cfg = || TunnelConfig {
        address: "192.0.2.2".parse().unwrap(),
        prefix_len: Some(24),
        routes: vec![("10.0.0.0".parse().unwrap(), 24)],
    };
    let mut saved = Some((1, cfg()));
    assert_eq!(reuse_device(&mut saved, &cfg()), Some(1));
    assert!(saved.is_none());
    for i in 0..3 {
        let mut changed = cfg();
        match i {
            0 => changed.prefix_len = Some(23),
            1 => changed.routes.clear(),
            _ => changed.address = "192.0.2.3".parse().unwrap(),
        }
        saved = Some((1, cfg()));
        assert_eq!(reuse_device(&mut saved, &changed), None);
        assert!(saved.is_none());
    }
}

#[test]
fn steady_session_resets_backoff_before_reuse() {
    assert_eq!(
        retry_delay(MAX_DELAY, Duration::from_secs(31)),
        Duration::from_secs(1)
    );
    assert_eq!(retry_delay(MAX_DELAY, Duration::from_secs(1)), MAX_DELAY);
    for reason in ["DROP_DATA", "DROP_WAKE", "DROP_DEVICE", "TRUST"] {
        assert!(!frame_fault(reason));
    }
    assert!(frame_fault("DROP_CONTROL"));
}
