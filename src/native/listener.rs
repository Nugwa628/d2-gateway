//! Loopback-only store owned by the gateway. The gateway owns signal handling.

use std::{
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::{Claims, Engine, FencingMode, LinkHandle, Namespace, Storage, resp};

// Leave space for the game hosts and registry alongside 256 lobby sessions.
const MAX_CONNECTIONS: usize = 288;
const POLL: Duration = Duration::from_millis(250);
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(crate) struct StoreHandle(Weak<Mutex<Engine>>);

impl StoreHandle {
    pub(crate) fn execute(&self, commands: &[&[&[u8]]]) -> io::Result<Vec<u8>> {
        let engine = self
            .0
            .upgrade()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "native store stopped"))?;
        let mut engine = engine
            .lock()
            .map_err(|_| io::Error::other("store unavailable"))?;
        let mut out = Vec::new();
        for command in commands {
            let args: Vec<Vec<u8>> = command.iter().map(|arg| arg.to_vec()).collect();
            match engine.execute(&args) {
                Ok(reply) => resp::reply(&mut out, &reply)?,
                Err(_) => out.write_all(b"-ERR command rejected\r\n")?,
            }
        }
        Ok(out)
    }
}

pub(crate) struct Service {
    address: Option<SocketAddr>,
    claims: Claims,
    #[allow(dead_code)] // handed out by `link()` to the link hub lane
    link: LinkHandle,
    store: StoreHandle,
    _engine: Option<Arc<Mutex<Engine>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Service {
    fn handles(engine: Engine) -> (Arc<Mutex<Engine>>, Claims, LinkHandle, StoreHandle) {
        let postgres = matches!(engine.storage, Storage::Postgres(_));
        let linking = engine.fencing == FencingMode::Required;
        let engine = Arc::new(Mutex::new(engine));
        let claims = Claims(postgres.then(|| Arc::downgrade(&engine)));
        let link = if postgres && linking {
            LinkHandle::Postgres(Arc::downgrade(&engine))
        } else {
            LinkHandle::None
        };
        let store = StoreHandle(Arc::downgrade(&engine));
        (engine, claims, link, store)
    }

    pub(super) fn start(address: SocketAddr, engine: Engine) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native store requires a loopback address",
            ));
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let namespace = engine.namespace;
        let (engine, claims, link, store) = Self::handles(engine);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = thread::Builder::new()
            .name("store-listener".into())
            .spawn(move || accept(listener, engine, namespace, stopping))?;
        Ok(Self {
            address: Some(address),
            claims,
            link,
            store,
            _engine: None,
            stop,
            worker: Some(worker),
        })
    }

    pub(super) fn start_in_process(engine: Engine) -> Self {
        let (engine, claims, link, store) = Self::handles(engine);
        Self {
            address: None,
            claims,
            link,
            store,
            _engine: Some(engine),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address.expect("TCP store listener")
    }

    #[allow(dead_code)]
    pub(crate) fn bound_address(&self) -> Option<SocketAddr> {
        self.address
    }

    pub(crate) fn claims(&self) -> Claims {
        self.claims.clone()
    }

    #[allow(dead_code)] // called by the link hub lane
    pub(crate) fn link(&self) -> LinkHandle {
        self.link.clone()
    }

    pub(crate) fn store_handle(&self) -> StoreHandle {
        self.store.clone()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let Some(worker) = &self.worker else {
            return;
        };
        worker.thread().unpark();
        // Give in-flight operations time to commit without stalling shutdown indefinitely.
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while !worker.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn accept(
    listener: TcpListener,
    engine: Arc<Mutex<Engine>>,
    namespace: Namespace,
    stop: Arc<AtomicBool>,
) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Acquire) {
        workers.retain(|worker| !worker.is_finished());
        let (stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::park_timeout(Duration::from_millis(10));
                continue;
            }
        };
        if workers.len() >= MAX_CONNECTIONS || !peer.ip().is_loopback() {
            continue;
        }
        let engine = engine.clone();
        let stop = stop.clone();
        if let Ok(worker) = thread::Builder::new()
            .name("store-client".into())
            .spawn(move || {
                // Neither peer input nor internal store errors belong in logs.
                let _ = session(stream, &engine, namespace, &stop);
            })
        {
            workers.push(worker);
        }
    }
    drop(listener);
    for worker in workers {
        let _ = worker.join();
    }
}

struct Connection<'a> {
    stream: TcpStream,
    stop: &'a AtomicBool,
    deadline: Option<Instant>,
}

impl Read for Connection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Ok(0);
            }
            if self.deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.stream.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

impl Write for Connection<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self
            .deadline
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_write_timeout(Some(timeout))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn session(
    stream: TcpStream,
    engine: &Mutex<Engine>,
    namespace: Namespace,
    stop: &AtomicBool,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(POLL))?;
    let mut reader = BufReader::new(Connection {
        stream,
        stop,
        deadline: Some(Instant::now() + FRAME_TIMEOUT),
    });
    while !stop.load(Ordering::Acquire) && !reader.fill_buf()?.is_empty() {
        reader.get_mut().deadline = Some(Instant::now() + FRAME_TIMEOUT);
        let args = match resp::command(&mut reader, namespace) {
            Ok(args) => args,
            Err(e) => {
                if !stop.load(Ordering::Acquire)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    )
                {
                    reader.get_mut().deadline = Some(Instant::now() + WRITE_TIMEOUT);
                    reader.get_mut().write_all(b"-ERR invalid request\r\n")?;
                }
                // A framing error loses the boundary of the next command.
                return Err(e);
            }
        };
        let result = {
            let mut engine = engine
                .lock()
                .map_err(|_| io::Error::other("store unavailable"))?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            engine.execute(&args)
        };
        // Keep socket writes outside the engine lock, even for large arrays.
        reader.get_mut().deadline = Some(Instant::now() + WRITE_TIMEOUT);
        let mut writer = BufWriter::new(reader.get_mut());
        match result {
            Ok(reply) => resp::reply(&mut writer, &reply)?,
            Err(_) => writer.write_all(b"-ERR command rejected\r\n")?,
        }
        writer.flush()?;
        drop(writer);
        // An established lobby may stay idle for an entire game. Only the
        // first request and incomplete frames have a read deadline.
        reader.get_mut().deadline = None;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{Backend, start, test_service};

    const GET: &[u8] = b"*2\r\n$3\r\nGET\r\n$8\r\nrealmd:x\r\n";

    fn client(address: SocketAddr) -> TcpStream {
        let timeout = Duration::from_secs(5);
        let stream = TcpStream::connect_timeout(&address, timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        stream
    }

    fn expect(stream: &mut TcpStream, bytes: &[u8]) {
        let mut reply = vec![0; bytes.len()];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply, bytes);
    }

    #[test]
    fn refuses_wildcards_and_non_loopback_interfaces() {
        for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
            let Err(error) = Service::start(addr.parse().unwrap(), Engine::memory()) else {
                panic!("unexpected non-loopback listener");
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn local_claims_are_noops_and_do_not_hold_the_database_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let address = "127.0.0.1:0".parse().unwrap();
        let service = start(
            address,
            Backend::Local(path.clone()),
            crate::native::Namespace::Legacy,
            d2_save::d2r::DEFAULT_VERSION,
        )
        .unwrap();
        let claims = service.claims();
        assert!(claims.try_claim("alice").unwrap());
        assert!(claims.clone().try_claim("alice").unwrap());
        claims.release("alice").unwrap();
        drop(service);
        let _reopened = start(
            address,
            Backend::Local(path),
            crate::native::Namespace::Legacy,
            d2_save::d2r::DEFAULT_VERSION,
        )
        .unwrap();
        assert!(Claims::default().try_claim("alice").unwrap());
    }

    #[test]
    fn pipelined_errors_are_redacted_and_sessions_share_binary_values() {
        let service = test_service();
        let address = service.address();
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);
        let mut first = client(address);
        let mut second = client(address);
        let set = b"*3\r\n$3\r\nSET\r\n$8\r\nrealmd:x\r\n$4\r\n\0\xff\r\n\r\n";
        let bad = b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n";
        first
            .write_all(&[set.as_slice(), bad, GET].concat())
            .unwrap();
        expect(
            &mut first,
            b"+OK\r\n-ERR command rejected\r\n$4\r\n\0\xff\r\n\r\n",
        );

        second.write_all(b"*1\r\n$6\r\nsecretXX").unwrap();
        expect(&mut second, b"-ERR invalid request\r\n");
        assert_eq!(second.read(&mut [0]).unwrap(), 0);
        let mut third = client(address);
        third.write_all(GET).unwrap();
        expect(&mut third, b"$4\r\n\0\xff\r\n\r\n");
    }

    #[test]
    fn idle_and_partial_requests_survive_polling_but_stop_on_drop() {
        let service = test_service();
        let mut idle = client(service.address());
        let mut partial = client(service.address());
        idle.write_all(GET).unwrap();
        expect(&mut idle, b"$-1\r\n");
        partial.write_all(&[GET, &GET[..10]].concat()).unwrap();
        expect(&mut partial, b"$-1\r\n");
        thread::sleep(POLL * 2);
        idle.write_all(GET).unwrap();
        expect(&mut idle, b"$-1\r\n");
        partial
            .write_all(&[&GET[10..], &GET[..10]].concat())
            .unwrap();
        expect(&mut partial, b"$-1\r\n");

        let started = Instant::now();
        drop(service);
        assert!(started.elapsed() < SHUTDOWN_TIMEOUT);
        assert_eq!(idle.read(&mut [0]).unwrap(), 0);
        assert_eq!(partial.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn in_process_service_binds_no_socket_matches_tcp_and_stops_on_drop() {
        let in_process = Service::start_in_process(Engine::memory());
        assert_eq!(in_process.bound_address(), None);
        let tcp = test_service();
        assert_eq!(tcp.bound_address(), Some(tcp.address()));

        let handle = in_process.store_handle();
        let mut peer = client(tcp.address());
        let account = b"realmd:gateway:account:alice";
        let roster = b"realmd:chars:alice";
        let register = include_bytes!("../realm/scripts/register.lua");
        let commands: &[&[&[u8]]] = &[
            &[b"SET", b"realmd:x", b"\0\xff\r\n"],
            &[b"AUTH", b"secret"],
            &[b"GET", b"realmd:x"],
            &[b"EVAL", register, b"2", account, roster, b"verifier"],
            &[b"GET", account],
        ];
        let in_process_reply = handle.execute(commands).unwrap();

        let mut encoded = Vec::new();
        for cmd in commands {
            write!(&mut encoded, "*{}\r\n", cmd.len()).unwrap();
            for arg in *cmd {
                write!(&mut encoded, "${}\r\n", arg.len()).unwrap();
                encoded.extend_from_slice(arg);
                encoded.extend_from_slice(b"\r\n");
            }
        }
        peer.write_all(&encoded).unwrap();
        let mut tcp_reply = vec![0; in_process_reply.len()];
        peer.read_exact(&mut tcp_reply).unwrap();
        assert_eq!(in_process_reply, tcp_reply);
        assert_eq!(
            in_process_reply,
            b"+OK\r\n-ERR command rejected\r\n$4\r\n\0\xff\r\n\r\n:1\r\n$8\r\nverifier\r\n"
        );

        drop(in_process);
        let err = handle.execute(&[&[b"GET", b"realmd:x"]]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
