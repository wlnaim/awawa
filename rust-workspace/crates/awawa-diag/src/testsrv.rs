//! Solo pruebas: colector HTTP minimo en 127.0.0.1 (un hilo, una conexion a la vez). Lo usan las
//! pruebas unitarias y, por `#[path]`, las de integracion. Nunca sale de 127.0.0.1.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub enum Behavior {
    /// Responde 204 sin cuerpo.
    NoContent,
    /// Responde este estado sin cuerpo.
    Status(u16),
    /// Lee la peticion y no responde durante este tiempo.
    Hang(Duration),
    /// Responde 302 hacia otro colector local en este puerto.
    Redirect(u16),
}

#[derive(Debug, Clone)]
pub struct Received {
    pub method: String,
    pub path: String,
    pub headers: String,
    pub body: String,
}

pub struct TestServer {
    pub port: u16,
    received: Mutex<Vec<Received>>,
    rx: Mutex<Receiver<Received>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Puerto local sin nadie escuchando (servidor caido).
pub fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("puerto local");
    listener.local_addr().expect("direccion").port()
}

fn read_request(stream: &mut TcpStream) -> Option<Received> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&data[..header_end]).to_string();
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while data.len() < header_end + length {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let mut first = head.lines().next().unwrap_or_default().split(' ');
    Some(Received {
        method: first.next().unwrap_or_default().to_string(),
        path: first.next().unwrap_or_default().to_string(),
        headers: head.clone(),
        body: String::from_utf8_lossy(&data[header_end..]).to_string(),
    })
}

impl TestServer {
    pub fn start(behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("puerto local");
        let port = listener.local_addr().expect("direccion").port();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let Some(request) = read_request(&mut stream) else {
                    continue;
                };
                let _ = tx.send(request);
                let response = match behavior {
                    Behavior::NoContent => {
                        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
                    }
                    Behavior::Status(code) => {
                        format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    }
                    Behavior::Redirect(to) => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{to}/v1/events\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    Behavior::Hang(time) => {
                        let until = Instant::now() + time;
                        while Instant::now() < until && !stop_flag.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        continue;
                    }
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            port,
            received: Mutex::new(Vec::new()),
            rx: Mutex::new(rx),
            stop,
            thread: Some(thread),
        }
    }

    /// Todas las peticiones recibidas hasta ahora; espera hasta `timeout` a que haya al menos `n`.
    pub fn wait_for(&self, n: usize, timeout: Duration) -> Vec<Received> {
        let deadline = Instant::now() + timeout;
        let rx = self.rx.lock().unwrap();
        let mut received = self.received.lock().unwrap();
        while let Ok(r) = rx.try_recv() {
            received.push(r);
        }
        while received.len() < n {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match rx.recv_timeout(left) {
                Ok(r) => received.push(r),
                Err(_) => break,
            }
        }
        received.clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
