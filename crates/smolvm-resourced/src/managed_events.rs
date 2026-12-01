//! Wake a Serve subscriber when Worker launch evidence may have advanced.
//! The event never grants permission. Serve must read the exact scoped plan.

use crate::capture_wake::Wake;
use crate::ipc::{self, Fault, PROTOCOL, Request};
use serde_json::json;
use socket2::Socket;
use std::io;
use std::os::fd::AsRawFd;

pub(crate) const METHOD: &str = "WatchManagedLaunches";

#[derive(Default)]
pub(crate) struct Watches(Vec<(Socket, Wake)>);

impl Watches {
    pub(crate) fn subscribe(&mut self, socket: Socket, request: Request) -> io::Result<()> {
        self.0.retain(|(peer, _)| connected(peer));
        let fault = if request.operation_id.is_some() || request.expected.is_some() {
            Some(Fault::invalid("invalid managed launch watch scope"))
        } else if self.0.len() >= 32 {
            Some(Fault::new("E_RESOURCE_LIMIT", "managed launch watches are full"))
        } else { None };
        if let Some(fault) = fault {
            return ipc::send(&socket, fault.response(Some(&request.request_id)).to_string().as_bytes());
        }
        let wake = Wake::new()?;
        let answer = json!({
            "protocol": PROTOCOL, "request_id": request.request_id, "result": {},
            "fd_table": [{"index": 0, "resource_id": "managed-launch-events", "role": "event"}]
        });
        ipc::send_packet(&socket, answer.to_string().as_bytes(), &[wake.duplicate_fd()?])?;
        self.0.push((socket, wake));
        Ok(())
    }

    pub(crate) fn notify(&mut self) {
        self.0.retain(|(peer, wake)| {
            let alive = connected(peer);
            if alive {
                wake.notify();
            }
            alive
        });
    }
}

fn connected(socket: &Socket) -> bool {
    let mut watch = libc::pollfd { fd: socket.as_raw_fd(), events: 0, revents: 0 };
    // A subscriber gets no protocol data after setup. Its socket is a lifetime guard.
    unsafe { libc::poll(&mut watch, 1, 0) };
    watch.revents == 0
}
