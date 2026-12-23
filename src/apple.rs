//! Handles are owned by one serial Swift queue. Output runs on the worker.
use crate::{
    proxy::Engine, apple_forward,
    router::Settings,
};
use std::{ptr, slice, sync::Arc, thread};
use tokio::sync::{mpsc, oneshot};

type Write = extern "C" fn(usize, *const u8, usize) -> bool;
pub struct Handle {
    input: mpsc::Sender<Vec<u8>>,
    stop: oneshot::Sender<()>,
    join: thread::JoinHandle<()>,
}

/// # Safety
/// JSON must be readable for len bytes. Callback and context live until stop returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_start(
    json: *const u8,
    len: usize,
    context: usize,
    write: Write,
) -> *mut Handle {
    if json.is_null() || len == 0 || len > 1048576 {
        return ptr::null_mut();
    }
    let Ok(cfg) = serde_json::from_slice::<Settings>(unsafe { slice::from_raw_parts(json, len) })
    else {
        return ptr::null_mut();
    };
    let (stop, mut stopped) = oneshot::channel();
    let (ready, wait) = std::sync::mpsc::sync_channel(1);
    let Ok(join) =
        thread::Builder::new().name("alpine".into()).spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move{
let Ok(engine)=Engine::configured(cfg)else{return};
let Some((input,mut output,shutdown))=apple_forward(Arc::new(engine)) else{return};
if ready.send(input).is_ok(){
let mut buf=Vec::with_capacity(32*1502);
let mut batch=Vec::with_capacity(32);
loop{
tokio::select!{
biased;
_ = &mut stopped => break,
n = output.recv_many(&mut batch,32) => {
if n==0 {break}
buf.clear();
for p in batch.drain(..){buf.extend((p.len() as u16).to_be_bytes());buf.extend(p)}
if !write(context,buf.as_ptr(),buf.len()){break}
}
}
}
}
drop(output);
shutdown.await;
});
            rt.shutdown_timeout(std::time::Duration::from_millis(200));
        })
    else {
        return ptr::null_mut();
    };
    match wait.recv() {
        Ok(input) => Box::into_raw(Box::new(Handle { input, stop, join })),
        Err(_) => {
            let _ = join.join();
            ptr::null_mut()
        }
    }
}

/// # Safety
/// Pass a live handle and a readable batch. Returns consumed bytes, or -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_push(h: *mut Handle, data: *const u8, len: usize) -> isize {
    if h.is_null() || data.is_null() {
        return -1;
    }
    let handle = unsafe { &*h };
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    let mut pos = 0;
    while pos < len {
        if len - pos < 2 {
            return -1;
        }
        let n = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        // Scoped frames carry a zero marker and a big-endian application index.
        if n == 0 || n > len - pos - 2 || (n > 1500 && (n > 1503 || bytes[pos+2] != 0)) {
            return -1;
        }
        match handle.input.try_reserve() {
            Ok(slot) => slot.send(bytes[pos + 2..pos + 2 + n].to_vec()),
            Err(mpsc::error::TrySendError::Full(_)) => break,
            Err(_) => return -1,
        }
        pos += 2 + n;
    }
    pos as isize
}

/// # Safety
/// Call once on a live handle, outside the output callback, with no concurrent push.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn alpine_stop(h: *mut Handle) {
    if !h.is_null() {
        let Handle { stop, join, .. } = *unsafe { Box::from_raw(h) };
        let _ = stop.send(());
        let _ = join.join();
    }
}

#[cfg(test)]
pub(crate) static STACK_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::{Route, udp_packet};
    extern "C" fn write(id: usize, p: *const u8, n: usize) -> bool {
        let tx = unsafe { &*(id as *const std::sync::mpsc::Sender<Vec<u8>>) };
        tx.send(unsafe { slice::from_raw_parts(p, n) }.to_vec())
            .is_ok()
    }
    #[test]
    fn packet_bridge() {
        let _guard = STACK_TEST.lock().unwrap();
        for _ in 0..3 {
            udp_roundtrip();
        }
    }

    fn udp_roundtrip() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let route = Route {
            source: "10.77.0.2:6543".parse().unwrap(),
            target: sock.local_addr().unwrap(),
        };
        let cfg = br#"{"outbound":{"type":"direct"}}"#;
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let h = unsafe { alpine_start(cfg.as_ptr(), cfg.len(), &tx as *const _ as usize, write) };
        assert!(!h.is_null());
        let frame = |r| {
            let p = udp_packet(r, b"alpine").unwrap();
            let mut b = (p.len() as u16).to_be_bytes().to_vec();
            b.extend(p);
            b
        };
        let b = frame(route);
        assert_eq!(
            unsafe { alpine_push(h, b.as_ptr(), b.len()) },
            b.len() as isize
        );
        let mut data = [0; 6];
        let (_, addr) = sock.recv_from(&mut data).unwrap();
        sock.send_to(&data, addr).unwrap();
        let result = rx.recv_timeout(std::time::Duration::from_secs(3));
        unsafe { alpine_stop(h) };
        let result = result.unwrap();
        let expected = frame(Route { source: route.target, target: route.source });
        // The IP stack chooses the IPv4 ID, flags, TTL and header checksum.
        assert_eq!(&result[..6], &expected[..6]);
        assert_eq!(result[11], 17);
        assert_eq!(&result[14..], &expected[14..]);
    }
}
