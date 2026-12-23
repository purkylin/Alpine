use super::*;
use std::collections::hash_map::Entry;
pub(super) struct Packet {
    pid: u16,
    index: u8,
    count: u8,
    from: Option<SocketAddr>,
    data: Bytes,
}
fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (v, tail) = b.split_first_chunk::<N>()?;
    *b = tail;
    Some(*v)
}
fn byte(b: &mut &[u8]) -> Option<u8> {
    Some(take::<1>(b)?[0])
}
fn word(b: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(b)?))
}
fn parse(raw: Bytes, tuic: bool) -> Option<(u32, Packet)> {
    let mut b = &raw[..];
    let id = if tuic {
        if take::<2>(&mut b)? != [5, 2] {
            return None;
        }
        u32::from(word(&mut b)?)
    } else {
        u32::from_be_bytes(take(&mut b)?)
    };
    let pid = word(&mut b)?;
    let [mut index, mut count] = take::<2>(&mut b)?;
    let from = if tuic {
        std::mem::swap(&mut index, &mut count);
        let n = usize::from(word(&mut b)?);
        let addr = match byte(&mut b)? {
            1 => Some(SocketAddr::new(
                IpAddr::from(take::<4>(&mut b)?),
                word(&mut b)?,
            )),
            2 => Some(SocketAddr::new(
                IpAddr::from(take::<16>(&mut b)?),
                word(&mut b)?,
            )),
            255 if index != 0 => None,
            _ => return None,
        };
        if n != b.len() {
            return None;
        }
        addr
    } else {
        let first = byte(&mut b)?;
        let mut len = usize::from(first & 63);
        for _ in 1..(1usize << (first >> 6)) {
            len = len * 256 + usize::from(byte(&mut b)?)
        }
        let addr = std::str::from_utf8(b.get(..len)?).ok()?.parse().ok()?;
        b = &b[len..];
        Some(addr)
    };
    if index >= count || count > 16 || b.len() > 1500 {
        return None;
    }
    let data = raw.slice(raw.len() - b.len()..);
    Some((
        id,
        Packet {
            pid,
            index,
            count,
            from,
            data,
        },
    ))
}
pub(super) fn dispatch(conn: Connection, tuic: bool, routes: Routes) {
    tokio::spawn(async move {
        while let Ok(bytes) = conn.read_datagram().await {
            if let Some((id, p)) = parse(bytes, tuic)
                && let Some(sender) = routes.lock().unwrap().get(&id)
            {
                let _ = sender.try_send(p);
            }
        }
        routes.lock().unwrap().clear()
    });
}
struct Parts {
    since: Instant,
    chunks: Vec<Option<Bytes>>,
    size: usize,
}
pub(crate) struct Association {
    session: Arc<Session>,
    receiver: mpsc::Receiver<Packet>,
    id: u32,
    target: SocketAddr,
    tuic: bool,
    pid: u16,
    partial: HashMap<u16, Parts>,
}
impl Association {
    pub(super) fn new(session: Arc<Session>, target: SocketAddr, tuic: bool) -> io::Result<Self> {
        let (tx, receiver) = mpsc::channel(32);
        let mut id = getrandom::u32().map_err(|_| bad())?;
        if tuic {
            id &= 65535
        }
        {
            let mut routes = session.routes.lock().unwrap();
            if routes.len() >= 512 {
                return Err(bad());
            }
            while routes.contains_key(&id) {
                id = id.wrapping_add(1);
                if tuic {
                    id &= 65535
                }
            }
            routes.insert(id, tx);
        }
        Ok(Self {
            session,
            receiver,
            id,
            target,
            tuic,
            pid: 0,
            partial: HashMap::new(),
        })
    }
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let c = &self.session.conn;
        let max = c
            .max_datagram_size()
            .ok_or_else(bad)?
            .checked_sub(80)
            .filter(|v| *v > 0)
            .ok_or_else(bad)?;
        let count = data.len().div_ceil(max).max(1);
        if count > 16 {
            return Err(bad());
        }
        self.pid = self.pid.wrapping_add(1);
        for i in 0..count {
            let part = &data[i * max..data.len().min((i + 1) * max)];
            let mut b = vec![];
            if self.tuic {
                b.extend([5, 2]);
                b.extend((self.id as u16).to_be_bytes());
                b.extend(self.pid.to_be_bytes());
                b.extend([count as u8, i as u8]);
                b.extend((part.len() as u16).to_be_bytes());
                if i == 0 {
                    tuic_addr(&mut b, &self.target.into())?
                } else {
                    b.push(255)
                }
            } else {
                b.extend(self.id.to_be_bytes());
                b.extend(self.pid.to_be_bytes());
                b.extend([i as u8, count as u8]);
                hy_addr(&mut b, &self.target.into())
            }
            b.extend(part);
            c.send_datagram(b.into()).map_err(io::Error::other)?
        }
        Ok(())
    }
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        while let Some(p) = self.receiver.recv().await {
            if p.from.is_some_and(|a| a != self.target) {
                continue;
            }
            if p.count == 1 {
                return Ok(p.data.to_vec());
            }
            self.partial
                .retain(|_, v| v.since.elapsed() < Duration::from_secs(3));
            if self.partial.len() >= 8 && !self.partial.contains_key(&p.pid) {
                continue;
            }
            let mut slot = match self.partial.entry(p.pid) {
                Entry::Occupied(v) => v,
                Entry::Vacant(v) => v.insert_entry(Parts {
                    since: Instant::now(),
                    chunks: vec![None; p.count as usize],
                    size: 0,
                }),
            };
            let v = slot.get_mut();
            if v.chunks.len() != p.count as usize || v.size + p.data.len() > 1500 {
                slot.remove();
                continue;
            }
            if v.chunks[p.index as usize].is_some() {
                continue;
            }
            v.size += p.data.len();
            v.chunks[p.index as usize] = Some(p.data);
            if v.chunks.iter().all(Option::is_some) {
                return Ok(slot
                    .remove()
                    .chunks
                    .into_iter()
                    .flatten()
                    .flatten()
                    .collect());
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
}
impl Drop for Association {
    fn drop(&mut self) {
        self.session.routes.lock().unwrap().remove(&self.id);
        if self.tuic
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let c = self.session.conn.clone();
            let [a, b] = (self.id as u16).to_be_bytes();
            rt.spawn(async move {
                if let Ok(mut s) = c.open_uni().await {
                    let _ = s.write_all(&[5, 3, a, b]).await;
                    let _ = s.finish();
                }
            });
        }
    }
}
