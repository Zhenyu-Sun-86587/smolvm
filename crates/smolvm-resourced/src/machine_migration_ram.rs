//! Final RAM bytes from an authenticated held cut, in flat guest-RAM order.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub(crate) const PAGE_BYTES: u64 = 4096;
const FRAME_BYTES: u64 = 1 << 20;
const HEADER_BYTES: usize = 8 + 4 + 32 + 1;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Round {
    pub session: u32,
    pub hold_token: String,
    pub round: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cut {
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<Round>,
    pub ranges: Vec<[u64; 2]>,
}

impl Cut {
    pub(crate) fn send_full(&self, requested: bool) -> bool {
        requested || self.base.is_none()
    }

    pub(crate) fn full(bytes: u64) -> Self {
        Self { bytes, base: None, ranges: vec![[0, bytes]] }
    }

    pub(crate) fn validate(&self, expected: u64) -> io::Result<()> {
        let mut end = 0;
        if self.bytes != expected || expected == 0 || expected % PAGE_BYTES != 0
            || self.base.is_none() && self.ranges.as_slice() != [[0, expected]]
            || self.base.as_ref().is_some_and(|scope| {
                scope.session == 0 || scope.round == 0 || scope.hold_token.len() != 32
                    || !u128::from_str_radix(&scope.hold_token, 16).is_ok_and(|token| token != 0)
            })
            || self.ranges.iter().any(|&[start, length]| {
                let next = start.checked_add(length);
                let bad = start < end || length == 0 || start % PAGE_BYTES != 0 || length % PAGE_BYTES != 0
                    || next.is_none_or(|next| next > expected);
                end = next.unwrap_or(u64::MAX);
                bad
            })
        {
            return Err(invalid("invalid held RAM geometry or coverage"));
        }
        Ok(())
    }

    pub(crate) fn covers(&self, start: u64, end: u64) -> bool {
        let mut next = start;
        let first = self.ranges.partition_point(|&[offset, length]| offset + length <= start);
        for &[offset, length] in &self.ranges[first..] {
            if offset > next {
                break;
            }
            next = offset + length;
            if next >= end {
                return true;
            }
        }
        false
    }

    fn ranges(&self, full: bool) -> impl Iterator<Item = [u64; 2]> + '_ {
        self.ranges.iter().copied().filter(move |_| !full)
            .chain(full.then_some([0, self.bytes]))
    }

    fn frames(&self, full: bool) -> impl Iterator<Item = (u64, usize)> + '_ {
        self.ranges(full).flat_map(|[start, length]| {
            (0..length).step_by(FRAME_BYTES as usize)
                .map(move |offset| (start + offset, (length - offset).min(FRAME_BYTES) as usize))
        })
    }
}

pub(crate) type ReadRam = Box<dyn FnMut(u64, &mut [u8]) -> io::Result<()> + Send>;

pub(crate) fn send(
    destination: &mut impl Write, cut: &Cut, full: bool, mut source: ReadRam,
) -> io::Result<(u64, u64)> {
    destination.write_all(&[u8::from(full)])?;
    let mut buffer = vec![0; FRAME_BYTES as usize];
    let (mut covered, mut payload) = (0, 0);
    for (offset, len) in cut.frames(full) {
        let data = &mut buffer[..len];
        source(offset, data)?;
        let zero = data.iter().all(|&byte| byte == 0);
        let mut header = [0; HEADER_BYTES];
        header[..8].copy_from_slice(&offset.to_be_bytes());
        header[8..12].copy_from_slice(&(len as u32).to_be_bytes());
        header[12..44].copy_from_slice(&Sha256::digest(&*data));
        header[44] = u8::from(!zero);
        destination.write_all(&header)?;
        if !zero {
            destination.write_all(data)?;
            payload += len as u64;
        }
        covered += len as u64;
    }
    Ok((covered, payload))
}

pub(crate) fn read_mode(source: &mut impl Read) -> io::Result<bool> {
    let mut mode = [0; 1];
    source.read_exact(&mut mode)?;
    match mode[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid final RAM transfer mode")),
    }
}

pub(crate) fn receive<E>(
    source: &mut impl Read, cut: &Cut, full: bool,
    fault: impl Fn(io::Error) -> E,
    mut install: impl FnMut(u64, usize, Option<&[u8]>) -> Result<(), E>,
) -> Result<(), E> {
    let mut buffer = vec![0; FRAME_BYTES as usize];
    for (offset, len) in cut.frames(full) {
        let mut header = [0; HEADER_BYTES];
        source.read_exact(&mut header).map_err(&fault)?;
        if header[..8] != offset.to_be_bytes() || header[8..12] != (len as u32).to_be_bytes() {
            return Err(fault(invalid("final RAM frame is outside its exact coverage")));
        }
        let data = &mut buffer[..len];
        match header[44] {
            0 => data.fill(0),
            1 => source.read_exact(data).map_err(&fault)?,
            _ => return Err(fault(invalid("invalid final RAM frame kind"))),
        }
        if Sha256::digest(&*data)[..] != header[12..44] {
            return Err(fault(invalid("final RAM frame digest differs")));
        }
        install(offset, len, (header[44] != 0).then_some(&*data))?;
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_ranges_must_be_sorted_aligned_and_cover_missing_slots() {
        let mut cut = Cut {
            bytes: 5 * PAGE_BYTES,
            base: Some(Round { session: 1, hold_token: "1".repeat(32), round: 1 }),
            ranges: vec![[0, PAGE_BYTES], [PAGE_BYTES, 2 * PAGE_BYTES], [4 * PAGE_BYTES, PAGE_BYTES]],
        };
        assert!(cut.validate(cut.bytes).is_ok());
        assert!(cut.covers(0, 3 * PAGE_BYTES));
        assert!(!cut.covers(PAGE_BYTES, 5 * PAGE_BYTES));
        cut.ranges[1] = [PAGE_BYTES / 2, PAGE_BYTES];
        assert!(cut.validate(cut.bytes).is_err());
        cut.ranges[1] = [0, 2 * PAGE_BYTES];
        assert!(cut.validate(cut.bytes).is_err());
        cut.ranges[1] = [u64::MAX - PAGE_BYTES + 1, 2 * PAGE_BYTES];
        assert!(cut.validate(cut.bytes).is_err());
        assert!(Cut::full(5 * PAGE_BYTES).validate(5 * PAGE_BYTES).is_ok());
    }
}
