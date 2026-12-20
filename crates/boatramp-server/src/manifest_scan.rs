//! Bounded-memory extraction of a component's `boatramp:function-manifest` custom sections.
//!
//! The deploy-time `requires` admission (a top-level function deploy, its rollback / alias, and a
//! site route's activation) needs ONLY the manifest sections of a component blob — a few KiB of
//! NDJSON — yet a component is mostly code and data (tens of MiB for a JS engine). So instead of
//! buffering the whole blob, [`ManifestScanner`] is a push parser over the wasm binary's section
//! framing: fed the blob chunk by chunk as it streams from the store, it skips every section body
//! without keeping it, descends into nested core modules / components (where a guest's
//! `#[link_section]` manifest lives), and keeps only the manifest sections — capped at
//! [`MAX_MANIFEST_BYTES`] in total. Memory is O(manifest), never O(blob).
//!
//! Best-effort on malformed input, like the slice scan it replaces: a blob that is not a
//! well-formed wasm binary yields the sections found before the defect (the deploy's compile step
//! refuses such a blob anyway). An oversized manifest is an ERROR — the admission cannot read the
//! component's `requires`, so it must refuse rather than guess.

use std::fmt;

use futures::StreamExt;

/// The custom-section name the SDKs stamp a component's routes + `requires` into.
pub(crate) const MANIFEST_SECTION: &str = "boatramp:function-manifest";

/// The most manifest bytes (summed over every `boatramp:function-manifest` section) a scan keeps.
/// A real manifest is one NDJSON line per handler — a few KiB; 1 MiB is generous headroom while
/// bounding what a crafted blob can make the admission buffer.
pub(crate) const MAX_MANIFEST_BYTES: usize = 1 << 20;

/// The deepest nesting of embedded binaries (component → core module / component → …) a scan
/// follows. An SDK component nests two or three levels; deeper is refused
/// ([`ManifestScanError::TooDeep`]) rather than tracked — a crafted blob could otherwise make the
/// scanner keep one frame per few bytes of input.
pub(crate) const MAX_NESTING_DEPTH: usize = 32;

/// The header of every wasm binary (`\0asm`) — the first 4 of its 8 preamble bytes.
const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Why a component's manifest could not be read.
#[derive(Debug)]
pub(crate) enum ManifestScanError {
    /// The manifest sections exceed [`MAX_MANIFEST_BYTES`].
    TooLarge,
    /// The binary nests embedded components / modules deeper than [`MAX_NESTING_DEPTH`].
    TooDeep,
    /// The blob could not be read from the store.
    Store(boatramp_core::DeployError),
}

impl fmt::Display for ManifestScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "the component's {MANIFEST_SECTION} section exceeds {MAX_MANIFEST_BYTES} bytes, so \
                 its `requires` cannot be checked; rebuild it with `boatramp function build`"
            ),
            Self::TooDeep => write!(
                f,
                "the component nests embedded components/modules deeper than {MAX_NESTING_DEPTH} \
                 levels, so its {MANIFEST_SECTION} cannot be read"
            ),
            Self::Store(err) => write!(f, "reading the component blob failed: {err}"),
        }
    }
}

/// One level of nesting: the top-level binary, or a core module / component embedded in a
/// component's module / component section.
struct Frame {
    /// Absolute offset just past this binary (`None` for the top level: until end of input).
    end: Option<u64>,
    /// Whether this binary is a component (whose section ids 1 / 4 embed further binaries).
    component: bool,
}

/// Where the parser is within the section framing.
enum State {
    /// Reading the current frame's 8-byte preamble.
    Header { buf: [u8; 8], have: usize },
    /// At a section boundary (or a frame's end).
    SectionId,
    /// Reading a section's LEB128 byte length.
    SectionLen { id: u8, val: u64, shift: u32 },
    /// Reading a custom section's LEB128 name length.
    NameLen { end: u64, val: u64, shift: u32 },
    /// Reading a custom section's name (only ever one that could be [`MANIFEST_SECTION`]).
    Name { end: u64, buf: Vec<u8>, need: usize },
    /// Keeping a manifest section's data.
    Keep { end: u64, data: Vec<u8> },
    /// Skipping the rest of a section.
    Skip { end: u64 },
    /// The input is not a well-formed wasm binary: ignore the rest (best-effort).
    Malformed,
}

/// A push parser that keeps a wasm binary's `boatramp:function-manifest` sections and nothing else.
/// [`feed`](Self::feed) it the bytes in order, then [`finish`](Self::finish).
pub(crate) struct ManifestScanner {
    frames: Vec<Frame>,
    pos: u64,
    state: State,
    sections: Vec<Vec<u8>>,
    kept: usize,
}

impl Default for ManifestScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ManifestScanner {
    pub(crate) fn new() -> Self {
        Self {
            frames: vec![Frame {
                end: None,
                component: false,
            }],
            pos: 0,
            state: State::Header {
                buf: [0; 8],
                have: 0,
            },
            sections: Vec::new(),
            kept: 0,
        }
    }

    /// Consume the next `data` bytes of the binary. `Err` only for [`ManifestScanError::TooLarge`] /
    /// [`ManifestScanError::TooDeep`].
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> Result<(), ManifestScanError> {
        loop {
            self.settle();
            if data.is_empty() || matches!(self.state, State::Malformed) {
                return Ok(());
            }
            let n = self.step(data)?;
            self.pos += n as u64;
            data = &data[n..];
        }
    }

    /// The manifest sections found (in binary order).
    pub(crate) fn finish(mut self) -> Vec<Vec<u8>> {
        self.settle();
        self.sections
    }

    /// Resolve the zero-byte transitions: a finished section returns to [`State::SectionId`], and
    /// at a section boundary every nested frame that ends here is popped.
    fn settle(&mut self) {
        loop {
            match &mut self.state {
                State::Skip { end } if *end == self.pos => self.state = State::SectionId,
                State::Keep { end, data } if *end == self.pos => {
                    self.sections.push(std::mem::take(data));
                    self.state = State::SectionId;
                }
                State::SectionId
                    if self.frames.len() > 1
                        && self.frames.last().and_then(|f| f.end) == Some(self.pos) =>
                {
                    self.frames.pop();
                }
                _ => return,
            }
        }
    }

    /// Advance through `data` (non-empty) by at most one parse step; returns the bytes consumed.
    fn step(&mut self, data: &[u8]) -> Result<usize, ManifestScanError> {
        let pos = self.pos;
        let frame_end = self.frames.last().and_then(|f| f.end);
        match &mut self.state {
            State::Header { buf, have } => {
                let n = (8 - *have).min(data.len());
                buf[*have..*have + n].copy_from_slice(&data[..n]);
                *have += n;
                if *have == 8 {
                    if &buf[..4] != WASM_MAGIC {
                        self.state = State::Malformed;
                    } else {
                        // Bytes 6..8 are the layer: 0 = core module, 1 = component.
                        let component = buf[6] == 1 && buf[7] == 0;
                        if let Some(frame) = self.frames.last_mut() {
                            frame.component = component;
                        }
                        self.state = State::SectionId;
                    }
                }
                Ok(n)
            }
            State::SectionId => {
                self.state = State::SectionLen {
                    id: data[0],
                    val: 0,
                    shift: 0,
                };
                Ok(1)
            }
            State::SectionLen { id, val, shift } => {
                let Some(len) = leb_step(val, shift, data[0]) else {
                    if *shift > 28 {
                        self.state = State::Malformed;
                    }
                    return Ok(1);
                };
                let start = pos + 1;
                let end = start + len;
                if frame_end.is_some_and(|fe| end > fe) {
                    self.state = State::Malformed;
                    return Ok(1);
                }
                let nested = self.frames.last().is_some_and(|f| f.component);
                self.state = match *id {
                    0 => State::NameLen {
                        end,
                        val: 0,
                        shift: 0,
                    },
                    // A component's core-module (1) or nested-component (4) section embeds a whole
                    // binary: descend into it.
                    1 | 4 if nested => {
                        if len < 8 {
                            State::Malformed
                        } else if self.frames.len() > MAX_NESTING_DEPTH {
                            return Err(ManifestScanError::TooDeep);
                        } else {
                            self.frames.push(Frame {
                                end: Some(end),
                                component: false,
                            });
                            State::Header {
                                buf: [0; 8],
                                have: 0,
                            }
                        }
                    }
                    _ => State::Skip { end },
                };
                Ok(1)
            }
            State::NameLen { end, val, shift } => {
                let end = *end;
                let Some(len) = leb_step(val, shift, data[0]) else {
                    if *shift > 28 {
                        self.state = State::Malformed;
                    }
                    return Ok(1);
                };
                let start = pos + 1;
                self.state = if start + len > end {
                    State::Malformed
                } else if len as usize == MANIFEST_SECTION.len() {
                    State::Name {
                        end,
                        buf: Vec::with_capacity(MANIFEST_SECTION.len()),
                        need: MANIFEST_SECTION.len(),
                    }
                } else {
                    State::Skip { end }
                };
                Ok(1)
            }
            State::Name { end, buf, need } => {
                let n = (*need - buf.len()).min(data.len());
                buf.extend_from_slice(&data[..n]);
                if buf.len() == *need {
                    let end = *end;
                    let data_len = end - (pos + n as u64);
                    self.state = if buf.as_slice() != MANIFEST_SECTION.as_bytes() {
                        State::Skip { end }
                    } else if self.kept as u64 + data_len > MAX_MANIFEST_BYTES as u64 {
                        return Err(ManifestScanError::TooLarge);
                    } else {
                        self.kept += data_len as usize;
                        State::Keep {
                            end,
                            data: Vec::with_capacity(data_len as usize),
                        }
                    };
                }
                Ok(n)
            }
            State::Keep { end, data: kept } => {
                let n = take(*end - pos, data.len());
                kept.extend_from_slice(&data[..n]);
                Ok(n)
            }
            State::Skip { end } => Ok(take(*end - pos, data.len())),
            State::Malformed => Ok(data.len()),
        }
    }
}

/// `min(remaining, available)` as a `usize`.
fn take(remaining: u64, available: usize) -> usize {
    usize::try_from(remaining).map_or(available, |r| r.min(available))
}

/// Fold one byte into an unsigned LEB128 (u32-ranged) accumulator: `Some(value)` once the last
/// byte is in, `None` while more bytes follow (with `shift > 28` ⇒ overlong / malformed).
fn leb_step(val: &mut u64, shift: &mut u32, byte: u8) -> Option<u64> {
    if *shift > 28 {
        return None;
    }
    *val |= u64::from(byte & 0x7f) << *shift;
    if byte & 0x80 == 0 {
        Some(*val)
    } else {
        *shift += 7;
        None
    }
}

/// The manifest sections of an in-memory component (best-effort; an oversized manifest yields the
/// sections before it).
pub(crate) fn manifest_sections(component: &[u8]) -> Vec<Vec<u8>> {
    let mut scanner = ManifestScanner::new();
    let _ = scanner.feed(component);
    scanner.finish()
}

/// The manifest sections of the component blob `hash`, streamed from the store — never buffering
/// more than the manifest itself ([`MAX_MANIFEST_BYTES`]).
pub(crate) async fn blob_manifest_sections(
    deploy: &boatramp_core::deploy::DeployStore,
    hash: &str,
) -> Result<Vec<Vec<u8>>, ManifestScanError> {
    let object = deploy
        .open_blob(hash)
        .await
        .map_err(ManifestScanError::Store)?;
    let mut body = object.body;
    let mut scanner = ManifestScanner::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| ManifestScanError::Store(e.into()))?;
        scanner.feed(&chunk)?;
    }
    Ok(scanner.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb(mut v: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn section(id: u8, body: &[u8]) -> Vec<u8> {
        let mut s = vec![id];
        s.extend(leb(body.len()));
        s.extend_from_slice(body);
        s
    }

    fn custom(name: &str, data: &[u8]) -> Vec<u8> {
        let mut body = leb(name.len());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);
        section(0, &body)
    }

    const MODULE: [u8; 8] = [0, b'a', b's', b'm', 1, 0, 0, 0];
    const COMPONENT: [u8; 8] = [0, b'a', b's', b'm', 0x0d, 0, 1, 0];

    /// A component embedding a core module that carries the manifest between a big "code" section
    /// and other custom sections — the shape an SDK build produces.
    fn component(manifest: &[u8], filler: usize) -> Vec<u8> {
        let mut module = MODULE.to_vec();
        module.extend(section(1, &[0; 4]));
        module.extend(section(10, &vec![0xAB; filler]));
        module.extend(custom("name", b"ignored"));
        module.extend(custom(MANIFEST_SECTION, manifest));
        module.extend(custom(
            "boatramp:function-manifesX",
            b"{\"requires\":[\"nope\"]}",
        ));
        let mut c = COMPONENT.to_vec();
        c.extend(custom("producers", b"x"));
        c.extend(section(1, &module));
        c.extend(section(7, &[1, 2, 3]));
        c
    }

    #[test]
    fn the_manifest_is_found_in_a_nested_module_whatever_the_chunking() {
        let manifest = b"{\"name\":\"a\",\"requires\":[\"orm-subquery\"]}\n";
        let blob = component(manifest, 70_000);
        assert_eq!(manifest_sections(&blob), vec![manifest.to_vec()]);
        for chunk in [1, 2, 3, 7, 64, 4096, 65_537] {
            let mut s = ManifestScanner::new();
            for c in blob.chunks(chunk) {
                s.feed(c).unwrap();
            }
            assert_eq!(s.finish(), vec![manifest.to_vec()], "chunk size {chunk}");
        }
    }

    #[test]
    fn the_top_level_section_of_a_plain_module_counts_too() {
        let mut m = MODULE.to_vec();
        m.extend(custom(MANIFEST_SECTION, b"{}"));
        assert_eq!(manifest_sections(&m), vec![b"{}".to_vec()]);
    }

    #[test]
    fn an_oversized_manifest_is_an_error_not_a_buffer() {
        let blob = component(&vec![b' '; MAX_MANIFEST_BYTES + 1], 16);
        let mut s = ManifestScanner::new();
        let err = blob
            .chunks(1000)
            .try_for_each(|c| s.feed(c))
            .expect_err("over the cap");
        assert!(matches!(err, ManifestScanError::TooLarge));
        assert!(err.to_string().contains(MANIFEST_SECTION));
        // Exactly at the cap is fine.
        let at = component(&vec![b' '; MAX_MANIFEST_BYTES], 16);
        assert_eq!(manifest_sections(&at)[0].len(), MAX_MANIFEST_BYTES);
    }

    /// Nesting is capped: a component nested past [`MAX_NESTING_DEPTH`] levels is an error, and the
    /// scanner never holds more than that many frames; at the cap the manifest is still found.
    #[test]
    fn nesting_deeper_than_the_cap_is_refused() {
        let nest = |depth: usize| {
            let mut inner = MODULE.to_vec();
            inner.extend(custom(MANIFEST_SECTION, b"{}"));
            for _ in 0..depth {
                let mut c = COMPONENT.to_vec();
                c.extend(section(4, &inner));
                inner = c;
            }
            inner
        };
        // `depth` wrapping components + the module = depth + 1 frames.
        assert_eq!(
            manifest_sections(&nest(MAX_NESTING_DEPTH)),
            vec![b"{}".to_vec()]
        );
        let mut s = ManifestScanner::new();
        let err = nest(MAX_NESTING_DEPTH + 1)
            .chunks(7)
            .try_for_each(|c| s.feed(c))
            .expect_err("past the cap");
        assert!(matches!(err, ManifestScanError::TooDeep), "{err}");
        assert!(s.frames.len() <= MAX_NESTING_DEPTH + 1);
        assert!(manifest_sections(&nest(10_000)).is_empty());
    }

    #[test]
    fn malformed_input_yields_nothing_rather_than_panicking() {
        assert!(manifest_sections(b"not wasm at all").is_empty());
        assert!(manifest_sections(&[]).is_empty());
        let blob = component(b"{}", 100);
        for cut in 0..blob.len() {
            let _ = manifest_sections(&blob[..cut]);
        }
        // A section claiming to run past its parent is not followed.
        let mut c = COMPONENT.to_vec();
        c.extend([1, 0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(manifest_sections(&c).is_empty());
    }
}
