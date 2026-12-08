//! A call's video (SPEC-video): our camera and screen, captured, encoded
//! and sent to whoever watches them (V4); and what we watch, put back
//! together, decoded and handed to Aflos as JPEG (`meshVideo`, V8).
//!
//! A datagram is `[VIDEO][call id 8][track 1][frame 4][part 1][parts 1][H.264]`
//! (V1). A frame missing a part is dropped, and the picture waits for a
//! keyframe, which we ask for at most once a second (V7). Nothing about a
//! frame, a source or a person reaches the log (V9).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mesh_media::{Capture, Frame, H264Decoder, H264Encoder};

/// A datagram's first byte: call video (V1).
pub const VIDEO: u8 = 2;
/// The most H.264 bytes in one datagram.
const PART: usize = 1100;
const HEADER: usize = 16;
/// Watchers a track serves at most (V5).
pub const MAX_WATCHERS: usize = 3;
/// Through a relay, at most this wide (V6).
const RELAY_WIDTH: u32 = 1280;
const RELAY_BITS: u32 = 1_500_000;
/// Our own preview: this wide, this often at most (V8).
const PREVIEW_WIDTH: u32 = 480;
const PREVIEW_EVERY: Duration = Duration::from_millis(100);
/// What we watch, as Aflos gets it.
const SHOWN_WIDTH: u32 = 1280;
/// Keyframes asked for at most this often (V7).
const ASK_EVERY: Duration = Duration::from_secs(1);

pub const CAMERA: u8 = 0;
pub const SCREEN: u8 = 1;

/// A track's name in commands and in `meshCall`.
pub fn track_name(track: u8) -> &'static str {
    if track == SCREEN { "screen" } else { "camera" }
}

pub fn parse_track(name: &str) -> Option<u8> {
    match name {
        "camera" => Some(CAMERA),
        "screen" => Some(SCREEN),
        _ => None,
    }
}

/// A frame as datagrams; none if it's too big for 255 parts.
pub fn split(call: &[u8; 8], track: u8, frame: u32, data: &[u8]) -> Vec<Vec<u8>> {
    let parts = data.len().div_ceil(PART).max(1);
    let Ok(count) = u8::try_from(parts) else {
        return Vec::new();
    };
    (0..parts)
        .map(|i| {
            let chunk = &data[i * PART..((i + 1) * PART).min(data.len())];
            let mut d = Vec::with_capacity(HEADER + chunk.len());
            d.push(VIDEO);
            d.extend_from_slice(call);
            d.push(track);
            d.extend_from_slice(&frame.to_be_bytes());
            d.push(i as u8);
            d.push(count);
            d.extend_from_slice(chunk);
            d
        })
        .collect()
}

/// One video datagram's fields.
#[derive(Debug, PartialEq, Eq)]
pub struct Part<'a> {
    pub call: [u8; 8],
    pub track: u8,
    pub frame: u32,
    pub part: u8,
    pub parts: u8,
    pub data: &'a [u8],
}

pub fn parse(d: &[u8]) -> Option<Part<'_>> {
    if d.len() < HEADER || d[0] != VIDEO || d[14] >= d[15] {
        return None;
    }
    Some(Part {
        call: d[1..9].try_into().ok()?,
        track: d[9],
        frame: u32::from_be_bytes(d[10..14].try_into().ok()?),
        part: d[14],
        parts: d[15],
        data: &d[HEADER..],
    })
}

/// Puts one track's frames back together.
#[derive(Default)]
pub struct Joiner {
    frame: Option<u32>,
    parts: Vec<Option<Vec<u8>>>,
    done: bool,
    /// A frame was given up on, missing parts, since this was last cleared.
    pub lost: bool,
}

impl Joiner {
    /// A part in; a whole frame out when this completes one.
    pub fn push(&mut self, p: &Part) -> Option<Vec<u8>> {
        if let Some(f) = self.frame
            && p.frame != f
        {
            // An older frame's part, late: it's gone already.
            if p.frame.wrapping_sub(f) > u32::MAX / 2 {
                return None;
            }
            if !self.done || p.frame != f.wrapping_add(1) {
                self.lost = true;
            }
        }
        if self.frame != Some(p.frame) {
            self.frame = Some(p.frame);
            self.parts = vec![None; usize::from(p.parts)];
            self.done = false;
        }
        if self.done || self.parts.len() != usize::from(p.parts) {
            return None;
        }
        self.parts[usize::from(p.part)] = Some(p.data.to_vec());
        if !self.parts.iter().all(Option::is_some) {
            return None;
        }
        self.done = true;
        Some(self.parts.drain(..).flatten().flatten().collect())
    }
}

/// Whether an access unit starts a picture on its own (an IDR, or SPS).
pub fn is_key(annex_b: &[u8]) -> bool {
    annex_b
        .windows(4)
        .any(|w| w[..3] == [0, 0, 1] && matches!(w[3] & 0x1f, 5 | 7))
}

/// How a share is sent.
#[derive(Debug, Clone, Copy)]
pub struct Quality {
    pub fps: u32,
    pub width: u32,
    pub bits: u32,
}

impl Quality {
    /// Camera 720p30 (V6).
    pub const CAMERA: Quality = Quality {
        fps: 30,
        width: 1280,
        bits: 1_500_000,
    };

    /// Screen 1080p15, or 1080p30 (V6).
    pub fn screen(fps: u32) -> Quality {
        let fps = if fps >= 30 { 30 } else { 15 };
        Quality {
            fps,
            width: 1920,
            bits: if fps == 30 { 4_000_000 } else { 2_500_000 },
        }
    }

    /// With a watcher behind a relay: at most 720p.
    fn relayed(self) -> Quality {
        Quality {
            width: self.width.min(RELAY_WIDTH),
            bits: self.bits.min(RELAY_BITS),
            ..self
        }
    }
}

/// Opens a capture.
pub type Open = Box<dyn FnOnce() -> Result<Capture, String> + Send>;
/// Where frames go: a track's label, whether it's ours, the JPEG (empty:
/// the track ended).
pub type Show = Arc<dyn Fn(String, bool, Vec<u8>) + Send + Sync>;
/// Asks a device for a keyframe of a track.
pub type AskKey = Arc<dyn Fn([u8; 32], u8) + Send + Sync>;

struct Shared {
    call: [u8; 8],
    nodes: crate::nodes::Nodes,
    /// Each track's watchers, by device.
    watchers: Mutex<[Vec<[u8; 32]>; 2]>,
    key: [AtomicBool; 2],
    /// Whose each device is, as the label of its tracks.
    owners: Mutex<HashMap<[u8; 32], String>>,
    /// What we watch: (device, track).
    want: Mutex<Vec<([u8; 32], u8)>>,
    show: Show,
}

/// One track we send.
struct Sending {
    stop: Arc<AtomicBool>,
}

impl Drop for Sending {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A call's video. Dropping it stops everything.
pub struct Video {
    shared: Arc<Shared>,
    sending: [Option<Sending>; 2],
    incoming: crate::media::VideoInbox,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Video {
    pub fn start(nodes: crate::nodes::Nodes, call: [u8; 8], show: Show, ask: AskKey) -> Self {
        let shared = Arc::new(Shared {
            call,
            nodes,
            watchers: Mutex::default(),
            key: [AtomicBool::new(false), AtomicBool::new(false)],
            owners: Mutex::default(),
            want: Mutex::default(),
            show,
        });
        let (incoming, rx) = std::sync::mpsc::channel();
        let s = shared.clone();
        let _ = std::thread::Builder::new()
            .name("mesh-node video in".into())
            .spawn(move || receive(s, rx, ask));
        Self {
            shared,
            sending: [None, None],
            incoming,
        }
    }

    /// Where a video datagram goes (from the call's receiver).
    pub fn inbox(&self) -> crate::media::VideoInbox {
        self.incoming.clone()
    }

    /// Starts sending `track` from what `open` captures (opened on the
    /// track's own thread: Linux's picker waits on the person), and with
    /// `sound`, the sound playing with that screen or window; `None` stops
    /// it.
    pub fn share(&mut self, track: u8, open: Option<(Open, Quality)>, sound: Option<String>) {
        let t = usize::from(track & 1);
        self.sending[t] = None;
        lock(&self.shared.watchers)[t].clear();
        let Some((open, quality)) = open else {
            return;
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, s) = (self.shared.clone(), stop.clone());
        let runtime = tokio::runtime::Handle::current();
        let _ = std::thread::Builder::new()
            .name("mesh-node video out".into())
            .spawn(move || {
                let _guard = runtime.enter();
                match open() {
                    Ok(capture) => send(&shared, track, capture, quality, &s),
                    Err(e) => eprintln!("mesh-node: couldn't start the {}: {e}", track_name(track)),
                }
                s.store(true, Ordering::Relaxed);
                (shared.show)(label("me", track), true, Vec::new());
            });
        if let Some(source) = sound {
            let (shared, s) = (self.shared.clone(), stop.clone());
            let runtime = tokio::runtime::Handle::current();
            let _ = std::thread::Builder::new()
                .name("mesh-node share sound".into())
                .spawn(move || {
                    let _guard = runtime.enter();
                    if let Err(e) = send_sound(&shared, &source, &s) {
                        eprintln!("mesh-node: couldn't share the sound: {e}");
                    }
                });
        }
        self.sending[t] = Some(Sending { stop });
    }

    /// Whether we send `track` (it may have ended on its own: a closed
    /// window, a camera unplugged).
    pub fn sharing(&self, track: u8) -> bool {
        (self.sending[usize::from(track & 1)].as_ref())
            .is_some_and(|s| !s.stop.load(Ordering::Relaxed))
    }

    /// A device asks to watch `track` (or stops); `false` if it's full.
    pub fn watch(&self, device: [u8; 32], track: u8, on: bool) -> bool {
        let t = usize::from(track & 1);
        let mut all = lock(&self.shared.watchers);
        let w = &mut all[t];
        if !on {
            w.retain(|d| *d != device);
            return true;
        }
        if !w.contains(&device) {
            if w.len() >= MAX_WATCHERS {
                return false;
            }
            w.push(device);
        }
        self.shared.key[t].store(true, Ordering::Relaxed);
        true
    }

    pub fn keyframe(&self, track: u8) {
        self.shared.key[usize::from(track & 1)].store(true, Ordering::Relaxed);
    }

    /// The call's devices now, with whose each is: watchers who left go.
    pub fn set_peers(&self, owners: HashMap<[u8; 32], String>) {
        for w in lock(&self.shared.watchers).iter_mut() {
            w.retain(|d| owners.contains_key(d));
        }
        lock(&self.shared.want).retain(|(d, _)| owners.contains_key(d));
        *lock(&self.shared.owners) = owners;
    }

    /// What we watch.
    pub fn want(&self, device: [u8; 32], track: u8, on: bool) {
        let mut want = lock(&self.shared.want);
        want.retain(|w| *w != (device, track));
        if on {
            want.push((device, track));
        }
    }
}

/// A track's label for Aflos: the owner's ID, `:screen` for a screen.
fn label(owner: &str, track: u8) -> String {
    if track == SCREEN {
        format!("{owner}:screen")
    } else {
        owner.to_owned()
    }
}

/// Captures, encodes and sends one track until stopped or capture ends.
fn send(shared: &Shared, track: u8, capture: Capture, quality: Quality, stop: &AtomicBool) {
    let t = usize::from(track);
    let mut encoder: Option<(H264Encoder, u32)> = None;
    let mut frame_no: u32 = 0;
    let mut last_preview: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let frame = match capture.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(_) => break,
        };
        if last_preview.is_none_or(|t| t.elapsed() >= PREVIEW_EVERY) {
            last_preview = Some(Instant::now());
            if let Ok(jpeg) = frame.jpeg(PREVIEW_WIDTH, 70) {
                (shared.show)(label("me", track), true, jpeg);
            }
        }
        let watchers = lock(&shared.watchers)[t].clone();
        if watchers.is_empty() {
            continue;
        }
        let relayed = watchers.iter().any(|d| !shared.nodes.is_direct(d));
        let q = if relayed { quality.relayed() } else { quality };
        // A new cap starts a new encoder (and so a keyframe).
        if encoder.as_ref().is_none_or(|(_, w)| *w != q.width) {
            match H264Encoder::new(q.fps, q.bits) {
                Ok(e) => encoder = Some((e, q.width)),
                Err(e) => {
                    eprintln!("mesh-node: video encoder: {e}");
                    break;
                }
            }
        }
        let Some((enc, _)) = encoder.as_mut() else {
            break;
        };
        let frame: Frame = frame.scaled(q.width);
        let key = shared.key[t].swap(false, Ordering::Relaxed);
        let Ok(data) = enc.encode(&frame, key) else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        frame_no = frame_no.wrapping_add(1);
        for datagram in split(&shared.call, track, frame_no, &data) {
            for device in &watchers {
                if let Some(addr) = mesh_transport::MeshAddr::from_device(device) {
                    shared.nodes.send_datagram(&addr.device, datagram.clone());
                }
            }
        }
    }
}

/// A share's sound, Opus at this rate (stereo, music).
const SOUND_BITS: i32 = 96_000;

/// The sound with our screen share, to its watchers, until stopped: as
/// voice is sent, but stereo, and kind 3 (PLAN-video Task 6). Leaves out
/// this engine (which plays the call), so no one hears themselves back.
fn send_sound(shared: &Shared, source: &str, stop: &AtomicBool) -> Result<(), String> {
    use opus::{Application, Bitrate, Channels, Encoder};
    let audio =
        mesh_media::ShareAudio::start(source, std::process::id()).map_err(|e| e.to_string())?;
    let mut encoder = Encoder::new(mesh_media::SHARE_RATE, Channels::Stereo, Application::Audio)
        .map_err(|e| e.to_string())?;
    encoder
        .set_bitrate(Bitrate::Bits(SOUND_BITS))
        .map_err(|e| e.to_string())?;
    let mut out = vec![0u8; 4000];
    let mut seq: u32 = 0;
    while !stop.load(Ordering::Relaxed) {
        let block = match audio.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(e) => return Err(e.to_string()),
        };
        seq = seq.wrapping_add(1);
        let watchers = lock(&shared.watchers)[usize::from(SCREEN)].clone();
        if watchers.is_empty() {
            continue;
        }
        let Ok(len) = encoder.encode(&block, &mut out) else {
            continue;
        };
        let mut datagram = Vec::with_capacity(13 + len);
        datagram.push(crate::media::SHARE_SOUND);
        datagram.extend_from_slice(&shared.call);
        datagram.extend_from_slice(&seq.to_be_bytes());
        datagram.extend_from_slice(&out[..len]);
        for device in &watchers {
            if let Some(addr) = mesh_transport::MeshAddr::from_device(device) {
                shared.nodes.send_datagram(&addr.device, datagram.clone());
            }
        }
    }
    Ok(())
}

/// One track we watch.
struct Watched {
    joiner: Joiner,
    decoder: Option<H264Decoder>,
    /// Waiting for a keyframe since a loss (or the start).
    waiting: bool,
    asked: Option<Instant>,
}

/// Video datagrams, back together, decoded and shown.
fn receive(shared: Arc<Shared>, rx: std::sync::mpsc::Receiver<([u8; 32], Vec<u8>)>, ask: AskKey) {
    let mut watched: HashMap<([u8; 32], u8), Watched> = HashMap::new();
    while let Ok((device, datagram)) = rx.recv() {
        let Some(part) = parse(&datagram) else {
            continue;
        };
        let key = (device, part.track);
        if part.call != shared.call || !lock(&shared.want).contains(&key) {
            watched.remove(&key);
            continue;
        }
        let w = watched.entry(key).or_insert_with(|| Watched {
            joiner: Joiner::default(),
            decoder: H264Decoder::new().ok(),
            waiting: true,
            asked: None,
        });
        let got = w.joiner.push(&part);
        if std::mem::take(&mut w.joiner.lost) {
            w.waiting = true;
        }
        let Some(data) = got else {
            continue;
        };
        if w.waiting && !is_key(&data) {
            if w.asked.is_none_or(|t| t.elapsed() >= ASK_EVERY) {
                w.asked = Some(Instant::now());
                ask(device, part.track);
            }
            continue;
        }
        w.waiting = false;
        let Some(decoder) = w.decoder.as_mut() else {
            continue;
        };
        let picture = match decoder.decode(&data) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(_) => {
                w.waiting = true;
                continue;
            }
        };
        let Some(owner) = lock(&shared.owners).get(&device).cloned() else {
            continue;
        };
        if let Ok(jpeg) = picture.jpeg(SHOWN_WIDTH, 75) {
            (shared.show)(label(&owner, part.track), false, jpeg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: [u8; 8] = [7; 8];

    fn frame(n: usize, fill: u8) -> Vec<u8> {
        vec![fill; n]
    }

    /// Split and joined again, in any order within a frame (V1).
    #[test]
    fn a_frame_splits_and_joins() {
        let data = frame(PART * 2 + 5, 9);
        let mut parts = split(&CALL, SCREEN, 1, &data);
        assert_eq!(parts.len(), 3);
        parts.reverse();
        let mut j = Joiner::default();
        let got: Vec<_> = parts.iter().map(|d| j.push(&parse(d).unwrap())).collect();
        assert_eq!(got, [None, None, Some(data)]);
        assert!(!j.lost);
        let p = parse(&parts[0]).unwrap();
        assert_eq!((p.call, p.track, p.frame, p.parts), (CALL, SCREEN, 1, 3));
    }

    /// A missing part loses that frame; the next whole one still comes (V7).
    #[test]
    fn a_missing_part_loses_its_frame() {
        let mut j = Joiner::default();
        let one = split(&CALL, CAMERA, 1, &frame(PART + 1, 1));
        let two = split(&CALL, CAMERA, 2, &frame(PART + 1, 2));
        assert_eq!(j.push(&parse(&one[0]).unwrap()), None);
        assert_eq!(j.push(&parse(&two[0]).unwrap()), None);
        assert!(std::mem::take(&mut j.lost));
        assert_eq!(j.push(&parse(&two[1]).unwrap()), Some(frame(PART + 1, 2)));
        // A late part of frame 1 changes nothing.
        assert_eq!(j.push(&parse(&one[1]).unwrap()), None);
        assert!(!j.lost);
    }

    /// A whole frame skipped is a loss too, and the next frame still comes.
    #[test]
    fn a_skipped_frame_is_a_loss() {
        let mut j = Joiner::default();
        let one = split(&CALL, CAMERA, 1, &frame(10, 1));
        let three = split(&CALL, CAMERA, 3, &frame(10, 3));
        assert_eq!(j.push(&parse(&one[0]).unwrap()), Some(frame(10, 1)));
        assert_eq!(j.push(&parse(&three[0]).unwrap()), Some(frame(10, 3)));
        assert!(j.lost);
    }

    #[test]
    fn too_big_a_frame_is_not_sent() {
        assert!(split(&CALL, SCREEN, 1, &frame(PART * 256, 0)).is_empty());
        assert!(parse(&[VIDEO; 15]).is_none());
    }

    #[test]
    fn keyframes_are_found() {
        assert!(is_key(&[0, 0, 0, 1, 0x67, 1, 2]));
        assert!(is_key(&[0, 0, 1, 0x65]));
        assert!(!is_key(&[0, 0, 0, 1, 0x41, 9]));
    }

    /// The relay cap (V6) and the screen's two rates.
    #[test]
    fn relays_cap_at_720p() {
        let q = Quality::screen(30).relayed();
        assert_eq!((q.width, q.bits, q.fps), (1280, 1_500_000, 30));
        assert_eq!(Quality::screen(20).fps, 15);
    }
}
