//! Phones (Kojalytics, Dec 2026). Most visitors open the browser app from an ad on a phone, where the
//! desktop layout gets about 375 CSS pixels. On a phone-sized page (narrower than 700 or lower than
//! 500 CSS pixels, upright or sideways) the app zooms its interface out a little, so menus and
//! toolbars fit, and starts with its side panels closed, so the document has the width.
//! Computers and tablets see no change.

/// The browser window in CSS pixels.
fn css_size() -> Option<(f32, f32)> {
    let w = web_sys::window()?;
    Some((w.inner_width().ok()?.as_f64()? as f32, w.inner_height().ok()?.as_f64()? as f32))
}

/// The page is phone-sized: narrower than 700 or lower than 500 CSS pixels.
pub fn is_phone() -> bool {
    css_size().is_some_and(|(w, h)| w < 700.0 || h < 500.0)
}

/// The interface zoom for this page: 1 on a computer; on a phone the window's shorter side over 440,
/// between 0.8 and 1 (0.85 on a 375-pixel phone). The same upright and sideways.
pub fn zoom() -> f32 {
    match css_size() {
        Some((w, h)) if w < 700.0 || h < 500.0 => (w.min(h) / 440.0).clamp(0.8, 1.0),
        _ => 1.0,
    }
}

/// egui turns on drag-to-scroll only after it has seen a touch, so a phone's first swipe would
/// select or drag instead of scroll. On a touch-first device, tell it on the first frame.
pub fn announce_touch(raw: &mut egui::RawInput) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    if coarse() {
        raw.events.push(egui::Event::Touch {
            device_id: egui::TouchDeviceId(0),
            id: egui::TouchId(u64::MAX),
            phase: egui::TouchPhase::Cancel,
            pos: egui::Pos2::ZERO,
            force: None,
        });
    }
}

/// A phone or tablet: the main pointer is a finger.
fn coarse() -> bool {
    static COARSE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *COARSE.get_or_init(|| web_sys::window().and_then(|w| w.match_media("(pointer: coarse)").ok().flatten()).is_some_and(|m| m.matches()))
}

#[derive(Default)]
struct Gesture {
    touches: std::collections::BTreeMap<u64, egui::Pos2>,
    /// A finger's press, held back in case a second finger joins it (or, with swipes, until it
    /// is clearly a tap, a long press or a swipe).
    held: Vec<egui::Event>,
    held_since: Option<f64>,
    held_at: Option<egui::Pos2>,
    /// A one-finger swipe being turned into scrolling: where the finger was last.
    swipe: Option<egui::Pos2>,
    /// Two or more fingers are down: the pointer sits the gesture out until all are up.
    multi: bool,
    /// Where the pointer is pressed, once the press has gone through to the app.
    down: Option<egui::Pos2>,
}

thread_local! {
    static GESTURE: std::cell::RefCell<Gesture> = Default::default();
}

/// How long a finger's press waits for a second finger (seconds).
const HOLD: f64 = 0.09;
/// With swipes: a finger held this long without moving presses (then drags what is under it).
const LONG_PRESS: f64 = 0.35;
/// With swipes: a finger that moves this far (points) before then swipes.
const SLOP: f32 = 10.0;

/// Two fingers moving together scroll (sent on as wheel scrolling, which pans the canvas or list
/// under them), and the tool under the first finger never sees them: a finger's press waits
/// [`HOLD`] for a second finger before it reaches the app. egui's pinch zoom still sees the touches.
pub fn two_finger_pan(ctx: &egui::Context, raw: &mut egui::RawInput) {
    gestures(ctx, raw, false);
}

/// As [`two_finger_pan`], and one finger swipes too (scrolls), as in phone apps: a tap still taps,
/// and a long press, then a drag, drags what is under the finger.
pub fn swipe_scroll(ctx: &egui::Context, raw: &mut egui::RawInput) {
    gestures(ctx, raw, true);
}

fn gestures(ctx: &egui::Context, raw: &mut egui::RawInput, swipes: bool) {
    use egui::{Event, PointerButton};
    if !coarse() {
        return;
    }
    fn centroid(t: &std::collections::BTreeMap<u64, egui::Pos2>) -> egui::Pos2 {
        let sum = t.values().fold(egui::Vec2::ZERO, |s, p| s + p.to_vec2());
        (sum / t.len().max(1) as f32).to_pos2()
    }
    let wheel = |delta: egui::Vec2| Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta, phase: egui::TouchPhase::Move, modifiers: Default::default() };
    let is_pointer = |e: &Event| matches!(e, Event::PointerMoved(_) | Event::PointerButton { button: PointerButton::Primary, .. });
    let now = raw.time.unwrap_or(0.0);
    GESTURE.with_borrow_mut(|g| {
        let (before, keys_before) = (centroid(&g.touches), g.touches.keys().copied().collect::<Vec<_>>());
        for e in &raw.events {
            if let Event::Touch { id, phase, pos, .. } = e {
                match phase {
                    egui::TouchPhase::Start | egui::TouchPhase::Move => {
                        g.touches.insert(id.0, *pos);
                    }
                    egui::TouchPhase::End | egui::TouchPhase::Cancel => {
                        g.touches.remove(&id.0);
                    }
                }
            }
        }
        if g.touches.len() >= 2 && !g.multi {
            g.multi = true;
            g.held.clear();
            (g.held_since, g.held_at, g.swipe) = (None, None, None);
            // The press already went through (the second finger came late): let it go where it
            // is, after a nudge, so it ends as a drag rather than a tap on what lies under it.
            if let Some(p) = g.down.take() {
                raw.events.retain(|e| !is_pointer(e));
                raw.events.push(Event::PointerMoved(p + egui::vec2(8.0, 0.0)));
                raw.events.push(Event::PointerMoved(p));
                raw.events.push(Event::PointerButton { pos: p, button: PointerButton::Primary, pressed: false, modifiers: Default::default() });
                return;
            }
        }
        if g.multi {
            raw.events.retain(|e| !is_pointer(e));
            if g.touches.len() >= 2 {
                // The pointer hovers between the fingers, so what lies under them scrolls.
                let c = centroid(&g.touches);
                raw.events.push(Event::PointerMoved(c));
                let delta = c - before;
                if g.touches.keys().copied().eq(keys_before) && delta != egui::Vec2::ZERO {
                    raw.events.push(wheel(delta));
                }
            }
            if g.touches.is_empty() {
                g.multi = false;
            }
            return;
        }
        // A swipe under way: the pointer hovers along and the finger's moves scroll.
        if let Some(mut last) = g.swipe {
            let mut ended = g.touches.is_empty();
            let mut events = Vec::new();
            for e in std::mem::take(&mut raw.events) {
                match e {
                    Event::PointerMoved(p) => {
                        events.push(Event::PointerMoved(p));
                        if p != last {
                            events.push(wheel(p - last));
                        }
                        last = p;
                    }
                    Event::PointerButton { button: PointerButton::Primary, pressed, .. } => ended |= !pressed,
                    other => events.push(other),
                }
            }
            raw.events = events;
            g.swipe = (!ended).then_some(last);
            return;
        }
        if g.held_since.is_none()
            && let Some(pos) = raw.events.iter().find_map(|e| match e {
                Event::PointerButton { button: PointerButton::Primary, pressed: true, pos, .. } => Some(*pos),
                _ => None,
            })
        {
            (g.held_since, g.held_at) = (Some(now), Some(pos));
        }
        if let Some(since) = g.held_since {
            let (pointer, rest): (Vec<Event>, Vec<Event>) = std::mem::take(&mut raw.events).into_iter().partition(|e| is_pointer(e));
            g.held.extend(pointer);
            raw.events = rest;
            let released = g.held.iter().any(|e| matches!(e, Event::PointerButton { button: PointerButton::Primary, pressed: false, .. }));
            let start = g.held_at.unwrap_or_default();
            let moved_to = g.held.iter().rev().find_map(|e| if let Event::PointerMoved(p) = e { Some(*p) } else { None });
            if swipes
                && !released
                && let Some(p) = moved_to.filter(|p| p.distance(start) > SLOP)
            {
                // A swipe: scroll as far as the finger has gone; the app never sees a press.
                g.held.clear();
                (g.held_since, g.held_at, g.swipe) = (None, None, Some(p));
                raw.events.push(Event::PointerMoved(p));
                raw.events.push(wheel(p - start));
                return;
            }
            let wait = if swipes { LONG_PRESS } else { HOLD };
            if released || now - since >= wait {
                let mut events = std::mem::take(&mut g.held);
                events.append(&mut raw.events);
                raw.events = events;
                (g.held_since, g.held_at) = (None, None);
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64((wait - (now - since)).max(0.01)));
            }
        }
        for e in &raw.events {
            match e {
                Event::PointerButton { button: PointerButton::Primary, pressed, pos, .. } => g.down = pressed.then_some(*pos),
                Event::PointerMoved(p) if g.down.is_some() => g.down = Some(*p),
                _ => {}
            }
        }
    });
}
