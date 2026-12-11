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
