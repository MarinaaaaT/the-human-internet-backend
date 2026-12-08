//! The colour adjustments a user can make to a photo in the app's editor
//! (photo detail → Edit), applied here, server-side, to the signed capture.
//!
//! **Applied by the signer, not the app**, for the same reason the mark moved
//! here (see `watermark.rs`): the edited photo's manifest then records edits
//! this Lambda actually performed on a capture it had signed, rather than
//! pixels a client says it edited. The app sends only the numbers.
//!
//! **One shared definition, two implementations.** The app previews an edit
//! live with Core Image (`PhotoAdjustments.colorMatrix` in the app's
//! `Models.swift`), and what it previews has to be what this signs. So every
//! adjustment is an affine map of a pixel's encoded RGB values (0–1, in the
//! photo's own colour space, no linearising), they're composed into one 3×4
//! matrix in a fixed order, and the result is clamped once. Both sides build
//! that matrix with the same constants, and a test on each side pins the same
//! output for the same input (`a_shared_vector_matches_the_app`).
//!
//! Each value is a whole number from −100 to 100, the ruler's ticks; 0 is no
//! change. Change a constant here and you must change it in the app too.

use anyhow::{bail, Result};
use image::RgbImage;
use serde::{Deserialize, Serialize};

/// Values run from `-LIMIT` to `LIMIT`.
pub const LIMIT: i32 = 100;

/// Exposure at ±100 is ±1 stop: a gain of 2^(v/100).
const EXPOSURE_STOPS: f32 = 1.0;
/// Brightness at ±100 adds ±0.2 to every channel.
const BRIGHTNESS_OFFSET: f32 = 0.2;
/// Contrast at ±100 scales around mid-grey by 1 ± 0.5.
const CONTRAST_SCALE: f32 = 0.5;
/// Warmth at ±100 scales red up and blue down (or the reverse) by 15%.
const WARMTH_SCALE: f32 = 0.15;
/// Tint at ±100 scales green down (towards magenta) or up by 15%.
const TINT_SCALE: f32 = 0.15;
/// Rec. 709 luma — the same weights the mark's colour check uses.
const LUMA: [f32; 3] = [0.2126, 0.7152, 0.0722];

/// One photo's adjustments. Unknown keys are refused rather than ignored: a
/// key this Lambda doesn't know is an edit it wouldn't make, and the manifest
/// must not be signed as though it had.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Adjustments {
    pub exposure: i32,
    pub brightness: i32,
    pub contrast: i32,
    pub saturation: i32,
    pub warmth: i32,
    pub tint: i32,
}

/// A 3×4 affine colour matrix: `out[c] = Σ m[c][k]·in[k] + m[c][3]`.
pub type ColorMatrix = [[f32; 4]; 3];

const IDENTITY: ColorMatrix = [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.0, 0.0, 1.0, 0.0]];

impl Adjustments {
    /// In the order they're applied, which is also the order the app's
    /// editor lists them and the manifest describes them.
    pub fn named(&self) -> [(&'static str, i32); 6] {
        [
            ("exposure", self.exposure),
            ("brightness", self.brightness),
            ("contrast", self.contrast),
            ("saturation", self.saturation),
            ("warmth", self.warmth),
            ("tint", self.tint),
        ]
    }

    pub fn validate(&self) -> Result<()> {
        for (name, value) in self.named() {
            if !(-LIMIT..=LIMIT).contains(&value) {
                bail!("{name} must be between -{LIMIT} and {LIMIT}, got {value}");
            }
        }
        Ok(())
    }

    pub fn is_identity(&self) -> bool {
        self.named().iter().all(|(_, v)| *v == 0)
    }

    /// The adjustments made, as a manifest's `c2pa.color_adjustments`
    /// describes them: "Exposure +20, Contrast -5".
    pub fn description(&self) -> String {
        self.named()
            .iter()
            .filter(|(_, v)| *v != 0)
            .map(|(name, v)| {
                let mut title = name.to_string();
                title[..1].make_ascii_uppercase();
                format!("{title} {v:+}")
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Every adjustment composed into one matrix, in [`Self::named`]'s order.
    pub fn color_matrix(&self) -> ColorMatrix {
        let v = |x: i32| x as f32 / LIMIT as f32;
        let mut m = IDENTITY;

        let gain = (EXPOSURE_STOPS * v(self.exposure)).exp2();
        m = then(m, scale([gain; 3], 0.0));

        m = then(m, scale([1.0; 3], BRIGHTNESS_OFFSET * v(self.brightness)));

        let k = 1.0 + CONTRAST_SCALE * v(self.contrast);
        m = then(m, scale([k; 3], 0.5 * (1.0 - k)));

        let s = 1.0 + v(self.saturation);
        let mut saturation = IDENTITY;
        for (c, row) in saturation.iter_mut().enumerate() {
            for k in 0..3 {
                row[k] = (1.0 - s) * LUMA[k] + if c == k { s } else { 0.0 };
            }
        }
        m = then(m, saturation);

        let w = WARMTH_SCALE * v(self.warmth);
        m = then(m, scale([1.0 + w, 1.0, 1.0 - w], 0.0));

        let t = TINT_SCALE * v(self.tint);
        m = then(m, scale([1.0, 1.0 - t, 1.0], 0.0));

        m
    }

    /// Applies the adjustments to `rgb` in place. A no-op at identity, so an
    /// unedited photo's pixels are untouched.
    pub fn apply(&self, rgb: &mut RgbImage) {
        if self.is_identity() {
            return;
        }
        let m = self.color_matrix();
        for pixel in rgb.pixels_mut() {
            pixel.0 = apply_matrix(&m, pixel.0);
        }
    }
}

/// One pixel through `m`, clamped and rounded back to 8 bits.
pub fn apply_matrix(m: &ColorMatrix, rgb: [u8; 3]) -> [u8; 3] {
    let input = rgb.map(|c| c as f32 / 255.0);
    let mut out = [0u8; 3];
    for (c, row) in m.iter().enumerate() {
        let value = row[0] * input[0] + row[1] * input[1] + row[2] * input[2] + row[3];
        out[c] = (value.clamp(0.0, 1.0) * 255.0).round() as u8;
    }
    out
}

/// A per-channel scale plus the same offset on every channel.
fn scale(gains: [f32; 3], offset: f32) -> ColorMatrix {
    let mut m = IDENTITY;
    for c in 0..3 {
        m[c][c] = gains[c];
        m[c][3] = offset;
    }
    m
}

/// `first`, then `next`: the matrix applying both, `next ∘ first`.
fn then(first: ColorMatrix, next: ColorMatrix) -> ColorMatrix {
    let mut m = [[0.0; 4]; 3];
    for r in 0..3 {
        for c in 0..4 {
            let mut sum = (0..3).map(|k| next[r][k] * first[k][c]).sum::<f32>();
            if c == 3 {
                sum += next[r][3];
            }
            m[r][c] = sum;
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Adjustments {
        Adjustments { exposure: 50, brightness: -20, contrast: 30, saturation: -40, warmth: 25, tint: -10 }
    }

    #[test]
    fn identity_changes_nothing() {
        let m = Adjustments::default().color_matrix();
        for (r, row) in m.iter().enumerate() {
            for (c, value) in row.iter().enumerate() {
                let expected = if r == c { 1.0 } else { 0.0 };
                assert!((value - expected).abs() < 1e-6, "{m:?}");
            }
        }
        assert_eq!(apply_matrix(&m, [200, 100, 50]), [200, 100, 50]);
    }

    /// The same vector is pinned in the app's `PhotoAdjustmentsTests`, so the
    /// live preview and the signed photo can't drift apart.
    #[test]
    fn a_shared_vector_matches_the_app() {
        let m = sample().color_matrix();
        assert_eq!(apply_matrix(&m, [200, 100, 50]), [250, 145, 91]);
        assert_eq!(apply_matrix(&m, [10, 20, 30]), [0, 1, 10]);
        assert_eq!(apply_matrix(&m, [255, 255, 255]), [255, 255, 255]);
    }

    #[test]
    fn each_adjustment_moves_the_way_its_name_says() {
        let grey = [128, 128, 128];
        let run = |a: Adjustments| apply_matrix(&a.color_matrix(), grey);
        assert!(run(Adjustments { exposure: 100, ..Default::default() })[0] > 200);
        assert!(run(Adjustments { brightness: -100, ..Default::default() })[0] < 100);
        let warm = run(Adjustments { warmth: 100, ..Default::default() });
        assert!(warm[0] > warm[2]);
        let magenta = run(Adjustments { tint: 100, ..Default::default() });
        assert!(magenta[1] < magenta[0]);
        let red = [200, 50, 50];
        let grey_red = apply_matrix(&Adjustments { saturation: -100, ..Default::default() }.color_matrix(), red);
        assert_eq!(grey_red[0], grey_red[1]);
        let flat = apply_matrix(&Adjustments { contrast: -100, ..Default::default() }.color_matrix(), [255, 255, 255]);
        assert!(flat[0] < 255);
    }

    #[test]
    fn values_out_of_range_are_refused() {
        assert!(sample().validate().is_ok());
        assert!(Adjustments { contrast: 101, ..Default::default() }.validate().is_err());
        assert!(Adjustments { tint: -101, ..Default::default() }.validate().is_err());
    }

    #[test]
    fn unknown_keys_are_refused_and_missing_ones_are_zero() {
        let parsed: Adjustments = serde_json::from_str(r#"{"contrast": 12}"#).unwrap();
        assert_eq!(parsed, Adjustments { contrast: 12, ..Default::default() });
        assert!(serde_json::from_str::<Adjustments>(r#"{"sharpness": 12}"#).is_err());
        assert!(serde_json::from_str::<Adjustments>(r#"{"contrast": 1.5}"#).is_err());
    }

    #[test]
    fn description_lists_only_what_changed() {
        assert_eq!(
            Adjustments { exposure: 20, contrast: -5, ..Default::default() }.description(),
            "Exposure +20, Contrast -5"
        );
        assert!(Adjustments::default().is_identity());
    }
}
