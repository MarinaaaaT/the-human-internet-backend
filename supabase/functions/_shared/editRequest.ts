// The body of a `sign-photo` edit request (`X-Edit-Pipeline: adjust-v1`):
// which photo, and the colour adjustments the user made to it in the app's
// editor. JSON, so the App Attest assertion over the body covers both.
//
//   { "photo_id": "<uuid>", "adjustments": { "contrast": 12, ... } }
//
// Checked strictly here and again by the Lambda (`adjustments.rs`): a key
// neither knows is an edit nobody would make, and the manifest must never be
// signed as though it had been. Mirrored by `PhotoAdjustments` in the app's
// `Models.swift`.

/// In the order the Lambda applies them.
export const ADJUSTMENT_KEYS = [
  "exposure",
  "brightness",
  "contrast",
  "saturation",
  "warmth",
  "tint",
] as const;

export type AdjustmentKey = typeof ADJUSTMENT_KEYS[number];
export type Adjustments = Partial<Record<AdjustmentKey, number>>;

/// Values run from -LIMIT to LIMIT, whole numbers; 0 is no change.
export const ADJUSTMENT_LIMIT = 100;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type EditRequest = { photoID: string; adjustments: Adjustments };

/// The request, or null if the body is anything else: not JSON, extra keys,
/// a photo id that isn't a lowercase UUID, or an adjustment that's unknown,
/// fractional or out of range.
export function parseEditRequest(body: Uint8Array): EditRequest | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  if (!Object.keys(parsed).every((key) => key === "photo_id" || key === "adjustments")) return null;

  const photoID = parsed.photo_id;
  if (typeof photoID !== "string" || !UUID_PATTERN.test(photoID)) return null;

  const raw = parsed.adjustments;
  if (!isPlainObject(raw)) return null;
  const adjustments: Adjustments = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!(ADJUSTMENT_KEYS as readonly string[]).includes(key)) return null;
    if (
      typeof value !== "number" || !Number.isInteger(value) ||
      Math.abs(value) > ADJUSTMENT_LIMIT
    ) {
      return null;
    }
    adjustments[key as AdjustmentKey] = value;
  }
  return { photoID, adjustments };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
