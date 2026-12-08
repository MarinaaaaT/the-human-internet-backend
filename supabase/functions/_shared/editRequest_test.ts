import { assertEquals } from "jsr:@std/assert@1";
import { parseEditRequest } from "./editRequest.ts";

const PHOTO = "0b4c6f4e-2f53-4a8e-9a1c-7d1e2f3a4b5c";
const body = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));

Deno.test("accepts a photo and any subset of the known adjustments", () => {
  assertEquals(
    parseEditRequest(body({ photo_id: PHOTO, adjustments: { contrast: 12, tint: -100 } })),
    { photoID: PHOTO, adjustments: { contrast: 12, tint: -100 } },
  );
  // All zero is a revert to the unedited photo, not an error.
  assertEquals(
    parseEditRequest(body({ photo_id: PHOTO, adjustments: {} })),
    { photoID: PHOTO, adjustments: {} },
  );
});

Deno.test("refuses anything the Lambda wouldn't sign", () => {
  for (
    const bad of [
      { photo_id: PHOTO, adjustments: { contrast: 101 } },
      { photo_id: PHOTO, adjustments: { contrast: 1.5 } },
      { photo_id: PHOTO, adjustments: { contrast: "12" } },
      { photo_id: PHOTO, adjustments: { sharpness: 3 } },
      { photo_id: PHOTO, adjustments: [] },
      { photo_id: PHOTO },
      { photo_id: PHOTO.toUpperCase(), adjustments: {} },
      { photo_id: "../other-user/photo", adjustments: {} },
      { photo_id: PHOTO, adjustments: {}, storage_path: "x" },
      null,
      [],
    ]
  ) {
    assertEquals(parseEditRequest(body(bad)), null, JSON.stringify(bad));
  }
  assertEquals(parseEditRequest(new Uint8Array([0xff, 0xd8, 0xff])), null, "a JPEG");
});
