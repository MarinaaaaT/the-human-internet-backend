-- Photo editing: the colour adjustments a photo was last saved with, and the
-- `edit_mode` flag that offers the editor.
--
-- Not a tracked migration (see CLAUDE.md → Database); the record of what to
-- apply, once. Purely additive. Apply before switching `edit_mode` on: the
-- app writes this column when it saves an edit.

-- What the photo at `storage_path` was made with, relative to its signed
-- capture in `photo-originals`: `{ "contrast": 12, ... }`, ruler values from
-- -100 to 100, any subset of the six known keys. NULL = never edited (or
-- edited back to nothing).
--
-- **Claims nothing.** The owner writes it with the rest of the row, so it's
-- only what the editor opens at. The record of what was done to a photo is
-- its C2PA manifest, which `sign-photo`'s edit pipeline signs from the same
-- values, server-side. Unread by any RPC; older builds never send it.
--
-- Mirrored by `PhotoAdjustments` in the app's Models.swift, by
-- `_shared/editRequest.ts` and by the signing Lambda's `adjustments.rs`. The
-- app decodes this leniently, because it's read during sign-in.
create or replace function public.is_valid_photo_adjustments(p jsonb)
returns boolean
language sql
immutable
as $$
  -- CASE rather than AND/OR, which Postgres doesn't promise to
  -- short-circuit: `jsonb_each` throws on a non-object, `::numeric` on a
  -- non-number.
  select case
    when jsonb_typeof(p) <> 'object' then false
    else not exists (
      select 1
      from jsonb_each(p) as e(key, value)
      where case
        when e.key not in ('exposure', 'brightness', 'contrast', 'saturation', 'warmth', 'tint') then true
        when jsonb_typeof(e.value) <> 'number' then true
        else e.value::numeric <> trunc(e.value::numeric) or abs(e.value::numeric) > 100
      end
    )
  end;
$$;

alter table public.photos
  add column adjustments jsonb
  constraint photos_adjustments_check
    check (adjustments is null or public.is_valid_photo_adjustments(adjustments));

-- On ⇒ photo detail offers Edit for the user's own photos that have a signed
-- capture. Read by the app only. Starts `off`: switch it on (Admin first)
-- once this file, the signing Lambda with `/edit`, and the `sign-photo` with
-- the edit pipeline are all deployed — before that a save fails and the
-- editor says so, but nothing is published.
insert into public.feature_flags (key, audience)
values ('edit_mode', 'off')
on conflict (key) do nothing;
