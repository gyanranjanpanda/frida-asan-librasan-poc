# Notes

## What this PoC proves

- Frida allocator logic can be routed through `DefaultFrontend`
- `GuestFastTracking` can replace BTreeMap-based tracking
- Shadow trait can wrap Frida encoding without breaking Stalker

## Known limitations

- Shadow poisoning logic simplified (alignment edge cases)
- No multi-thread validation yet
- Error mapping partial

## Next steps (Phase 2)

- Implement encoding bridge (bitmask ↔ partial-byte)
- Replace map_to_shadow! with ShadowLayout
