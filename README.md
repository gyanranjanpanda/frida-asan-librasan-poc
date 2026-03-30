# Frida-ASAN → librasan Integration (GSoC 2026 PoC)

This repository contains a **Phase 1 proof-of-concept (PoC)** for integrating
Frida-ASAN with the new `librasan` infrastructure in AFL++.

## 📌 Context

This PoC is part of my GSoC 2026 proposal:
**"Reimplement Frida-ASAN using librasan"**

The goal is to eliminate duplicate ASAN logic between:
- `libafl_frida/src/asan/`
- `libafl_asan/` (librasan)

## ⚙️ What this PoC implements

This file demonstrates **Phase 1 (Allocator + Tracking + Shadow glue layer)**:

- `FridaShadow`
  - Implements `librasan::Shadow`
  - Preserves Frida's bitmask encoding
  - Compatible with existing Stalker dynasm fast-path

- `FridaTracking`
  - Wraps `GuestFastTracking`
  - Adds `AllocationMetadata` for error reporting
  - Supports UAF + OOB detection

- Trait-based integration:
  - `Shadow`
  - `Tracking`

## 🧪 Tests included

- Metadata preservation after free
- Double-free detection
- Zero-length allocation rejection
- Tracking conflicts
- OOB lookup (`find_containing`)
- Backtrace configuration behavior

## ⚠️ Scope

This is a **PoC, not a full implementation**.

- Focus: validating **architecture + API compatibility**
- Not included:
  - Full shadow encoding bridge (Phase 2)
  - Complete hook integration
  - Full error model replacement

## 🧠 Key design decision

Frida shadow encoding is preserved in memory.

- Fast path (Stalker dynasm) → unchanged
- Slow path (trait calls) → encoding-aware

This avoids performance regression.

## 📄 Related Proposal

See full proposal for:
- phased execution plan
- risk mitigation
- testing strategy
- performance considerations

---

Author: Gyan Ranjan Panda
GitHub: https://github.com/gyanranjanpanda
