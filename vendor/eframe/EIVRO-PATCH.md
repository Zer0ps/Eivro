# Eivro desktop rendering changes

Base: the unmodified crates.io `eframe 0.33.3` package, SHA-256
`457481173e6db5ca9fa2be93a58df8f4c7be639587aeb4853b526c6cf87db4e6`.
Upstream MIT/Apache-2.0 licenses are retained.

The Windows event loop in `src/native/run.rs` includes two upstream fixes.

- Process explicitly requested updates for hidden/minimized windows, which do
  not receive Windows paint events. This lets a tray action show the window.
- Request redraw without entering a busy poll, and explicitly return to a
  sleeping event loop after the last scheduled update.

These are backports of the behavior documented in upstream issues
[5229](https://github.com/emilk/egui/issues/5229) / PR 7905 and
[8326](https://github.com/emilk/egui/issues/8326) / PR 8398.

Eivro additionally enables the `eivro-windows-ui` feature on its Windows WGPU
build. Its widgets use absolute pointer positions. The WGPU backend opts out
of raw device notifications and continues processing ordinary window events.
On a DXGI software adapter only, it compares the root window's shapes and
surface parameters after egui has processed the input. Matching output can
reuse the DWM image. Damaged windows, changed textures, screenshots and
externally painted content use the full render path. An unsuccessful surface
acquisition invalidates the saved frame. See the [Win32 WM_PAINT remarks](https://learn.microsoft.com/en-us/windows/win32/gdi/wm-paint).

On upgrade, review the event loop backports separately from the software GPU
optimization. Run `cargo test --test windows_paint` in the Eivro checkout.

Runtime regression: in an installed Windows build, connect, hide to tray,
leave idle for 30 seconds, reopen using the tray and a second launch, then quit.
Verify bounded CPU use, pending connection events and normal network cleanup.


On Linux the optional `eivro-x11-ui` feature uses absolute cursor input on X11.
With a Mesa software renderer, application redraw requests are coalesced in
the event loop before it sleeps. Egui still processes input and platform
output. Pointer movement and the follow-up animation passes can reuse the
existing pixels only when the root shapes, surface, textures and commands
permit it. Hover colors change immediately on these adapters. Native redraws
such as an X11 Expose always paint, including during cursor movement.
Wayland and accelerated GL still use normal presentation.

Test with Xvfb and llvmpipe. Compare idle and pointer movement CPU time,
press controls, move over an open drawer, resize and cover/uncover the window.
The cache predicate is shared with the Windows tests.
