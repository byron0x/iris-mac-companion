// Copyright © 2026 HANS Society Foundation. GPL-3.0-only.
// Runs before iris-stage.js (an exact copy from the web app). That script restarts the light in the shape the
// tab last showed, but when that is this page's own shape (a reload) it never loads the points and draws a dot.
// The extension's pages gain nothing from carrying the shape over, so each one starts fresh.
try { sessionStorage.removeItem('iris-light'); } catch { /* storage off: nothing was carried over either */ }
