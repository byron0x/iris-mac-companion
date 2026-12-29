import SwiftUI
import AppKit
import MetalKit

/// Owns the light: which shape it holds, whether it scans, and when it may move at all.
/// It stops when the window is hidden or the light is scrolled away, and stands still with Reduce Motion,
/// Low Power Mode or a hot Mac. Without Metal it is a still picture.
@MainActor final class StageController: ObservableObject {
    let renderer: LightRenderer?
    @Published private(set) var failed = false
    @Published private(set) var still = false
    private var shape: StageShape = .iris
    private var scanning = false
    private var windowVisible = true
    private var onScreen = true
    private var observers: [NSObjectProtocol] = []
    private weak var view: MTKView?

    init() {
        renderer = LightRenderer()
        failed = renderer == nil
        let center = NotificationCenter.default, workspace = NSWorkspace.shared.notificationCenter
        observers.append(workspace.addObserver(forName: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.update() } })
        observers.append(center.addObserver(forName: .NSProcessInfoPowerStateDidChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.update() } })
        observers.append(center.addObserver(forName: ProcessInfo.thermalStateDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.update() } })
        renderer?.onReady = { [weak self] in self?.update() }
        renderer?.prepare(first: shape)
        update()
    }
    deinit { observers.forEach { NotificationCenter.default.removeObserver($0); NSWorkspace.shared.notificationCenter.removeObserver($0) } }

    static var reduceMotion: Bool { NSWorkspace.shared.accessibilityDisplayShouldReduceMotion }

    func attach(_ view: MTKView) {
        self.view = view; renderer?.view = view
        update()
    }
    func show(_ next: StageShape, scanning nextScanning: Bool) {
        let changed = next != shape, finished = scanning && !nextScanning
        shape = next
        renderer?.show(next)
        if nextScanning != scanning { scanning = nextScanning; renderer?.scan(nextScanning) }
        if (changed && !nextScanning) || finished { renderer?.pulse() }
        update()
    }
    func pulse() { renderer?.pulse(); update() }
    /// The light's place in the stage view, top-left origin, moved with the scroll position.
    func place(_ slot: CGRect, visibleTop: CGFloat) {
        guard let renderer else { return }
        let moved = renderer.slot != slot
        renderer.slot = slot
        let nowOnScreen = slot.maxY > visibleTop + 20
        if nowOnScreen != onScreen { onScreen = nowOnScreen; update() }
        else if moved { renderer.redraw() }
    }
    func pointer(_ point: CGPoint?, in size: CGSize) {
        guard let renderer, size.width > 0, size.height > 0 else { return }
        renderer.pointer = point.map { SIMD2(Double($0.x / size.width) * 2 - 1, Double($0.y / size.height) * 2 - 1) } ?? .zero
    }
    func windowVisibility(_ visible: Bool) {
        guard visible != windowVisible else { return }
        windowVisible = visible; update()
    }

    private func update() {
        let thermal = ProcessInfo.processInfo.thermalState
        let nextStill = Self.reduceMotion || ProcessInfo.processInfo.isLowPowerModeEnabled || thermal == .serious || thermal == .critical
        if nextStill != still { still = nextStill }
        guard let renderer else { return }
        renderer.still = nextStill
        guard let view else { return }
        let run = renderer.ready && windowVisible && onScreen && !nextStill
        if view.isPaused == run {
            view.isPaused = !run
            view.enableSetNeedsDisplay = !run
        }
        if !run && windowVisible && onScreen { renderer.redraw() }
    }
}

/// The Metal view. Transparent, behind the scene's words, never taking clicks.
struct StageView: NSViewRepresentable {
    let controller: StageController
    func makeNSView(context: Context) -> MTKView {
        let view = PassThroughMTKView(frame: .zero, device: controller.renderer?.device)
        view.colorPixelFormat = .bgra8Unorm
        view.framebufferOnly = true
        view.clearColor = MTLClearColorMake(0, 0, 0, 0)
        view.layer?.isOpaque = false
        view.colorspace = CGColorSpace(name: CGColorSpace.sRGB)
        view.preferredFramesPerSecond = LightRenderer.movingRate
        view.isPaused = true
        view.enableSetNeedsDisplay = true
        view.autoResizeDrawable = true
        view.delegate = controller.renderer
        view.setAccessibilityElement(false)
        view.onVisibility = { [weak controller] visible in controller?.windowVisibility(visible) }
        controller.attach(view)
        return view
    }
    func updateNSView(_ view: MTKView, context: Context) {}
}

private final class PassThroughMTKView: MTKView {
    /// Called with false when the window is hidden, minimised or fully covered.
    var onVisibility: ((Bool) -> Void)?
    private var watched: NSWindow?
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
    override var acceptsFirstResponder: Bool { false }
    override var isOpaque: Bool { false }
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if let watched { NotificationCenter.default.removeObserver(self, name: NSWindow.didChangeOcclusionStateNotification, object: watched) }
        watched = window
        guard let window else { onVisibility?(false); return }
        NotificationCenter.default.addObserver(self, selector: #selector(occlusionChanged), name: NSWindow.didChangeOcclusionStateNotification, object: window)
        occlusionChanged()
    }
    @objc private func occlusionChanged() {
        guard let window else { return }
        onVisibility?(window.occlusionState.contains(.visible) && !window.isMiniaturized)
    }
}

/// Without Metal, or while drawing pictures without it: her portrait, softly lit, as the web does (`.no-gl .slot`).
struct StillLight: View {
    var body: some View {
        if let url = Bundle.main.resourceURL?.appendingPathComponent("Design/Stage/iris-light-portrait.jpg"), let image = NSImage(contentsOf: url) {
            Image(nsImage: image).resizable().scaledToFit()
                .blendMode(.screen)
                .mask(GeometryReader { box in
                    RadialGradient(stops: [.init(color: .black, location: 0), .init(color: .black, location: 0.62), .init(color: .clear, location: 1)],
                                   center: .center, startRadius: 0, endRadius: min(box.size.width, box.size.height) / 2)
                })
                .accessibilityHidden(true)
        }
    }
}
