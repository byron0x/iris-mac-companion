import SwiftUI
import AppKit
import IRISCore

// The window's frame: the strip with the window buttons and "powered by HANS Society", and the bar of the web app.

enum BrandImages {
    static let avatar: NSImage? = Bundle.main.url(forResource: "IRISAvatar", withExtension: "jpg").flatMap(NSImage.init(contentsOf:))
    static let hans: NSImage? = Bundle.main.url(forResource: "HANSIcon", withExtension: "png").flatMap(NSImage.init(contentsOf:))
    /// The app's own icon file, the picture a person drags into Full Disk Access.
    static let appIcon: NSImage? = Bundle.main.url(forResource: "IRIS", withExtension: "icns").flatMap(NSImage.init(contentsOf:))
}

/// The top strip. The window buttons sit at its left; it can drag the window like a title bar.
struct TopStrip: View {
    @Environment(\.palette) private var palette
    @Environment(\.isRendering) private var rendering
    var body: some View {
        ZStack {
            if !rendering { WindowDragArea() }
            if rendering { FakeWindowButtons().frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 20) }
            PoweredByHANS()
        }
    }
}

struct PoweredByHANS: View {
    @Environment(\.palette) private var palette
    var size: CGFloat = 22
    var onSheet = false
    var body: some View {
        Button { NSWorkspace.shared.open(URL(string: "https://joinhans.io")!) } label: {
            HStack(spacing: 8) {
                Text("powered by").iris(.body, 13).foregroundStyle(onSheet ? palette.soft : palette.lav)
                if let icon = BrandImages.hans {
                    Image(nsImage: icon).resizable().interpolation(.high).frame(width: size, height: size)
                        .clipShape(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous).strokeBorder(Color(red: 160 / 255, green: 186 / 255, blue: 1).opacity(0.6), lineWidth: 1.5))
                        .shadow(color: Color(red: 64 / 255, green: 108 / 255, blue: 1).opacity(0.55), radius: 9)
                }
                Text("HANS Society").iris(.display, 15, .semibold, tracking: -0.01).foregroundStyle(onSheet ? palette.ink : .white)
            }
            .frame(minHeight: 28).contentShape(Rectangle())
        }
        .quietButton(8)
        .environment(\.surface, onSheet ? .sheet : .scene)
        .accessibilityLabel("Powered by HANS Society")
        .accessibilityAddTraits(.isLink)
        .accessibilityHint("Opens the HANS Society website")
    }
}

/// The bar: IRIS on the left, the four sections in the middle with her two bars of light under the current one,
/// the account on the right.
struct NavBar: View {
    @Environment(\.palette) private var palette
    @Environment(\.isRendering) private var rendering
    @Environment(\.irisReduceMotion) private var still
    @ObservedObject var router: AppRouter
    let account: AccountState
    var connect: () -> Void = {}
    var unlock: () -> Void = {}
    @Namespace private var beam

    var body: some View {
        ZStack {
            HStack(spacing: 12) {
                brand
                Spacer(minLength: 12)
                accountControl
            }
            HStack(spacing: 0) { ForEach(AppSection.allCases) { link($0) } }
        }
        .padding(.leading, 12).padding(.trailing, 10)
        .frame(height: 60)
        .background(barBackground)
        .environment(\.surface, .scene)
    }

    private var barBackground: some View {
        let shape = RoundedRectangle(cornerRadius: 20, style: .continuous)
        return ZStack {
            if !rendering { shape.fill(.ultraThinMaterial).environment(\.colorScheme, .dark) }
            shape.fill(palette.deep.opacity(rendering ? 0.94 : 0.84))
        }
        .overlay(rendering ? nil : WindowDragArea().clipShape(shape))
        .shadow(color: Color(red: 5 / 255, green: 0, blue: 40 / 255).opacity(0.45), radius: 14, y: 10)
    }

    private var brand: some View {
        Button { withAnimation(still ? nil : .iris()) { router.section = .scan } } label: {
            HStack(spacing: 11) {
                if let avatar = BrandImages.avatar {
                    Image(nsImage: avatar).resizable().interpolation(.high).scaledToFill()
                        .frame(width: 40, height: 40).clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                Text("IRIS").iris(.display, 19, .semibold, tracking: 0.16).foregroundStyle(.white)
            }.contentShape(Rectangle())
        }
        .quietButton(12)
        .accessibilityLabel("IRIS, go to Scan")
    }

    private func link(_ section: AppSection) -> some View {
        NavLink(title: section.title, selected: router.section == section) {
            withAnimation(still ? nil : .iris()) { router.section = section }
        } beam: {
            if router.section == section {
                BeamOfLight().matchedGeometryEffect(id: "beam", in: beam)
            }
        }
    }

    @ViewBuilder private var accountControl: some View {
        switch account {
        case .notConnected:
            Button("Connect", action: connect).irisButton(.white, .small)
                .help("Connect your IRIS account")
        case .locked:
            Button(action: unlock) { Label("Unlock", systemImage: "lock") }.irisButton(.line, .small)
                .help("Unlock your saved review")
        case .connected(let plan, let watching):
            Button { withAnimation(still ? nil : .iris()) { router.section = .settings } } label: {
                HStack(spacing: 8) {
                    if watching { Circle().fill(Color(hex: 0x74e0b6)).frame(width: 8, height: 8).shadow(color: Color(hex: 0x74e0b6), radius: 4) }
                    Text(watching ? plan + " · Watching" : plan)
                }
            }
            .irisButton(.line, .small)
            .accessibilityLabel(watching ? "\(plan) plan, watching for changes. Open settings" : "\(plan) plan. Open settings")
        }
    }
}

enum AccountState: Equatable {
    case notConnected, locked
    case connected(plan: String, watching: Bool)

    @MainActor init(_ model: CompanionModel) {
        if model.keychainLocked { self = .locked; return }
        guard model.connected else { self = .notConnected; return }
        let pro = model.access?.unlimited == true || model.access?.plan == "pro" || model.access?.plan == "god_mode"
        self = .connected(plan: model.access == nil ? "Connected" : pro ? "Pro" : "Free", watching: model.watchState.status == "watching")
    }
}

private struct NavLink<Beam: View>: View {
    @Environment(\.palette) private var palette
    let title: String
    let selected: Bool
    let action: () -> Void
    @ViewBuilder let beam: () -> Beam
    @State private var hovering = false
    var body: some View {
        Button(action: action) {
            Text(title).iris(.body, 15.5, .medium)
                .foregroundStyle(selected || hovering ? .white : palette.lav)
                .padding(.horizontal, 15)
                .frame(height: 60)
                .overlay(alignment: .bottom) { beam().padding(.horizontal, 15).padding(.bottom, 9) }
                .contentShape(Rectangle())
        }
        .quietButton(10)
        .onHover { hovering = $0 }
        .accessibilityAddTraits(selected ? [.isSelected] : [])
        .accessibilityHint(selected ? "" : "Shows \(title)")
    }
}

/// `.nav-beam`: two parallel bars of white light, 6 pt tall, with a glow.
struct BeamOfLight: View {
    var body: some View {
        VStack(spacing: 0) { Rectangle().frame(height: 2); Spacer(minLength: 0); Rectangle().frame(height: 2) }
            .foregroundStyle(.white)
            .frame(height: 6)
            .clipShape(RoundedRectangle(cornerRadius: 3))
            .shadow(color: .white.opacity(0.55), radius: 7)
            .accessibilityHidden(true)
    }
}

/// Lets the strip and the bar's empty space move the window, and double-click do what the Mac's setting says.
struct WindowDragArea: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { DragView() }
    func updateNSView(_ view: NSView, context: Context) {}
    private final class DragView: NSView {
        override var mouseDownCanMoveWindow: Bool { true }
        override func mouseDown(with event: NSEvent) {
            if event.clickCount == 2 {
                let action = UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick") ?? "Maximize"
                if action == "Minimize" { window?.performMiniaturize(nil) } else if action != "None" { window?.performZoom(nil) }
                return
            }
            window?.performDrag(with: event)
        }
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    }
}

/// Only in pictures from `--render-screens`, where the real window buttons are not drawn.
private struct FakeWindowButtons: View {
    var body: some View {
        HStack(spacing: 8) {
            ForEach([0xff5f57, 0xfebc2e, 0x28c840], id: \.self) { Circle().fill(Color(hex: UInt32($0))).frame(width: 12, height: 12) }
        }
    }
}

/// Sets what SwiftUI cannot: the window's own colour while resizing, no tabs, the smallest size.
struct WindowConfigurator: NSViewRepresentable {
    let background: NSColor
    func makeNSView(context: Context) -> NSView { Probe(background: background) }
    func updateNSView(_ view: NSView, context: Context) { (view as? Probe)?.background = background; (view as? Probe)?.apply() }
    private final class Probe: NSView {
        var background: NSColor
        init(background: NSColor) { self.background = background; super.init(frame: .zero) }
        required init?(coder: NSCoder) { fatalError() }
        override func viewDidMoveToWindow() { super.viewDidMoveToWindow(); apply() }
        func apply() {
            guard let window else { return }
            window.backgroundColor = background
            window.titlebarAppearsTransparent = true
            window.tabbingMode = .disallowed
            window.minSize = Metrics.minimum
            window.isMovableByWindowBackground = false
        }
    }
}

/// The small card that says what just happened (`#toast`).
struct Toast: View {
    @Environment(\.palette) private var palette
    let text: String
    var body: some View {
        Text(text).iris(.body, 15.5, .semibold).foregroundStyle(palette.ink)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 20).padding(.vertical, 15)
            .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(palette.card))
            .shadow(color: Color(red: 12 / 255, green: 0, blue: 80 / 255).opacity(0.45), radius: 20, y: 14)
            .frame(maxWidth: 560)
            .accessibilityAddTraits(.updatesFrequently)
    }
}
