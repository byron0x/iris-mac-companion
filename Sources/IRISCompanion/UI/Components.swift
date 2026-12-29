import SwiftUI
import AppKit

// The web app's components (iris-light.css: buttons, tags, icons, (i) tips, the visor, rows, folds), made native.

/// The web's `--ease`, cubic-bezier(.2,.7,.2,1).
extension Animation {
    static func iris(_ duration: Double = 0.55) -> Animation { .timingCurve(0.2, 0.7, 0.2, 1, duration: duration) }
}

/// Where a control sits: on the violet scene (white text, the sun focus ring) or on the sheet (ink, the link ring).
enum Surface { case scene, sheet }
private struct SurfaceKey: EnvironmentKey { static let defaultValue = Surface.sheet }
extension EnvironmentValues { var surface: Surface { get { self[SurfaceKey.self] } set { self[SurfaceKey.self] = newValue } } }

private struct ReduceMotionKey: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues {
    /// Reduce Motion from System Settings, or true while rendering a still picture.
    var irisReduceMotion: Bool { get { self[ReduceMotionKey.self] } set { self[ReduceMotionKey.self] = newValue } }
}

// MARK: - Focus ring

/// A real focus ring like the web's `:focus-visible`: 2 pt, 3 pt away, sun on the scene and the link colour on the sheet.
struct FocusRing: ViewModifier {
    @Environment(\.isFocused) private var focused
    @Environment(\.surface) private var surface
    @Environment(\.palette) private var palette
    let radius: CGFloat
    func body(content: Content) -> some View {
        content.overlay(
            RoundedRectangle(cornerRadius: radius + 3, style: .continuous)
                .strokeBorder(surface == .scene ? palette.sun : palette.link, lineWidth: 2)
                .padding(-5).opacity(focused ? 1 : 0).allowsHitTesting(false))
    }
}
extension View {
    func focusRing(_ radius: CGFloat) -> some View { modifier(FocusRing(radius: radius)) }
    /// Our ring replaces the system's where macOS lets us turn its own off.
    @ViewBuilder func ownFocusRing() -> some View {
        if #available(macOS 14.0, *) { self.focusEffectDisabled() } else { self }
    }
}

// MARK: - Buttons

enum ButtonKind { case white, solid, line }
enum ButtonSize { case regular, big, small
    var height: CGFloat { self == .big ? 58 : self == .small ? 42 : 46 }
    var radius: CGFloat { self == .big ? 16 : self == .small ? 11 : 13 }
    var padding: CGFloat { self == .big ? 28 : self == .small ? 15 : 20 }
    var font: CGFloat { self == .big ? 18 : self == .small ? 15 : 16 }
}

struct IrisButtonStyle: ButtonStyle {
    var kind: ButtonKind = .solid
    var size: ButtonSize = .regular
    var wide = false
    func makeBody(configuration: Configuration) -> some View { IrisButtonBody(configuration: configuration, kind: kind, size: size, wide: wide) }
}

private struct IrisButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let kind: ButtonKind, size: ButtonSize, wide: Bool
    @Environment(\.palette) private var palette
    @Environment(\.surface) private var surface
    @Environment(\.isEnabled) private var enabled
    @Environment(\.irisReduceMotion) private var still
    @State private var sweep: CGFloat = -0.3
    @State private var hovering = false

    private var fill: Color {
        switch kind {
        case .white: return .white
        case .solid: return palette.violet
        case .line: return hovering ? (surface == .scene ? palette.glass : palette.wash) : .clear
        }
    }
    private var ink: Color {
        switch kind {
        case .white: return palette.night
        case .solid: return .white
        case .line: return surface == .scene ? .white : palette.ink
        }
    }
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size.radius, style: .continuous)
        configuration.label
            .iris(.body, size.font, .semibold)
            .lineLimit(1)
            .padding(.horizontal, size.padding)
            .frame(minHeight: size.height)
            .frame(maxWidth: wide ? .infinity : nil)
            .foregroundStyle(ink)
            .background(shape.fill(fill))
            .overlay(kind == .line ? shape.strokeBorder(surface == .scene ? palette.line : palette.rule, lineWidth: 1.5) : nil)
            .overlay(sweepMark.clipShape(shape))
            .contentShape(shape)
            .scaleEffect(configuration.isPressed && !still ? 0.975 : 1)
            .animation(.iris(0.2), value: configuration.isPressed)
            .opacity(enabled ? 1 : 0.5)
            .focusRing(size.radius)
            .onHover { inside in
                hovering = inside && enabled
                guard inside, enabled, !still else { return }
                sweep = -0.3
                withAnimation(.easeOut(duration: 0.65)) { sweep = 1.15 }
            }
    }
    /// The hover sweep: a slanted pair of lines that passes once across the button.
    private var sweepMark: some View {
        GeometryReader { box in
            Rectangle().fill(.clear)
                .overlay(HStack { Rectangle().frame(width: 2); Spacer(minLength: 0); Rectangle().frame(width: 2) })
                .frame(width: box.size.width * 0.22)
                .foregroundStyle(ink)
                .transformEffect(CGAffineTransform(a: 1, b: 0, c: -0.25, d: 1, tx: box.size.height * 0.125, ty: 0))
                .offset(x: box.size.width * sweep)
                .opacity(sweep > -0.3 && sweep < 1.15 ? 0.3 - 0.2 * Double(max(0, sweep)) : 0)
        }.allowsHitTesting(false)
    }
}

/// A button that draws only its label, like `.plain`, with the focus ring drawn from inside the button,
/// where `isFocused` is the button's own focus. A ring added outside a button never lights up.
struct QuietButtonStyle: ButtonStyle {
    var radius: CGFloat = 10
    func makeBody(configuration: Configuration) -> some View { QuietBody(configuration: configuration, radius: radius) }
}
private struct QuietBody: View {
    let configuration: ButtonStyleConfiguration
    let radius: CGFloat
    @Environment(\.isEnabled) private var enabled
    var body: some View {
        configuration.label
            .opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.5)
            .focusRing(radius)
    }
}

extension View {
    /// For buttons whose label is the whole design (nav links, the IRIS brand, disclosures, the (i)).
    func quietButton(_ radius: CGFloat = 10) -> some View { buttonStyle(QuietButtonStyle(radius: radius)).ownFocusRing() }
    func irisButton(_ kind: ButtonKind = .solid, _ size: ButtonSize = .regular, wide: Bool = false) -> some View {
        buttonStyle(IrisButtonStyle(kind: kind, size: size, wide: wide)).ownFocusRing()
    }
}

/// A text link with a 44 pt target, underlined on hover, like `.link`.
struct LinkStyle: ButtonStyle {
    var tone: LinkTone = .ink
    enum LinkTone { case ink, soft, link, danger }
    func makeBody(configuration: Configuration) -> some View { LinkBody(configuration: configuration, tone: tone) }
}
private struct LinkBody: View {
    let configuration: ButtonStyleConfiguration
    let tone: LinkStyle.LinkTone
    @Environment(\.palette) private var palette
    @Environment(\.surface) private var surface
    @Environment(\.isEnabled) private var enabled
    @State private var hovering = false
    var body: some View {
        let color: Color = surface == .scene ? (tone == .soft ? palette.lav : .white) :
            tone == .soft ? (hovering ? palette.ink : palette.soft) : tone == .link ? palette.link : tone == .danger && hovering ? palette.red : tone == .danger ? palette.soft : palette.ink
        configuration.label
            .iris(.body, 16, .semibold)
            .foregroundStyle(color)
            .underline(hovering || tone == .danger, color: tone == .danger && !hovering ? palette.mark : color)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            .opacity(enabled ? (configuration.isPressed ? 0.7 : 1) : 0.5)
            .focusRing(8)
            .onHover { hovering = $0 && enabled }
    }
}
extension View {
    func irisLink(_ tone: LinkStyle.LinkTone = .ink) -> some View { buttonStyle(LinkStyle(tone: tone)).ownFocusRing() }
}

// MARK: - Tags, icons

enum Tone { case neutral, bad, warn, ok, quiet }
extension Palette {
    func back(_ tone: Tone) -> Color { tone == .bad ? redbg : tone == .warn ? amberbg : tone == .ok ? greenbg : tone == .quiet ? rule : wash }
    func fore(_ tone: Tone) -> Color { tone == .bad ? red : tone == .warn ? amber : tone == .ok ? green : tone == .quiet ? soft : link }
}

/// A status always comes with a word: the colour alone never carries it.
struct Tag: View {
    @Environment(\.palette) private var palette
    let text: String
    var tone: Tone = .neutral
    init(_ text: String, _ tone: Tone = .neutral) { self.text = text; self.tone = tone }
    var body: some View {
        Text(text).iris(.body, 14, .semibold).lineLimit(1)
            .padding(.horizontal, 11).frame(minHeight: 28)
            .foregroundStyle(palette.fore(tone))
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(palette.back(tone)))
            .fixedSize()
    }
}

struct Ico: View {
    @Environment(\.palette) private var palette
    let symbol: String
    var tone: Tone = .neutral
    init(_ symbol: String, _ tone: Tone = .neutral) { self.symbol = symbol; self.tone = tone }
    var body: some View {
        Image(systemName: symbol).font(.system(size: 19, weight: .regular))
            .foregroundStyle(palette.fore(tone))
            .frame(width: 44, height: 44)
            .background(RoundedRectangle(cornerRadius: 13, style: .continuous).fill(palette.back(tone)))
            .accessibilityHidden(true)
    }
}

// MARK: - (i) tips

/// The web's (i): one short explanation, one click away. A native popover, so it works with the keyboard and VoiceOver.
struct InfoTip: View {
    @Environment(\.palette) private var palette
    @Environment(\.surface) private var surface
    let about: String
    let text: String
    @State private var open = false
    init(_ about: String, _ text: String) { self.about = about; self.text = text }
    var body: some View {
        Button { open.toggle() } label: {
            Text("i").font(Face.body.font(13, .semibold))
                .frame(width: 24, height: 24)
                .overlay(Circle().strokeBorder(lineWidth: 1.5))
                .contentShape(Circle().inset(by: -10))
                .opacity(open ? 1 : 0.75)
        }
        .quietButton(12)
        .foregroundStyle(surface == .scene ? palette.lav : palette.soft)
        .accessibilityLabel("About " + about)
        .popover(isPresented: $open, arrowEdge: .bottom) {
            Text(text).iris(.body, 14.5).lineSpacing(3)
                .fixedSize(horizontal: false, vertical: true)
                .frame(width: 290, alignment: .leading)
                .padding(.horizontal, 16).padding(.vertical, 13)
        }
    }
}

// MARK: - The visor: two bars of light

/// Her visor (`.device-visor`): two thin parallel bars. Filled to a fraction, or running while something is awaited.
struct Visor: View {
    @Environment(\.palette) private var palette
    @Environment(\.surface) private var surface
    @Environment(\.irisReduceMotion) private var still
    var fraction: Double?
    var height: CGFloat = 9
    var stroke: CGFloat = 2.5
    @State private var run = false
    var body: some View {
        GeometryReader { box in
            let lit = surface == .scene ? Color.white : palette.link
            let width = box.size.width * (fraction.map { min(1, max(0, $0)) } ?? 0.38)
            ZStack(alignment: .leading) {
                Bars(stroke: stroke).foregroundStyle(surface == .scene ? Color.white.opacity(0.2) : palette.rule)
                if width > 0 {
                    Bars(stroke: stroke).foregroundStyle(lit)
                        .frame(width: width)
                        .shadow(color: .white.opacity(surface == .scene ? 0.8 : 0), radius: surface == .scene ? 8 : 0)
                        .offset(x: fraction == nil && run ? box.size.width * 0.62 : 0)
                        .animation(fraction == nil ? .easeInOut(duration: 2.2).repeatForever(autoreverses: true) : .iris(0.9), value: run)
                        .animation(.iris(0.9), value: fraction)
                }
            }
        }
        .frame(height: height)
        .clipped()
        .onAppear { if fraction == nil && !still { run = true } }
        .accessibilityElement()
        .accessibilityLabel(fraction.map { "\(Int(($0 * 100).rounded())) percent" } ?? "In progress")
    }
}
private struct Bars: View {
    let stroke: CGFloat
    var body: some View { VStack(spacing: 0) { Rectangle().frame(height: stroke); Spacer(minLength: 0); Rectangle().frame(height: stroke) } }
}

/// The small bullet of the web's lists: two short parallel bars.
struct BarBullet: View {
    @Environment(\.palette) private var palette
    var body: some View {
        VStack(spacing: 2) { Rectangle().frame(width: 8, height: 1.5); Rectangle().frame(width: 8, height: 1.5) }
            .foregroundStyle(palette.mark).accessibilityHidden(true)
    }
}

// MARK: - Rows

/// A list in the web's way: a 1.5 pt ink line on top, hairlines between rows, no boxes.
struct RowList<Content: View>: View {
    @Environment(\.palette) private var palette
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        VStack(spacing: 0) {
            Rectangle().fill(palette.ink).frame(height: 1.5)
            content
        }
    }
}

/// One row: title, an optional quiet line, and what sits at the right.
struct InfoRow<Trailing: View>: View {
    @Environment(\.palette) private var palette
    let title: String
    var detail: String?
    var minHeight: CGFloat = 58
    let trailing: Trailing
    init(_ title: String, detail: String? = nil, minHeight: CGFloat = 58, @ViewBuilder trailing: () -> Trailing) {
        self.title = title; self.detail = detail; self.minHeight = minHeight; self.trailing = trailing()
    }
    var body: some View {
        HStack(alignment: .center, spacing: 18) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).iris(.body, 16.5, .semibold).foregroundStyle(palette.ink)
                if let detail { Text(detail).iris(.body, 15.5).foregroundStyle(palette.soft) }
            }.fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            trailing
        }
        .padding(.vertical, 12)
        .frame(minHeight: minHeight)
        .overlay(alignment: .bottom) { Rectangle().fill(palette.rule).frame(height: 1) }
        .accessibilityElement(children: .contain)
    }
}
extension InfoRow where Trailing == EmptyView {
    init(_ title: String, detail: String? = nil) { self.init(title, detail: detail) { EmptyView() } }
}

/// A fold (`.device-fold`): a quiet line that opens to more.
struct Fold<Content: View>: View {
    @Environment(\.palette) private var palette
    @Environment(\.irisReduceMotion) private var still
    let title: String
    @Binding var open: Bool
    let content: Content
    init(_ title: String, open: Binding<Bool>, @ViewBuilder content: () -> Content) { self.title = title; _open = open; self.content = content() }
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { withAnimation(still ? nil : .iris(0.32)) { open.toggle() } } label: {
                HStack(spacing: 8) {
                    Text(title)
                    Image(systemName: "chevron.down").font(.system(size: 12, weight: .semibold))
                        .rotationEffect(.degrees(open ? 180 : 0))
                }
            }
            .irisLink(.soft)
            .accessibilityValue(open ? "Open" : "Closed")
            if open { content.padding(.bottom, 12).transition(.opacity) }
        }
    }
}

/// A short note at the top of a sheet: something went wrong, or needs a hand.
struct Note: View {
    @Environment(\.palette) private var palette
    let text: String
    var tone: Tone = .warn
    var dismiss: (() -> Void)?
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(text).iris(.body, 16, .semibold).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let dismiss {
                Button(action: dismiss) { Image(systemName: "xmark").font(.system(size: 13, weight: .semibold)).frame(width: 28, height: 28).contentShape(Rectangle()) }
                    .quietButton(8).accessibilityLabel("Dismiss")
            }
        }
        .foregroundStyle(tone == .warn ? palette.amberink : palette.ink)
        .padding(.horizontal, 18).padding(.vertical, 14)
        .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(tone == .warn ? palette.amberbg : palette.wash))
    }
}

/// A switch for the sheet, drawn like the web's: violet when on. Still a real toggle for the keyboard and VoiceOver.
struct IrisToggle: View {
    let label: String
    @Binding var isOn: Bool
    var body: some View {
        Toggle(label, isOn: $isOn).toggleStyle(IrisSwitchStyle()).accessibilityLabel(label)
    }
}

struct IrisSwitchStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View { IrisSwitch(configuration: configuration) }
}
private struct IrisSwitch: View {
    let configuration: ToggleStyleConfiguration
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled
    @Environment(\.irisReduceMotion) private var still
    var body: some View {
        let on = configuration.isOn
        Button { withAnimation(still ? nil : .iris(0.25)) { configuration.isOn.toggle() } } label: {
            Capsule()
                .fill(on ? palette.violet : palette.edge)
                .frame(width: 46, height: 28)
                .overlay(alignment: on ? .trailing : .leading) {
                    Circle().fill(.white).frame(width: 22, height: 22).padding(3)
                        .shadow(color: .black.opacity(0.18), radius: 2, y: 1)
                }
                .contentShape(Capsule())
        }
        .quietButton(14)
        .opacity(enabled ? 1 : 0.5)
        .accessibilityValue(on ? "On" : "Off")
    }
}

/// A section heading on the sheet (`h3`: 23 pt, -0.022 em).
struct SheetTitle: View {
    @Environment(\.palette) private var palette
    let text: String
    var tip: (String, String)?
    init(_ text: String, tip: (String, String)? = nil) { self.text = text; self.tip = tip }
    var body: some View {
        HStack(spacing: 8) {
            Text(text).iris(.display, 23, .medium, tracking: -0.022).foregroundStyle(palette.ink)
                .accessibilityAddTraits(.isHeader)
            if let tip { InfoTip(tip.0, tip.1) }
        }
    }
}
