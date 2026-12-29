import SwiftUI
import AppKit
import CoreText

// The look of the IRIS web app (app/docs/iris-light.md, app/public/iris-light.css), made native.
// Violet is IRIS talking (the scene); white, or night in dark, is your information (the sheet).
// Token names follow the CSS so the two can be compared line by line.

extension Color {
    init(hex: UInt32, opacity: Double = 1) {
        self.init(.sRGB, red: Double((hex >> 16) & 0xff) / 255, green: Double((hex >> 8) & 0xff) / 255, blue: Double(hex & 0xff) / 255, opacity: opacity)
    }
}

struct Palette: Equatable {
    var isDark: Bool
    // The scene: always violet and lit, text on it is white or lavender.
    var ground: Color, deep: Color, lav: Color, line: Color, glass: Color
    // The sheet.
    var paper: Color, card: Color, ink: Color, soft: Color, rule: Color, wash: Color, edge: Color, mark: Color
    var violet: Color, link: Color, bar: Color
    var amber: Color, amberbg: Color, amberink: Color, red: Color, redbg: Color, green: Color, greenbg: Color
    /// Text on things that stay white in both modes (the white button).
    let night = Color(hex: 0x170b42)
    let sun = Color(hex: 0xffc15c)

    static let light = Palette(isDark: false,
        ground: Color(hex: 0x2b1396), deep: Color(hex: 0x190a63), lav: Color(hex: 0xcdc1ff), line: .white.opacity(0.17), glass: .white.opacity(0.075),
        paper: .white, card: .white, ink: Color(hex: 0x170b42), soft: Color(hex: 0x5d5482), rule: Color(hex: 0xe7e2f5), wash: Color(hex: 0xf5f2ff), edge: Color(hex: 0xcfc6ea), mark: Color(hex: 0xb9aee2),
        violet: Color(hex: 0x4422d8), link: Color(hex: 0x4422d8), bar: Color(hex: 0xd9ceff),
        amber: Color(hex: 0x9a5200), amberbg: Color(hex: 0xffefd2), amberink: Color(hex: 0x5f3300), red: Color(hex: 0xc81f49), redbg: Color(hex: 0xffe6ec), green: Color(hex: 0x08704e), greenbg: Color(hex: 0xdbf6eb))
    static let dark = Palette(isDark: true,
        ground: Color(hex: 0x150a54), deep: Color(hex: 0x0d073b), lav: Color(hex: 0xcdc1ff), line: .white.opacity(0.17), glass: .white.opacity(0.075),
        paper: Color(hex: 0x0b0819), card: Color(hex: 0x221949), ink: Color(hex: 0xf3f0ff), soft: Color(hex: 0xaea5d2), rule: Color(hex: 0x2a2152), wash: Color(hex: 0x19123a), edge: Color(hex: 0x4a3f7c), mark: Color(hex: 0x7465b8),
        violet: Color(hex: 0x5d3ff2), link: Color(hex: 0xb4a6ff), bar: Color(hex: 0x40318c),
        amber: Color(hex: 0xffc36b), amberbg: Color(hex: 0x38270c), amberink: Color(hex: 0xffdca8), red: Color(hex: 0xff93a8), redbg: Color(hex: 0x431524), green: Color(hex: 0x74e0b6), greenbg: Color(hex: 0x0e3629))

    static func of(_ scheme: ColorScheme) -> Palette { scheme == .dark ? .dark : .light }
    /// The window's own background, matching `--ground`.
    var groundNS: NSColor { isDark ? NSColor(srgbRed: 0x15 / 255, green: 0x0a / 255, blue: 0x54 / 255, alpha: 1) : NSColor(srgbRed: 0x2b / 255, green: 0x13 / 255, blue: 0x96 / 255, alpha: 1) }
}

private struct PaletteKey: EnvironmentKey { static let defaultValue = Palette.light }
private struct TextScaleKey: EnvironmentKey { static let defaultValue: CGFloat = 1 }
private struct RenderingKey: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues {
    var palette: Palette { get { self[PaletteKey.self] } set { self[PaletteKey.self] = newValue } }
    /// View > Make Text Bigger, times the system's text size where macOS provides one.
    var textScale: CGFloat { get { self[TextScaleKey.self] } set { self[TextScaleKey.self] = newValue } }
    /// True while `--render-screens` draws a state to a picture: no AppKit views, no live light.
    var isRendering: Bool { get { self[RenderingKey.self] } set { self[RenderingKey.self] = newValue } }
}

// MARK: - Type

/// Funnel Display for headlines and figures, Funnel Sans for the rest, IRIS Mono (IBM Plex Mono) for paths and codes.
enum Face {
    case display, body, code
    func name(_ weight: Font.Weight) -> String {
        switch self {
        case .display: return weight == .semibold || weight == .bold ? "FunnelDisplay-SemiBold" : "FunnelDisplay-Medium"
        case .body: return weight == .semibold || weight == .bold ? "FunnelSans-SemiBold" : weight == .medium ? "FunnelSans-Medium" : "FunnelSans-Regular"
        case .code: return weight == .regular ? "IRISMono-Regular" : "IRISMono-Medium"
        }
    }
    func font(_ size: CGFloat, _ weight: Font.Weight) -> Font {
        guard Fonts.registered else { return .system(size: size, weight: weight, design: self == .code ? .monospaced : .default) }
        return .custom(name(weight), fixedSize: size)
    }
    func nsFont(_ size: CGFloat, _ weight: Font.Weight) -> NSFont {
        NSFont(name: name(weight), size: size) ?? (self == .code ? .monospacedSystemFont(ofSize: size, weight: weight.ns) : .systemFont(ofSize: size, weight: weight.ns))
    }
}
private extension Font.Weight {
    var ns: NSFont.Weight { self == .semibold ? .semibold : self == .medium ? .medium : self == .bold ? .bold : .regular }
}

/// Sets a face, size (in points, never under 13 after scaling) and the web's letter spacing in em.
struct IrisType: ViewModifier {
    @Environment(\.textScale) private var scale
    let face: Face, size: CGFloat, weight: Font.Weight, tracking: CGFloat
    func body(content: Content) -> some View {
        let points = max(13, size * scale)
        content.font(face.font(points, weight)).tracking(points * tracking)
    }
}
extension View {
    func iris(_ face: Face = .body, _ size: CGFloat, _ weight: Font.Weight = .regular, tracking: CGFloat = 0) -> some View {
        modifier(IrisType(face: face, size: size, weight: weight, tracking: tracking))
    }
}

enum Fonts {
    private(set) static var registered = false
    /// Registers the bundled fonts for this process only. Missing fonts leave the system font in place.
    static func register() {
        guard !registered, let folder = Bundle.main.resourceURL?.appendingPathComponent("Design/Fonts"),
              let files = try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) else { return }
        var count = 0
        for file in files where file.pathExtension == "ttf" {
            var error: Unmanaged<CFError>?
            if CTFontManagerRegisterFontsForURL(file as CFURL, .process, &error) { count += 1 }
            else if let failure = error?.takeRetainedValue(), CFErrorGetCode(failure) == CTFontManagerError.alreadyRegistered.rawValue { count += 1 }
        }
        registered = count >= 7 && NSFont(name: "FunnelDisplay-Medium", size: 12) != nil
    }
    /// The width of a space in the headline face, for laying out headlines word by word.
    static func spaceWidth(_ face: Face, _ size: CGFloat, _ weight: Font.Weight) -> CGFloat {
        let font = face.nsFont(size, weight)
        return (" " as NSString).size(withAttributes: [.font: font]).width
    }
}

// MARK: - Sizes

/// Every size that depends on the window, in one place, so the live window and `--render-screens` agree.
struct Metrics: Equatable {
    static let minimum = CGSize(width: 820, height: 620)
    static let preferred = CGSize(width: 1000, height: 780)
    var size: CGSize
    /// The visible height the scene is sized for. Taller than the window only in full-page pictures.
    var viewport: CGFloat
    init(size: CGSize, viewport: CGFloat? = nil) { self.size = size; self.viewport = viewport ?? size.height }
    /// The band at the top of the window: the window buttons and "powered by HANS Society".
    let strip: CGFloat = 30
    /// Room kept above the scene for the floating bar: a 2 pt gap and the 60 pt bar.
    let barArea: CGFloat = 62
    /// `--pad`, never closer to the edge than the bar's IRIS picture.
    var pad: CGFloat { max(24, (size.width - 1240) / 2) }
    /// `.top`: min(500px, 62svh) of the space under the strip.
    var sceneHeight: CGFloat { min(500, (viewport - strip) * 0.62) }
    /// `.top .say`: min(650px, 56%).
    var textWidth: CGFloat { min(650, size.width * 0.56) - pad * 0.5 }
    /// `h1`: clamp(42px, 5.7vw, 84px).
    var headline: CGFloat { min(84, max(42, size.width * 0.057)) }
    var sheetRadius: CGFloat { 36 }
    /// `.top .slot`: hugs the right edge, 6 pt above the scene and 14 below it, min(44vw, 520px) wide.
    func slot(for scene: CGRect) -> CGRect {
        let width = min(size.width * 0.44, 520)
        let right = max(16, (size.width - 1250) / 2)
        return CGRect(x: size.width - right - width, y: scene.minY - 6, width: width, height: scene.height + 20)
    }
    /// Where the scene is before any scrolling, in the stage's coordinates (under the strip).
    var restingScene: CGRect { CGRect(x: 0, y: barArea, width: size.width, height: sceneHeight) }
}
