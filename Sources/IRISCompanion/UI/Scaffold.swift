import SwiftUI

// Every screen is a violet scene (IRIS talking, the light beside her words) and a sheet below (your information).

/// The page behind everything: the violet ground and its soft glow (`#glow`). The sheet brings its own paper.
struct Backdrop: View {
    @Environment(\.palette) private var palette
    var body: some View {
        GeometryReader { box in
            let vmax = max(box.size.width, box.size.height)
            ZStack(alignment: .top) {
                palette.ground
                RadialGradient(stops: [.init(color: .white.opacity(palette.isDark ? 0 : 0.13), location: 0), .init(color: .clear, location: 0.68)],
                               center: .center, startRadius: 0, endRadius: vmax * 0.7)
                    .overlay(RadialGradient(stops: [.init(color: Color(red: 150 / 255, green: 120 / 255, blue: 1).opacity(palette.isDark ? 0.2 : 0), location: 0), .init(color: .clear, location: 0.66)],
                                            center: .center, startRadius: 0, endRadius: vmax * 0.7))
                    .frame(width: vmax * 1.4, height: vmax * 1.4)
                    .scaleEffect(x: 1, y: 60 / 70)
                    .position(x: box.size.width * 0.7, y: box.size.height * 0.36)
                LinearGradient(stops: [.init(color: .clear, location: 0.55), .init(color: palette.isDark ? Color(red: 4 / 255, green: 0, blue: 26 / 255).opacity(0.5) : Color(red: 8 / 255, green: 0, blue: 50 / 255).opacity(0.42), location: 1)],
                               startPoint: .top, endPoint: .bottom)
            }
        }
        .accessibilityHidden(true)
    }
}

/// The scene's frame in the stage's coordinates, so the light can stand beside the words wherever they scroll.
struct SceneFrameKey: PreferenceKey {
    static var defaultValue: CGRect = .zero
    static func reduce(value: inout CGRect, nextValue: () -> CGRect) { let next = nextValue(); if next != .zero { value = next } }
}

struct Scaffold<SceneContent: View, SheetContent: View>: View {
    @Environment(\.palette) private var palette
    @Environment(\.isRendering) private var rendering
    let metrics: Metrics
    /// Changes when the screen's state changes, so the words arrive again.
    let key: String
    let scene: SceneContent
    let sheet: SheetContent
    init(_ metrics: Metrics, key: String, @ViewBuilder scene: () -> SceneContent, @ViewBuilder sheet: () -> SheetContent) {
        self.metrics = metrics; self.key = key; self.scene = scene(); self.sheet = sheet()
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 22) { scene }
                    .frame(maxWidth: metrics.textWidth, alignment: .leading)
                    .id(key)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, metrics.pad)
            .padding(.top, 40).padding(.bottom, 56)
            .frame(maxWidth: .infinity, minHeight: metrics.sceneHeight, alignment: .leading)
            .background(GeometryReader { box in Color.clear.preference(key: SceneFrameKey.self, value: box.frame(in: .named("stage"))) })
            .environment(\.surface, .scene)

            VStack(alignment: .leading, spacing: 0) { sheet }
                .padding(.horizontal, metrics.pad)
                .padding(.top, min(72, max(36, metrics.size.width * 0.05)))
                .padding(.bottom, min(88, max(44, metrics.size.width * 0.06)))
                .frame(maxWidth: .infinity, alignment: .topLeading)
                .frame(minHeight: max(0, metrics.size.height - metrics.strip - metrics.barArea - metrics.sceneHeight), alignment: .top)
                .background(alignment: .top) { TopRoundedRectangle(radius: metrics.sheetRadius).fill(palette.paper).padding(.bottom, -1200) }
                .environment(\.surface, .sheet)
        }
    }
}

struct TopRoundedRectangle: Shape {
    var radius: CGFloat
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let r = min(radius, rect.width / 2, rect.height / 2)
        path.move(to: CGPoint(x: rect.minX, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.minY + r))
        path.addArc(center: CGPoint(x: rect.minX + r, y: rect.minY + r), radius: r, startAngle: .degrees(180), endAngle: .degrees(270), clockwise: false)
        path.addLine(to: CGPoint(x: rect.maxX - r, y: rect.minY))
        path.addArc(center: CGPoint(x: rect.maxX - r, y: rect.minY + r), radius: r, startAngle: .degrees(270), endAngle: .degrees(0), clockwise: false)
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

/// The web's arrival: each line of the scene rises 22 pt and fades in, one after the other.
struct Arrive: ViewModifier {
    @Environment(\.isRendering) private var rendering
    @Environment(\.irisReduceMotion) private var still
    let order: Int
    @State private var shown = false
    func body(content: Content) -> some View {
        let visible = shown || rendering || still
        content
            .opacity(visible ? 1 : 0)
            .offset(y: visible ? 0 : 22)
            .onAppear { withAnimation(.iris(0.8).delay(0.07 * Double(order))) { shown = true } }
    }
}
extension View { func arrive(_ order: Int) -> some View { modifier(Arrive(order: order)) } }

/// The lead under a headline: lavender, 17 to 20 pt, line height 1.45.
struct Lead: View {
    @Environment(\.palette) private var palette
    let text: String
    var tip: (String, String)?
    init(_ text: String, tip: (String, String)? = nil) { self.text = text; self.tip = tip }
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(text).iris(.body, 18).lineSpacing(18 * 0.2).foregroundStyle(palette.lav)
                .fixedSize(horizontal: false, vertical: true)
            if let tip { InfoTip(tip.0, tip.1).alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 5 } }
        }
        .frame(maxWidth: 560, alignment: .leading)
    }
}
