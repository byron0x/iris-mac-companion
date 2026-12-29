import SwiftUI
import AppKit
import IRISCore

/// What the light should be doing for what the window shows.
struct StageChoice: Equatable {
    var shape: StageShape
    var scanning: Bool
    @MainActor static func make(_ section: AppSection, model: CompanionModel, checks: PrivateChecks, cleared: Bool) -> StageChoice {
        switch section {
        case .scan:
            switch ScanPhase(model) {
            case .start: return StageChoice(shape: .iris, scanning: false)
            case .running(let progress): return StageChoice(shape: progress.stage.lowercased().contains("wallet") ? .wallet : .device, scanning: true)
            case .done(let report): return StageChoice(shape: ScanResult(report, model: model, walletApps: checks.walletApps).topIsWalletApp ? .wallet : .device, scanning: false)
            }
        case .secrets:
            switch SecretsPhase(checks, cleared: cleared) {
            case .running: return StageChoice(shape: .secrets, scanning: true)
            case .empty(let result): return StageChoice(shape: result.cancelled ? .secrets : .secretsClear, scanning: false)
            case .cleared: return StageChoice(shape: .secretsClear, scanning: false)
            case .start, .found: return StageChoice(shape: .secrets, scanning: false)
            }
        case .quarantine: return StageChoice(shape: .device, scanning: false)
        case .settings: return StageChoice(shape: .iris, scanning: false)
        }
    }
}

/// A still picture of one state, for `--render-screens`: example checks, the light drawn offscreen, a fixed size.
struct RenderInput {
    var checks: PrivateChecks
    var light: CGImage?
    var metrics: Metrics
    var scanExpanded: Set<String> = []
    var scanFolds: Set<String> = []
    var toast: String?
    /// True to lay out only the words at their natural height, to size a full-page picture.
    var measuring = false
    /// While measuring: told where the scene is, so the light in the picture stands where it would live.
    var onScene: ((CGRect) -> Void)?
}

struct GuardianWindow: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ObservedObject var model: CompanionModel
    @ObservedObject var updater: CompanionUpdater
    @ObservedObject var router: AppRouter
    var stage: StageController?
    var render: RenderInput?
    @State private var lastSecretCount = -1
    @State private var fallbackSlot: CGRect = .zero

    var body: some View {
        let palette = Palette.of(scheme)
        Group {
            if let render, render.measuring {
                VStack(spacing: 0) {
                    Color.clear.frame(height: render.metrics.strip)
                    VStack(spacing: 0) { Color.clear.frame(height: render.metrics.barArea); screen(render.metrics, checks: render.checks) }
                        .coordinateSpace(name: "stage")
                        .onPreferenceChange(SceneFrameKey.self) { render.onScene?($0) }
                }
                .frame(width: render.metrics.size.width).fixedSize(horizontal: false, vertical: true)
            } else if let render {
                page(render.metrics, checks: render.checks).frame(width: render.metrics.size.width, height: render.metrics.size.height)
            }
            else { GeometryReader { box in page(Metrics(size: box.size), checks: PrivateChecks(model)) }.ignoresSafeArea() }
        }
        .environment(\.palette, palette)
        .environment(\.textScale, router.textScale)
        .environment(\.isRendering, render != nil)
        .environment(\.irisReduceMotion, render != nil || reduceMotion)
        .tint(palette.violet)
    }

    private func page(_ metrics: Metrics, checks: PrivateChecks) -> some View {
        let choice = StageChoice.make(router.section, model: model, checks: checks, cleared: router.secretsCleared)
        return ZStack(alignment: .top) {
            Backdrop()
            VStack(spacing: 0) {
                TopStrip().frame(height: metrics.strip)
                ZStack(alignment: .top) {
                    light(metrics)
                    content(metrics, checks: checks)
                    NavBar(router: router, account: AccountState(model), connect: model.openWeb, unlock: model.unlockSavedReview)
                        .padding(.horizontal, 12).padding(.top, 2)
                        .accessibilitySortPriority(2)
                    if let text = render?.toast ?? router.toast {
                        Toast(text: text).padding(.horizontal, 24).padding(.bottom, 28)
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
                            .transition(.move(edge: .bottom).combined(with: .opacity))
                    }
                }
                .coordinateSpace(name: "stage")
                .clipped()
                .accessibilityElement(children: .contain)
            }
        }
        .background(render == nil ? WindowConfigurator(background: Palette.of(scheme).groundNS) : nil)
        .onContinuousHover(coordinateSpace: .local) { phase in
            switch phase {
            case .active(let point): stage?.pointer(point, in: metrics.size)
            case .ended: stage?.pointer(nil, in: metrics.size)
            }
        }
        .onAppear { stage?.show(choice.shape, scanning: choice.scanning) }
        .onChange(of: choice) { stage?.show($0.shape, scanning: $0.scanning) }
        .onChange(of: model.message) { text in if !model.busy && render == nil { router.show(text) } }
        .onChange(of: model.problem) { text in
            if let text { NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [.announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue]) }
        }
        .onChange(of: checks.secretResult?.findings.count ?? -1) { count in
            if count == 0 && lastSecretCount > 0 { router.secretsCleared = true }
            if count > 0 { router.secretsCleared = false }
            lastSecretCount = count
        }
        .animation(.iris(0.35), value: router.toast)
    }

    // MARK: The light

    @ViewBuilder private func light(_ metrics: Metrics) -> some View {
        if let render {
            if let image = render.light {
                Image(decorative: image, scale: 2).resizable().interpolation(.high)
                    .frame(width: metrics.size.width, height: CGFloat(image.height) / 2)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                stillLight(metrics.slot(for: metrics.restingScene))
            }
        } else if let stage, !stage.failed {
            StageView(controller: stage).allowsHitTesting(false).accessibilityHidden(true)
        } else {
            stillLight(fallbackSlot == .zero ? metrics.slot(for: metrics.restingScene) : fallbackSlot)
        }
    }

    private func stillLight(_ slot: CGRect) -> some View {
        StillLight().frame(width: slot.width, height: slot.height)
            .position(x: slot.midX, y: slot.midY)
            .allowsHitTesting(false)
    }

    // MARK: The screens

    @ViewBuilder private func content(_ metrics: Metrics, checks: PrivateChecks) -> some View {
        if render != nil {
            // As in the scroll view: natural height, from the top; the window cuts off the rest.
            VStack(spacing: 0) { Color.clear.frame(height: metrics.barArea); screen(metrics, checks: checks) }
                .fixedSize(horizontal: false, vertical: true)
                .frame(minHeight: 0, maxHeight: .infinity, alignment: .top)
        } else {
            ScrollViewReader { reader in
                ScrollView(.vertical) {
                    VStack(spacing: 0) {
                        Color.clear.frame(height: metrics.barArea).id("top")
                        screen(metrics, checks: checks)
                    }
                }
                .onPreferenceChange(SceneFrameKey.self) { frame in
                    let slot = metrics.slot(for: frame)
                    stage?.place(slot, visibleTop: metrics.barArea)
                    if stage == nil || stage?.failed == true { fallbackSlot = slot }
                }
                .onChange(of: router.section) { _ in reader.scrollTo("top", anchor: .top) }
            }
        }
    }

    @ViewBuilder private func screen(_ metrics: Metrics, checks: PrivateChecks) -> some View {
        switch router.section {
        case .scan: ScanScreen(model: model, router: router, checks: checks, metrics: metrics, expanded: render?.scanExpanded ?? [], folds: render?.scanFolds ?? [])
        case .secrets: SecretsScreen(model: model, router: router, checks: checks, metrics: metrics)
        case .quarantine: QuarantineScreen(model: model, metrics: metrics)
        case .settings: SettingsScreen(model: model, updater: updater, router: router, metrics: metrics)
        }
    }
}
