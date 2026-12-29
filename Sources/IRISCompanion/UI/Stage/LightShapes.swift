import Foundation
import CoreGraphics
import ImageIO
import simd

/// The shapes the light can take. A Swift port of the builders in the web app's `public/iris-stage.js`:
/// the same point count, the same repeatable randomness, the same drawings sampled into points.
/// `secrets` and `secretsClear` are new: a recovery-phrase card whose twelve word bars scatter.
enum StageShape: String, CaseIterable, Sendable { case iris, device, wallet, secrets, secretsClear }

typealias Cloud = [SIMD4<Float>]

/// Builds point clouds. `build` is not thread safe: the renderer calls it on one serial queue only.
/// `random` and `scatter()` read immutable data and are safe from any thread, hence `@unchecked Sendable`.
final class LightShapes: @unchecked Sendable {
    static let count = 84_000
    /// Soft dark points that give each shape a body. They come first so they draw first.
    static let shadeCount = Int((Double(count) * 0.09).rounded())
    /// Per point: delay, two random numbers, and 1 for a shade point. Read by the shader and by `snapshot`.
    let random: Cloud
    private let order: [Int]
    private var rng: LCG
    private let portrait: [UInt8]?

    init(portrait image: CGImage?) {
        var rng = LCG()
        portrait = image.flatMap { Self.pixels($0, side: 400) }
        var values = Cloud(repeating: .zero, count: Self.count)
        for i in 0..<Self.count { values[i] = SIMD4(Float(rng.next()), Float(rng.next()), Float(rng.next()), i < Self.shadeCount ? 1 : 0) }
        random = values
        var shuffled = Array(Self.shadeCount..<Self.count)
        for i in stride(from: shuffled.count - 1, to: 0, by: -1) { let j = Int(rng.next() * Double(i + 1)); shuffled.swapAt(i, j) }
        order = shuffled
        self.rng = rng
    }

    static func loadPortrait() -> CGImage? {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("Design/Stage/iris-light-portrait.jpg"),
              let source = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        return CGImageSourceCreateImageAtIndex(source, 0, nil)
    }

    func build(_ shape: StageShape) -> Cloud {
        switch shape {
        case .iris: return iris()
        case .device: return device()
        case .wallet: return wallet()
        case .secrets: return card(clear: false)
        case .secretsClear: return card(clear: true)
        }
    }

    /// Where the points wait before the first shape forms.
    func scatter() -> Cloud {
        (0..<Self.count).map { i in
            let r = random[i], a = r.x * 6.283, radius = 1.1 + r.y * 1.5
            return SIMD4(cos(a) * radius, (r.z - 0.5) * 2.6, sin(a) * radius * 0.6, i < Self.shadeCount ? 0 : 0.16)
        }
    }

    // MARK: Helpers, as in iris-stage.js

    private func rnd() -> Double { rng.next() }

    private struct Fill { var data = Cloud(repeating: .zero, count: LightShapes.count); var at = 0 }

    private func put(_ f: inout Fill, _ p: SIMD3<Float>, _ light: Float) {
        guard f.at < order.count else { return }
        f.data[order[f.at]] = SIMD4(p.x, p.y, p.z, light); f.at += 1
    }
    private func shade(_ f: inout Fill, _ place: (Double, Double) -> SIMD4<Float>) {
        for i in 0..<Self.shadeCount { let a = rnd(), b = rnd(); f.data[i] = place(a, b) }
    }
    private func dust(_ f: inout Fill) {
        while f.at < order.count {
            let a = rnd() * 6.283, r = 1.05 + rnd() * 0.5
            let x = cos(a) * r, y = sin(a) * r * 0.9, z = rnd() - 0.5, l = 0.12 + rnd() * 0.2
            put(&f, SIMD3(Float(x), Float(y), Float(z)), Float(l))
        }
    }
    /// Chooses pixels in proportion to their weight, evenly spread (stratified), as the web does.
    private func pick(_ weights: [Float], _ count: Int, _ each: (Int) -> Void) {
        var cumulative = [Double](repeating: 0, count: weights.count); var total = 0.0
        for i in weights.indices { total += Double(weights[i]); cumulative[i] = total }
        guard total > 0, count > 0 else { return }
        for n in 0..<count {
            let x = (Double(n) + rnd()) / Double(count) * total
            var lo = 0, hi = cumulative.count - 1
            while lo < hi { let mid = (lo + hi) >> 1; if cumulative[mid] < x { lo = mid + 1 } else { hi = mid } }
            each(lo)
        }
    }
    /// Draw on paper, then place each sampled dot in space. Drawing uses canvas coordinates (y down).
    private func plane(_ f: inout Fill, share: Double, width w: Int, height h: Int, edge: Float = 1,
                       draw: (Paper) -> Void, place: (Double, Double) -> SIMD3<Float>?) {
        let paper = Paper(width: w, height: h); draw(paper)
        let weights = paper.weights()
        pick(weights, Int(Double(order.count) * share)) { i in
            let u = (Double(i % w) + rnd()) / Double(w), v = (Double(i / w) + rnd()) / Double(h)
            if let p = place(u, v) { put(&f, p, 0.16 + 0.84 * pow(weights[i], 0.8) * edge) }
        }
    }
    private func spin(_ p: SIMD3<Double>, _ yaw: Double, _ pitch: Double = 0) -> SIMD3<Float> {
        let c = cos(yaw), s = sin(yaw), x = p.x * c + p.z * s, z = -p.x * s + p.z * c, a = cos(pitch), b = sin(pitch)
        return SIMD3(Float(x), Float(p.y * a - z * b), Float(p.y * b + z * a))
    }
    private func spin4(_ p: SIMD3<Double>, _ yaw: Double, _ pitch: Double, _ light: Float = 1) -> SIMD4<Float> {
        let q = spin(p, yaw, pitch); return SIMD4(q.x, q.y, q.z, light)
    }

    // MARK: IRIS, from her own portrait

    private func depth(_ x: Double, _ y: Double) -> Double {
        let fx = (x - 213) / 63, fy = (y - 142) / 90, fr = hypot(fx, fy)
        let hx = (x - 198) / 128, hy = (y - 168) / 146, hr = min(1, hypot(hx, hy))
        let sx = (x - 192) / 178, chest = max(0, 1 - sx * sx)
        var z = 0.5 * (1 - hr * hr).squareRoot() - 0.06
        if fr < 1 { z = max(z - 0.1, 0.3 + 0.3 * (1 - fr * fr).squareRoot()) }
        else if fr < 1.35 { z += 0.16 * (1 - (fr - 1) / 0.35) }
        if y > 250 { let k = min(1, (y - 250) / 60); z = z * (1 - k) + (0.34 * chest.squareRoot() - 0.02) * k }
        return z
    }
    private func iris() -> Cloud {
        var f = Fill()
        if let art = portrait {
            var weights = [Float](repeating: 0, count: 160_000), level = [Float](repeating: 0, count: 160_000)
            for i in 0..<160_000 {
                let x = Double(i % 400), y = Double(i / 400)
                let l = (Double(art[i * 4]) * 0.5 + Double(art[i * 4 + 1]) * 0.3 + Double(art[i * 4 + 2]) * 0.2) / 255
                let v = max(0, l - 0.27) / 0.73; level[i] = Float(v)
                let edge = min(1, x / 26, (400 - x) / 26, (400 - y) / 34, y / 14)
                let visor = y > 112 && y < 156 && x > 148 && x < 280 && v > 0.7 ? 2.1 : 1
                weights[i] = Float(pow(v, 1.5) * edge * visor)
            }
            pick(weights, order.count) { i in
                let x = Double(i % 400) + rnd(), y = Double(i / 400) + rnd()
                let z = depth(x, y) - 0.12 + (rnd() - 0.5) * 0.012
                put(&f, SIMD3(Float((x - 200) / 200), Float((200 - y) / 200), Float(z)), Float(min(1.15, 0.04 + pow(Double(level[i]), 1.7) * 1.5)))
            }
        }
        shade(&f) { _, _ in
            var x = 0.0, y = 0.0
            for _ in 0..<40 {
                x = 30 + self.rnd() * 310; y = 45 + self.rnd() * 340
                let head = hypot((x - 206) / 74, (y - 172) / 112) < 1, body = y > 300 && abs(x - 186) < 128
                if head || body && self.rnd() < 0.5 { break }
            }
            let face = hypot((x - 213) / 60, (y - 142) / 86) < 1
            return SIMD4(Float((x - 200) / 200), Float((200 - y) / 200), Float(self.depth(x, y) - 0.1), face ? 1.5 : 0.7)
        }
        dust(&f); return f.data
    }

    // MARK: The laptop (Scan)

    private func device() -> Cloud {
        var f = Fill(); let yaw = -0.5, pit = 0.2
        plane(&f, share: 0.6, width: 640, height: 420, draw: { g in
            let w = g.w, h = g.h, X = w / 2, Y = h / 2
            g.lineWidth = 9; let screen = g.roundRect(8, 8, w - 16, h - 16, 26); g.fill(screen, alpha: 0.1); g.stroke(screen)
            let shield = CGMutablePath()
            shield.move(to: CGPoint(x: X, y: Y - 128)); shield.addLine(to: CGPoint(x: X + 100, y: Y - 90)); shield.addLine(to: CGPoint(x: X + 100, y: Y + 4))
            shield.addQuadCurve(to: CGPoint(x: X, y: Y + 128), control: CGPoint(x: X + 92, y: Y + 88))
            shield.addQuadCurve(to: CGPoint(x: X - 100, y: Y + 4), control: CGPoint(x: X - 92, y: Y + 88))
            shield.addLine(to: CGPoint(x: X - 100, y: Y - 90)); shield.closeSubpath()
            g.fill(shield, alpha: 0.34); g.stroke(shield)
            // Her visor: no verdict, the results give that.
            g.lineWidth = 15; let visor = CGMutablePath()
            visor.move(to: CGPoint(x: X - 56, y: Y - 22)); visor.addLine(to: CGPoint(x: X + 56, y: Y - 22))
            visor.move(to: CGPoint(x: X - 56, y: Y + 12)); visor.addLine(to: CGPoint(x: X + 56, y: Y + 12)); g.stroke(visor)
        }, place: { u, v in
            let y = (1 - v) * 1.12, tilt = 0.17
            return self.spin(SIMD3((u - 0.5) * 1.72, y * cos(tilt) - 0.42, -y * sin(tilt) - 0.3 + (self.rnd() - 0.5) * 0.015), yaw, pit)
        })
        plane(&f, share: 0.37, width: 640, height: 400, edge: 0.85, draw: { g in
            let w = g.w, h = g.h
            let deck = g.roundRect(4, 4, w - 8, h - 8, 22); g.fill(deck, alpha: 0.1); g.lineWidth = 7; g.stroke(deck)
            for r in 0..<5 { for c in 0..<14 { g.fill(g.roundRect(46 + CGFloat(c) * 39.6, 26 + CGFloat(r) * 38, 31, 29, 6), alpha: 0.55) } }
            g.lineWidth = 4; g.stroke(g.roundRect(w / 2 - 92, 236, 184, 130, 12), alpha: 0.9)
        }, place: { u, v in
            let drop = self.rnd() > 0.85 ? 0.045 * self.rnd() : 0
            return self.spin(SIMD3((u - 0.5) * 1.72, -0.44 - drop, -0.3 + v * 1.12), yaw, pit)
        })
        shade(&f) { a, b in
            self.rnd() < 0.62 ? self.spin4(SIMD3((a - 0.5) * 1.6, b * 1.02 - 0.38, -0.42), yaw, pit) : self.spin4(SIMD3((a - 0.5) * 1.6, -0.5, -0.3 + b * 1.05), yaw, pit)
        }
        dust(&f); return f.data
    }

    // MARK: The wallet (wallet apps)

    private func wallet() -> Cloud {
        var f = Fill(); let yaw = -0.42, pit = 0.16, thick = 0.17
        plane(&f, share: 0.46, width: 640, height: 460, draw: { g in
            let w = g.w, h = g.h
            let body = g.roundRect(8, 70, w - 16, h - 78, 44); g.fill(body, alpha: 0.17); g.lineWidth = 9; g.stroke(body)
            g.dash([13, 13]); g.lineWidth = 4; g.stroke(g.roundRect(30, 92, w - 60, h - 122, 28), alpha: 0.75); g.dash([])
            g.erase(g.roundRect(w - 206, h / 2 - 28, 206, 124, 40))
        }, place: { u, v in self.spin(SIMD3((u - 0.5) * 1.74, (0.5 - v) * 1.25 - 0.06, thick + (self.rnd() - 0.5) * 0.02), yaw, pit) })
        plane(&f, share: 0.1, width: 640, height: 460, edge: 0.7, draw: { g in
            g.lineWidth = 9; g.stroke(g.roundRect(8, 70, g.w - 16, g.h - 78, 44), alpha: 0.7)
        }, place: { u, v in self.spin(SIMD3((u - 0.5) * 1.74, (0.5 - v) * 1.25 - 0.06, thick - self.rnd() * thick * 2), yaw, pit) })
        plane(&f, share: 0.17, width: 260, height: 150, draw: { g in
            let clasp = g.roundRect(5, 5, g.w - 10, g.h - 10, 46); g.fill(clasp, alpha: 0.4); g.lineWidth = 8; g.stroke(clasp)
            g.lineWidth = 9; g.stroke(CGPath(ellipseIn: CGRect(x: 74 - 19, y: g.h / 2 - 19, width: 38, height: 38), transform: nil))
        }, place: { u, v in self.spin(SIMD3(0.32 + u * 0.62, (0.5 - v) * 0.36 - 0.13, thick + 0.06 + (self.rnd() - 0.5) * 0.02), yaw, pit) })
        for (k, card) in [(-0.02, 0.06), (-0.09, 0.17)].enumerated() {
            plane(&f, share: 0.1, width: 560, height: 150, edge: Float(0.9 - Double(k) * 0.2), draw: { g in
                let outline = g.roundRect(5, 5, g.w - 10, g.h + 60, 30); g.fill(outline, alpha: 0.16); g.lineWidth = 7; g.stroke(outline)
                let stripe = CGMutablePath(); stripe.move(to: CGPoint(x: 44, y: 54)); stripe.addLine(to: CGPoint(x: 150 + CGFloat(k) * 60, y: 54))
                g.lineWidth = 9; g.stroke(stripe, alpha: 0.8)
            }, place: { u, v in self.spin(SIMD3((u - 0.5) * 1.4 + card.0, 0.36 + card.1 + (1 - v) * 0.3 - 0.06, 0.04 - Double(k) * 0.12), yaw, pit) })
        }
        shade(&f) { a, b in self.spin4(SIMD3((a - 0.5) * 1.6, (b - 0.5) * 0.98 - 0.15, 0.05), yaw, pit) }
        dust(&f); return f.data
    }

    // MARK: The recovery-phrase card (Secrets)

    private static let wordBars: [CGFloat] = [118, 92, 132, 104, 84, 126, 98, 140, 88, 112, 128, 96]

    /// A card with twelve short word bars. With `clear`, the same bar points fly off the card as faint dust,
    /// so morphing from one to the other scatters the words.
    private func card(clear: Bool) -> Cloud {
        var f = Fill(); let yaw = -0.4, pit = 0.15, thick = 0.12
        let onCard: (Double, Double, Double) -> SIMD3<Double> = { u, v, z in SIMD3((u - 0.5) * 1.7, (0.5 - v) * 1.12 - 0.02, z) }
        plane(&f, share: 0.36, width: 640, height: 420, draw: { g in
            let w = g.w, h = g.h
            let body = g.roundRect(8, 8, w - 16, h - 16, 34); g.fill(body, alpha: 0.14); g.lineWidth = 9; g.stroke(body)
            g.fill(g.roundRect(52, 44, 168, 16, 8), alpha: 0.7)
            // Two parallel bars of light, IRIS's mark, in the corner.
            g.lineWidth = 6; let mark = CGMutablePath()
            mark.move(to: CGPoint(x: w - 118, y: 46)); mark.addLine(to: CGPoint(x: w - 56, y: 46))
            mark.move(to: CGPoint(x: w - 118, y: 60)); mark.addLine(to: CGPoint(x: w - 56, y: 60)); g.stroke(mark, alpha: 0.85)
        }, place: { u, v in self.spin(onCard(u, v, thick + (self.rnd() - 0.5) * 0.02), yaw, pit) })
        plane(&f, share: 0.08, width: 640, height: 420, edge: 0.7, draw: { g in
            g.lineWidth = 9; g.stroke(g.roundRect(8, 8, g.w - 16, g.h - 16, 34), alpha: 0.7)
        }, place: { u, v in self.spin(onCard(u, v, thick - self.rnd() * thick * 2), yaw, pit) })
        let barStart = f.at
        plane(&f, share: 0.3, width: 640, height: 420, draw: { g in
            for i in 0..<12 {
                let x = 52 + CGFloat(i / 4) * 196, y = 116 + CGFloat(i % 4) * 66
                g.fill(CGPath(ellipseIn: CGRect(x: x + 4, y: y - 8, width: 16, height: 16), transform: nil), alpha: 0.5)
                g.fill(g.roundRect(x + 32, y - 11, Self.wordBars[i], 22, 11), alpha: 0.95)
            }
        }, place: { u, v in
            let p = onCard(u, v, thick + 0.012)
            guard clear else { return self.spin(p, yaw, pit) }
            let jitter = SIMD2(self.rnd() - 0.5, self.rnd() - 0.5) * 0.6
            var away = SIMD2(p.x, p.y + 0.02) + jitter
            let length = max(0.05, (away.x * away.x + away.y * away.y).squareRoot()); away /= length
            let reach = 0.5 + self.rnd().squareRoot() * 0.85
            return self.spin(SIMD3(p.x + away.x * reach, p.y + away.y * reach * 0.8, p.z + (self.rnd() - 0.5) * 0.7), yaw, pit)
        })
        if clear {
            // The scattered words keep only a faint light.
            for k in barStart..<f.at { f.data[order[k]].w *= 0.22 }
        }
        shade(&f) { a, b in self.spin4(SIMD3((a - 0.5) * 1.58, (b - 0.5) * 1.0 - 0.02, thick * 0.4), yaw, pit) }
        dust(&f); return f.data
    }

    // MARK: Pixels

    static func pixels(_ image: CGImage, side: Int) -> [UInt8]? {
        var data = [UInt8](repeating: 0, count: side * side * 4)
        let ok = data.withUnsafeMutableBytes { raw -> Bool in
            guard let ctx = CGContext(data: raw.baseAddress, width: side, height: side, bitsPerComponent: 8, bytesPerRow: side * 4,
                                      space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return false }
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: side, height: side)); return true
        }
        return ok ? data : nil
    }
}

/// The web's repeatable randomness: `seed = (seed * 1664525 + 1013904223) >>> 0`, from seed 7.
struct LCG {
    private var seed: UInt32 = 7
    mutating func next() -> Double { seed = seed &* 1664525 &+ 1013904223; return Double(seed) / 4294967296 }
}

/// A small canvas with the web's 2D-canvas habits: white ink, round joins, y pointing down, global alpha per call.
final class Paper {
    let width: Int, height: Int
    var w: CGFloat { CGFloat(width) }
    var h: CGFloat { CGFloat(height) }
    var lineWidth: CGFloat = 1
    private let ctx: CGContext
    init(width: Int, height: Int) {
        self.width = width; self.height = height
        ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        ctx.translateBy(x: 0, y: CGFloat(height)); ctx.scaleBy(x: 1, y: -1)
        ctx.setFillColor(CGColor(gray: 1, alpha: 1)); ctx.setStrokeColor(CGColor(gray: 1, alpha: 1))
        ctx.setLineCap(.round); ctx.setLineJoin(.round)
    }
    func roundRect(_ x: CGFloat, _ y: CGFloat, _ width: CGFloat, _ height: CGFloat, _ radius: CGFloat) -> CGPath {
        let r = max(0, min(radius, width / 2, height / 2))
        return CGPath(roundedRect: CGRect(x: x, y: y, width: width, height: height), cornerWidth: r, cornerHeight: r, transform: nil)
    }
    func fill(_ path: CGPath, alpha: CGFloat = 1) { ctx.setAlpha(alpha); ctx.addPath(path); ctx.fillPath() }
    func stroke(_ path: CGPath, alpha: CGFloat = 1) { ctx.setAlpha(alpha); ctx.setLineWidth(lineWidth); ctx.addPath(path); ctx.strokePath() }
    func dash(_ lengths: [CGFloat]) { ctx.setLineDash(phase: 0, lengths: lengths) }
    /// The web's `destination-out`: cut a hole in what is drawn.
    func erase(_ path: CGPath) { ctx.setBlendMode(.destinationOut); fill(path); ctx.setBlendMode(.normal) }
    /// Coverage of each pixel, row by row from the top: white ink, so alpha is the weight.
    func weights() -> [Float] {
        guard let data = ctx.data else { return [] }
        let bytes = data.bindMemory(to: UInt8.self, capacity: width * height * 4)
        return (0..<(width * height)).map { Float(bytes[$0 * 4 + 3]) / 255 }
    }
}
