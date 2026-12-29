import Foundation
@preconcurrency import Metal
@preconcurrency import MetalKit
import QuartzCore
import simd

/// The light field's shaders: `VS` and `FS` of iris-stage.js in Metal. Compiled from source at run time,
/// because the app is built with the command line tools only (no Metal compiler, no .metallib).
private let lightShaderSource = """
#include <metal_stdlib>
using namespace metal;
struct Uniforms { float4 a; float4 b; float4 frame; float4 rot; float4 shade; float4 low; float4 high; };
// a: morph, time, scale, pixel ratio. b: scan band, pulse, live. frame: centre and drawable size in pixels. rot: yaw, pitch.
struct Point { float4 position [[position]]; float size [[point_size]]; float light; float kind; float alpha; };
// The fragment stage reads the same members by name, without the point size.
struct Lit { float4 position [[position]]; float light; float kind; float alpha; };

vertex Point lightVertex(uint id [[vertex_id]], const device float4 *from [[buffer(0)]], const device float4 *to [[buffer(1)]],
                         const device float4 *rand [[buffer(2)]], constant Uniforms &u [[buffer(3)]]) {
    float4 a = from[id], b = to[id], r = rand[id];
    float t = u.a.x, time = u.a.y, scale = u.a.z, dpr = u.a.w, scan = u.b.x, pulse = u.b.y, live = u.b.z;
    float p = clamp((t - r.x * .42) / .58, 0., 1.); p = p * p * (3. - 2. * p);
    float3 q = mix(a.xyz, b.xyz, p); float l = mix(a.w, b.w, p);
    float arc = sin(p * 3.14159);
    float3 dir = normalize(r.yzx - .5 + 1e-4);
    float ang = arc * (.7 + r.y * 1.1); float c0 = cos(ang), s0 = sin(ang);
    q = mix(q, float3(q.x * c0 - q.z * s0, q.y, q.x * s0 + q.z * c0), arc * .8) + dir * arc * (.10 + .42 * r.z * r.z);
    q += live * .0045 * float3(sin(time * 1.1 + r.y * 40.), cos(time * .9 + r.z * 40.), sin(time * 1.3 + r.x * 40.));
    q += dir * pulse * .05 * r.z;
    float cy = cos(u.rot.x), sy = sin(u.rot.x), cx = cos(u.rot.y), sx = sin(u.rot.y);
    q = float3(q.x * cy + q.z * sy, q.y, -q.x * sy + q.z * cy);
    q = float3(q.x, q.y * cx - q.z * sx, q.y * sx + q.z * cx);
    float persp = 1. / (1. - q.z * .2);
    float2 px = u.frame.xy + q.xy * float2(1., -1.) * persp * scale;
    Point o;
    o.position = float4(px / u.frame.zw * float2(2., -2.) + float2(-1., 1.), 0., 1.);
    float e = (q.y - scan) * 11.; float beam = exp(-e * e);
    float tw = .86 + .14 * sin(time * (1.2 + r.y * 2.4) + r.z * 60.) * live;
    o.kind = r.w; float k = scale / 420.;
    if (r.w > .5) {
        o.size = clamp(64. * k * dpr * persp, 4., 220.); o.light = 0.; o.alpha = .062 * l * (1. - arc * .8);
    } else {
        o.light = clamp(l * tw + beam * .9 + pulse * .35, 0., 1.6);
        o.size = clamp((.85 + l * 1.15 + beam * 1.3 + pulse * .6) * dpr * persp * mix(.72, 1.12, clamp(k, 0., 1.2)), 1., 9.);
        o.alpha = clamp(.2 + .85 * l + beam * .8, 0., 1.);
    }
    return o;
}

fragment float4 lightFragment(Lit in [[stage_in]], float2 pc [[point_coord]], constant Uniforms &u [[buffer(0)]]) {
    float d = length(pc - .5) * 2.;
    if (in.kind > .5) { float m = exp(-d * d * 3.2) * (1. - smoothstep(.7, 1., d)) * in.alpha; return float4(u.shade.rgb * m, m); }
    float m = (1. - smoothstep(.55, 1., d)) * in.alpha;
    return float4(mix(u.low.rgb, u.high.rgb, clamp(in.light, 0., 1.)) * m, m);
}

// The shade layer (large soft points, almost all of the pixel work) is drawn at half size and laid under the sparkles.
struct Cover { float4 position [[position]]; float2 uv; };
vertex Cover coverVertex(uint id [[vertex_id]]) {
    float2 uv = float2(float((id << 1) & 2u), float(id & 2u));
    Cover o; o.position = float4(uv * float2(2., -2.) + float2(-1., 1.), 0., 1.); o.uv = uv; return o;
}
fragment float4 coverFragment(Cover in [[stage_in]], texture2d<float> layer [[texture(0)]]) {
    constexpr sampler linear(filter::linear, address::clamp_to_edge);
    return layer.sample(linear, in.uv);
}
"""

private struct LightUniforms { var a: SIMD4<Float>; var b: SIMD4<Float>; var frame: SIMD4<Float>; var rot: SIMD4<Float>; var shade: SIMD4<Float>; var low: SIMD4<Float>; var high: SIMD4<Float> }

/// Draws the light. Lives on the main thread; shapes are built on a low-priority queue and handed back.
@MainActor final class LightRenderer: NSObject, MTKViewDelegate {
    let device: MTLDevice
    private let queue: MTLCommandQueue
    private struct Pipelines { let points: MTLRenderPipelineState; let cover: MTLRenderPipelineState }
    private var pipeline: Pipelines?
    /// The half-size target for the shade layer, remade when the drawable changes size.
    private var shadeLayer: MTLTexture?
    private let work = DispatchQueue(label: "io.undercoveriris.light-shapes", qos: .utility)
    private var builder: LightShapes?
    private var random: Cloud = []
    private var randomBuffer: MTLBuffer?
    private var cache: [StageShape: Cloud] = [:]
    private var fromBuffer: MTLBuffer?, toBuffer: MTLBuffer?
    private var from: Cloud?, to: Cloud?
    private(set) var current: StageShape?
    private var wanted: StageShape = .iris
    private var morph = 1.0, morphStart = 0.0, first = true
    private var yaw = 0.0, pitch = 0.0
    private var scanAt = -99.0, scanLoops = 0.0, pulseAt = -99.0
    private let start = CACurrentMediaTime()
    /// Under Reduce Motion, Low Power Mode or heat: the finished shape only, no drift, drawn on demand.
    var still = false
    /// Where the light stands, in the view's points with the origin at the top left.
    var slot: CGRect = .zero
    /// The pointer over the window, from -1 to 1 on both axes.
    var pointer = SIMD2<Double>(0, 0) { didSet { if pointer != oldValue { pointerMovedAt = CACurrentMediaTime() } } }
    private var pointerMovedAt = -99.0
    /// Frames per second while something moves (a morph, the scan band, a pulse, the pointer), and while only the slow drift runs.
    static let movingRate = 60, restingRate = 30
    weak var view: MTKView?
    var onReady: (() -> Void)?

    init?(device: MTLDevice? = MTLCreateSystemDefaultDevice()) {
        guard let device, let queue = device.makeCommandQueue() else { return nil }
        self.device = device; self.queue = queue
        super.init()
    }

    var ready: Bool { pipeline != nil && randomBuffer != nil }

    /// Compiles the shader and builds the first shape off the main thread, then the others in the background.
    func prepare(first shape: StageShape) {
        wanted = shape
        let device = self.device
        work.async { [weak self] in
            let pipeline = Self.makePipeline(device)
            let builder = LightShapes(portrait: LightShapes.loadPortrait())
            let firstCloud = builder.build(shape)
            Task { @MainActor in
                guard let self else { return }
                self.builder = builder
                self.pipeline = pipeline
                self.random = builder.random
                self.randomBuffer = device.makeBuffer(bytes: builder.random, length: LightShapes.count * 16, options: .storageModeShared)
                self.cache[shape] = firstCloud
                self.show(self.wanted)
                self.onReady?()
                self.buildRest()
            }
        }
    }

    private func buildRest() {
        guard let next = StageShape.allCases.first(where: { cache[$0] == nil }), let builder else { return }
        work.async { [weak self] in
            let cloud = builder.build(next)
            Task { @MainActor in
                guard let self else { return }
                self.cache[next] = cloud
                if self.wanted == next && self.current != next { self.show(next) }
                self.buildRest()
            }
        }
    }

    nonisolated private static func makePipeline(_ device: MTLDevice) -> Pipelines? {
        let library: MTLLibrary
        do { library = try device.makeLibrary(source: lightShaderSource, options: nil) }
        catch { NSLog("IRIS light: the shader did not compile: %@", String(describing: error)); return nil }
        func make(_ vertex: String, _ fragment: String) -> MTLRenderPipelineState? {
            let descriptor = MTLRenderPipelineDescriptor()
            descriptor.vertexFunction = library.makeFunction(name: vertex)
            descriptor.fragmentFunction = library.makeFunction(name: fragment)
            let color = descriptor.colorAttachments[0]!
            color.pixelFormat = .bgra8Unorm
            // Premultiplied colour throughout, as the web's blendFunc(ONE, ONE_MINUS_SRC_ALPHA).
            color.isBlendingEnabled = true
            color.sourceRGBBlendFactor = .one; color.destinationRGBBlendFactor = .oneMinusSourceAlpha
            color.sourceAlphaBlendFactor = .one; color.destinationAlphaBlendFactor = .oneMinusSourceAlpha
            do { return try device.makeRenderPipelineState(descriptor: descriptor) }
            catch { NSLog("IRIS light: no pipeline: %@", String(describing: error)); return nil }
        }
        guard let points = make("lightVertex", "lightFragment"), let cover = make("coverVertex", "coverFragment") else { return nil }
        return Pipelines(points: points, cover: cover)
    }

    // MARK: Control, as IRISStage's API

    func show(_ shape: StageShape) {
        wanted = shape
        guard ready, shape != current, let target = cache[shape] else { return }
        let source = to.map { _ in snapshot() } ?? builder?.scatter() ?? target
        from = source; to = target; current = shape
        fromBuffer = device.makeBuffer(bytes: source, length: LightShapes.count * 16, options: .storageModeShared)
        toBuffer = device.makeBuffer(bytes: target, length: LightShapes.count * 16, options: .storageModeShared)
        morph = still ? 1 : 0; morphStart = CACurrentMediaTime()
        redraw()
    }
    func scan(_ on: Bool) {
        let now = CACurrentMediaTime()
        if on { if scanLoops != .infinity { scanAt = now; scanLoops = .infinity } }
        else { scanLoops = min(scanLoops, ((now - scanAt) / 1.5).rounded(.up)) }
        redraw()
    }
    func pulse() { pulseAt = CACurrentMediaTime(); redraw() }
    func redraw() { if let view, view.isPaused { view.needsDisplay = true } }

    private func snapshot() -> Cloud {
        guard let from, let to else { return to ?? [] }
        if morph >= 1 { return to }
        return (0..<LightShapes.count).map { i in
            var p = Float((morph - Double(random[i].x) * 0.42) / 0.58); p = min(1, max(0, p)); p = p * p * (3 - 2 * p)
            return from[i] + (to[i] - from[i]) * p
        }
    }

    // MARK: Drawing

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) { redraw() }

    func draw(in view: MTKView) {
        guard let pass = view.currentRenderPassDescriptor, let drawable = view.currentDrawable else { return }
        let scale = view.bounds.width > 0 ? Double(view.drawableSize.width / view.bounds.width) : 2
        let size = SIMD2(Double(view.drawableSize.width), Double(view.drawableSize.height))
        let now = CACurrentMediaTime()
        encode(pass: pass, size: size, pixelRatio: scale, time: now, offscreen: false) { $0.present(drawable) }
        // The drift alone is slow enough for half the frames: half the work while the light rests.
        let moving = morph < 1 || now - pulseAt < 0.9 || (now - scanAt) / 1.5 < scanLoops || now - pointerMovedAt < 1
        let rate = moving ? Self.movingRate : Self.restingRate
        if view.preferredFramesPerSecond != rate { view.preferredFramesPerSecond = rate }
    }

    /// One frame. `offscreen` draws the finished shape at rest for a still picture.
    private func encode(pass: MTLRenderPassDescriptor, size: SIMD2<Double>, pixelRatio: Double, time now: Double, offscreen: Bool, scanBand: Double? = nil, finish: (MTLCommandBuffer) -> Void) {
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 0)
        guard let buffer = queue.makeCommandBuffer() else { return }
        defer { finish(buffer); buffer.commit() }
        guard let pipeline, let fromBuffer, let toBuffer, let randomBuffer, slot.width > 0, let shade = shadeTarget(width: Int(size.x), height: Int(size.y)) else {
            buffer.makeRenderCommandEncoder(descriptor: pass)?.endEncoding()
            return
        }
        let live: Double = still && !offscreen ? 0 : 1
        if morph < 1 { morph = offscreen ? 1 : min(1, max(0, (now - morphStart) / (first ? 2.1 : 1.5))) }
        if morph >= 1 { first = false }
        let time = now - start
        let targetYaw = live * (pointer.x * 0.3 + sin(time * 0.5) * 0.05), targetPitch = live * (pointer.y * 0.11 + sin(time * 0.37) * 0.02)
        if still || offscreen { yaw = targetYaw; pitch = targetPitch } else { yaw += (targetYaw - yaw) * 0.075; pitch += (targetPitch - pitch) * 0.075 }
        let loops = (now - scanAt) / 1.5
        let smooth = { (x: Double) in x * x * (3 - 2 * x) }
        let band = scanBand ?? (loops < scanLoops && !still ? 1.25 - 2.5 * smooth(loops.truncatingRemainder(dividingBy: 1)) : 9)
        let pulse = still ? 0 : pow(max(0, 1 - (now - pulseAt) / 0.9), 2)
        let radius = Double(min(slot.width, slot.height)) / 2 * pixelRatio
        var u = LightUniforms(
            a: SIMD4(Float(morph), Float(live * time), Float(radius), Float(pixelRatio)),
            b: SIMD4(Float(band), Float(pulse * live), Float(live), 0),
            frame: SIMD4(Float(Double(slot.midX) * pixelRatio), Float(Double(slot.midY) * pixelRatio), Float(size.x), Float(size.y)),
            rot: SIMD4(Float(yaw), Float(pitch), 0, 0),
            shade: SIMD4(0.055, 0.015, 0.27, 1), low: SIMD4(0.56, 0.45, 1, 1), high: SIMD4(1, 0.985, 1, 1))
        func points(_ encoder: MTLRenderCommandEncoder, _ uniforms: inout LightUniforms, _ range: Range<Int>) {
            encoder.setRenderPipelineState(pipeline.points)
            encoder.setVertexBuffer(fromBuffer, offset: 0, index: 0)
            encoder.setVertexBuffer(toBuffer, offset: 0, index: 1)
            encoder.setVertexBuffer(randomBuffer, offset: 0, index: 2)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<LightUniforms>.stride, index: 3)
            encoder.setFragmentBytes(&uniforms, length: MemoryLayout<LightUniforms>.stride, index: 0)
            encoder.drawPrimitives(type: .point, vertexStart: range.lowerBound, vertexCount: range.count)
        }
        // 1. The shade points (the first `shadeCount`) at half size: same places and point sizes, a quarter of the pixels.
        let layer = MTLRenderPassDescriptor()
        layer.colorAttachments[0].texture = shade
        layer.colorAttachments[0].loadAction = .clear
        layer.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 0)
        layer.colorAttachments[0].storeAction = .store
        if let encoder = buffer.makeRenderCommandEncoder(descriptor: layer) {
            let sx = Float(shade.width) / Float(size.x), sy = Float(shade.height) / Float(size.y)
            var half = u
            half.a.z *= sx
            half.frame = SIMD4(u.frame.x * sx, u.frame.y * sy, Float(shade.width), Float(shade.height))
            points(encoder, &half, 0..<LightShapes.shadeCount)
            encoder.endEncoding()
        }
        // 2. The shade layer stretched under the sparkles, which stay at full size.
        guard let encoder = buffer.makeRenderCommandEncoder(descriptor: pass) else { return }
        encoder.setRenderPipelineState(pipeline.cover)
        encoder.setFragmentTexture(shade, index: 0)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
        points(encoder, &u, LightShapes.shadeCount..<LightShapes.count)
        encoder.endEncoding()
    }

    private func shadeTarget(width: Int, height: Int) -> MTLTexture? {
        let w = max(1, (width + 1) / 2), h = max(1, (height + 1) / 2)
        if let shadeLayer, shadeLayer.width == w, shadeLayer.height == h { return shadeLayer }
        let descriptor = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm, width: w, height: h, mipmapped: false)
        descriptor.usage = [.renderTarget, .shaderRead]; descriptor.storageMode = .private
        shadeLayer = device.makeTexture(descriptor: descriptor)
        return shadeLayer
    }

    // MARK: Still pictures, for `--render-screens`

    /// Builds what is needed synchronously and draws one finished frame into a picture of `size` points.
    func picture(of shape: StageShape, size: CGSize, scale: CGFloat, slot rect: CGRect, scanBand: Double? = nil) -> CGImage? {
        if pipeline == nil { pipeline = Self.makePipeline(device) }
        if builder == nil {
            let made = LightShapes(portrait: LightShapes.loadPortrait()); builder = made; random = made.random
            randomBuffer = device.makeBuffer(bytes: made.random, length: LightShapes.count * 16, options: .storageModeShared)
        }
        guard let builder, pipeline != nil else { return nil }
        let cloud = cache[shape] ?? builder.build(shape); cache[shape] = cloud
        from = cloud; to = cloud; current = shape; morph = 1
        fromBuffer = device.makeBuffer(bytes: cloud, length: LightShapes.count * 16, options: .storageModeShared); toBuffer = fromBuffer
        let width = Int(size.width * scale), height = Int(size.height * scale)
        let descriptor = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm, width: width, height: height, mipmapped: false)
        descriptor.usage = [.renderTarget]; descriptor.storageMode = .managed
        guard let texture = device.makeTexture(descriptor: descriptor) else { return nil }
        let pass = MTLRenderPassDescriptor(); pass.colorAttachments[0].texture = texture; pass.colorAttachments[0].storeAction = .store
        slot = rect
        var done: MTLCommandBuffer?
        encode(pass: pass, size: SIMD2(Double(width), Double(height)), pixelRatio: Double(scale), time: start + 3.2, offscreen: true, scanBand: scanBand) { buffer in
            if let blit = buffer.makeBlitCommandEncoder() { blit.synchronize(resource: texture); blit.endEncoding() }
            done = buffer
        }
        done?.waitUntilCompleted()
        var bytes = [UInt8](repeating: 0, count: width * height * 4)
        texture.getBytes(&bytes, bytesPerRow: width * 4, from: MTLRegionMake2D(0, 0, width, height), mipmapLevel: 0)
        guard let provider = CGDataProvider(data: Data(bytes) as CFData) else { return nil }
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                       bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
    }
}
