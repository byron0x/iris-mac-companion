import SwiftUI
import AppKit

/// The web's `h1`: Funnel Display 500, -0.034 em, line height 1.02, `text-wrap: balance`.
/// SwiftUI cannot set a line height under the font's own, nor balance lines, so the words are laid out here.
struct Headline: View {
    @Environment(\.textScale) private var scale
    let text: String
    var size: CGFloat
    var color: Color = .white
    init(_ text: String, size: CGFloat, color: Color = .white) { self.text = text; self.size = size; self.color = color }
    var body: some View {
        let points = size * max(1, scale)
        let tracking = -0.034 * points
        let words = text.split(separator: " ").map(String.init)
        BalancedLines(space: Fonts.spaceWidth(.display, points, .medium) + tracking, lineHeight: points * 1.02) {
            ForEach(Array(words.enumerated()), id: \.offset) { item in
                Text(item.element).font(Face.display.font(points, .medium)).tracking(tracking).foregroundStyle(color).fixedSize()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(text)
        .accessibilityAddTraits(.isHeader)
    }
}

/// Lays out words in lines of similar length: the fewest lines the width allows, then the narrowest width that keeps that count.
struct BalancedLines: Layout {
    var space: CGFloat
    var lineHeight: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let widths = subviews.map { $0.sizeThatFits(.unspecified).width }
        let lines = breakLines(widths, maxWidth: proposal.width ?? .infinity)
        let width = lines.map { lineWidth($0, widths) }.max() ?? 0
        return CGSize(width: proposal.width.map { min($0, max(width, 0)) } ?? width, height: CGFloat(lines.count) * lineHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let widths = subviews.map { $0.sizeThatFits(.unspecified).width }
        // The frame can come back a fraction narrower than measured (pixel rounding): break with the proposal's width.
        let limit = max(bounds.width, proposal.width ?? bounds.width)
        for (row, line) in breakLines(widths, maxWidth: limit).enumerated() {
            var x = bounds.minX
            let mid = bounds.minY + (CGFloat(row) + 0.5) * lineHeight
            for index in line {
                subviews[index].place(at: CGPoint(x: x, y: mid), anchor: .leading, proposal: .unspecified)
                x += widths[index] + space
            }
        }
    }

    private func lineWidth(_ line: [Int], _ widths: [CGFloat]) -> CGFloat {
        line.reduce(0) { $0 + widths[$1] } + space * CGFloat(max(0, line.count - 1))
    }
    private func greedy(_ widths: [CGFloat], _ limit: CGFloat) -> [[Int]] {
        var lines: [[Int]] = [], current: [Int] = [], used: CGFloat = 0
        for (index, width) in widths.enumerated() {
            let next = current.isEmpty ? width : used + space + width
            if !current.isEmpty && next > limit + 0.5 { lines.append(current); current = [index]; used = width }
            else { current.append(index); used = next }
        }
        if !current.isEmpty { lines.append(current) }
        return lines
    }
    private func breakLines(_ widths: [CGFloat], maxWidth: CGFloat) -> [[Int]] {
        guard !widths.isEmpty else { return [] }
        let limit = maxWidth.isFinite ? maxWidth : widths.reduce(0, +) + space * CGFloat(widths.count)
        let count = greedy(widths, limit).count
        guard count > 1 else { return greedy(widths, limit) }
        var low = widths.max() ?? 0, high = limit
        for _ in 0..<18 where high - low > 0.5 {
            let mid = (low + high) / 2
            if greedy(widths, mid).count <= count { high = mid } else { low = mid }
        }
        return greedy(widths, high)
    }
}
