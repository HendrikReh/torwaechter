import AppKit
import SwiftUI
import Testing
@testable import Torwaechter

@MainActor @Test func inspectorRenders() {
    _ = NSApplication.shared
    let model = Recorder()
    // Render only isolated detail and report views. No real sessions or trust prompts.
    let detail = NSHostingView(rootView: Details(model:model))
    detail.frame = NSRect(x:0,y:0,width:500,height:420)
    detail.layoutSubtreeIfNeeded()
    #expect(detail.fittingSize.width > 0)
    let reports = NSHostingView(rootView: Reports(model:model))
    reports.frame = NSRect(x:0,y:0,width:950,height:570)
    reports.layoutSubtreeIfNeeded()
    #expect(reports.fittingSize.height >= 460)
}

@Test func accessibleFilterText() {
    let source = "method == GET and duration > 20ms"
    let text = highlightedQuery(source)
    #expect(String(text.characters) == source)
    #expect(text.runs.count > 3)
}
