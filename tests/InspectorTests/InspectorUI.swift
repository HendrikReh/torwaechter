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

@MainActor @Test func appearanceToggleCyclesAndRenders() {
    let previous = UserDefaults.standard.object(forKey: "appearance")
    defer {
        if let previous { UserDefaults.standard.set(previous, forKey: "appearance") }
        else { UserDefaults.standard.removeObject(forKey: "appearance") }
    }
    #expect(AppearanceMode.system.colorScheme == nil)
    #expect(AppearanceMode.light.colorScheme == .light)
    #expect(AppearanceMode.dark.colorScheme == .dark)
    #expect(AppearanceMode.system.toggled(from: .light) == .dark)
    #expect(AppearanceMode.system.toggled(from: .dark) == .light)
    #expect(AppearanceMode.light.toggled(from: .light) == .dark)
    #expect(AppearanceMode.dark.toggled(from: .dark) == .light)

    let model = Recorder()
    model.appearance = .light
    model.toggleAppearance(current: .light)
    #expect(model.appearance == .dark)
    #expect(UserDefaults.standard.string(forKey: "appearance") == "dark")

    _ = NSApplication.shared
    for mode in [AppearanceMode.light, AppearanceMode.dark] {
        let host = NSHostingView(rootView: Details(model: model).preferredColorScheme(mode.colorScheme))
        host.frame = NSRect(x: 0, y: 0, width: 500, height: 420)
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.width > 0)
    }
}
