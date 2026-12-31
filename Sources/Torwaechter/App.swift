import SwiftUI

@main struct TorwaechterApp: App {
    @StateObject private var monitor = Monitor()
    @StateObject private var model = Recorder()
    @Environment(\.openWindow) private var openWindow
    var body: some Scene {
        Window("Torwächter", id:"traffic") {
            Dashboard(model:model)
                .preferredColorScheme(model.appearance.colorScheme)
                .onReceive(NotificationCenter.default.publisher(for:NSApplication.willTerminateNotification)) { _ in monitor.stop(); model.shutdown() }
        }.defaultSize(width:1250,height:760)
        Window("Connection monitor",id:"monitor") {
            MonitoringView(monitor:monitor).preferredColorScheme(model.appearance.colorScheme)
        }
        Window("Audit and compare",id:"reports") {
            Reports(model:model).preferredColorScheme(model.appearance.colorScheme)
        }
        Window("Exchange",id:"detail") {
            Details(model:model).frame(minWidth:480,minHeight:420).preferredColorScheme(model.appearance.colorScheme)
        }
        MenuBarExtra("Torwächter",systemImage:model.running ? "record.circle.fill":"shield") {
            Button("Connection monitor…") { openWindow(id:"monitor") }
            Button("Show Traffic") { openWindow(id:"traffic"); NSApp.activate(ignoringOtherApps:true) }
            if model.running { Button("Stop Recording") { model.stop() } }
            Divider()
            Menu("Appearance") {
                ForEach(AppearanceMode.allCases, id:\.self) { mode in
                    Button {
                        model.appearance = mode
                    } label: {
                        Label(mode.title + (model.appearance == mode ? " ✓" : ""), systemImage: mode.systemImage)
                    }
                }
            }
            Divider()
            Button("Quit") { model.shutdown(); NSApp.terminate(nil) }
        }
    }
}

struct Details: View {
    @ObservedObject var model: Recorder
    var body: some View {
        if let item = model.current {
            ScrollView([.vertical,.horizontal]) {
                Text(item.details).font(.system(.caption,design:.monospaced)).textSelection(.enabled).padding()
            }
        } else {
            ContentUnavailableView("Select an exchange", systemImage:"sidebar.right")
        }
    }
}

struct Dashboard: View {
    @ObservedObject var model: Recorder
    @Environment(\.openWindow) var openWindow
    @Environment(\.colorScheme) private var colorScheme
    @State private var setup=false
    var sessions:[String] { Array(Set(model.rows.map(\.session))).sorted() }
    var body: some View {
        NavigationSplitView {
            List(selection:$model.session) {
                Section("Sessions") {
                    Button("All recent traffic") { model.session=nil }.buttonStyle(.plain)
                    ForEach(sessions,id:\.self) { s in Label(s,systemImage:"clock").tag(s) }
                }
                Section("Saved filters") {
                    ForEach(model.saved,id:\.self) { query in
                        Button { model.filter=query } label: {
                            Text(highlightedQuery(query)).font(.system(.caption,design:.monospaced))
                        }.buttonStyle(.plain).accessibilityLabel("Apply filter "+query)
                    }
                }
            }.navigationSplitViewColumnWidth(min:170,ideal:210)
        } content: {
            VStack(alignment:.leading,spacing:8) {
                HStack {
                    TextField("Filter exchanges",text:$model.filter)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityHint("Enter a field, operator and value. Join conditions with and.")
                        .textInputSuggestions {
                            ForEach(["method == GET","response.status >= 400","privacy.category == fingerprinting","text matches event","coverage == tunnel"].filter { $0.hasPrefix(model.filter) },id:\.self) { Text($0) }
                        }
                        .onSubmit { model.error="";Task { await model.reload() } }
                    Menu {
                        ForEach(["privacy.category == fingerprinting","response.status >= 400","method == POST","duration > 500ms","coverage == tunnel"],id:\.self) { q in
                            Button(q) { model.filter=q }
                        }
                        Button("Save filter") { model.save() }
                    } label: { Image(systemName:"line.3.horizontal.decrease.circle") }
                    .menuStyle(.borderlessButton).fixedSize().accessibilityLabel("Filter suggestions and saved filters")
                }.padding(.horizontal)
                Table(model.rows.filter { model.session == nil || $0.session == model.session },selection:$model.selected) {
                    TableColumn("Method",value:\.method).width(72)
                    TableColumn("Destination") { r in
                        VStack(alignment:.leading) {
                            Text(r.host).fontWeight(.medium)
                            Text(r.path.isEmpty ? r.coverage:r.path).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    TableColumn("Status") { r in
                        Text(r.status == 0 ? "—":String(r.status)).foregroundStyle(r.status>=400 ? Color.red:.primary)
                    }.width(55)
                    TableColumn("Time") { r in Text("\(r.duration) ms").monospacedDigit() }.width(80)
                }
                HStack {
                    Circle().fill(model.running ? Color.red:.secondary).frame(width:8,height:8)
                    Text(model.running ? "127.0.0.1:\(model.port)":"Idle")
                    if let url=model.rootURL, let expiry=model.expires {
                        Button("Show certificate") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                        Text("Expires "+expiry.formatted(date:.abbreviated,time:.shortened))
                    }
                    Text(model.message).lineLimit(2).textSelection(.enabled)
                    Spacer()
                    Text("\(model.rows.count) / 250")
                }.font(.caption).padding([.horizontal,.bottom],8)
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).padding(.horizontal).textSelection(.enabled) }
            }.navigationSplitViewColumnWidth(min:450,ideal:570)
        } detail: {
            Details(model:model).navigationSplitViewColumnWidth(min:280,ideal:400)
        }
        .toolbar {
            Button(model.running ? "Stop":"Record",systemImage:model.running ? "stop.fill":"record.circle") {
                if model.running { model.stop() } else { model.loadProfile(for:model.appLabel); setup=true }
            }.keyboardShortcut("r")
            Button(model.paused ? "Resume display":"Pause display",systemImage:model.paused ? "play":"pause") {
                model.paused.toggle()
            }
            Button("Audit and compare",systemImage:"chart.bar.doc.horizontal") { openWindow(id:"reports") }
            Button("Detach inspector",systemImage:"macwindow.on.rectangle") { openWindow(id:"detail") }
            Button(colorScheme == .dark ? "Light theme" : "Dark theme",
                   systemImage: colorScheme == .dark ? "sun.max" : "moon") {
                model.toggleAppearance(current: colorScheme)
            }
            .help("Switch between light and dark theme")
            .accessibilityLabel("Toggle light and dark theme")
        }
        .sheet(isPresented:$setup) {
            Form {
                Text("Record a local session").font(.title2.bold())
                Text("Only route clients you control. Any local process can use this port.").foregroundStyle(.secondary)
                TextField("Port",text:$model.port)
                TextField("Client preset",text:$model.appLabel,prompt:Text("Optional app name"))
                    .onChange(of:model.appLabel) { _, value in model.loadProfile(for:value) }
                Text("A preset configures this session. It does not restrict which local apps may connect.").font(.caption)
                Picker("Profile",selection:$model.profile) {
                    ForEach(["metadata","audit","developer","custom"],id:\.self) { Text($0.capitalized).tag($0) }
                }
                if model.profile == "custom" { TextField("Allowed fields",text:$model.include) }
                TextField("Extra exclusions",text:$model.redactions)
                TextField("Inspect HTTPS hosts",text:$model.hosts,prompt:Text("Optional, comma-separated"))
                Text(model.hosts.isEmpty ? "HTTPS will remain encrypted." : "Create a temporary public root for the named hosts. Configure trust only in your selected test client. No system settings change.").font(.callout)
                HStack {
                    Button(model.appLabel.isEmpty ? "Save defaults":"Save preset") { model.rememberProfile() }
                    Button("Cancel") { setup=false }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button("Start Recording") { setup=false;model.start() }.keyboardShortcut(.defaultAction)
                }
            }.formStyle(.grouped).frame(width:560,height:570).preferredColorScheme(model.appearance.colorScheme)
        }
        .task {
            while !Task.isCancelled {
                await model.reload()
                try? await Task.sleep(for:.seconds(2))
            }
        }
    }
}

func highlightedQuery(_ query: String) -> AttributedString {
    var output = AttributedString()
    var slot = 0
    for (index,token) in query.split(separator:" ",omittingEmptySubsequences:false).enumerated() {
        if index > 0 { output += AttributedString(" ") }
        var fragment = AttributedString(String(token))
        if token == "and" {
            fragment.foregroundColor = Color.secondary
            slot = 0
        } else if !token.isEmpty {
            fragment.foregroundColor = slot == 0 ? Color.accentColor : slot == 1 ? Color.purple : Color.primary
            slot += 1
        }
        output += fragment
    }
    return output
}
