import SwiftUI
import UniformTypeIdentifiers

struct Reports: View {
    @ObservedObject var model: Recorder
    @State private var first = ""
    @State private var second = ""
    @State private var format = "html"
    @State private var result = "Select a session to inspect its evidence."
    @State private var busy = false
    @State private var preview = ""
    private var sessions: [String] { Array(Set(model.rows.map(\.session))).sorted() }
    private var policy: String { first + "/" + format }
    private func run(_ args: [String], validating: String = "") {
        busy = true
        preview = ""
        Task {
            defer { busy = false }
            do {
                let data = try await Task.detached { try Engine.read(args) }.value
                result = data.isEmpty ? "Export complete." : String(decoding:data,as:UTF8.self)
                preview = validating
            } catch { result = error.localizedDescription }
        }
    }
    private func pick(_ title:String, selection:Binding<String>) -> some View {
        Picker(title,selection:selection) {
            Text("Select session").tag("")
            ForEach(sessions,id:\.self) { Text($0).tag($0) }
        }
    }
    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                pick("Session",selection:$first)
                Button("Audit") { run(["audit","--session",first]) }.disabled(first.isEmpty)
                pick("Compare with",selection:$second)
                Button("Compare") { run(["compare",first,second]) }.disabled(first.isEmpty || second.isEmpty)
            }
            HStack {
                Picker("Sanitized export",selection:$format) {
                    ForEach(["html","json","jsonl","har","csv"],id:\.self) { Text($0.uppercased()).tag($0) }
                }.frame(width:210)
                Button("Preview") { run(["export","--session",first,"--format",format],validating:policy) }.disabled(first.isEmpty)
                Button("Save…") {
                    let panel=NSSavePanel()
                    panel.nameFieldStringValue="audit."+format
                    if panel.runModal() == .OK, let url=panel.url {
                        run(["export","--session",first,"--format",format,"--out",url.path])
                    }
                }.disabled(preview != policy || first.isEmpty)
                if busy { ProgressView().controlSize(.small) }
            }
            Divider()
            ScrollView([.vertical,.horizontal]) {
                Text(result).textSelection(.enabled).font(.system(.body,design:.monospaced))
            }.frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.topLeading)
        }.padding().disabled(busy).frame(minWidth:760,minHeight:460)
        .onAppear { first=model.session ?? model.current?.session ?? sessions.first ?? "" }
    }
}
