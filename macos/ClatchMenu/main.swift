import AppKit
import SwiftUI

struct Report: Decodable {
    let state: String
    let summary: String
    let warnings: [String]?
    let issues: [String]?
    let details: Details?

    struct Details: Decodable { let verify: Verification? }
    struct Verification: Decodable {
        let expectedNetworks: Int
        let detectedTunDevices: [String]?
        let pfEnabled: Bool
    }

    static func read(_ data: Data) throws -> Report {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Report.self, from: data)
    }
}

enum Action {
    case refresh, pause, resume

    var command: String {
        switch self {
        case .refresh: return ""
        case .pause: return "/usr/local/bin/clatch pause --for 15m >/dev/null"
        case .resume: return "/usr/local/bin/clatch resume >/dev/null"
        }
    }

    func run() throws -> Report {
        // Check every replaceable component before invoking the fixed executable as root.
        let shell = """
        set -eu
        export PATH=/usr/bin:/bin:/usr/sbin:/sbin
        for p in /usr/local /usr/local/bin /usr/local/bin/clatch; do
          [ -e "$p" ] || { echo "Missing $p" >&2; exit 1; }
          mode=$(stat -f %Lp "$p")
          if [ -L "$p" ] || [ "$(stat -f %u "$p")" != 0 ] || [ "$((0$mode & 022))" -ne 0 ] || [ "$(ls -lde "$p" | wc -l)" -gt 1 ]; then
            echo "Requires a root-owned CLI and directories without symlinks, write grants or ACLs: $p" >&2
            exit 1
          fi
        done
        \(command)
        exec /usr/local/bin/clatch status --json
        """
        let literal = shell.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", "do shell script \"\(literal)\" with administrator privileges"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw NSError(domain: "Clatch", code: Int(process.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: String(decoding: data, as: UTF8.self)])
        }
        return try Report.read(data)
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var report: Report?
    @Published var busy = false
    @Published var error: String?
    @Published var updated: Date?

    func perform(_ action: Action) {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                report = try await Task.detached { try action.run() }.value
                updated = Date()
            } catch {
                report = nil
                updated = nil
                self.error = error.localizedDescription
            }
            busy = false
        }
    }
}

struct Panel: View {
    @ObservedObject var model: Model
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: "shield.lefthalf.filled").foregroundStyle(.teal)
                Text("Clatch").font(.headline)
                Spacer()
                if let updated = model.updated {
                    Text("Updated \(updated, style: .time)").foregroundStyle(.secondary).font(.caption)
                }
            }
            Divider()
            Text(model.report?.state.capitalized ?? (model.busy ? "Reading status…" : "Status unavailable"))
                .font(.system(size: 26, weight: .semibold))
            if let report = model.report {
                if let verify = report.details?.verify {
                    VStack(spacing: 9) {
                        row("Packet filter", verify.pfEnabled ? "Enabled" : "Disabled")
                        let devices = verify.detectedTunDevices ?? []
                        row("Proxy interface", devices.isEmpty ? "None detected" : devices.joined(separator: ", "))
                        row("Direct networks", verify.expectedNetworks.formatted())
                    }
                } else {
                    Text(report.summary)
                }
                let notes = (report.issues ?? []) + (report.warnings ?? [])
                if !notes.isEmpty {
                    ScrollView { Text(notes.joined(separator: "\n")).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 85)
                }
            } else {
                Text(model.error ?? "Refresh to read the guard status with macOS authorization.")
                    .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Divider()
            HStack {
                Button("Refresh") { model.perform(.refresh) }
                if let state = model.report?.state {
                    if state == "paused" {
                        Button("Resume") { model.perform(.resume) }
                    } else if state == "healthy" || state == "degraded" {
                        Button("Pause 15 min") { model.perform(.pause) }
                    }
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }.disabled(model.busy)
        }
        .padding(20).frame(width: 345)
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value).monospacedDigit()
        }.accessibilityElement(children: .combine)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = Model()
    let popover = NSPopover()
    var item: NSStatusItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        guard let button = item?.button else { return }
        button.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "Clatch")
        button.toolTip = "Clatch"
        button.target = self
        button.action = #selector(toggle)
        popover.behavior = .transient
        popover.contentViewController = NSHostingController(rootView: Panel(model: model))
    }

    @objc func toggle() {
        guard let button = item?.button else { return }
        if popover.isShown { popover.performClose(nil) }
        else { popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY) }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--render-preview" {
    let fixture = #"{"state":"healthy","summary":"","details":{"verify":{"expected_networks":128,"detected_tun_devices":["utun2"],"pf_enabled":true}}}"#
    let report = try Report.read(Data(fixture.utf8))
    precondition(report.details?.verify?.detectedTunDevices == ["utun2"])
    precondition(report.details?.verify?.expectedNetworks == 128)
    delegate.model.report = report
    let renderer = ImageRenderer(content: Panel(model: delegate.model)
        .environment(\.colorScheme, .light).background(Color.white))
    renderer.scale = 2
    guard let cg = renderer.cgImage,
          let png = NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:]) else { exit(1) }
    try png.write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
} else {
    app.setActivationPolicy(.accessory)
    app.delegate = delegate
    app.run()
}
