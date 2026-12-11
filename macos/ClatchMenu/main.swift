import AppKit
import Combine
import SwiftUI

struct Report: Decodable {
    let state: String
    let summary: String
    let warnings: [String]?
    let issues: [String]?
    let details: Details?

    struct Details: Decodable {
        let verify: Verification?
        let pause: PauseDetails?
    }

    struct Verification: Decodable {
        let expectedNetworks: Int
        let detectedTunDevices: [String]?
        let pfEnabled: Bool
    }

    struct PauseDetails: Decodable { let expiresAt: String? }

    private struct PauseResult: Decodable {
        let paused: Bool
        let expiresAt: String
        let warnings: [String]?
    }

    var canResume: Bool { state == "paused" || details?.pause != nil }

    static func read(_ data: Data, after action: Action = .refresh) throws -> Report {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        if case .pause = action {
            let result = try decoder.decode(PauseResult.self, from: data)
            guard result.paused else {
                throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Clatch did not report a successful pause."))
            }
            return Report(state: "paused", summary: "", warnings: result.warnings, issues: nil,
                          details: Details(verify: nil, pause: PauseDetails(expiresAt: result.expiresAt)))
        }
        return try decoder.decode(Report.self, from: data)
    }
}

// Go's time.Duration stores nanoseconds in a signed 64-bit integer.
func validPauseMinutes(_ text: String) -> Int? {
    guard let minutes = Int(text.trimmingCharacters(in: .whitespacesAndNewlines)),
          (1...(Int.max / 60_000_000_000)).contains(minutes) else { return nil }
    return minutes
}

enum Action {
    case refresh, pause(minutes: Int), resume, list, add(IPv4Network), remove(IPv4Network)

    var command: String {
        switch self {
        case .refresh: return "exec /usr/local/bin/clatch status --json"
        case .pause(let minutes): return "exec /usr/local/bin/clatch pause --for \(minutes)m --json"
        case .resume: return "/usr/local/bin/clatch resume >/dev/null\nexec /usr/local/bin/clatch status --json"
        case .list: return "exec /usr/local/bin/clatch whitelist show --all --json"
        case .add(let network): return "exec /usr/local/bin/clatch whitelist add \(network.cidr) --apply --json"
        case .remove(let network): return "exec /usr/local/bin/clatch whitelist remove \(network.cidr) --apply --json"
        }
    }

    func run() throws -> Data {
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
        return data
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var language = MenuLanguage(rawValue: UserDefaults.standard.string(forKey: "menuLanguage") ?? "") ?? .system {
        didSet { UserDefaults.standard.set(language.rawValue, forKey: "menuLanguage") }
    }

    @Published var pauseInput = UserDefaults.standard.string(forKey: "pauseMinutes") ?? "15" {
        didSet {
            if let minutes = validPauseMinutes(pauseInput) {
                UserDefaults.standard.set(String(minutes), forKey: "pauseMinutes")
            }
        }
    }

    @Published var report: Report?
    @Published var busy = false
    @Published var error: String?
    @Published var updated: Date?

    @Published var networks: [String]?
    @Published var whitelistMessage: (format: String, value: String)?

    func manage(_ action: Action) {
        guard !busy else { return }
        busy = true
        whitelistMessage = nil
        Task {
            defer { busy = false }
            do {
                let result = try await Task.detached {
                    try JSONDecoder().decode(WhitelistResult.self, from: action.run())
                }.value
                networks = result.networks
                if result.applied {
                    switch action {
                    case .add(let network): whitelistMessage = ("Added %@", network.cidr)
                    case .remove(let network): whitelistMessage = ("Removed %@", network.cidr)
                    default: break
                    }
                    report = nil
                    updated = nil
                }
                if let covered = result.alreadyCovered?.first {
                    whitelistMessage = ("Already allowed: %@", covered)
                }
            } catch {
                networks = nil
                whitelistMessage = ("%@", error.localizedDescription)
            }
        }
    }

    func perform(_ action: Action) {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                report = try await Task.detached { try Report.read(action.run(), after: action) }.value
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
    var openWhitelist: () -> Void
    @ObservedObject var model: Model
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: "shield.lefthalf.filled").foregroundStyle(.teal)
                Text("Clatch").font(.headline)
                Spacer()
                if let updated = model.updated {
                    Text(model.language.format("Updated %@", updated.formatted(.dateTime.hour().minute().locale(model.language.locale)))).foregroundStyle(.secondary).font(.caption)
                }
            }
            Divider()
            Text(model.language.text(model.report?.state.capitalized ?? (model.busy ? "Reading status…" : "Status unavailable")))
                .font(.system(size: 26, weight: .semibold))
            if let report = model.report {
                if let verify = report.details?.verify {
                    VStack(spacing: 9) {
                        row("Packet filter", model.language.text(verify.pfEnabled ? "Enabled" : "Disabled"))
                        let devices = verify.detectedTunDevices ?? []
                        row("Proxy interface", devices.isEmpty ? model.language.text("None detected") : devices.joined(separator: ", "))
                        row("Direct networks", verify.expectedNetworks.formatted(.number.locale(model.language.locale)))
                    }
                } else if !report.summary.isEmpty {
                    Text(report.summary)
                } else if let expiresAt = report.details?.pause?.expiresAt {
                    Text(model.language.format("Scheduled to end at %@", expiresAt))
                }
                let notes = (report.issues ?? []) + (report.warnings ?? [])
                if !notes.isEmpty {
                    ScrollView { Text(notes.joined(separator: "\n")).frame(maxWidth: .infinity, alignment: .leading) }
                        .frame(maxHeight: 85)
                }
            } else {
                Text(model.error ?? model.language.text("Refresh to read the guard status with macOS authorization."))
                    .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Picker(model.language.text("Language"), selection: $model.language) {
                Text(model.language.text("System default")).tag(MenuLanguage.system)
                Text(verbatim: "简体中文").tag(MenuLanguage.chinese)
                Text(verbatim: "English").tag(MenuLanguage.english)
            }
            HStack {
                Text(model.language.text("Pause duration"))
                Spacer()
                TextField(model.language.text("Minutes"), text: $model.pauseInput)
                    .textFieldStyle(.roundedBorder).frame(width: 72)
                Text(model.language.text("min"))
            }
            if validPauseMinutes(model.pauseInput) == nil {
                Text(model.language.text("Enter a positive whole number of minutes.")).font(.caption)
            }
            Button(model.language.text("Manage whitelist…"), action: openWhitelist).disabled(model.busy)
            Divider()
            HStack {
                Button(model.language.text("Refresh")) { model.perform(.refresh) }
                if let report = model.report {
                    if report.canResume {
                        Button(model.language.text("Resume")) { model.perform(.resume) }
                    } else if report.state == "healthy" || report.state == "degraded" {
                        Button(model.language.text("Pause protection")) {
                            if let minutes = validPauseMinutes(model.pauseInput) {
                                model.perform(.pause(minutes: minutes))
                            }
                        }.disabled(validPauseMinutes(model.pauseInput) == nil)
                    }
                }
                Spacer()
                Button(model.language.text("Quit")) { NSApp.terminate(nil) }
            }.disabled(model.busy)
        }
        .padding(20).frame(width: 345)
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(model.language.text(label)).foregroundStyle(.secondary)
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
        popover.contentViewController = NSHostingController(rootView: Panel(openWhitelist: { [weak self] in self?.showWhitelist() }, model: model))
    }

    private var whitelistWindow: NSWindow?
    private var windowTitleBinding: AnyCancellable?

    func showWhitelist() {
        popover.performClose(nil)
        if whitelistWindow == nil {
            let window = NSWindow(contentViewController: NSHostingController(rootView: WhitelistView(model: model)))
            windowTitleBinding = model.$language.map { "Clatch · " + $0.text("Direct whitelist") }
                .assign(to: \.title, on: window)
            window.styleMask = [.titled, .closable, .resizable, .miniaturizable]
            window.setContentSize(NSSize(width: 520, height: 470))
            window.center()
            window.isReleasedWhenClosed = false
            whitelistWindow = window
        }
        NSApp.activate(ignoringOtherApps: true)
        whitelistWindow?.makeKeyAndOrderFront(nil)
        model.manage(.list)
    }

    @objc func toggle() {
        guard let button = item?.button else { return }
        if popover.isShown { popover.performClose(nil) }
        else { popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY) }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
if CommandLine.arguments.count >= 3 && CommandLine.arguments[1] == "--render-preview" {
    let fixture = #"{"state":"healthy","summary":"","details":{"verify":{"expected_networks":128,"detected_tun_devices":["utun2"],"pf_enabled":true}}}"#
    let report = try Report.read(Data(fixture.utf8))
    precondition(report.details?.verify?.detectedTunDevices == ["utun2"])
    precondition(report.details?.verify?.expectedNetworks == 128)
    precondition(MenuLanguage.chinese.format("Remove %@?", "192.0.2.1/32") == "移除 192.0.2.1/32？")
    precondition(MenuLanguage.english.text("Healthy") == "Healthy")
    precondition(validPauseMinutes(" 30 ") == 30)
    for invalid in ["0", "-1", "1.5", "5;exit", String(Int.max)] {
        precondition(validPauseMinutes(invalid) == nil)
    }
    let pauseAction = Action.pause(minutes: 30)
    precondition(pauseAction.command.hasSuffix("--for 30m --json"))
    let pauseFixture = #"{"paused":true,"expires_at":"2026-12-11T02:00:00Z","warnings":["auto-resume timer could not be started"]}"#
    let paused = try Report.read(Data(pauseFixture.utf8), after: pauseAction)
    precondition(paused.state == "paused" && paused.canResume)
    precondition(paused.warnings == ["auto-resume timer could not be started"])
    let expiredFixture = #"{"state":"degraded","summary":"","details":{"pause":{"expires_at":"2026-12-11T02:00:00Z"}}}"#
    let expired = try Report.read(Data(expiredFixture.utf8))
    precondition(expired.state == "degraded" && expired.canResume && !report.canResume)
    delegate.model.report = report
    let renderer = ImageRenderer(content: Panel(openWhitelist: {}, model: delegate.model)
        .environment(\.colorScheme, .light).background(Color.white))
    renderer.scale = 2
    guard let cg = renderer.cgImage,
          let png = NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:]) else { exit(1) }
    try png.write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
} else if CommandLine.arguments.count >= 3 && CommandLine.arguments[1] == "--preview-whitelist" {
    let fixture = #"{"networks":["192.0.2.12/32","198.51.100.0/24","203.0.113.7/32"],"applied":false}"#
    let result = try JSONDecoder().decode(WhitelistResult.self, from: Data(fixture.utf8))
    delegate.model.networks = result.networks
    precondition(IPv4Network(" 192.0.2.12 ")?.cidr == result.networks.first)
    precondition(IPv4Network("198.51.100.0/24")?.cidr == result.networks[1])
    for invalid in ["192.0.2.12/24", "192.0.2.1/33", "0.0.0.0/0", "::1", "256.2.3.4", "01.2.3.4", "1.2.3.4//", "1.2.3.4;id"] {
        precondition(IPv4Network(invalid) == nil)
    }
    let host = NSHostingView(rootView: WhitelistView(model: delegate.model).frame(width: 520, height: 390).background(Color(nsColor: .windowBackgroundColor)))
    host.frame.size = NSSize(width: 520, height: 390)
    let window = NSWindow(contentRect: host.bounds, styleMask: [.borderless], backing: .buffered, defer: false)
    window.appearance = NSAppearance(named: .aqua)
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { exit(1) }
    host.cacheDisplay(in: host.bounds, to: bitmap)
    try bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
} else {
    app.setActivationPolicy(.accessory)
    app.delegate = delegate
    app.run()
}
