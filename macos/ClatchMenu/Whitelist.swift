import SwiftUI

// Build a canonical argument from numeric components before it crosses the privilege boundary.
struct IPv4Network {
    let cidr: String

    init?(_ input: String) {
        let parts = input.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count) else { return nil }
        let prefix = parts.count == 2 ? parts[1] : "32"
        guard let bits = Int(prefix), (1...32).contains(bits), String(bits) == prefix else { return nil }
        let fields = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 4 else { return nil }
        var address: UInt32 = 0
        for field in fields {
            guard let octet = UInt8(field), String(octet) == field else { return nil }
            address = (address << 8) | UInt32(octet)
        }
        let mask = UInt32.max << (32 - bits)
        guard address & mask == address else { return nil }
        cidr = "\(parts[0])/\(bits)"
    }
}

struct WhitelistResult: Decodable {
    let networks: [String]
    let applied: Bool
    let alreadyCovered: [String]?

    enum CodingKeys: String, CodingKey {
        case networks, applied
        case alreadyCovered = "already_covered"
    }
}

private final class WhitelistForm: ObservableObject {
    @Published var search = ""
    @Published var entry = ""
    @Published var selected: String?
    @Published var confirmingRemoval = false
}

struct WhitelistView: View {
    @ObservedObject var model: Model
    @StateObject private var form = WhitelistForm()

    var body: some View {
        let networks = model.networks ?? []
        let filtered = form.search.isEmpty ? networks : networks.filter { $0.contains(form.search) }
        let visibleSelection = form.selected.flatMap { filtered.contains($0) ? $0 : nil }
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(model.language.text("Direct whitelist")).font(.title2.bold())
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                Button(model.language.text("Refresh")) { model.manage(.list) }
            }
            TextField(model.language.text("Search addresses or networks"), text: $form.search)
                .textFieldStyle(.roundedBorder)
            List(filtered, id: \.self, selection: $form.selected) { cidr in
                Text(cidr).monospacedDigit()
            }
            HStack {
                Text(model.language.format("%lld of %lld entries", filtered.count, networks.count)).foregroundStyle(.secondary)
                Spacer()
                Button(model.language.text("Remove selected…")) { form.confirmingRemoval = true }
                    .disabled(visibleSelection == nil || networks.count <= 1)
            }
            Divider()
            HStack {
                TextField(model.language.text("IPv4 address or CIDR"), text: $form.entry)
                    .textFieldStyle(.roundedBorder)
                Button(model.language.text("Add")) {
                    if let network = IPv4Network(form.entry) { model.manage(.add(network)) }
                }.disabled(IPv4Network(form.entry) == nil || model.networks == nil)
            }
            if !form.entry.isEmpty && IPv4Network(form.entry) == nil {
                Text(model.language.text("Enter an IPv4 address or an aligned network such as 192.0.2.0/24."))
                    .font(.caption)
            }
            if let message = model.whitelistMessage {
                Text(model.language.format(message.format, message.value)).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
        .padding(20).frame(minWidth: 420, minHeight: 340)
        .disabled(model.busy)
        .alert(model.language.format("Remove %@?", form.selected ?? ""), isPresented: $form.confirmingRemoval) {
            Button(model.language.text("Cancel"), role: .cancel) {}
            Button(model.language.text("Remove"), role: .destructive) {
                if let selected = visibleSelection, let network = IPv4Network(selected) {
                    model.manage(.remove(network))
                }
            }
        } message: {
            Text(model.language.text("The change takes effect immediately. If this entry allows your VPS or proxy endpoint, removing it may disconnect your proxy."))
        }
    }
}
