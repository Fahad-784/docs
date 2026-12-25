import AppKit
import SwiftUI

@main
struct GuardianApp: App {
    @StateObject private var model = GuardianModel()

    var body: some Scene {
        MenuBarExtra("Guardian", systemImage: "shield") {
            Text(model.statusText)
            if let error = model.error {
                Text(error).foregroundStyle(.red)
            }
            ForEach(model.events.suffix(5), id: \.eventHash) { event in
                Text("\(event.kind): \(event.path)")
                    .lineLimit(1)
            }
            Divider()
            Button("Configure…") { model.showingConfiguration = true }
            Button("Refresh status") { model.refresh() }
            Button("Verify event chain") { model.verify() }
            Button("Quit") { NSApplication.shared.terminate(nil) }
        }
        .menuBarExtraStyle(.window)
        .sheet(isPresented: $model.showingConfiguration) {
            ConfigureView(client: model.client) { model.refresh() }
        }
    }
}

@MainActor
final class GuardianModel: ObservableObject {
    @Published var statusText = "Connecting to Guardian daemon…"
    @Published var error: String?
    @Published var showingConfiguration = false
    @Published var events: [GuardianEvent] = []
    let client = DaemonClient()

    init() { refresh() }

    func refresh() {
        Task {
            do {
                let status = try await client.status()
                events = try await client.recentEvents()
                statusText = status.monitoring
                    ? "Monitoring \(status.watchedPaths.count) path(s)"
                    : "Monitoring is stopped"
                error = status.lastError
            } catch {
                statusText = "Guardian daemon is unavailable"
                self.error = error.localizedDescription
            }
        }
    }

    func verify() {
        Task {
            do {
                let valid = try await client.verifyChain()
                error = valid ? nil : "Event chain verification failed"
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

private struct ConfigureView: View {
    let client: DaemonClient
    let onConfigured: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var serverURL = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultServerURL") as? String
        ?? ""
    @State private var agentID = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultAgentID") as? String
        ?? ""
    @State private var token = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultToken") as? String ?? ""
    @State private var spkiPin = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultServerSPKI") as? String ?? ""
    @State private var watchPath = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultWatchPath") as? String
        ?? ""
    @State private var message: String?

    var body: some View {
        Form {
            #if DEBUG
            TextField("Server URL", text: $serverURL)
            TextField("Agent ID", text: $agentID)
            TextField("Server SPKI SHA-256 pin", text: $spkiPin)
            TextField("Path to monitor", text: $watchPath)
            #else
            LabeledContent("Server", value: serverURL)
            LabeledContent("Agent ID", value: agentID)
            LabeledContent("SPKI pin", value: spkiPin)
            LabeledContent("Path", value: watchPath)
            #endif
            SecureField("Agent token", text: $token)
            if let message { Text(message).foregroundStyle(.red) }
            HStack {
                Button("Cancel") { dismiss() }
                Button("Save") { save() }.disabled(token.isEmpty || agentID.isEmpty || watchPath.isEmpty)
            }
        }
        .padding()
        .frame(width: 380)
    }

    private func save() {
        guard let url = URL(string: serverURL), url.host != nil else {
            message = "Enter a valid server URL"
            return
        }
        Task {
            do {
                let intervalText = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultScanInterval") as? String
                let interval = intervalText.flatMap { Double($0) } ?? 60
                let pin = spkiPin.trimmingCharacters(in: .whitespacesAndNewlines)
                try await client.configure(ConfigureRequest(
                    agentID: agentID, token: token, serverURL: url,
                    watchPaths: [watchPath], scanInterval: interval,
                    allowedKeychainHosts: pin.isEmpty ? [] : [pin]
                ))
                onConfigured()
                dismiss()
            } catch {
                message = error.localizedDescription
            }
        }
    }
}
