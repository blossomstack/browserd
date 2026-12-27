import SwiftUI

struct SecretsTabView: View {
    @EnvironmentObject private var store: PairingStore
    @State private var secrets: [SecretMetadata] = []
    @State private var isLoading = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Group {
                if secrets.isEmpty && !isLoading {
                    ContentUnavailableView {
                        Label("No Active Secrets", systemImage: "lock.shield")
                    } description: {
                        Text(errorMessage ?? "Share a password from Mobile Chrome or tap the Add tab to store an origin-bound password or TOTP.")
                    } actions: {
                        Button("Refresh") {
                            Task { await loadSecrets() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    List {
                        if let errorMessage {
                            Section {
                                Text(errorMessage)
                                    .font(.footnote)
                                    .foregroundStyle(.red)
                            }
                        }

                        ForEach(secrets) { secret in
                            SecretRowView(secret: secret)
                                .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                    Button(role: .destructive) {
                                        Task { await revoke(secret) }
                                    } label: {
                                        Label("Revoke", systemImage: "trash")
                                    }
                                }
                        }
                    }
                    .refreshable {
                        await loadSecrets()
                    }
                }
            }
            .navigationTitle("Active Secrets")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await loadSecrets() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(isLoading)
                }
            }
            .task {
                await loadSecrets()
            }
        }
    }

    private func loadSecrets() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let client = BrowserdClient(store: store)
            secrets = try await client.listSecrets()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func revoke(_ secret: SecretMetadata) async {
        errorMessage = nil
        do {
            let client = BrowserdClient(store: store)
            try await client.deleteSecret(handle: secret.handle)
            secrets.removeAll { $0.handle == secret.handle }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct SecretRowView: View {
    let secret: SecretMetadata

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(secret.handle)
                    .font(.headline.monospaced())
                Spacer()
                Text(secret.kind.displayName)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        secret.kind == .totp ? Color.purple.opacity(0.18) : Color.blue.opacity(0.18),
                        in: Capsule()
                    )
                    .foregroundStyle(secret.kind == .totp ? .purple : .blue)
            }

            Text(secret.allowedOrigins.joined(separator: ", "))
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Label(secret.ephemeral ? "RAM only" : "Encrypted Vault", systemImage: secret.ephemeral ? "memorychip" : "lock.doc")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                Spacer()

                if let expiry = secret.expiryDate {
                    TimelineView(.periodic(from: .now, by: 30)) { context in
                        let remaining = expiry.timeIntervalSince(context.date)
                        if remaining <= 0 {
                            Text("Expired")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.red)
                        } else {
                            Text("Expires \(formatCountdown(remaining))")
                                .font(.caption2)
                                .foregroundStyle(remaining < 300 ? .orange : .secondary)
                        }
                    }
                } else {
                    Text("No expiry")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 4)
    }

    private func formatCountdown(_ seconds: TimeInterval) -> String {
        let mins = Int(seconds / 60)
        if mins < 1 { return "in <1m" }
        if mins < 60 { return "in \(mins)m" }
        let hours = mins / 60
        let remMins = mins % 60
        if hours < 24 { return remMins > 0 ? "in \(hours)h \(remMins)m" : "in \(hours)h" }
        return "in \(hours / 24)d"
    }
}
