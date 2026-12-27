import SwiftUI

struct SettingsTabView: View {
    @EnvironmentObject private var store: PairingStore
    @State private var serverURLInput: String = ""
    @State private var tokenInput: String = ""
    @State private var showPairScanner = false
    @State private var health: HealthResponse?
    @State private var adminVerified = false
    @State private var statusMessage: String?
    @State private var isChecking = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Daemon Status") {
                    HStack {
                        Label(
                            health != nil ? "browserd Online" : "Not Connected",
                            systemImage: health != nil ? "checkmark.circle.fill" : "xmark.circle.fill"
                        )
                        .foregroundStyle(health != nil ? .green : .secondary)
                        Spacer()
                        if let v = health?.version {
                            Text("v\(v)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }

                    if let lp = health?.lightpanda {
                        HStack {
                            Text("Lightpanda (Tier-1)")
                            Spacer()
                            Text(lp.mode == "remote" ? "remote (\(lp.activeSessions ?? 0) active)" : (lp.running == true ? "active" : "idle"))
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }

                    if let sessions = health?.sessions {
                        HStack {
                            Text("Active Sessions")
                            Spacer()
                            Text("\(sessions)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack {
                        Text("Admin Auth")
                        Spacer()
                        Text(adminVerified ? "Verified" : (store.isPaired ? "Saved" : "Not Paired"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(adminVerified ? .green : (store.isPaired ? .blue : .orange))
                    }

                    Button {
                        Task { await checkConnection() }
                    } label: {
                        HStack {
                            Label("Test Connection", systemImage: "antenna.radiowaves.left.and.right")
                            if isChecking {
                                Spacer()
                                ProgressView()
                            }
                        }
                    }
                    .disabled(isChecking)
                }

                Section("Pairing") {
                    Button {
                        showPairScanner = true
                    } label: {
                        Label("Scan Pairing QR Code", systemImage: "qrcode.viewfinder")
                            .fontWeight(.semibold)
                    }

                    TextField("Server URL", text: $serverURLInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.callout.monospaced())

                    SecureField("Admin Bearer Token", text: $tokenInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    Button("Save Pairing") {
                        store.save(serverURL: serverURLInput, adminToken: tokenInput)
                        statusMessage = "Pairing saved to shared Keychain."
                        Task { await checkConnection() }
                    }
                    .disabled(serverURLInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    if store.isPaired {
                        Button("Clear Admin Token", role: .destructive) {
                            store.clearToken()
                            tokenInput = ""
                            adminVerified = false
                            statusMessage = "Admin token removed."
                        }
                    }
                }

                if let statusMessage {
                    Section {
                        Text(statusMessage)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("2-Tap Mobile Chrome Setup") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("1. Pair once by running `browserd pair-url` on homelab2 and scanning the QR code above.")
                        Text("2. Enable Chrome passwords in **iOS Settings → General → AutoFill & Passwords → Chrome**.")
                        Text("3. In Mobile Chrome on any login page, tap **Share → Share to browserd**, tap the Password field (Face ID AutoFill), and tap **Share to browserd**.")
                    }
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 4)
                }
            }
            .navigationTitle("Settings")
            .onAppear {
                serverURLInput = store.serverURL
                tokenInput = store.adminToken
            }
            .task {
                await checkConnection()
            }
            .sheet(isPresented: $showPairScanner) {
                QRScannerView(
                    title: "Scan Pairing QR",
                    subtitle: "Run `browserd pair-url` on your terminal and scan the QR code.",
                    placeholder: "browserd://pair?url=http://192.168.68.52:8420&token=..."
                ) { scanned in
                    if let parsed = PairingStore.parsePairingURI(scanned) {
                        serverURLInput = parsed.serverURL
                        tokenInput = parsed.token
                        store.save(serverURL: parsed.serverURL, adminToken: parsed.token)
                        statusMessage = "Paired with \(parsed.serverURL)."
                        Task { await checkConnection() }
                    } else {
                        statusMessage = "Unrecognized QR code. Expected browserd://pair?url=...&token=..."
                    }
                }
            }
        }
    }

    private func checkConnection() async {
        isChecking = true
        defer { isChecking = false }
        let client = BrowserdClient(store: store)
        do {
            health = try await client.fetchHealth()
            if store.isPaired {
                _ = try await client.fetchAdminStatus()
                adminVerified = true
                statusMessage = "Connected & admin token verified."
            } else {
                adminVerified = false
            }
        } catch {
            adminVerified = false
            statusMessage = error.localizedDescription
        }
    }
}
