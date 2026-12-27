import SwiftUI

struct ShareSecretView: View {
    let initialURL: String
    let onDone: () -> Void
    let onCancel: () -> Void

    @StateObject private var store = PairingStore.shared
    @State private var origin: String
    @State private var handle: String
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var ttl: TTLOption = .h1
    @State private var ephemeral: Bool = true
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var didSucceed = false

    init(initialURL: String, onDone: @escaping () -> Void, onCancel: @escaping () -> Void) {
        self.initialURL = initialURL
        self.onDone = onDone
        self.onCancel = onCancel
        let extractedOrigin = PairingStore.extractOrigin(from: initialURL) ?? initialURL
        let suggestedHandle = PairingStore.suggestHandle(from: initialURL, kind: .password)
        _origin = State(initialValue: extractedOrigin)
        _handle = State(initialValue: suggestedHandle)
    }

    var body: some View {
        NavigationStack {
            Group {
                if didSucceed {
                    successView
                } else {
                    formView
                }
            }
            .navigationTitle("Share to browserd")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
            .onAppear {
                store.reload()
            }
        }
    }

    private var successView: some View {
        VStack(spacing: 16) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 64))
                .foregroundStyle(.green)
            Text("Shared to browserd")
                .font(.title3.bold())
            Text("Handle: \(handle)\nBound to: \(origin)")
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }

    private var formView: some View {
        Form {
            if !store.isPaired {
                Section {
                    Label(
                        "Open BrowserdKey first to pair with your browserd server.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .foregroundStyle(.orange)
                    .font(.footnote)
                }
            }

            Section("Target Origin & Handle") {
                TextField("https://example.com", text: $origin)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.callout.monospaced())

                TextField("Handle (e.g. github_com_pass)", text: $handle)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.callout.monospaced())
            }

            Section {
                TextField("Username / Email (optional)", text: $username)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()

                SecureField("Password (tap AutoFill / Face ID)", text: $password)
                    .textContentType(.password)
            } header: {
                Text("Credential (iOS AutoFill / Chrome Passwords)")
            } footer: {
                Text("Tap the Password field to autofill from Chrome Google Password Manager or iCloud Keychain. Plaintext is never shown to the LLM.")
            }

            Section("Expiry & Storage") {
                Picker("TTL", selection: $ttl) {
                    ForEach(TTLOption.allCases) { opt in
                        Text(opt.rawValue).tag(opt)
                    }
                }
                .pickerStyle(.segmented)

                Toggle("Ephemeral (RAM only)", isOn: $ephemeral)
            }

            if let errorMessage {
                Section {
                    Text(errorMessage)
                        .foregroundStyle(.red)
                        .font(.footnote)
                }
            }

            Section {
                Button {
                    Task { await submit() }
                } label: {
                    HStack {
                        Spacer()
                        if isSubmitting {
                            ProgressView()
                                .padding(.trailing, 6)
                        }
                        Text(isSubmitting ? "Sharing..." : "Share to browserd")
                            .fontWeight(.semibold)
                        Spacer()
                    }
                }
                .disabled(isSubmitting || !canSubmit)
            }
        }
    }

    private var canSubmit: Bool {
        store.isPaired
            && !origin.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !handle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !password.isEmpty
    }

    private func submit() async {
        errorMessage = nil
        guard let canonicalOrigin = PairingStore.extractOrigin(from: origin) else {
            errorMessage = "Enter a valid origin (e.g. https://github.com)."
            return
        }
        let cleanHandle = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let client = BrowserdClient(store: store)
            try await client.putSecret(
                handle: cleanHandle,
                kind: .password,
                value: password,
                allowedOrigins: [canonicalOrigin],
                ttlSecs: ttl.seconds,
                ephemeral: ephemeral
            )

            // If user also provided a username, store it under <base>_user for convenience
            let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleanUser.isEmpty {
                let userHandle = cleanHandle.hasSuffix("_pass")
                    ? String(cleanHandle.dropLast(5)) + "_user"
                    : "\(cleanHandle)_user"
                try? await client.putSecret(
                    handle: userHandle,
                    kind: .password,
                    value: cleanUser,
                    allowedOrigins: [canonicalOrigin],
                    ttlSecs: ttl.seconds,
                    ephemeral: ephemeral
                )
            }

            password = ""
            didSucceed = true
            try? await Task.sleep(nanoseconds: 900_000_000)
            onDone()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
