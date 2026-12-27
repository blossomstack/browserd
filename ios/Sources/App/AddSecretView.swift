import SwiftUI

struct AddSecretView: View {
    let onSaved: () -> Void

    @EnvironmentObject private var store: PairingStore
    @State private var kind: SecretKind = .password
    @State private var pastedURL: String = ""
    @State private var origin: String = ""
    @State private var handle: String = ""
    @State private var secretValue: String = ""
    @State private var ttl: TTLOption = .h1
    @State private var ephemeral: Bool = true
    @State private var showTotpScanner = false
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var statusMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Secret Type") {
                    Picker("Kind", selection: $kind) {
                        ForEach(SecretKind.allCases) { k in
                            Text(k.displayName).tag(k)
                        }
                    }
                    .pickerStyle(.segmented)

                    if kind == .totp {
                        Button {
                            showTotpScanner = true
                        } label: {
                            Label("Scan TOTP QR Code (otpauth://)", systemImage: "qrcode.viewfinder")
                        }
                    }
                }

                Section {
                    TextField("Paste page URL (auto-fills origin & handle)", text: $pastedURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .onChange(of: pastedURL) { _, newValue in
                            if let extracted = PairingStore.extractOrigin(from: newValue) {
                                origin = extracted
                                if handle.isEmpty || handle.hasSuffix("_pass") || handle.hasSuffix("_2fa") {
                                    handle = PairingStore.suggestHandle(from: extracted, kind: kind)
                                }
                            }
                        }

                    TextField("Allowed origin (e.g. https://github.com)", text: $origin)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.callout.monospaced())

                    TextField("Handle (e.g. github_com_pass)", text: $handle)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.callout.monospaced())
                } header: {
                    Text("Origin Binding")
                }

                Section {
                    if kind == .password {
                        SecureField("Password (tap AutoFill / Face ID)", text: $secretValue)
                            .textContentType(.password)
                    } else {
                        SecureField("otpauth:// URI or Base32 seed", text: $secretValue)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                } header: {
                    Text(kind == .password ? "Password" : "TOTP Seed / URI")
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

                if let statusMessage {
                    Section {
                        Text(statusMessage)
                            .foregroundStyle(.green)
                            .font(.footnote)
                    }
                }

                Section {
                    Button {
                        Task { await save() }
                    } label: {
                        HStack {
                            Spacer()
                            if isSubmitting {
                                ProgressView().padding(.trailing, 6)
                            }
                            Text(isSubmitting ? "Storing..." : "Store Secret in browserd")
                                .fontWeight(.semibold)
                            Spacer()
                        }
                    }
                    .disabled(isSubmitting || !canSubmit)
                }
            }
            .navigationTitle("Add Secret")
            .sheet(isPresented: $showTotpScanner) {
                QRScannerView(
                    title: "Scan 2FA QR",
                    subtitle: "Point your camera at a 2FA setup QR code (otpauth://totp/...).",
                    placeholder: "otpauth://totp/..."
                ) { scanned in
                    secretValue = scanned
                    if handle.isEmpty {
                        handle = PairingStore.suggestHandleFromOtpAuth(scanned)
                    }
                }
            }
        }
    }

    private var canSubmit: Bool {
        !origin.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !handle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !secretValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func save() async {
        errorMessage = nil
        statusMessage = nil
        guard let canonicalOrigin = PairingStore.extractOrigin(from: origin) else {
            errorMessage = "Enter a valid origin (e.g. https://github.com)."
            return
        }
        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let client = BrowserdClient(store: store)
            try await client.putSecret(
                handle: handle.trimmingCharacters(in: .whitespacesAndNewlines),
                kind: kind,
                value: secretValue.trimmingCharacters(in: .whitespacesAndNewlines),
                allowedOrigins: [canonicalOrigin],
                ttlSecs: ttl.seconds,
                ephemeral: ephemeral
            )
            statusMessage = "Stored '\(handle)' bound to \(canonicalOrigin)."
            secretValue = ""
            pastedURL = ""
            onSaved()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
