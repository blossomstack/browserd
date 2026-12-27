import SwiftUI

@main
struct BrowserdKeyApp: App {
    @StateObject private var store = PairingStore.shared
    @State private var pairingBanner: String?

    var body: some Scene {
        WindowGroup {
            ContentView(pairingBanner: $pairingBanner)
                .environmentObject(store)
                .onOpenURL { url in
                    if let parsed = PairingStore.parsePairingURI(url.absoluteString) {
                        store.save(serverURL: parsed.serverURL, adminToken: parsed.token)
                        pairingBanner = "Paired with \(parsed.serverURL)"
                    }
                }
        }
    }
}
