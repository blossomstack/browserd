import SwiftUI

struct ContentView: View {
    @Binding var pairingBanner: String?
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            SecretsTabView()
                .tabItem {
                    Label("Secrets", systemImage: "key.fill")
                }
                .tag(0)

            AddSecretView {
                selectedTab = 0
            }
            .tabItem {
                Label("Add", systemImage: "plus.circle.fill")
            }
            .tag(1)

            SettingsTabView()
                .tabItem {
                    Label("Settings", systemImage: "gearshape.fill")
                }
                .tag(2)
        }
        .overlay(alignment: .top) {
            if let banner = pairingBanner {
                Text(banner)
                    .font(.footnote.weight(.semibold))
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.green.opacity(0.92), in: Capsule())
                    .foregroundStyle(.white)
                    .padding(.top, 8)
                    .task {
                        try? await Task.sleep(nanoseconds: 3_000_000_000)
                        pairingBanner = nil
                    }
            }
        }
    }
}
