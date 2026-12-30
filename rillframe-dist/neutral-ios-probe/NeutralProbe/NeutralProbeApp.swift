import SwiftUI
import AVKit

enum ProbeTab: String, CaseIterable { case home, library, settings }

@MainActor
final class ProbeState: ObservableObject {
    @Published var tab: ProbeTab = .home
    @Published var homePath: [String] = []
    @Published var libraryPath: [String] = []
    @Published var compact = false
    @Published var showSheet = false

    func openDetail(_ name: String) {
        if tab == .home { homePath.append(name) }
        else if tab == .library { libraryPath.append(name) }
    }
}

struct NativePlayer: UIViewControllerRepresentable {
    let player: AVPlayer
    func makeUIViewController(context: Context) -> AVPlayerViewController {
        let controller = AVPlayerViewController()
        controller.player = player
        controller.showsPlaybackControls = true
        return controller
    }
    func updateUIViewController(_ controller: AVPlayerViewController, context: Context) {
        if controller.player !== player { controller.player = player }
    }
    static func dismantleUIViewController(_ controller: AVPlayerViewController, coordinator: ()) {
        controller.player?.pause()
        controller.player = nil
    }
}

struct ProbeRoot: View {
    @ObservedObject var state: ProbeState
    var body: some View {
        TabView(selection: $state.tab) {
            NavigationStack(path: $state.homePath) {
                List {
                    Button("Neutral sample") { state.openDetail("Neutral sample") }
                        .accessibilityIdentifier("probe.home.detail")
                }
                .navigationTitle("Home")
                .navigationDestination(for: String.self) { detail in
                    Text(detail).navigationTitle("Details")
                }
            }
            .tabItem { Label("Home", systemImage: "house") }.tag(ProbeTab.home)
            NavigationStack(path: $state.libraryPath) {
                List {
                    Button("Local sample") { state.openDetail("Local sample") }
                        .accessibilityIdentifier("probe.library.detail")
                }
                .navigationTitle("Library")
                .navigationDestination(for: String.self) { detail in
                    Text(detail).navigationTitle("Details")
                }
            }
            .tabItem { Label("Library", systemImage: "books.vertical") }.tag(ProbeTab.library)
            NavigationStack {
                Form {
                    Toggle("Compact presentation", isOn: $state.compact)
                        .accessibilityIdentifier("probe.settings.compact")
                    Button("About probe") { state.showSheet = true }
                        .accessibilityIdentifier("probe.settings.about")
                }.navigationTitle("Settings")
            }
            .tabItem { Label("Settings", systemImage: "gear") }.tag(ProbeTab.settings)
        }
        .sheet(isPresented: $state.showSheet) {
            NavigationStack { Text("Neutral native probe").navigationTitle("About") }
        }
    }
}

@main
@MainActor
struct NeutralProbeApp: App {
    @StateObject private var state = ProbeState()
    var body: some Scene { WindowGroup { ProbeRoot(state: state) } }
}
