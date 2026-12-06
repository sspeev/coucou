import SwiftUI
import UIKit

// Onboarding flow for connecting to the Windows/Torizon phone-link server.
// Replaces/extends the Mac iCloud onboarding when the user wants to connect via WebSocket instead.

/// First launch (or connection setup) when targeting a Tauri/Windows phone-link server.
struct WindowsOnboardingView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var mode: Mode = .discover  // which step we're showing

    enum Mode: String, CaseIterable, Identifiable {
        case scanLAN = "Scan your network"
        case pasteLink = "Paste the pairing link"
        case success = "Connected"

        var id: String { rawValue }
    }

    @State private var serverURL: URL? = nil
    @State private var token: String = ""
    @State private var error: String? = nil
    @State private var connecting = false
    @State private var discoveryDone = false
    /// Fingerprint discovered via mDNS (first 16 hex chars of server cert SHA-256).
    @State private var discoveredFp: String? = nil

    let link = PhoneLink.shared

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                // Header.
                VStack(alignment: .leading, spacing: 12) {
                    MochiLive(state: .working)
                        .frame(width: 88, height: 88)
                    Text("Connect to your Windows PC").font(.largeTitle.weight(.bold))
                    Text("Coucou on iPhone can show your agent sessions in real time from a Windows PC running the Torizon (Tauri) app. Choose how to connect.").font(.body).foregroundStyle(.secondary)
                }

                // Step 1: Discover or paste.
                VStack(alignment: .leading, spacing: 16) {
                    Text("Choose a way to connect").font(.headline)

                    // Scan LAN button.
                    Button {
                        Task { await scanLAN() }
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "wifi")
                                .font(.title3)
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Scan your local network").font(.headline)
                                Text("Automatically find the phone-link server on this Wi-Fi network").font(.callout).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if connecting { ProgressView() }
                        }
                        .padding(16)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(white: 0.1), in: RoundedRectangle(cornerRadius: 14))
                    }
                    .buttonStyle(.plain)

                    Divider().foregroundStyle(.secondary.opacity(0.3))

                    // Paste link option.
                    Button {
                        mode = .pasteLink
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "qrcode.badge.plus")
                                .font(.title3)
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Paste the pairing link").font(.headline)
                                Text("Use the coucou://pair link from Windows Settings").font(.callout).foregroundStyle(.secondary)
                            }
                        }
                        .padding(16)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(white: 0.1), in: RoundedRectangle(cornerRadius: 14))
                    }
                    .buttonStyle(.plain)
                }

                // Discovery result.
                if discoveryDone, let url = serverURL {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Server found").font(.subheadline.weight(.semibold)).foregroundStyle(.green)
                        Text(url.absoluteString).font(.callout.monospaced()).padding(10).frame(maxWidth: .infinity, alignment: .leading).background(Color(white: 0.08), in: RoundedRectangle(cornerRadius: 8))
                    }
                    .padding(16)
                    .background(Color.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                }

                // Paste link form (shown when mode == .pasteLink).
                if mode == .pasteLink {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Paste the coucou://pair link").font(.headline)
                        Text("You'll find it on Windows under Settings → Phone Link (or scan the QR code there).").font(.callout).foregroundStyle(.secondary)

                        // The URL scheme handler will fill this in automatically when the user taps a coucou:// pair deep link.
                        VStack(spacing: 8) {
                            TextField("coucou://pair?v=1&host=...&port=...&fp=...&token=...", text: $token)
                                .font(.callout.monospaced())
                                .textFieldStyle(.roundedBorder)
                            if let parsed = parsePairURL(token), !parsed.isEmpty {
                                Text(parsed).font(.caption).foregroundStyle(.green)
                            } else if !token.isEmpty {
                                Text("Invalid coucou://pair link").font(.caption).foregroundStyle(.orange)
                            }
                        }

                        Button {
                            Task { await connect() }
                        } label: {
                            Label("Connect", systemImage: "arrow.right.circle.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                    }
                    .padding(16)
                    .background(Color(white: 0.08), in: RoundedRectangle(cornerRadius: 14))
                }

                // Error state.
                if let error {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Connection failed").font(.subheadline.weight(.semibold)).foregroundStyle(.red)
                        Text(error).font(.callout).foregroundStyle(.secondary)
                    }
                    .padding(16)
                    .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
                }
            }
            .padding(24)
        }
        .background(Color.black)
        .preferredColorScheme(.dark)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 12) {
                if mode == .scanLAN || mode == .discover {
                    // Back button: use CloudKit transport.
                    Button("Use iCloud instead") {
                        mode = .success  // dismiss the onboarding; the app will use CloudKit path.
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                }

                if mode != .success {
                    Button {
                        if !token.isEmpty {
                            Task { await connect() }
                        } else {
                            dismiss()
                        }
                    } label: {
                        Text("Connect").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(token.isEmpty && mode != .success)
                }
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 12)
        }
    }

    // MARK: - LAN scanning

    private func scanLAN() async {
        connecting = true
        discoveryDone = false
        error = nil
        discoveredFp = nil

        let browser = LANServerDiscovery()
        let serverURL = await browser.discover()
        self.serverURL = serverURL
        self.discoveredFp = browser.discoveredFingerprint
        discoveryDone = true
        connecting = false

        if let serverURL {
            // Auto-connect with a known token from the Windows server's public key.
            // For now, ask for the token via paste link.
            mode = .pasteLink  // show paste form with server pre-filled.
        } else {
            error = "No phone-link server found on this network. Make sure the Windows PC is on the same Wi-Fi and the app is running."
        }
    }

    // MARK: - Connection

    private func connect() async {
        guard let url = URL(string: token) else { return }

        // Validate: must be ws:// or wss://.
        let isValid = (token.hasPrefix("ws://") || token.hasPrefix("wss://")) && !token.contains(" ")

        if !isValid {
            error = "The link must start with ws:// or wss://"
            return
        }

        // Parse the pairing link to extract host/port/fingerprint/token.
        guard let pair = parsePairURL(token) else {
            error = "Invalid pairing link format"
            return
        }

        connecting = true
        error = nil

        // Attempt WebSocket connection.
        let success = await PhoneLink.shared.connect(url: url, token: pair.token)

        if success {
            mode = .success
            discoveryDone = true
            serverURL = url
            // Persist pairing credentials for future auto-reconnect.
            await PairStore.shared.save(
                host: pair.host,
                port: pair.port,
                token: pair.token,
                fingerprint: pair.fingerprint ?? discoveredFp ?? "",
                desktopName: pair.name
            )
        } else {
            error = "Could not connect to \(pair.host). Make sure the Windows app is running and the port \(pair.port ?? 47821) is open."
        }

        connecting = false
    }

    // MARK: - URL parsing

    /// Parses a coucou://pair deep link. Extracts host, port (optional), fp (fingerprint), token, name.
    private func parsePairURL(_ urlOrString: String) -> PairLink? {
        let text = urlOrString.trimmingCharacters(in: .whitespacesAndNewlines)

        // If it's already a ws:// URL from scanning the server, return early.
        if text.hasPrefix("ws://") || text.hasPrefix("wss://") {
            guard var url = URL(string: text) else { return nil }
            let port = url.port ?? 47821
            let host = url.host ?? ""
            return PairLink(host: host, port: UInt16(port), token: "", fingerprint: "", name: "")
        }

        guard text.hasPrefix("coucou://pair") else { return nil }
        guard let url = URL(string: text) else { return nil }
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let queryItems = components.queryItems else { return nil }

        func param(_ name: String) -> String? {
            queryItems.first(where: { $0.name == name })?.value
        }

        let host = param("host") ?? ""
        let port = UInt16(param("port") ?? "47821")
        let fp = param("fp") ?? ""
        let token = param("token") ?? ""
        let name = param("name") ?? ""

        guard !host.isEmpty, !token.isEmpty else { return nil }

        // Build the ws:// URL for connecting.
        let urlPort: Int = port ?? 47821
        let scheme = "ws"  // LAN connection (use wss:// if relay is specified).
        let pairURL = "\(scheme)://\(host):\(urlPort)"

        return PairLink(host: host, port: UInt16(urlPort), token: token, fingerprint: fp, name: name, url: URL(string: pairURL))
    }
}

/// Parsed coucou://pair or ws:// URL from the Windows phone-link server.
struct PairLink {
    let host: String
    let port: UInt16
    let token: String
    let fingerprint: String  // for certificate pinning.
    let name: String
    var url: URL?            // the wss:// or ws:// connection URL.

    /// The full pairing link with all fields for QR generation (used on Windows side).
    var pairLink: String {
        if let url = url { return url.absoluteString }
        let hostPart = host.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? host
        let namePart = name.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? name
        return "coucou://pair?v=1&host=\(hostPart)&port=\(port)&fp=\(fingerprint)&token=\(token)&name=\(namePart)"
    }

    /// Display string for the connection info.
    var display: String {
        let scheme = url?.scheme == "wss" ? "wss" : "ws"
        return "\(scheme)://\(host):\(port)  ·  token \(token.prefix(16))..."
    }
}

/// A simple coucou://pair deep-link handler that receives the link from Safari/Settings.
struct DeepLinkHandler {
    /// Called when a coucou:// pair link is received (from Safari, QR scanner, etc.).
    static func handle(_ url: URL) async -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.host == "pair",
              let queryItems = components.queryItems else { return false }

        let token = queryItems.first(where: { $0.name == "token" })?.value ?? ""
        let host = queryItems.first(where: { $0.name == "host" })?.value ?? ""
        let port = UInt16(queryItems.first(where: { $0.name == "port" })?.value ?? "47821") ?? 47821

        guard !token.isEmpty, !host.isEmpty else { return false }

        let fingerprint = queryItems.first(where: { $0.name == "fp" })?.value ?? ""
        let name = queryItems.first(where: { $0.name == "name" })?.value ?? ""

        // Auto-connect.
        let urlStr = "ws://\(host):\(port)"
        guard let connectURL = URL(string: urlStr) else { return false }

        let success = await PhoneLink.shared.connect(url: connectURL, token: token)
        if success {
            // Persist pairing credentials for future auto-reconnect.
            await PairStore.shared.save(
                host: host,
                port: port,
                token: token,
                fingerprint: fingerprint,
                desktopName: name
            )
        }
        return success
    }
}

// MARK: - Preview

#if DEBUG
struct WindowsOnboarding_Previews: PreviewProvider {
    static var previews: some View {
        WindowsOnboardingView()
            .previewContext(.windowGroup)
    }
}
#endif
