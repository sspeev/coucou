import Foundation
import Network

// Discovers the phone-link server on the local network.
// For iOS: uses NWBrowser with _coucou._tcp bonjour service type.
// Falls back to TCP port scan if no mDNS advertisement exists.

@MainActor
final class LANServerDiscovery: ObservableObject {
    var serverURL: URL? = nil
    /// The fingerprint (first 16 hex chars of SHA-256) from mDNS TXT, if available.
    var discoveredFingerprint: String? = nil
    var isDiscovering = false

    private static let commonPorts: [UInt16] = [47821, 47820, 8443, 443]

    func discover() async -> URL? {
        isDiscovering = true
        discoveredFingerprint = nil
        defer { isDiscovering = false }

        // 1) Try bonjour discovery (_coucou._tcp.local.).
        if let url = try? await discoverBonjour() {
            serverURL = url
            return url
        }

        // 2) Fall back to TCP port scan.
        if let url = try? await scanPorts() {
            serverURL = url
            return url
        }

        serverURL = nil
        return nil
    }

    private func discoverBonjour() async throws -> URL? {
        // Look for _coucou._tcp on the default local interface.
        let params = NWParameters.tcp
        params.includePeerToPeer = true

        let browser = try NWBrowser(
            for: .bonjour(type: "_coucou._tcp", domain: "local."),
            using: params
        )
        var result: URL? = nil

        browser.stateUpdateHandler = { state in
            switch state {
            case .ready:
                browser.browseHandler = { service, event in
                    if event == .added, let host = service.name.split(separator: ".").first {
                        // Parse TXT record for fingerprint (fp=<first 16 hex of SHA-256>).
                        if let txtData = service.txtRecord,
                           let txt = String(data: txtData, encoding: .utf8),
                           let fp = Self.parseFingerprint(from: txt) {
                            // Store the discovered fingerprint for later cert pinning.
                            Task { @MainActor [fp] in
                                self.discoveredFingerprint = fp
                            }
                        }

                        let port = UInt16(service.port)
                        result = URL(string: "ws://\(String(host)):\(port)")
                        browser.cancel()
                    }
                }
            case .failed(let error):
                NWLog.error("Bonjour failed: \(error.localizedDescription)")
            default: break
            }
        }

        browser.start(queue: .main)

        let start = DispatchTime.now()
        while result == nil && DispatchTime.now() - start < .milliseconds(3000) {
            try await Task.sleep(for: .milliseconds(100))
        }

        browser.cancel()
        return result
    }

    private func scanPorts() async throws -> URL? {
        // Get local IP for subnet inference.
        guard let localIP = try? getLocalIPAddress() else { return nil }
        guard let subnet = localIP.split(separator: ".").prefix(3).map(String.init) else { return nil }

        // Check localhost first (phone-link server might be on this device).
        for port in Self.commonPorts {
            if await tcpConnect(host: "localhost", port: port, timeout: 1.0) {
                return URL(string: "ws://localhost:\(port)")
            }
        }

        // Scan local subnet (first 5 IPs to avoid long scans).
        for i in 0..<5 {
            let host = "\(subnet).\((i + 1))"
            for port in Self.commonPorts {
                if await tcpConnect(host: host, port: port, timeout: 0.5) {
                    return URL(string: "ws://\(host):\(port)")
                }
            }
        }

        return nil
    }

    private func getLocalIPAddress() -> String? {
        guard let interface = Network.frameworkInterfaces?.first(where: { $0.isRunning }) else { return nil }
        for address in interface.addresses where address.type == .ipv4 {
            if !address.isLoopback { return address.description }
        }
        return nil
    }

    private func tcpConnect(host: String, port: UInt16, timeout: TimeInterval) async -> Bool {
        await withCheckedContinuation { continuation in
            let conn = NWConnection(host: Network.EndpointHost(host), port: .uint16(port), using: .tcp)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    conn.cancel()
                    DispatchQueue.main.async { continuation.resume(returning: true) }
                case .failed(let error):
                    conn.cancel()
                    if error.code == .connectionTimedOut || error.code == .connectionInterrupted {
                        // timeout or network unreachable — already waited long enough
                    }
                    // continue waiting
                default: break
                }
            }

            let timer = Timer.scheduledTimer(withTimeInterval: timeout, repeats: false) { _ in
                conn.cancel()
                DispatchQueue.main.async { continuation.resume(returning: false) }
            }

            conn.start(queue: .main)
        }
    }
    private static func parseFingerprint(from txt: String) -> String? {
        // TXT record format: v=1,fp=<16 hex chars>
        for component in txt.split(separator: ",") {
            let trimmed = component.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("fp=") {
                return String(trimmed.dropFirst(3))
            }
        }
        return nil
    }
}

extension Network.EndpointHost {
    init(_ host: String) {
        self = .dns(name: host, port: .any)
    }
}
