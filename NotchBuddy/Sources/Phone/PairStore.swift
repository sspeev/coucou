import Foundation
import Security

// Persistent storage for pairing credentials in the iOS Keychain.
// Matches the Windows Credential Manager / Android Keystore pair store.

@MainActor
final class PairStore {
    static let shared = PairStore()

    private let serviceName = "fr.louisraille.Coucou.phone-link"
    private let keyHost = "host"
    private let keyPort = "port"
    private let keyToken = "token"
    private let keyFingerprint = "fingerprint"
    private let keyDesktopName = "desktopName"

    init() {}

    // MARK: - Save / Load

    func save(host: String, port: UInt16, token: String, fingerprint: String, desktopName: String) {
        // Save token as the primary keychain item.
        var tokenItems: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: keyToken,
            kSecValueData as String: token.data(using: .utf8)!,
            kSecAttrAccessible as String: kSecAttrWhenUnlocked,
        ]
        // Try add first; duplicate means it already exists from a prior pairing.
        let addResult = SecItemAdd(tokenItems as CFDictionary, nil)
        if addResult != errSecSuccess && addResult != errSecDuplicateItem {
            // Keychain write failed — silently ignore (app will retry on next save).
            return
        }

        var updateItems = [String: Any]()

        // Update host.
        updateItems[kSecValueData as String] = host.data(using: .utf8)!
        SecItemUpdate(
            queryForAccount(keyHost),
            updateItems as CFDictionary
        )

        var portData = Data(bytes: &port, count: 2).reversed() // big-endian
        updateItems[kSecValueData as String] = portData
        SecItemUpdate(queryForAccount(keyPort), updateItems as CFDictionary)

        var fpData = fingerprint.data(using: .utf8)!
        updateItems[kSecValueData as String] = fpData
        SecItemUpdate(queryForAccount(keyFingerprint), updateItems as CFDictionary)

        var nameData = desktopName.data(using: .utf8)!
        updateItems[kSecValueData as String] = nameData
        SecItemUpdate(queryForAccount(keyDesktopName), updateItems as CFDictionary)
    }

    func load() -> PairConfig? {
        guard let tokenData = secureItem(queryForAccount(keyToken)) else { return nil }
        let token = String(data: tokenData, encoding: .utf8) ?? ""

        guard let hostData = secureItem(queryForAccount(keyHost)) else { return nil }
        let host = String(data: hostData, encoding: .utf8) ?? ""

        guard let portData = secureItem(queryForAccount(keyPort)), portData.count == 2 else { return nil }
        var portBytes: [UInt8] = Array(portData)
        let port = UInt16(portBytes[0]) << 8 | UInt16(portBytes[1])

        let fingerprintData = secureItem(queryForAccount(keyFingerprint))
        let fingerprint = (fingerprintData.map { String(data: $0, encoding: .utf8) }) ?? ""

        let desktopNameData = secureItem(queryForAccount(keyDesktopName))
        let desktopName = (desktopNameData.map { String(data: $0, encoding: .utf8) }) ?? ""

        guard !host.isEmpty, !token.isEmpty else { return nil }

        return PairConfig(host: host, port: port, token: token, fingerprint: fingerprint, desktopName: desktopName)
    }

    func clear() {
        remove(queryForAccount(keyToken))
        remove(queryForAccount(keyHost))
        remove(queryForAccount(keyPort))
        remove(queryForAccount(keyFingerprint))
        remove(queryForAccount(keyDesktopName))
    }

    // MARK: - Keychain helpers

    private func queryForAccount(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
        ]
    }

    private func secureItem(_ query: [String: Any]) -> Data? {
        var result: AnyObject?
        SecItemCopyMatching(query as CFDictionary, &result)
        return result as? Data
    }

    private func remove(_ query: [String: Any]) {
        SecItemDelete(query as CFDictionary)
    }
}

/// Parsed connection config from a pairing link or keychain.
struct PairConfig {
    let host: String
    let port: UInt16
    let token: String
    let fingerprint: String  // SHA-256 of server cert (hex string, first 64 chars)
    let desktopName: String

    /// Connect URL for the phone-link server.
    var url: URL {
        // For direct LAN, use ws:// (the PhoneLinkTLS layer wraps it in TLS via CFNetwork).
        // For relay, this would be wss://.
        URL(string: "ws://\(host):\(port)")!
    }

    /// SHA-256 fingerprint of the cert, as hex. The server sends first 16 hex chars in mDNS TXT;
    // the client stores / compares the full 64-char hex.
    var fingerprintShort: String {
        fingerprint.prefix(16)
    }
}
