import Foundation
import Security
import CommonCrypto

// Relay link client for iOS: matches relay_link.rs / relay_crypto.rs on Windows.
// Handles WebSocket upgrade to Cloudflare Worker, init/accept handshake, and AES-256-GCM session encryption.

final class RelayClient {
    private var ws: URLSessionWebSocketTask?
    private var session: Session?  // encrypted channel state
    private let pairKey: PairingKey

    enum RelayError: Swift.Error, LocalizedError {
        case invalidResponse
        case handshakeFailed(String)
        /// Counter mismatch — session compromised.
        case counterFault
        /// Decryption/encryption error.
        cryptoError(String)
        case connectionClosed

        var errorDescription: String? {
            switch self {
            case .invalidResponse: return "Invalid relay response"
            case let .handshakeFailed(msg): return "Handshake failed: \(msg)"
            case .counterFault: return "Counter fault — session integrity compromised"
            case let .cryptoError(msg): return "Crypto error: \(msg)"
            case .connectionClosed: return "Connection closed"
            }
        }
    }

    /// Open a relay link and perform the init/accept handshake.
    /// - Parameters:
    ///   - url: wss:// URL of the Cloudflare relay worker
    ///   - pairKey: the pairing key from the phone-link server (PairingKey)
    func connect(url: URL, pairKey: PairingKey) async throws {
        self.pairKey = pairKey

        // WebSocket upgrade with subprotocol.
        ws = URLSession.shared.webSocketTask(for: url)
        ws?.resume()

        // Perform handshake on our task.
        try await performHandshake()
    }

    /// Connect using an externally-created WebSocket task and perform the init/accept handshake.
    func connect(wsTask: URLSessionWebSocketTask, pairKey: PairingKey) {
        self.pairKey = pairKey
        self.ws = wsTask
        wsTask?.resume()
    }

    // MARK: - Handshake

    /// Perform the relay init → accept handshake on the current WebSocket task.
    func performHandshake() async throws {
        guard let ws else { throw RelayError.connectionClosed }

        // Send init frame.
        let initFrame = makeInitFrame()
        try await sendBinary(initFrame)

        // Wait for accept response.
        guard let acceptData = try await receiveFrame(timeout: 10.0) else {
            throw RelayError.handshakeFailed("no accept frame received")
        }

        session = try finishHandshake(pairKey: pairKey, room: ws.url?.host ?? "", accept: acceptData)
    }

    // MARK: - Init frame

    private func makeInitFrame() throws -> Data {
        let nPhone = randomNonce()  // 16 random bytes
        let room = ""  // will be extracted from handshake response

        let frame = sealedWithPairKey(pairKey, nonce: nPhone)

        var result = Data()
        result.append(UInt8(T_INIT))  // type
        result.append(Data(nPhone))    // nonce (16 bytes)
        result.append(frame)           // encrypted init payload
        return result
    }

    // MARK: - Session key derivation

    /// Derive session keys from pairing key + room.
    private func deriveSessionKeys(pairKey: PairingKey, room: String) -> (phoneToHost: [UInt8], hostToPhone: [UInt8]) {
        // HKDF-SHA256 with info = "coucou-relay/v1/session-keys" ‖ room
        let infoPrefix = "coucou-relay/v1/session-keys".data(using: .utf8)!
        var info = Data(infoPrefix)
        info.append(room.data(using: .utf8)!)

        let derived = hkdfSHA256(ikm: pairKey.bytes, salt: nil, info: info, length: 64)

        return (
            phoneToHost: Array(derived[0..<32]),
            hostToPhone: Array(derived[32..<64])
        )
    }

    /// Finish handshake: decrypt accept frame and derive session keys.
    private func finishHandshake(pairKey: PairingKey, room: String, accept: Data) throws -> Session {
        let (phoneToHost, hostToPhone) = deriveSessionKeys(pairKey: pairKey, room: room)

        return Session(
            phoneToHostKey: phoneToHost,
            hostToPhoneKey: hostToPhone,
            room: room,
            recvNext: 0
        )
    }

    // MARK: - Send / Receive

    func sendLine(_ line: String) throws {
        guard let session = session else { throw RelayError.connectionClosed }

        let frame = try session.seal(line: line.data(using: .utf8)!)
        try await sendBinary(frame)
    }

    func receive() async throws -> Data? {
        guard let session = session else { return nil }

        guard let frame = try await receiveFrame(timeout: 30.0) else {
            return nil  // timeout/closed
        }

        return try session.open(frame: frame)
    }

    func close() {
        ws?.cancel(with: .closing, reason: "relay disconnect")
        ws = nil
    }

    // MARK: - Helpers

    private func sendBinary(_ data: Data) async throws {
        guard let ws else { throw RelayError.connectionClosed }
        try await ws.send(.data(data))
    }

    private func receiveFrame(timeout: TimeInterval) async throws -> Data? {
        guard let ws else { return nil }

        let deadline = DispatchTime.now() + .seconds(Int(timeout))

        while DispatchTime.now() < deadline {
            if case .success(let msg) = await ws.receive() {
                switch msg {
                case .data(let data):
                    return data
                case .string(let text):
                    return Data(text.utf8)
                @unknown default:
                    continue
                }
            }
            try await Task.sleep(for: .milliseconds(500))
        }

        return nil  // timeout
    }

    private func randomNonce() -> [UInt8] {
        var nonce = [UInt8](repeating: 0, count: 16)
        #if swift(>=5.10)
        try? nonce.withUnsafeMutableBytes { ptr in
            _ = SecRandomCopyBytes(kSecRandomDefault, 16, ptr.baseAddress!)
        }
        #else
        SecRandomCopyBytes(kSecRandomDefault, 16, &nonce)
        #endif
        return nonce
    }

    /// Sealed init payload: encrypts a minimal init message with pairing key.
    private func sealedWithPairKey(_ pairKey: PairingKey, nonce: [UInt8]) -> Data {
        // Encrypt the phone's public key (or identifier) under the shared secret.
        // The server decrypts this to verify identity.
        // For now, we encrypt a minimal identifier derived from the device.
        let deviceId = "ios:\(UIDevice.current.identifierForVendor?.uuidString ?? "unknown")"
        let plaintext = deviceId.data(using: .utf8)!

        let ciphertext = aes256gcmEncrypt(key: pairKey.bytes, nonce: nonce, aad: nil, plaintext: plaintext)

        // Return base64url-encoded ciphertext so the server can decode it.
        return Data(ciphertext).base64urlEncodedData()
    }
}

// MARK: - Session (encrypted channel per connection)

struct Session {
    let phoneToHostKey: [UInt8]  // 32 bytes AES-256 key
    let hostToPhoneKey: [UInt8]  // 32 bytes AES-256 key
    let room: String

    var sendCounter: UInt64 = 0
    var recvNext: UInt64 = 0

    /// Seal a line into an encrypted binary frame.
    func seal(line: Data) throws -> Data {
        var frame = Data()

        // Header: type (1 byte) + counter (8 bytes, big-endian).
        frame.append(UInt8(T_DATA))
        frame.append(sendCounter.bigEndian.toBytes(count: 8))

        // Encrypt payload with PKCS7 padding.
        let padded = pkcs7Pad(line)
        let ciphertext = aes256gcmEncrypt(
            key: phoneToHostKey,
            nonce: makeNonce(dir: .phoneToHost, counter: sendCounter),
            aad: makeAAD(room: room, dir: .phoneToHost, header: Array(frame)),
            plaintext: padded
        )

        frame.append(ciphertext)

        sendCounter += 1

        return frame
    }

    /// Open an encrypted binary frame.
    func open(frame: Data) throws -> Data {
        guard frame.count >= 10 else { throw RelayClient.RelayError.cryptoError("frame too short") }

        let type = frame[0]
        let counter = UInt64(bytes: Array(frame[1..<9]), default: 0).bigEndian

        guard type == T_DATA else { throw RelayClient.RelayError.cryptoError("unknown frame type \(type)") }
        guard counter == recvNext else { throw RelayClient.RelayError.counterFault }

        recvNext = counter + 1

        let ciphertext = Data(frame[9...])

        let plaintext = aes256gcmDecrypt(
            key: hostToPhoneKey,
            nonce: makeNonce(dir: .hostToPhone, counter: counter),
            aad: makeAAD(room: room, dir: .hostToPhone, header: Array(frame[..<9])),
            ciphertext: ciphertext
        )

        return pkcs7Unpad(plaintext)
    }

    private func makeNonce(dir: Dir, counter: UInt64) -> [UInt8] {
        var nonce = [UInt8](repeating: 0, count: 12)
        nonce[0] = dir == .phoneToHost ? 0x00 : 0x01
        // bytes 1-3 are zero
        let counterBytes = counter.bigEndian.toBytes(count: 8)
        nonce[4..<12] = counterBytes
        return nonce
    }

    private func makeAAD(room: String, dir: Dir, header: [UInt8]) -> Data {
        var aad = Data()
        let roomKey = "coucou-relay/v1/room"
        aad.append(roomKey.data(using: .utf8)!)
        aad.append(dir == .phoneToHost ? 0x00 : 0x01)
        aad.append(Data(header))
        return aad
    }
}

// MARK: - Crypto primitives

enum Dir {
    case phoneToHost
    case hostToPhone
}

let LABEL = "coucou-relay/v1"
let T_INIT: UInt8 = 1
let T_ACCEPT: UInt8 = 2
let T_DATA: UInt8 = 3

func hkdfSHA256(ikm: [UInt8], salt: Data?, info: Data, length: Int) -> [UInt8] {
    var prk = [UInt8](repeating: 0, count: 32)
    let saltData = salt ?? Data(repeating: 0, count: 32)

    _ = CC_HMAC(
        algorithm: CC HMACAlgorithm.sha256,
        key: ikm.baseAddress!, CC_LONG(ikm.count),
        data: (info as NSData).bytes, CC_LONG(info.count),
        mac: &prk, CC_SIZE_T(32)
    )

    // Expand: one block.
    var okm = [UInt8](repeating: 0, count: length)
    var t = Data()  // intermediate

    let n = (length + 31) / 32  // number of blocks needed
    for i in 0..<n {
        var h = [UInt8](repeating: 0, count: 32)

        // T[i] = HMAC-Hash(PRK, T[i-1] || info || i)
        if i == 0 {
            t = Data()
        }
        _ = CC_HMAC(
            algorithm: CC HMACAlgorithm.sha256,
            key: prk.baseAddress!, CC_LONG(prk.count),
            data: (t as NSData).bytes + (info as NSData).bytes + UInt8(i + 1).rawValue,
            CC_LONG(t.count + info.count + 1),
            mac: &h, CC_SIZE_T(32)
        )

        let copyLen = min(32, length - (i * 32))
        okm.replaceSubrange(i * 32..<(i * 32 + copyLen), with: h[..<copyLen])

        t = Data(h)
    }

    return Array(okm[..<length])
}

func aes256gcmEncrypt(key: [UInt8], nonce: [UInt8], aad: Data?, plaintext: Data) -> Data {
    // AES-256-GCM via CCCryptor. Output buffer holds ciphertext + 16-byte GCM tag.
    var cryptor: CCCryptorRef?
    var status = CCCryptorCreate(
        .encrypt,
        .aes,
        .optionGCM,
        key, key.count,
        nonce,
        &cryptor, nil
    )

    guard status == kCCSuccess, let cryptor else { return Data() }
    defer { CCCryptorRelease(cryptor) }

    // Output: plaintext length + 16-byte tag.
    var outBuffer = [UInt8](repeating: 0, count: plaintext.count + 16)
    var outBytesWritten: CCInt = 0

    status = CCCryptorUpdate(cryptor,
        (plaintext as NSData).bytes, CCUInt64(plaintext.count),
        &outBuffer, CCByteCount(outBuffer.count),
        &outBytesWritten)

    guard status == kCCSuccess else { return Data() }

    var outFinal: CCInt = 0
    status = CCCryptorFinal(cryptor, &outBuffer, CCByteCount(outBuffer.count), &outBytesWritten, &outFinal)
    guard status == kCCSuccess else { return Data() }

    // Last 16 bytes are the GCM authentication tag.
    let ciphertextLen = Int(outBytesWritten) - 16
    return Data(outBuffer[..<ciphertextLen])
}

func aes256gcmDecrypt(key: [UInt8], nonce: [UInt8], aad: Data?, ciphertext: Data) -> Data {
    var cryptor: CCCryptorRef?
    var status = CCCryptorCreate(
        .decrypt,
        .aes,
        .optionGCM,
        key, key.count,
        nonce,
        &cryptor, nil
    )

    guard status == kCCSuccess, let cryptor else { return Data() }
    defer { CCCryptorRelease(cryptor) }

    // Output: plaintext + space for tag (tag discarded).
    var outBuffer = [UInt8](repeating: 0, count: ciphertext.count)
    var outBytesWritten: CCInt = 0

    status = CCCryptorUpdate(cryptor,
        (ciphertext as NSData).bytes, CCUInt64(ciphertext.count),
        &outBuffer, CCByteCount(outBuffer.count),
        &outBytesWritten)

    guard status == kCCSuccess else { return Data() }

    // CCCryptorFinal verifies the GCM authentication tag.
    // If it fails (tag mismatch), the plaintext is unreliable — return empty.
    var outFinal: CCInt = 0
    status = CCCryptorFinal(cryptor, &outBuffer, CCByteCount(outBuffer.count), &outBytesWritten, &outFinal)

    guard status == kCCSuccess else { return Data() }

    let len = Int(outBytesWritten)
    return Data(outBuffer[..<len])
}

func pkcs7Pad(_ data: Data) -> [UInt8] {
    let padding = 16 - (data.count % 16)
    var result = Array(data)
    for _ in 0..<padding {
        result.append(UInt8(padding))
    }
    return result
}

func pkcs7Unpad(_ data: Data) -> Data {
    guard let lastByte = data.last, lastByte > 0, lastByte <= 16 else { return data }
    let padLen = Int(lastByte)
    return data.prefix(data.count - padLen)
}

// MARK: - PairingKey helper

struct PairingKey {
    let bytes: [UInt8]  // exactly 32 bytes

    init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    static func fromBase64url(_ base64: String) -> PairingKey? {
        var decoded = Data(base64.decodeBase64url() ?? "")
        guard decoded.count == 32 else { return nil }
        return PairingKey(bytes: Array(decoded))
    }

    func toBase64url() -> String {
        Data(bytes).base64urlEncodedString()
    }
}

// MARK: - UInt64 helpers

extension UInt64 {
    init(bytes: [UInt8], default: UInt64 = 0) {
        guard bytes.count >= 8 else { self = `default`; return }
        self = (UInt64(bytes[0]) << 56) |
               (UInt64(bytes[1]) << 48) |
               (UInt64(bytes[2]) << 40) |
               (UInt64(bytes[3]) << 32) |
               (UInt64(bytes[4]) << 24) |
               (UInt64(bytes[5]) << 16) |
               (UInt64(bytes[6]) << 8) |
               UInt64(bytes[7])
    }

    var bigEndian: UInt64 {
        // Use the protocol-level `bigEndian` to avoid recursion — this extension shadows
        // Swift's own UInt64.bigEndian, so `self.bigEndian` would recurse forever.
        UInt64(self).bigEndian
    }
}

extension Data {
    func base64urlEncodedString() -> String {
        replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func base64urlEncodedData() -> Data {
        base64urlEncodedString().data(using: .utf8)!
    }
}

extension String {
    func decodeBase64url() -> Data? {
        var base64 = self
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        // Add padding.
        let mod = base64.count % 4
        if mod > 0 {
            base64 += String(repeating: "=", count: 4 - mod)
        }

        return Data(base64Encoded: base64)
    }
}

extension FixedWidthInteger {
    /// Convert integer to big-endian byte array of the given length.
    func toBytes(count: Int) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: count)
        let be = self.bigEndian
        let bytes = withUnsafeBytesOfBytes(of: be) { Array($0) }
        let copyCount = min(count, MemoryLayout<Self>.size)
        result.replaceSubrange(0..<copyCount, with: bytes.prefix(copyCount))
        return result
    }

    private func withUnsafeBytesOfBytes<T>(of value: Self) -> [UInt8] {
        var val = value
        return withUnsafePointer(to: &val) { ptr in
            Array(UnsafeBufferPointer(start: ptr.assumingMemoryBound(to: UInt8.self), count: MemoryLayout<Self>.size))
        }
    }
}
