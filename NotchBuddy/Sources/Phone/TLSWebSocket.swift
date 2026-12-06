import Foundation

// Lightweight RFC 6455 WebSocket client over a certificate-pinned CFNetwork TLS connection.
// Handles the HTTP upgrade handshake and binary/text frame encoding/decoding.
// Used by SessionClient to communicate with the phone-link server on iOS without URLSession limitations.

final class TLSWebSocket {
    private let tls: PinnedTLS
    private var buffer = Data()

    enum WSError: Swift.Error, LocalizedError {
        case connectionFailed
        /// Server cert doesn't match the pinned fingerprint.
        case fingerprintMismatch(expectedPrefix: String, gotPrefix: String)
        case sslError(String)
        case invalidResponse(String)
        case protocolError(String)
        case connectionClosed

        var errorDescription: String? {
            switch self {
            case .connectionFailed: return "Connection failed"
            case let .fingerprintMismatch(exp, got):
                return "Cert pin mismatch: expected \(exp)… got \(got)…"
            case let .sslError(msg): return "SSL: \(msg)"
            case let .invalidResponse(resp): return "Invalid response: \(resp.prefix(100))"
            case let .protocolError(msg): return "Protocol error: \(msg)"
            case .connectionClosed: return "Connection closed"
            }
        }
    }

    /// Open a certificate-pinned WebSocket to the phone-link server.
    static func connect(to pairConfig: PairConfig) async throws -> TLSWebSocket {
        let tls = try await PinnedTLS.connect(
            to: pairConfig.host,
            port: pairConfig.port,
            fingerprint: pairConfig.fingerprint
        )
        let ws = TLSWebSocket(tls: tls)
        try await ws.upgrade(pairConfig: pairConfig)
        return ws
    }

    private init(tls: PinnedTLS) {
        self.tls = tls
    }

    // MARK: - Upgrade

    private func upgrade(pairConfig: PairConfig) async throws {
        // Build the HTTP upgrade request.
        let key = Self.randomWebSocketKey()
        let hostHeader = "\(pairConfig.host):\(pairConfig.port)"

        var requestBody = "GET / HTTP/1.1\r\n"
        requestBody += "Host: \(hostHeader)\r\n"
        requestBody += "Upgrade: websocket\r\n"
        requestBody += "Connection: Upgrade\r\n"
        requestBody += "Sec-WebSocket-Key: \(key)\r\n"
        requestBody += "Sec-WebSocket-Version: 13\r\n"
        requestBody += "\r\n"

        try tls.write(requestBody.data(using: .utf8)!)
        try tls.flush()

        // Read HTTP response.
        let response = try await readResponse(timeout: 5.0)

        // Validate: must be 101 Switching Protocols.
        guard response.starts(with: "HTTP/1.1 101") else {
            throw WSError.invalidResponse(response.prefix(200).description)
        }

        // Verify Accept header = base64(SHA-1(key + GUID)).
        guard let acceptLine = response.components(separatedBy: "\r\n")
            .first(where: { $0.lowercased().starts(with: "sec-websocket-accept:") }) else {
            throw WSError.protocolError("missing Sec-WebSocket-Accept header")
        }
        let serverAccept = acceptLine.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "sec-websocket-accept:", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)

        // GUID is fixed per RFC 6455.
        let guid = "258EAFA5-E914-47DA-95CA-5AB8C0EBE739"
        let combined = key + guid
        let sha1 = Combined(bytes: combined.utf8).sha1()
        let expectedAccept = sha1.base64EncodedString()

        guard serverAccept == expectedAccept else {
            throw WSError.protocolError("accept mismatch")
        }
    }

    private func readResponse(timeout: TimeInterval) async throws -> String {
        let deadline = DispatchTime.now() + .seconds(Int(timeout))
        var responseParts: [String] = []

        while DispatchTime.now() < deadline {
            guard let data = try await tls.read(timeout: 0.5) else {
                if responseParts.isEmpty { throw WSError.connectionClosed }
                break
            }
            buffer += data
            if let text = String(data: data, encoding: .utf8) {
                responseParts.append(text)
            }

            // Check for complete HTTP response (double \r\n).
            if buffer.contains("\r\n\r\n".data(using: .utf8)!) {
                break
            }
        }

        let full = responseParts.joined()
        return full
    }

    // MARK: - Read / Write frames

    /// Read one message (text or binary frame). Returns nil when connection is closed.
    func readMessage() async throws -> Data? {
        // Read the frame header (2–14 bytes depending on masking and payload length).
        guard let header = try await readUntilMinBytes(min: 2, timeout: 30.0) else {
            return nil  // connection closed / timeout
        }

        var offset = 0
        let firstByte = header[0]
        let secondByte = header[1]

        // Check FIN bit and opcode (text=0x1, binary=0x2).
        let fin = (firstByte & 0x80) != 0
        let opcode = firstByte & 0x0F

        guard fin && (opcode == 0x1 || opcode == 0x2) else {
            if opcode == 0x8 {
                return nil  // close frame
            }
            throw WSError.protocolError("unexpected opcode \(opcode)")
        }

        let masked = (secondByte & 0x80) != 0
        var payloadLen = UInt64(secondByte & 0x7F)

        offset += 2

        if payloadLen == 126 {
            guard let ext = try await readUntilMinBytes(min: 2, timeout: 5.0) else { return nil }
            payloadLen = UInt64(ext[0]) << 8 | UInt64(ext[1])
            offset += 2
        } else if payloadLen == 127 {
            guard let ext = try await readUntilMinBytes(min: 8, timeout: 5.0) else { return nil }
            payloadLen = ext.withUnsafeBytes { ptr in
                ptr.load(as: UInt64.self)
            }
            offset += 8
        }

        var maskingKey = [UInt8](repeating: 0, count: 4)
        if masked {
            guard let mk = try await readUntilMinBytes(min: 4, timeout: 5.0) else { return nil }
            maskingKey = Array(mk)
            offset += 4
        }

        // Read payload.
        guard let payload = try await readUntilMinBytes(min: Int(payloadLen), timeout: 30.0) else {
            return nil
        }

        // Unmask if needed.
        var result = Data(payload)
        if masked {
            for i in 0..<payload.count {
                result[i] ^= maskingKey[i % 4]
            }
        }

        return result
    }

    /// Read a message as String (text frame). Returns nil on close/timeout.
    func readMessageAsync() async throws -> Data? {
        try await readMessage()
    }

    /// Send a text frame (JSON message to the server).
    func sendText(_ text: String) throws {
        let data = text.data(using: .utf8)!
        try sendFrame(data: data, isMasked: true)
    }

    /// Send a binary frame.
    func sendBinary(_ data: Data) throws {
        try sendFrame(data: data, isMasked: true)
    }

    /// Send a close frame.
    func close() {
        do {
            try sendClose()
        } catch {}
        tls.close()
    }

    private func sendClose(code: UInt16 = 1000, reason: String = "") throws {
        var frame = Data()
        frame.append(0x88)  // close frame, fin=1
        let payloadLen = UInt8(min(reason.count + 2, 125))
        frame.append(payloadLen)
        frame.append(UInt8(code >> 8))
        frame.append(UInt8(code & 0xFF))
        if !reason.isEmpty {
            frame.append(Data(reason.utf8))
        }
        try tls.write(frame)
        try tls.flush()
    }

    private func sendFrame(data: Data, isMasked: Bool) throws {
        var frame = Data()

        // FIN + opcode (text = 0x1, binary = 0x2).
        let isText = data.isASCIIString
        frame.append(UInt8(0x80 | (isText ? 0x1 : 0x2)))

        var payloadLen = UInt8(min(data.count, 125))
        var extraHeader = Data()

        if data.count > 125 {
            frame.append(127)  // 127 (0x7F) indicates 8-byte big-endian length follows per RFC 6455 §5.2
            let be = UInt64(data.count).bigEndian
            extraHeader.append(Data(bytes: withUnsafeBytes(of: be) { $0 }))
        } else {
            if isMasked {
                frame.append(0x80 | payloadLen)  // set masking bit
            } else {
                frame.append(payloadLen)
            }
        }

        // Masking key.
        var maskingKey = [UInt8](repeating: 0, count: 4)
        if isMasked {
            #if swift(>=5.10)
            try? maskingKey.withUnsafeMutableBytes { ptr in
                _ = SecRandomCopyBytes(kSecRandomDefault, 4, ptr.baseAddress!)
            }
            #else
            SecRandomCopyBytes(kSecRandomDefault, 4, &maskingKey)
            #endif
            frame.append(Data(maskingKey))
        }

        // Masked payload.
        var maskedPayload = Data(data)
        if isMasked {
            for i in 0..<data.count {
                maskedPayload[i] ^= maskingKey[i % 4]
            }
        }

        frame.append(extraHeader)
        frame.append(maskedPayload)

        try tls.write(frame)
        try tls.flush()
    }

    // MARK: - Stream helpers

    /// Read until at least `min` bytes are available.
    private func readUntilMinBytes(min: Int, timeout: TimeInterval) async throws -> Data? {
        let deadline = DispatchTime.now() + .seconds(Int(timeout))

        while DispatchTime.now() < deadline {
            if buffer.count >= min {
                let result = buffer.prefix(min)
                buffer.removeFirst(min)
                return Data(result)
            }

            guard let data = try await tls.read(timeout: 1.0) else {
                // No more data — connection might be closed.
                if buffer.isEmpty { return nil }
                continue
            }

            buffer += data

            if buffer.count >= min {
                let result = buffer.prefix(min)
                buffer.removeFirst(min)
                return Data(result)
            }
        }

        // Timeout — return whatever we have.
        if !buffer.isEmpty {
            let result = buffer  // return partial data
            buffer.removeAll()
            return result.isEmpty ? nil : result
        }
        return nil
    }
}

// MARK: - Helpers

extension Data {
    /// Check if this data is valid ASCII / UTF-8 printable text.
    var isASCIIString: Bool {
        guard count > 0 else { return true }
        return allSatisfy { $0 < 128 }
    }
}

struct Combined {
    let bytes: [UInt8]

    func sha1() -> Data {
        var digest = [UInt8](repeating: 0, count: Int(SHA1_DIGEST_LENGTH))
        bytes.withUnsafeBytes { ptr in
            _ = CC_SHA1(ptr.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return Data(digest)
    }
}

extension String {
    static func randomWebSocketKey() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        #if swift(>=5.10)
        try? bytes.withUnsafeMutableBytes { ptr in
            _ = SecRandomCopyBytes(kSecRandomDefault, 16, ptr.baseAddress!)
        }
        #else
        SecRandomCopyBytes(kSecRandomDefault, 16, &bytes)
        #endif
        return Data(bytes).base64EncodedString()
    }
}
