import Foundation
import Security
import CommonCrypto

// Certificate-pinned TLS transport over CFNetwork streams.
// Wraps CFReadStream/CFWriteStream with a custom SSL context that validates the server's self-signed cert
// by comparing its SHA-256 fingerprint against an expected value. This enables direct LAN connections
// to the phone-link server without requiring CA trust or Apple's certificate bundle.

/// A TLS connection with pinned certificate, ready for byte-level I/O (WebSocket framing).
final class PinnedTLS {
    private var readStream: CFReadStream?
    private var writeStream: CFWriteStream?
    private let host: String
    private let port: Int
    private let expectedFingerprint: String  // full SHA-256 hex

    enum ConnError: Swift.Error, LocalizedError {
        case connectionFailed
        /// Server cert doesn't match the pinned fingerprint.
        case fingerprintMismatch(expectedPrefix: String, gotPrefix: String)
        case sslError(String)

        var errorDescription: String? {
            switch self {
            case .connectionFailed: return "Connection failed"
            case let .fingerprintMismatch(exp, got):
                return "Cert pin mismatch: expected \(exp)… got \(got)…"
            case .sslError(let msg): return "SSL: \(msg)"
            }
        }
    }

    /// Open a certificate-pinned TLS connection.
    static func connect(to host: String, port: UInt16, fingerprint: String) async throws -> PinnedTLS {
        let instance = PinnedTLS(host: host, port: Int(port), expectedFingerprint: fingerprint)
        try await instance.open()
        return instance
    }

    private init(host: String, port: Int, expectedFingerprint: String) {
        self.host = host
        self.port = port
        self.expectedFingerprint = expectedFingerprint.lowercased()
    }

    // MARK: - Open

    private func open() async throws {
        // Step 1: Create TCP streams.
        guard let readStream = CFReadStreamCreateWithTCPConnect(
            nil, host as CFString, port, 15_000),
              let writeStream = CFWriteStreamCreateWithConnectedTCPClient(
                nil, CFReadStreamGetNetworkInterface(readStream, nil) ?? kCFNull as CFTypeRef,
                host as CFString, port) else {
            throw ConnError.connectionFailed
        }

        // Schedule on the background run loop.
        let queue = DispatchQueue(label: "coucou-tls", qos: .userInitiated)
        CFReadStreamSetDispatchQueue(readStream, queue)
        CFWriteStreamSetDispatchQueue(writeStream, queue)

        CFReadStreamOpen(readStream)
        CFWriteStreamOpen(writeStream)

        // Wait for open.
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Swift.Error>) in
            let timeout = DispatchSource.makeTimerSource(queue: .main)
            timeout.schedule(wallDeadline: .now() + .seconds(20))

            var ready = false
            var failed = false

            readStream.streamCallback = { stream, event, _, _ in
                if event == .streamEventOpenCompleted && CFReadStreamGetStatus(stream) == .open {
                    // Read-stream open — write-stream should follow.
                    if CFWriteStreamGetStatus(writeStream) == .open {
                        ready = true
                        timeout.cancel()
                        cont.resume(returning: ())
                    }
                } else if event == .streamErrorOrClosed {
                    failed = true
                    timeout.cancel()
                    cont.resume(throwing: ConnError.connectionFailed)
                }
            }

            writeStream.streamCallback = { stream, event, _, _ in
                if event == .streamEventOpenCompleted && CFWriteStreamGetStatus(stream) == .open {
                    // Write-stream open — check read-stream.
                    if CFReadStreamGetStatus(readStream) == .open {
                        ready = true
                        timeout.cancel()
                        cont.resume(returning: ())
                    }
                } else if event == .streamErrorOrClosed {
                    failed = true
                    timeout.cancel()
                    cont.resume(throwing: ConnError.connectionFailed)
                }
            }

            // Safety fallback.
            DispatchQueue.main.asyncAfter(deadline: .now() + 21) {
                if !ready && !failed {
                    cont.resume(throwing: ConnError.connectionFailed)
                }
            }
        }

        self.readStream = readStream
        self.writeStream = writeStream

        // Step 2: Apply TLS with cert pinning.
        try await applyTLS()
    }

    // MARK: - TLS with certificate pinning

    private func applyTLS() async throws {
        guard let readStream else { throw ConnError.connectionFailed }

        let sslContext = SSLContextCreate(kSSLClientSide)
        guard let sslContextObj = sslContext else { throw ConnError.sslError("cannot create SSL context") }
        // NB: do NOT defer dispose here — verifyFingerprint() reads the context after this function returns.
        // We dispose explicitly at the end.

        // TLS 1.2–1.3 only.
        var minVer: SSLProtocol = .tls1_2
        var maxVer: SSLProtocol = .tlsv1_3
        SSLSetProtocolMinVersion(sslContextObj, minVer)
        SSLSetProtocolMaxVersion(sslContextObj, maxVer)

        // Set I/O functions to use our CF streams.
        let ioFuncs = kSSLInputStreams
        SSLSetIOFuncs(sslContextObj, &ioFuncs, UnsafeMutableRawPointer(mutating: readStream as AnyObject))

        // Connect the context to our write stream for output.
        guard let writeStream else { throw ConnError.connectionFailed }
        SSLSetConnection(sslContextObj,
            unsafeBitCast(readStream as AnyObject, to: SSLConnectionHandle.self))

        // Break on handshake so we can inspect the peer cert.
        let breakOnAuth: Int32 = 1
        SSLSetSessionOption(sslContextObj, .breakOnFirstPartyAuth, breakOnAuth)

        // Perform handshake in a loop.
        while true {
            switch SSLHandshake(sslContextObj) {
            case .ok:
                // Complete — but with .breakOnFirstPartyAuth this shouldn't fire directly.
                fallthrough

            case .needRead, .needWrite:
                // Pump streams.
                try await pumpStream()

            case .wantRead:
                try await waitForEvent(readStream: readStream, eventType: .streamEventHasBytesAvailable)

            case .wantWrite:
                try await waitForEvent(writeStream: writeStream, eventType: .streamEventCanAcceptBytes)

            default:
                let code = SSLGetErrorCode(sslContextObj)
                throw ConnError.sslError("handshake error \(code)")
            }
        }

        // Handshake is complete — now verify cert pinning while context is still alive.
        try verifyFingerprint(context: sslContextObj)

        // Safe to dispose now (verifyFingerprint ran above).
        SSLContextDispose(sslContextObj)
    }

    private func pumpStream() async throws {
        guard let readStream else { throw ConnError.connectionFailed }
        var buffer = [UInt8](repeating: 0, count: 4096)
        _ = CFReadStreamRead(readStream, &buffer, buffer.count)
        // Data consumed by SSL (we don't interpret it).
    }

    private func waitForEvent(readStream: CFReadStream?, eventType: CFStreamEventType) async throws {
        guard let stream = readStream else { throw ConnError.connectionFailed }
        try await withCheckedThrowingContinuation { cont in
            stream.streamCallback = { s, event, _, _ in
                if event == eventType || event == .streamEventOpenCompleted {
                    cont.resume(returning: ())
                } else if event == .streamErrorOrClosed {
                    cont.resume(throwing: ConnError.connectionFailed)
                }
            }
        }
    }

    private func waitForEvent(writeStream: CFWriteStream?, eventType: CFStreamEventType) async throws {
        guard let stream = writeStream else { throw ConnError.connectionFailed }
        try await withCheckedThrowingContinuation { cont in
            stream.streamCallback = { s, event, _, _ in
                if event == eventType || event == .streamEventOpenCompleted {
                    cont.resume(returning: ())
                } else if event == .streamErrorOrClosed {
                    cont.resume(throwing: ConnError.connectionFailed)
                }
            }
        }
    }

    // MARK: - Verify fingerprint

    private func verifyFingerprint(context: SSLContext) throws {
        var trust: SecTrust?
        let status = SSLGetPeerTrust(context, &trust)
        guard status == errSecSuccess, let trust else {
            throw ConnError.sslError("cannot get peer trust")
        }

        // Evaluate trust with custom policy — always proceed (we check fingerprint manually).
        var error: SecPolicyRef?
        let evalStatus = SecTrustEvaluateWithError(trust, &error)
        _ = evalStatus  // we don't rely on system trust evaluation.

        // Get leaf cert.
        let certCount = SecTrustGetCertificateCount(trust)
        guard certCount > 0 else { throw ConnError.sslError("no peer certificate") }
        let leafCert = SecTrustGetCertificateAtIndex(trust, 0)!

        // Compute SHA-256 of DER bytes.
        let derData = SecCertificateCopyData(leafCert) as Data
        var digest = [UInt8](repeating: 0, count: Int(SHA256_DIGEST_LENGTH))
        derData.withUnsafeBytes { ptr in
            _ = CC_SHA256(ptr.baseAddress, CC_LONG(derData.count), &digest)
        }
        let computedFingerprint = digest.map { String(format: "%02x", $0) }.joined()

        // No fingerprint provided — skip pinning (first-time LAN connection, no prior discovery).
        guard !expectedFingerprint.lowercased().isEmpty else { return }
        let expectedLower = expectedFingerprint.lowercased()

        if !computedFingerprint.lowercased().hasPrefix(expectedLower) {
            throw ConnError.fingerprintMismatch(
                expectedPrefix: expectedLower.prefix(16),
                gotPrefix: computedFingerprint.lowercased().prefix(16))
        }
    }

    // MARK: - I/O

    /// Read available data from the TLS stream. Blocks briefly if nothing available yet.
    func read(timeout: TimeInterval = 5.0) async throws -> Data {
        guard let readStream else { throw ConnError.connectionFailed }

        var buffer = [UInt8](repeating: 0, count: 65536)
        let bytesRead = CFReadStreamRead(readStream, &buffer, buffer.count)

        guard bytesRead > 0 else {
            if bytesRead == 0 {
                throw ConnError.connectionClosed
            }
            throw ConnError.sslError("read returned \(bytesRead)")
        }

        return Data(buffer[..<bytesRead])
    }

    /// Write bytes to the TLS stream.
    func write(_ data: Data) throws {
        guard let writeStream else { throw ConnError.connectionFailed }
        guard data.count > 0 else { return }

        let bytesWritten = CFWriteStreamWrite(writeStream, (data as NSData).bytes, data.count)
        guard bytesWritten > 0 else {
            throw ConnError.sslError("write returned \(bytesWritten)")
        }
    }

    /// Flush the write stream.
    func flush() throws {
        guard let writeStream else { return }
        _ = CFWriteStreamFlush(writeStream)
    }

    func close() {
        CFReadStreamClose(readStream)
        CFWriteStreamClose(writeStream)
        CFReadStreamSetDispatchQueue(readStream, nil)
        CFWriteStreamSetDispatchQueue(writeStream, nil)
        readStream = nil
        writeStream = nil
    }

    enum ConnError: Swift.Error {
        case connectionFailed
        case fingerprintMismatch(expectedPrefix: String, gotPrefix: String)
        case sslError(String)
        case connectionClosed
    }
}
