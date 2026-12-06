import Foundation
import Observation
#if canImport(Combine)
import Combine
#endif

// Protocol v1 WebSocket client that talks to the Tauri phone-link server
// (server.rs / relay_client.rs). Matches hub.rs Out enum on the wire.
//
// On iOS: supports two transports:
//   1. Direct LAN via PinnedTLS + TLSWebSocket (certificate-pinned)
//   2. Cloud/Relay via URLSession webSocketTask (wss:// with system trust)

// MARK: - Server state

extension SessionClient {
    /// Connection transport and status, as seen from the iPhone.
    enum Transport: Sendable {
        case none
        case connecting
        case connected
        case disconnected(reason: String?)
    }

    /// What can be sent on the wire (hello → welcome).
    struct Caps: OptionSet, Sendable {
        let rawValue: Int
        static let details  = Caps(rawValue: 1 << 0)
        static let answers  = Caps(rawValue: 1 << 1)
        static let prefs    = Caps(rawValue: 1 << 2)
        static let diffs    = Caps(rawValue: 1 << 3)
        static let usage    = Caps(rawValue: 1 << 4)
        static let services = Caps(rawValue: 1 << 5)
        static let chat     = Caps(rawValue: 1 << 6)

        var rawValues: [Int] { allCases.compactMap { self.contains($0) ? $0.rawValue : nil } }
    }
}

// MARK: - Incoming events from the server

extension SessionClient {
    /// A parsed message from the server, matching hub.rs Out enum.
    enum Event: Sendable {
        case welcome(Welcome)
        case sessions([SessionUpdate])
        case approval(ApprovalEvent)
        case approvalResolved(fingerprint: String)
        case question(QuestionEvent)
        case diff(DiffEvent)
        case usage([UsageItem])
        case services([ServiceSnapshot])
        case prefs(PrefsSnapshot)
        case pong(String?)
        case error(EventError)
    }

    struct EventError: Sendable, Error {
        let code: String
        let message: String
    }

    /// welcome {v, desktop, os, caps[]}
    struct Welcome: Sendable {
        let v: Int
        let desktop: String
        let os: String
        let caps: [String]
    }

    /// sessions update — matches SessionIn in hub.rs.
    struct SessionUpdate: Sendable, Identifiable {
        let id: String          // pillId / sessionId
        var name: String
        let color: String       // agent color hex (VS Code Mochi palette)
        var state: SessionState
        let stepIndex: Int      // index into steps
        let steps: [String]     // what the agent will do each step
        let needsApproval: Bool // whether there is a pending approval request
        let approvalCommand: String
        let approvalFingerprint: String
        /// The session accepts instructions (step B): sending text to continue it.
        let acceptsInstructions: Bool
        /// AskUserQuestion the agent asked — prompt, options, header.
        let question: String
        let questionPayload: QuestionPayload?
        let questionFingerprint: String
        /// A single line that represents what the agent is currently doing.
        let finalLine: String
        /// Project folder / cwd, for display and diff resolution.
        let cwd: String
        /// Mac/PC name (the Tauri host reports "Windows PC" or similar).
        let macName: String
        /// Server timestamp in milliseconds (Epoch); 0 means "now".
        let date: Int
    }

    struct ApprovalEvent: Sendable {
        let fingerprint: String
        let sessionID: String
        let pillId: String
        let tool: String
        let command: String
        /// When this approval expires on the server side (ms since epoch). The phone should apply before then.
        let expiresAt: Int
    }

    struct QuestionEvent: Sendable {
        let fingerprint: String
        let sessionID: String
        let pillId: String
        /// The pending question, as it was asked (multi-select or single).
        let items: [QuestionPayload.Item]
    }

    /// A diff delivered by the server (answer to a getDiff request from the phone).
    struct DiffEvent: Sendable {
        let pillId: String
        let fileId: Int
        let name: String
        let diffText: String
        let summary: String?
    }

    struct UsageItem: Sendable {
        let service: String     // "Claude", "Codex"
        let percent: Int
        let resetAt: Int
    }

    struct ServiceSnapshot: Sendable, Identifiable {
        let id: String          // service pill ID
        let name: String
        let color: String       // hex colour used for the service Mochi tile
        let stats: [ServiceStat]
        let actions: [ServiceActionDef]
        let fetchedAt: Int

        struct ServiceStat: Sendable {
            let label: String
            let value: String
        }

        struct ServiceActionDef: Sendable, Identifiable {
            let id: String
            let title: String
            let kind: String
            let description: String?
            let url: String?
            let target: String
        }

        var description: String { name }
    }

    struct PrefsSnapshot: Sendable {
        let detailsOn: Bool
        let answersOn: Bool
        let prefsOn: Bool
        let diffsOn: Bool
        let usageOn: Bool
        let servicesOn: Bool
    }
}

// MARK: - Client state (mirrors PhoneLink / SessionItem)

extension SessionClient {
    enum SessionState: String, Sendable, Comparable, Equatable {
        case working = "working"
        case thinking = "thinking"
        case searching = "searching"
        case approval = "approval"
        case question = "question"
        case finished = "finished"
        case error = "error"
        case ratelimit = "ratelimit"
        case sleeping = "sleeping"
        case dizzy = "dizzy"
        case idle = "idle"

        var urgency: Int {
            switch self {
            case .approval, .question: return 0
            case .error, .ratelimit, .dizzy: return 2
            case .working, .thinking, .searching: return 3
            case .finished: return 4
            default: return 5
            }
        }

        static func < (lhs: SessionState, rhs: SessionState) -> Bool { lhs.urgency < rhs.urgency }
    }
}

// MARK: - Client

/// A protocol-v1 WebSocket client that talks to a phone-link server running on the Tauri host or reachable via relay.
@MainActor
final class SessionClient: ObservableObject {
    // MARK: Public state

    private(set) var transport: Transport = .none {
        didSet { if transport != oldValue { _transport.send(transport) } }
    }

    let _transport = PassthroughRelay<Transport>()
    nonisolated var transportPublisher: AnyPublisher<Transport, Never> { _transport.eraseToAnyPublisher() }

    /// Stored relay client for the .relay transport path. Since RelayClient is a class (reference type),
    /// this allows both the read loop and transport access without inout ownership issues.
    private var _relayClient: RelayClient?

    private(set) var welcome: Welcome?

    /// The sessions seen so far (may be empty when idle/sleeping). Sorted by urgency then updatedAt desc.
    private(set) var sessions: [SessionUpdate] = [] {
        didSet { if sessions != oldValue { _sessions.send(sessions) } }
    }

    let _sessions = PassthroughRelay<[SessionUpdate]>()
    nonisolated var sessionsPublisher: AnyPublisher<[SessionUpdate], Never> { _sessions.eraseToAnyPublisher() }

    private(set) var approval: ApprovalEvent?
    let _approval = PassthroughRelay<ApprovalEvent?>()
    nonisolated var approvalPublisher: AnyPublisher<ApprovalEvent?, Never> { _approval.eraseToAnyPublisher() }

    private(set) var question: QuestionEvent?
    let _question = PassthroughRelay<QuestionEvent?>()
    nonisolated var questionPublisher: AnyPublisher<QuestionEvent?, Never> { _question.eraseToAnyPublisher() }

    /// All sessions' turns (prompt, actions, files/diffs, finalMessage), by pillId.
    private(set) var turns: [String: TurnSnapshot] = [:]

    /// Service data (Mochi: GitHub, Stripe…), by pill ID.
    private(set) var services: [String: ServiceSnapshot] = [:]

    /// User prefs offered to the phone.
    private(set) var prefs: PrefsSnapshot?

    /// The last pong (latency or status string). Nil when none has arrived.
    private(set) var pong: String? = nil

    /// The token used for hello; set after connect() returns.
    private(set) var token: String = ""

    // MARK: - Configurable constants (matching server.rs defaults)

    static let idleTimeout = 20 * 60.0
    static let pingInterval: TimeInterval = 18.0
    static let pongTimeout: TimeInterval = 30.0
    static let maxReconnectDelay: TimeInterval = 60.0
    static let helloTimeout: TimeInterval = 10.0
    static let protocolVersion: Int = 1
    static let maxLineLength: Int = 64 * 1024

    // MARK: - Connection methods

    /// Starts the client. Must be called before connect().
    func start() {
        pongTimer?.invalidate()
        pongTimer = Timer.scheduledTimer(withTimeInterval: Self.pongTimeout, repeats: true) { [weak self] _ in
            guard let self else { return }
            Task { @MainActor in self.checkPongTimeout() }
        }
    }

    /// Connects to the phone-link server. Sends hello + token, waits for welcome. Returns true if success.
    func connect(url: URL, token: String, caps: Caps) async -> Bool {
        guard !shouldRun && lastConnectURL == nil else { return false }
        shouldRun = true
        lastConnectURL = url
        _connect(url: url, token: token, caps: caps)
        transport = .connecting
        return true
    }

    /// Disconnects and stops all background loops. Safe to call multiple times.
    func disconnect() {
        shouldRun = false

        // Close the current transport.
        switch transport {
        case .relay(let client):
            client.close()
            _relayClient = nil
        default:
            transport?.disconnect()
        }
        transport = nil

        pongTimer?.invalidate()
        pongTimer = nil
        transport = .disconnected(reason: "user disconnect")
    }

    // MARK: - Outgoing messages (sent over WebSocket)

    func sendDecision(_ decision: Decision, fingerprint: String) async -> Bool {
        _sendJSON(["type": "decision", "fingerprint": fingerprint, "decision": decision.rawValue])
    }

    func sendAnswer(fingerprint: String, selections: [[String]]) async -> Bool {
        _sendJSON(["type": "answer", "fingerprint": fingerprint, "picks": selections] as [String : Any])
    }

    func requestDiff(pillId: String, fileId: Int) async -> Bool {
        _sendJSON(["type": "getDiff", "pillId": pillId, "fileId": fileId] as [String : Any])
    }

    func sendChat(pillId: String, text: String, model: String? = nil) async -> Bool {
        var msg: [String : Any] = ["type": "chatSend", "id": UUID().uuidString, "text": text]
        if let model { msg["model"] = model }
        _sendJSON(msg)
    }

    func cancelChat(pillId: String) async -> Bool {
        _sendJSON(["type": "chatCancel", "id": pillId] as [String : Any])
    }

    func resetChat() async -> Bool {
        _sendJSON(["type": "chatReset"] as [String : Any])
    }

    func sendPing() async -> Bool {
        _sendJSON(["type": "ping"])
    }

    func bye() async {
        _sendJSON(["type": "bye"] as [String : Any])
    }

    func sendInstruction(_ text: String, pillId: String) async -> Bool {
        _sendJSON(["type": "instruction", "pillId": pillId, "text": text] as [String : Any])
    }

    // MARK: - Private state (not exposed publicly for performance / encapsulation)

    @ObservationIgnored private var transport: PhoneLinkTransport?
    /// Tracks when the last pong arrived, to compute ping latency.
    @ObservationIgnored private var lastPongTime = Date()
    /// Last-connect params for reconnect loop.
    @ObservationIgnored private var lastConnectURL: URL? = nil
    @ObservationIgnored private var _reconnectDelay: TimeInterval = 1
    @ObservationIgnored private var _reconnectCount = 0
    @ObservationIgnored private var shouldRun = false
    @ObservationIgnored private let maxRetries = 20
    @ObservationIgnored private var pongTimer: Timer?

    // MARK: - Event stream for the bridge to read from

    /// Channel that emits incoming events from the server. The bridge consumes this in a loop.
    nonisolated var eventStream: AsyncStream<Event> {
        makeEventStream()
    }

    @ObservationIgnored private var _eventContinuation: AsyncStream<Event>.Continuation?
    @ObservationIgnored private func makeEventStream() -> AsyncStream<Event> {
        AsyncStream { cont in
            _eventContinuation = cont
        }
    }

    /// Called by the bridge's read loop when a new event arrives from the wire.
    nonisolated func emit(_ event: Event) {
        _eventContinuation?.yield(event)
    }

    // MARK: - Connect implementations

    /// Connect using certificate-pinned direct LAN transport.
    private func _connect(url: URL, token: String, caps: Caps) {
        self.token = token

        // Determine which transport to use.
        if url.scheme == "ws" && !url.absoluteString.contains("wss") {
            // Direct LAN — needs cert pinning.
            connectLAN(url: url, token: token, caps: caps)
        } else {
            // Relay / HTTPS (wss://) — use standard URLSession.
            connectRelay(url: url, token: token, caps: caps)
        }
    }

    /// Connect to a LAN server with certificate pinning.
    private func connectLAN(url: URL, token: String, caps: Caps) {
        // Load the pinned cert fingerprint from keychain (or use default).
        let storedConfig = try? PairStore.shared.load()
        let config = PairConfig(
            host: url.host ?? "localhost",
            port: url.port ?? 47821,
            token: token,
            fingerprint: storedConfig?.fingerprint ?? "",
            desktopName: storedConfig?.desktopName ?? ""
        )

        Task { [weak self] in
            guard let self else { return }

            do {
                let ws = try await TLSWebSocket.connect(to: config)
                let transport = PhoneLinkTransport.webSocket(ws: ws)

                // Send hello message with caps.
                let helloCaps = caps.map(\.rawValue).map { String($0) }
                let helloMsg = """
                {"type":"hello","v":\(Self.protocolVersion),"token":"\(token)","caps":[\(helloCaps.joined(separator: ","))]}
                """
                try ws.sendText(helloMsg)

                // Start read loop.
                self.transport = transport
                await self.runReadLoop(webSocket: { () -> TLSWebSocket? in ws })

            } catch {
                print("[SessionClient] LAN connect error: \(error)")
                self.transport = .disconnected(reason: "LAN connect failed: \(error.localizedDescription)")
            }
        }
    }

    /// Connect using standard URLSession (for wss:// relay).
    private func connectRelay(url: URL, token: String, caps: Caps) {
        let wsTask = URLSession.shared.webSocketTask(for: url)
        wsTask.resume()

        Task {
            do {
                // Perform relay init/accept handshake to derive session keys.
                var relay = RelayClient(ws: wsTask, pairKey: try .fromBase64url(token))

                // Send init frame and wait for accept.
                try await relay.performHandshake()

                // Hello message — encrypted by relay session.
                let helloCaps = caps.map(\.rawValue).map { String($0) }
                let helloMsg = """
                {"type":"hello","v":\(Self.protocolVersion),"token":"\(token)","caps":[\(helloCaps.joined(separator: ","))]}
                """
                try relay.sendLine(helloMsg)

                // Store the relay client before entering the read loop.
                self._relayClient = relay
                await self.runRelayReadLoop()
                self.transport = .disconnected(reason: "relay read loop ended")

            } catch {
                print("[SessionClient] Relay connect error: \(error)")
                self.transport = .disconnected(reason: "relay connect failed: \(error.localizedDescription)")
            }
        }
    }

    // MARK: - Read loop

    private func runReadLoop(webSocket wsGetter: @escaping () -> TLSWebSocket?) async {
        guard let self else { return }

        // Wait for hello response (welcome or error).
        var connected = false
        while shouldRun, transport?.isConnected != true, transport?.isDisconnected != true {
            if let msg = await readNextMessage() {
                if let event = parseMessage(msg) {
                    switch event {
                    case .welcome:
                        transport = .connected
                        connected = true
                    case .error(let e):
                        transport = .disconnected(reason: "hello error: \(e.message)")
                        return
                    default:
                        break
                    }
                }
            } else {
                try? await Task.sleep(for: .seconds(0.1))
            }
        }

        guard connected, shouldRun else { return }

        // Now process all subsequent events.
        while shouldRun {
            if let msg = await readNextMessage() {
                if let event = parseMessage(msg) {
                    Task { @MainActor [weak self] in
                        await self?.processIncoming(event)
                    }
                }
            } else {
                break  // connection lost
            }
        }

        // Connection ended.
        transport = .disconnected(reason: "connection closed")
    }

    // MARK: - Encrypted relay read loop

    /// Relay-specific read loop — reads encrypted frames from the relay, decrypts them through RelayClient,
    /// and processes incoming events like the plain TLS read loop.
    private func runRelayReadLoop() async {
        guard let self else { return }
        guard let relay = self._relayClient else { return }

        // Phase 1: wait for welcome response (encrypted, sent by server after hello is accepted).
        var connected = false
        while shouldRun, transport?.isConnected != true, transport?.isDisconnected != true {
            guard let frame = try? await relay.receive() else { break }
            guard let text = String(data: frame, encoding: .utf8) else { continue }
            if let event = parseMessageRaw(text) {
                switch event {
                case .welcome:
                    transport = .connected
                    connected = true
                case .error(let e):
                    transport = .disconnected(reason: "relay hello error: \(e.message)")
                    return
                default:
                    break
                }
            }
        }

        guard connected, shouldRun else { return }

        // Phase 2: process all subsequent events.
        while shouldRun {
            guard let frame = try? await relay.receive() else { break }
            guard let text = String(data: frame, encoding: .utf8) else { continue }
            if let event = parseMessageRaw(text) {
                Task { @MainActor [weak self] in
                    await self?.processIncoming(event)
                }
            }
        }

        transport = .disconnected(reason: "relay connection closed")
    }

    // MARK: - Read loop

    /// Reads the next WebSocket message from the wire.
    nonisolated private func readNextMessage() async -> URLSessionWebSocketTask.Message? {
        guard let transport, shouldRun else { return nil }

        while shouldRun {
            if case .success(let msg) = await transport.receive() {
                return msg
            }
            // Wait a bit before retrying (server is closing).
            try? await Task.sleep(for: .milliseconds(100))
        }
        return nil
    }

    /// Called on the main actor to process an incoming event.
    private func processIncoming(_ event: Event) {
        // Emit to bridge's eventStream so it can transform events.
        Task { @MainActor [weak self] in
            await self?.emit(event)  // emit through continuation
        }

        // Also update local state for quick access.
        switch event {
        case .welcome(let w):
            self.welcome = w
        case .sessions(let updates):
            for update in updates {
                if let index = sessions.firstIndex(where: { $0.id == update.id }) {
                    sessions[index] = update
                } else {
                    sessions.append(update)
                }
            }
            sessions.sort { a, b in
                if a.state.urgency != b.state.urgency { return a.state.urgency < b.state.urgency }
                return a.date > b.date
            }
        case .approval(let a):
            approval = a
        case .approvalResolved(let fp):
            if let ap = approval, ap.fingerprint == fp { approval = nil }
        case .question(let q):
            question = q
        case .diff(let d):
            onDiff(d)
        case .usage(_):
            break
        case .services(let svcs):
            for svc in svcs { services[svc.id] = svc }
        case .prefs(let p):
            prefs = p
        case .pong(let msg):
            pong = msg
            lastPongTime = .now
        case .error:
            break
        }
    }

    private func onDiff(_ diff: SessionClient.DiffEvent) {
        var turn = turns[diff.pillId] ?? TurnSnapshot(
            pillId: diff.pillId, sessionId: diff.pillId, project: "", prompt: "",
            actions: [], files: [], finalMessage: "", startedAt: .now
        )
        if let existingIndex = turn.files.firstIndex(where: { $0.path.hasSuffix(diff.name) }) {
            var file = turn.files[existingIndex]
            file.lines = diffToLines(diff.diffText)
            file.added = countAdded(diff.diffText)
            file.removed = countRemoved(diff.diffText)
            turn.files[existingIndex] = file
        } else {
            turn.files.append(TurnFile(
                path: diff.name, added: 0, removed: 0, isNew: true, lines: diffToLines(diff.diffText)
            ))
        }
        turns[diff.pillId] = turn
    }

    private func diffToLines(_ text: String) -> [TurnDiffLine] {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var result: [TurnDiffLine] = []
        for line in lines.prefix(500) {
            if line.hasPrefix("@@") {
                result.append(.init(kind: .gap, text: String(line.prefix(100))))
            } else if line.hasPrefix("+") && !line.hasPrefix("+++") {
                result.append(.init(kind: .added, text: String(line.dropFirst())))
            } else if line.hasPrefix("-") && !line.hasPrefix("---") {
                result.append(.init(kind: .removed, text: String(line.dropFirst())))
            } else {
                result.append(.init(kind: .context, text: line))
            }
        }
        return result
    }

    private func countAdded(_ text: String) -> Int {
        text.split(separator: "\n").filter { $0.hasPrefix("+") && !$0.hasPrefix("+++") }.count
    }

    private func countRemoved(_ text: String) -> Int {
        text.split(separator: "\n").filter { $0.hasPrefix("-") && !$0.hasPrefix("---") }.count
    }

    /// Parses a WebSocket message into a typed Event.
    nonisolated private func parseMessage(_ message: URLSessionWebSocketTask.Message) -> Event? {
        switch message {
        case .data(let data):
            return parseJSON(data)
        case .string(let text):
            return parseJSON(Data(text.utf8))
        @unknown default:
            return nil
        }
    }

    /// Parse raw Data directly into a typed Event (used by the relay read loop).
    nonisolated private func parseMessageRaw(_ data: Data) -> Event? {
        parseJSON(data)
    }

    /// Parse raw String directly into a typed Event (used by the relay read loop).
    nonisolated private func parseMessageRaw(_ text: String) -> Event? {
        parseJSON(Data(text.utf8))
    }

    nonisolated private func parseJSON(_ data: Data) -> Event? {
        guard let object = try JSONSerialization.jsonObject(with: data, options: []) as? [String : Any],
              let type = object["type"] as? String else {
            return nil
        }

        switch type {
        case "welcome": return .welcome(parseWelcome(object))
        case "sessions":
            if let arr = object["sessions"] as? [[String : Any]] {
                return .sessions(arr.compactMap { parseSession($0) })
            }
            // Single session update (backward compat).
            if let sess = object as? [String : Any] {
                return .sessions([parseSession(sess)])
            }
        case "approval": return .approval(parseApproval(object))
        case "approvalResolved":
            if let fp = object["fingerprint"] as? String { return .approvalResolved(fingerprint: fp) }
        case "question": return .question(parseQuestion(object))
        case "diff":
            if let pillId = object["pillId"] as? String,
               let fileId = object["fileId"] as? Int,
               let name = object["name"] as? String,
               let diffText = object["text"] as? String {
                return .diff(.init(pillId: pillId, fileId: fileId, name: name, diffText: diffText, summary: object["summary"] as? String))
            }
        case "usage":
            if let arr = object["usage"] as? [[String : Any]] {
                return .usage(arr.compactMap { item -> UsageItem in
                    .init(service: item["service"] as? String ?? "", percent: item["percent"] as? Int ?? 0, resetAt: item["resetAt"] as? Int ?? 0)
                })
            }
        case "services":
            if let arr = object["services"] as? [[String : Any]] {
                return .services(arr.compactMap { parseService($0) })
            }
        case "prefs":
            return .prefs(.init(
                detailsOn: object["detailsOn"] as? Bool ?? false,
                answersOn: object["answersOn"] as? Bool ?? false,
                prefsOn: object["prefsOn"] as? Bool ?? false,
                diffsOn: object["diffsOn"] as? Bool ?? false,
                usageOn: object["usageOn"] as? Bool ?? false,
                servicesOn: object["servicesOn"] as? Bool ?? false
            ))
        case "pong": return .pong(object["message"] as? String)
        case "error":
            let code = object["code"] as? String ?? "unknown"
            let message = object["message"] as? String ?? "Unknown error"
            return .error(.init(code: code, message: message))
        default: break
        }
        return nil
    }

    nonisolated private func parseWelcome(_ obj: [String : Any]) -> Welcome {
        let capsArr = (obj["caps"] as? [String]) ?? []
        return .init(v: obj["v"] as? Int ?? 0, desktop: obj["desktop"] as? String ?? "", os: obj["os"] as? String ?? "", caps: capsArr)
    }

    nonisolated private func parseSession(_ obj: [String : Any]) -> SessionUpdate? {
        guard let id = obj["id"] as? String else { return nil }
        return .init(
            id: id,
            name: obj["name"] as? String ?? "",
            color: obj["color"] as? String ?? "#C0C4CC",
            state: SessionState(rawValue: obj["state"] as? String ?? "idle") ?? .idle,
            stepIndex: obj["stepIndex"] as? Int ?? 0,
            steps: (obj["steps"] as? [String]) ?? [],
            needsApproval: obj["needsApproval"] as? Bool ?? false,
            approvalCommand: obj["approvalCommand"] as? String ?? "",
            approvalFingerprint: obj["approvalFingerprint"] as? String ?? "",
            acceptsInstructions: obj["acceptsInstructions"] as? Bool ?? false,
            question: obj["question"] as? String ?? "",
            questionPayload: QuestionPayload.decode(obj["questionPayload"] as? String ?? ""),
            questionFingerprint: obj["questionFingerprint"] as? String ?? "",
            finalLine: obj["finalLine"] as? String ?? "",
            cwd: obj["cwd"] as? String ?? "",
            macName: obj["macName"] as? String ?? "",
            date: obj["date"] as? Int ?? 0
        )
    }

    nonisolated private func parseApproval(_ obj: [String : Any]) -> ApprovalEvent? {
        guard let fingerprint = obj["fingerprint"] as? String,
              let pillId = obj["pillId"] as? String else { return nil }
        return .init(
            fingerprint: fingerprint,
            sessionID: obj["sessionId"] as? String ?? pillId,
            pillId: pillId,
            tool: obj["tool"] as? String ?? "",
            command: obj["command"] as? String ?? "",
            expiresAt: obj["expiresAt"] as? Int ?? 0
        )
    }

    nonisolated private func parseQuestion(_ obj: [String : Any]) -> QuestionEvent? {
        guard let fingerprint = obj["fingerprint"] as? String,
              let pillId = obj["pillId"] as? String else { return nil }
        var items: [QuestionPayload.Item] = []
        if let rawItems = obj["items"] as? [[String : Any]] {
            for item in rawItems {
                let options = (item["options"] as? [[String : String]])?.map { opt in
                    QuestionPayload.Option(label: opt["label"] ?? "", description: opt["description"] ?? "")
                } ?? []
                items.append(.init(
                    question: item["question"] as? String ?? "",
                    header: item["header"] as? String ?? "",
                    options: options,
                    multiSelect: item["multiSelect"] as? Bool ?? false
                ))
            }
        }
        return .init(fingerprint: fingerprint, sessionID: obj["sessionId"] as? String ?? pillId, pillId: pillId, items: items)
    }

    nonisolated private func parseService(_ obj: [String : Any]) -> ServiceSnapshot? {
        let id = obj["id"] as? String ?? ""
        guard !id.isEmpty else { return nil }
        let name = obj["name"] as? String ?? id
        let color = obj["color"] as? String ?? "#C0C4CC"
        let actions = ((obj["actions"] as? [[String : Any]]) ?? []).map { act -> ServiceActionDef in
            .init(id: act["id"] as? String ?? "", title: act["title"] as? String ?? "", kind: act["kind"] as? String ?? "",
                  description: act["description"] as? String, url: act["url"] as? String, target: act["target"] as? String ?? "")
        }
        let stats = ((obj["stats"] as? [[String : String]]) ?? []).map { s -> ServiceStat in
            .init(label: s["label"] ?? "", value: s["value"] ?? "")
        }
        return .init(id: id, name: name, color: color, stats: stats, actions: actions, fetchedAt: obj["fetchedAt"] as? Int ?? 0)
    }

    /// Sends a JSON message over the WebSocket. Returns true if sent successfully.
    nonisolated private func _sendJSON(_ msg: [String : Any]) async -> Bool {
        guard let transport = transport else { return false }

        // Try both transport types (webSocket and pinnedTLS).
        switch transport {
        case .webSocket(let ws):
            do {
                if let text = JSONSerialization.data(withJSONObject: msg).flatMap({ String(data: $0, encoding: .utf8) }) {
                    try await ws.task.send(.string(text))
                    return true
                }
            } catch {
                return false
            }
        case .tlsWebSocket(let ws):
            do {
                if let text = JSONSerialization.data(withJSONObject: msg).flatMap({ String(data: $0, encoding: .utf8) }) {
                    try ws.ws.sendText(text)
                    return true
                }
            } catch {
                return false
            }
        }

        return false
    }

    /// Check if we've gone too long without a pong.
    private func checkPongTimeout() {
        guard transport?.isConnected == true else { return }
        let elapsed = Date().timeIntervalSince(lastPongTime)
        // If the server hasn't responded within pongTimeout, reconnect.
        if elapsed > Self.pongTimeout {
            shouldRun = false
            transport = .disconnected(reason: "pong timeout (\(Int(elapsed))s)")
            _startReconnect()
        }
    }

    /// Auto-reconnect with exponential back-off.
    private func _startReconnect() {
        Task { [weak self] in
            guard let self else { return }
            var delay: TimeInterval = 1.0
            var count = 0
            while shouldRun || transport?.isConnected != true {
                if !shouldRun { break }
                try? await Task.sleep(for: .seconds(delay))
                if !Task.isCancelled, transport?.isDisconnected == true {
                    // Try reconnection.
                    if let url = lastConnectURL {
                        _connect(url: url, token: self.token, caps: [.details, .answers, .prefs])
                        delay = min(delay * 2, 60.0)
                        count += 1
                        if count >= maxRetries { break }
                    } else {
                        break
                    }
                }
            }
        }
    }

    enum Decision: String {
        case allow = "allow"
        case deny = "deny"
    }
}

// MARK: - Transport abstraction (wraps both TLS WebSocket and URLSession webSocket)

enum PhoneLinkTransport {
    /// Direct LAN connection via certificate-pinned TLS + custom WebSocket.
    case tlsWebSocket(ws: TLSWebSocket)
    /// Relay / HTTPS connection via URLSession webSocketTask.
    case webSocket(ws: URLSessionWrapper)
    /// Encrypted relay via RelayClient (init/accept handshake + AES-256-GCM frames).
    case relay(client: RelayClient)

    var isConnected: Bool { true }
    var isDisconnected: Bool { false }

    func receive() async -> Result<URLSessionWebSocketTask.Message, Error> {
        switch self {
        case .tlsWebSocket(let ws):
            do {
                guard let data = try await ws.ws.readMessageAsync() else {
                    return .failure(PinnedTLS.ConnError.connectionClosed)
                }
                return .success(.string(String(data: data, encoding: .utf8) ?? ""))
            } catch {
                return .failure(error)
            }
        case .webSocket(let wrapper):
            do {
                let msg = try await wrapper.task.receive()
                return .success(msg)
            } catch {
                return .failure(error)
            }
        case .relay(let client):
            // The relay transport case shouldn't be used directly for receive() — the read loop
            // calls relay.receive() to get decrypted frames. Return a stub error here.
            return .failure(RelayClient.RelayError.connectionClosed)
        }
    }

    func disconnect() {
        switch self {
        case .tlsWebSocket(let ws):
            ws.ws.close()
        case .webSocket(let wrapper):
            wrapper.task.cancel(with: .closing, reason: "disconnect")
        case .relay(let client):
            client.close()
        }
    }
}

/// Wrapper around URLSessionWebSocketTask for protocol compatibility.
struct URLSessionWrapper {
    let task: URLSessionWebSocketTask

    func send(_ message: URLSessionWebSocketTask.Message) async throws {
        try await task.send(message)
    }
}

// MARK: - Supporting types

/// A snapshot of a single agent turn (what Claude Code is doing).
struct TurnSnapshot: Sendable {
    let pillId: String
    let sessionId: String
    let project: String
    let prompt: String
    let actions: [String]
    let files: [TurnFile]
    let finalMessage: String
    let startedAt: Date
}

struct TurnFile: Sendable {
    var path: String
    var added: Int
    var removed: Int
    var isNew: Bool
    var lines: [TurnDiffLine]
}

enum TurnDiffLineKind: String, Sendable {
    case gap = "gap"
    case added = "added"
    case removed = "removed"
    case context = "context"
}

struct TurnDiffLine: Sendable {
    let kind: TurnDiffLineKind
    let text: String
}

/// Parsed AskUserQuestion payload.
struct QuestionPayload {
    let header: String
    let items: [Item]

    struct Item: Sendable {
        let question: String
        let header: String
        let options: [Option]
        let multiSelect: Bool
    }

    struct Option: Sendable {
        let label: String
        let description: String
    }

    static func decode(_ json: String) -> QuestionPayload? {
        guard let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let header = obj["header"] as? String ?? ""
        let itemsRaw = (obj["items"] as? [[String: Any]]) ?? []
        let items = itemsRaw.map { item in
            Item(
                question: item["question"] as? String ?? "",
                header: item["header"] as? String ?? "",
                options: ((item["options"] as? [[String: String]]) ?? []).map { opt in
                    Option(label: opt["label"] ?? "", description: opt["description"] ?? "")
                },
                multiSelect: item["multiSelect"] as? Bool ?? false
            )
        }
        return QuestionPayload(header: header, items: items)
    }
}
