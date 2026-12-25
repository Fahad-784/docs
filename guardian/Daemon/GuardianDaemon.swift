import CryptoKit
import Foundation
import os
import Security

final class GuardianDaemon: NSObject, NSXPCListenerDelegate, GuardianXPC {
    private let bundleID = Bundle.main.bundleIdentifier ?? ""
    private lazy var log = Logger(subsystem: bundleID, category: "daemon")
    private lazy var queue = DispatchQueue(label: "\(bundleID).scan")
    private let supportDirectory: URL = {
        if let devPath = ProcessInfo.processInfo.environment["GUARDIAN_SUPPORT_DIR"] {
            return URL(fileURLWithPath: devPath, isDirectory: true)
        }
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        return URL(fileURLWithPath: "/Library/Application Support/\(bundleID)", isDirectory: true)
    }()
    private var config: DaemonConfig?
    private var events: [GuardianEvent] = []
    private var timer: DispatchSourceTimer?
    private var hashes: [String: String] = [:]
    private var uploadedEventCount = 0
    private var uploading = false
    private var lastScan: Date?
    private var lastError: String?

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        #if !DEBUG
        let teamID = Bundle.main.object(forInfoDictionaryKey: "GuardianTeamID") as? String ?? ""
        guard let appID = Bundle.main.object(forInfoDictionaryKey: "GuardianAppBundleID") as? String,
              !teamID.isEmpty, !appID.isEmpty else { return false }
        connection.setCodeSigningRequirement("""
            anchor apple generic
            and identifier "\(appID)"
            and certificate leaf[subject.OU] = "\(teamID)"
            """)
        #endif
        connection.exportedInterface = NSXPCInterface(with: GuardianXPC.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    override init() {
        super.init()
        do {
            try FileManager.default.createDirectory(at: supportDirectory, withIntermediateDirectories: true)
            let file = supportDirectory.appendingPathComponent("config.json")
            if let data = try? Data(contentsOf: file) {
                config = try JSONDecoder().decode(DaemonConfig.self, from: data)
            }
            if let data = try? Data(contentsOf: supportDirectory.appendingPathComponent("events.json")) {
                events = try JSONDecoder().decode([GuardianEvent].self, from: data)
            }
            if let data = try? Data(contentsOf: supportDirectory.appendingPathComponent("hashes.json")) {
                hashes = try JSONDecoder().decode([String: String].self, from: data)
            }
            if let data = try? Data(contentsOf: supportDirectory.appendingPathComponent("uploaded-count.json")),
               let count = try? JSONDecoder().decode(Int.self, from: data),
               count <= events.count {
                uploadedEventCount = count
            }
            if let config { startMonitoring(config) }
        } catch {
            lastError = error.localizedDescription
            log.error("daemon initialization failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    func status(_ reply: @escaping (Data) -> Void) {
        queue.async {
            let value = DaemonStatus(monitoring: self.timer != nil,
                                     watchedPaths: self.config?.watchPaths ?? [],
                                     lastScan: self.lastScan,
                                     lastError: self.lastError)
            reply((try? JSONEncoder().encode(value)) ?? Data())
        }
    }

    func recentEvents(_ reply: @escaping (Data) -> Void) {
        queue.async { reply((try? JSONEncoder().encode(self.events)) ?? Data()) }
    }

    func verifyChain(_ reply: @escaping (Data) -> Void) {
        queue.async {
            var previous = String(repeating: "0", count: 64)
            let valid = self.events.allSatisfy { event in
                guard event.prevHash == previous else { return false }
                let payload = "\(event.prevHash)|\(event.tsEpoch)|\(event.path)|\(event.kind)|\(event.sha256)"
                let digest = SHA256.hash(data: Data(payload.utf8)).map { String(format: "%02x", $0) }.joined()
                guard digest == event.eventHash else { return false }
                previous = event.eventHash
                return true
            }
            reply((try? JSONEncoder().encode(valid)) ?? Data("false".utf8))
        }
    }

    func configure(_ data: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            let request = try JSONDecoder().decode(ConfigureRequest.self, from: data)
            guard !request.agentID.isEmpty, !request.token.isEmpty,
                  request.scanInterval >= 5,
                  request.serverURL.scheme == "https" ||
                    (isDebugBuild && ["localhost", "127.0.0.1"].contains(request.serverURL.host ?? "")) else {
                throw NSError(domain: "Guardian", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "Invalid configuration or insecure server URL"])
            }
            guard isDebugBuild || !request.allowedKeychainHosts.isEmpty else {
                throw NSError(domain: "Guardian", code: 2,
                              userInfo: [NSLocalizedDescriptionKey: "Production requires a server SPKI SHA-256 pin"])
            }
            guard request.allowedKeychainHosts.allSatisfy({
                $0.range(of: "^[0-9a-fA-F]{64}$", options: .regularExpression) != nil
            }) else {
                throw NSError(domain: "Guardian", code: 3,
                              userInfo: [NSLocalizedDescriptionKey: "SPKI pins must be 64 hexadecimal characters"])
            }
            if !isDebugBuild {
                let expectedServer = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultServerURL") as? String
                let expectedAgent = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultAgentID") as? String
                let expectedInterval = (Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultScanInterval") as? String)
                    .flatMap { Double($0) }
                let expectedPath = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultWatchPath") as? String
                let expectedPin = Bundle.main.object(forInfoDictionaryKey: "GuardianDefaultServerSPKI") as? String
                guard let expectedServer, let expectedAgent, let expectedInterval,
                      let expectedPath, let expectedPin,
                      request.serverURL.absoluteString == expectedServer,
                      request.agentID == expectedAgent,
                      request.scanInterval == expectedInterval,
                      request.watchPaths == [expectedPath],
                      request.allowedKeychainHosts == [expectedPin] else {
                    throw NSError(domain: "Guardian", code: 4,
                                  userInfo: [NSLocalizedDescriptionKey: "Production server, pin, agent ID, and watch path are fixed at build time"])
                }
            }
            let newConfig = DaemonConfig(watchPaths: request.watchPaths,
                                         excludes: config?.excludes ?? ["*.log", ".DS_Store"],
                                         serverURL: request.serverURL, agentID: request.agentID,
                                         scanInterval: request.scanInterval,
                                         allowedKeychainHosts: request.allowedKeychainHosts)
            try saveToken(request.token, account: request.agentID)
            try JSONEncoder().encode(newConfig).write(to: supportDirectory.appendingPathComponent("config.json"),
                                                     options: .atomic)
            queue.async {
                self.config = newConfig
                self.startMonitoring(newConfig)
                reply(true, nil)
            }
        } catch {
            log.error("configure failed: \(error.localizedDescription, privacy: .public)")
            reply(false, error.localizedDescription)
        }
    }

    private var isDebugBuild: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    private func saveToken(_ token: String, account: String) throws {
        let service = Bundle.main.bundleIdentifier ?? "Guardian"
        let key: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                  kSecAttrService as String: service,
                                  kSecAttrAccount as String: account]
        let deletion = SecItemDelete(key as CFDictionary)
        guard deletion == errSecSuccess || deletion == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(deletion))
        }
        var item = key
        item[kSecValueData] = Data(token.utf8)
        let result = SecItemAdd(item as CFDictionary, nil)
        guard result == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(result))
        }
    }

    private func token(account: String) throws -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: Bundle.main.bundleIdentifier ?? "Guardian",
                                    kSecAttrAccount as String: account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        let result = SecItemCopyMatching(query as CFDictionary, &item)
        guard result == errSecSuccess, let data = item as? Data,
              let value = String(data: data, encoding: .utf8) else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(result))
        }
        return value
    }

    private func startMonitoring(_ value: DaemonConfig) {
        timer?.cancel()
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now(), repeating: max(5, value.scanInterval))
        source.setEventHandler { [weak self] in self?.scanAndUpload() }
        source.resume()
        timer = source
    }

    private func scanAndUpload() {
        guard let config else { return }
        do {
            var seenPaths = Set<String>()
            var scannedRoots = Set<String>()
            var scanIssue: String?
            for root in config.watchPaths {
                let base = URL(fileURLWithPath: root, isDirectory: true)
                guard FileManager.default.fileExists(atPath: root) else {
                    scanIssue = "Watched path does not exist: \(root)"
                    continue
                }
                let urls = FileManager.default.enumerator(at: base, includingPropertiesForKeys: [.isRegularFileKey],
                                                          options: [.skipsHiddenFiles, .skipsPackageDescendants])
                while let url = urls?.nextObject() as? URL {
                    let values = try url.resourceValues(forKeys: [.isRegularFileKey])
                    guard values.isRegularFile == true else { continue }
                    let relative = String(url.path.dropFirst(base.path.count)).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                    let key = "\(root)/\(relative)"
                    if isExcluded(relative, patterns: config.excludes) {
                        seenPaths.insert(key)
                        continue
                    }
                    let digest = try fileDigest(url)
                    seenPaths.insert(key)
                    if hashes[key] != digest {
                        appendEvent(path: key, kind: hashes[key] == nil ? "detected" : "modified", hash: digest)
                        hashes[key] = digest
                    }
                }
                scannedRoots.insert(root)
            }
            let removed = hashes.keys.filter { path in
                scannedRoots.contains { path == $0 || path.hasPrefix($0 + "/") } && !seenPaths.contains(path)
            }
            for path in removed {
                appendEvent(path: path, kind: "deleted", hash: "")
                hashes.removeValue(forKey: path)
            }
            lastScan = Date()
            lastError = scanIssue
            try JSONEncoder().encode(hashes).write(to: supportDirectory.appendingPathComponent("hashes.json"),
                                                  options: .atomic)
            upload(config)
        } catch {
            lastError = error.localizedDescription
            log.error("scan failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func isExcluded(_ path: String, patterns: [String]) -> Bool {
        patterns.contains { pattern in
            let escaped = NSRegularExpression.escapedPattern(for: pattern)
                .replacingOccurrences(of: "\\*", with: ".*")
                .replacingOccurrences(of: "\\?", with: ".")
            guard let regex = try? NSRegularExpression(pattern: "^\(escaped)$") else { return false }
            return regex.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
        }
    }

    private func fileDigest(_ url: URL) throws -> String {
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var hasher = SHA256()
        while let chunk = try file.read(upToCount: 1 << 20), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private func appendEvent(path: String, kind: String, hash: String) {
        let previous = events.last?.eventHash ?? String(repeating: "0", count: 64)
        let now = Date().timeIntervalSince1970
        let payload = "\(previous)|\(now)|\(path)|\(kind)|\(hash)"
        let digest = SHA256.hash(data: Data(payload.utf8)).map { String(format: "%02x", $0) }.joined()
        events.append(GuardianEvent(tsEpoch: now, path: path, kind: kind, sha256: hash,
                                    prevHash: previous, eventHash: digest))
        do {
            try JSONEncoder().encode(events).write(to: supportDirectory.appendingPathComponent("events.json"),
                                                  options: .atomic)
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func upload(_ config: DaemonConfig) {
        guard !uploading, uploadedEventCount < events.count else { return }
        do {
            let authToken = try token(account: config.agentID)
            let pending = Array(events.dropFirst(uploadedEventCount))
            let scanID = UUID().uuidString
            let delegate = PinnedSessionDelegate(pins: Set(config.allowedKeychainHosts.map { $0.lowercased() }),
                                                 allowUnpinnedTLS: isDebugBuild)
            let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
            uploading = true
            sendUploadBatch(pending, offset: 0, scanID: scanID, config: config,
                            authToken: authToken, session: session)
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func sendUploadBatch(_ pending: [GuardianEvent], offset: Int, scanID: String,
                                 config: DaemonConfig, authToken: String, session: URLSession) {
        guard offset < pending.count else {
            uploading = false
            session.finishTasksAndInvalidate()
            return
        }
        let batch = Array(pending[offset..<min(offset + 300, pending.count)])
        do {
            var request = URLRequest(url: config.serverURL.appendingPathComponent("scan"))
            request.httpMethod = "POST"
            request.setValue("Bearer \(authToken)", forHTTPHeaderField: "Authorization")
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: [
                "agent_id": config.agentID, "scan_id": scanID,
                "complete": offset + batch.count == pending.count,
                "events": try JSONSerialization.jsonObject(with: JSONEncoder().encode(batch))
            ])
            session.dataTask(with: request) { _, response, error in
                self.queue.async {
                    if let error {
                        self.lastError = error.localizedDescription
                        self.log.error("upload failed: \(error.localizedDescription, privacy: .public)")
                        self.uploading = false
                        session.finishTasksAndInvalidate()
                        return
                    }
                    guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                        self.lastError = "Server rejected upload"
                        self.log.error("server rejected upload")
                        self.uploading = false
                        session.finishTasksAndInvalidate()
                        return
                    }
                    self.uploadedEventCount += batch.count
                    do {
                        try JSONEncoder().encode(self.uploadedEventCount)
                            .write(to: self.supportDirectory.appendingPathComponent("uploaded-count.json"),
                                   options: .atomic)
                    } catch {
                        self.lastError = error.localizedDescription
                        self.uploading = false
                        session.finishTasksAndInvalidate()
                        return
                    }
                    self.sendUploadBatch(pending, offset: offset + batch.count, scanID: scanID,
                                         config: config, authToken: authToken, session: session)
                }
            }.resume()
        } catch {
            lastError = error.localizedDescription
            uploading = false
            session.finishTasksAndInvalidate()
        }
    }
}
