import Foundation

final class DaemonClient {
    private var connection: NSXPCConnection?
    private let lock = NSLock()

    private func proxy(errorHandler: @escaping (Error) -> Void) -> GuardianXPC {
        lock.lock()
        defer { lock.unlock() }
        if connection == nil {
            guard let service = Bundle.main.object(forInfoDictionaryKey: "GuardianMachService") as? String,
                  !service.isEmpty else {
                preconditionFailure("Missing DAEMON_MACH_SERVICE in app Info.plist")
            }
            let next = NSXPCConnection(machServiceName: service)
            next.remoteObjectInterface = NSXPCInterface(with: GuardianXPC.self)
            #if !DEBUG
            guard let daemonID = Bundle.main.object(forInfoDictionaryKey: "GuardianDaemonBundleID") as? String,
                  !daemonID.isEmpty else {
                preconditionFailure("Missing DAEMON_BUNDLE_ID in app Info.plist")
            }
            guard let team = Bundle.main.object(forInfoDictionaryKey: "GuardianTeamID") as? String,
                  !team.isEmpty else {
                preconditionFailure("Missing DEVELOPMENT_TEAM in production app Info.plist")
            }
            next.setCodeSigningRequirement("""
                anchor apple generic
                and identifier "\(daemonID)"
                and certificate leaf[subject.OU] = "\(team)"
                """)
            #endif
            next.invalidationHandler = { [weak self] in self?.clearConnection() }
            next.interruptionHandler = { [weak self] in self?.clearConnection() }
            next.resume()
            connection = next
        }
        return connection!.remoteObjectProxyWithErrorHandler { [weak self] error in
            self?.clearConnection()
            errorHandler(error)
        } as! GuardianXPC
    }

    private func clearConnection() {
        lock.lock()
        let previous = connection
        connection = nil
        lock.unlock()
        previous?.invalidate()
    }

    func status() async throws -> DaemonStatus {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<DaemonStatus, Error>) in
            proxy { continuation.resume(throwing: $0) }.status { data in
                do { continuation.resume(returning: try JSONDecoder().decode(DaemonStatus.self, from: data)) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }

    func verifyChain() async throws -> Bool {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Bool, Error>) in
            proxy { continuation.resume(throwing: $0) }.verifyChain { data in
                do { continuation.resume(returning: try JSONDecoder().decode(Bool.self, from: data)) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }

    func recentEvents() async throws -> [GuardianEvent] {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<[GuardianEvent], Error>) in
            proxy { continuation.resume(throwing: $0) }.recentEvents { data in
                do { continuation.resume(returning: try JSONDecoder().decode([GuardianEvent].self, from: data)) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }

    func configure(_ value: ConfigureRequest) async throws {
        let payload = try JSONEncoder().encode(value)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            proxy { error in continuation.resume(throwing: error) }
                .configure(payload) { success, error in
                    if success { continuation.resume() }
                    else {
                        continuation.resume(throwing: NSError(domain: "Guardian",
                            code: 1, userInfo: [NSLocalizedDescriptionKey: error ?? "Configuration failed"]))
                    }
                }
        }
    }
}
