import Foundation

@objc protocol GuardianXPC {
    func status(_ reply: @escaping (Data) -> Void)
    func recentEvents(_ reply: @escaping (Data) -> Void)
    func verifyChain(_ reply: @escaping (Data) -> Void)
    func configure(_ data: Data, reply: @escaping (Bool, String?) -> Void)
}

struct DaemonStatus: Codable {
    var monitoring: Bool
    var watchedPaths: [String]
    var lastScan: Date?
    var lastError: String?
}

struct GuardianEvent: Codable {
    var tsEpoch: Double
    var path: String
    var kind: String
    var sha256: String
    var prevHash: String
    var eventHash: String

    enum CodingKeys: String, CodingKey {
        case tsEpoch = "ts_epoch"
        case path, kind, sha256
        case prevHash = "prev_hash"
        case eventHash = "event_hash"
    }
}

struct DaemonConfig: Codable {
    var watchPaths: [String]
    var excludes: [String]
    var serverURL: URL
    var agentID: String
    var scanInterval: TimeInterval
    var allowedKeychainHosts: [String]
}

struct ConfigureRequest: Codable {
    var agentID: String
    var token: String
    var serverURL: URL
    var watchPaths: [String]
    var scanInterval: TimeInterval
    var allowedKeychainHosts: [String]
}
