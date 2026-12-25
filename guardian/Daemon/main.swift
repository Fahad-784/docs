import Foundation

let daemon = GuardianDaemon()
guard let service = Bundle.main.object(forInfoDictionaryKey: "GuardianMachService") as? String,
      !service.isEmpty else {
    fatalError("Missing DAEMON_MACH_SERVICE in daemon Info.plist")
}
let listener = NSXPCListener(machServiceName: service)
listener.delegate = daemon
listener.resume()
RunLoop.main.run()
