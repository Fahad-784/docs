import Foundation
import Security
import CryptoKit

final class PinnedSessionDelegate: NSObject, URLSessionDelegate {
    private let pins: Set<String>
    private let allowUnpinnedTLS: Bool

    init(pins: Set<String>, allowUnpinnedTLS: Bool) {
        self.pins = pins
        self.allowUnpinnedTLS = allowUnpinnedTLS
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if allowUnpinnedTLS {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        guard SecTrustEvaluateWithError(trust, nil),
              let key = SecTrustCopyKey(trust),
              let spki = subjectPublicKeyInfo(key),
              !pins.isEmpty else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let pin = SHA256.hash(data: Data(spki)).map { String(format: "%02x", $0) }.joined()
        guard pins.contains(pin) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    private func subjectPublicKeyInfo(_ key: SecKey) -> [UInt8]? {
        var error: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(key, &error) as Data?,
              let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let type = attributes[kSecAttrKeyType as String] as? String else {
            return nil
        }
        let algorithm: [UInt8]
        let keyBits: [UInt8]
        if type == (kSecAttrKeyTypeRSA as String) {
            algorithm = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                         0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]
            keyBits = Array(raw)
        } else if type == (kSecAttrKeyTypeECSECPrimeRandom as String),
                  let bits = attributes[kSecAttrKeySizeInBits as String] as? Int {
            let curveOID: [UInt8]
            switch bits {
            case 256: curveOID = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
            case 384: curveOID = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]
            case 521: curveOID = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]
            default: return nil
            }
            algorithm = der(0x30, [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] + curveOID)
            keyBits = Array(raw)
        } else {
            return nil
        }
        return der(0x30, algorithm + der(0x03, [0] + keyBits))
    }

    private func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let count = content.count
        let length: [UInt8]
        if count < 128 {
            length = [UInt8(count)]
        } else {
            var value = count
            var encoded: [UInt8] = []
            while value > 0 {
                encoded.insert(UInt8(value & 0xff), at: 0)
                value >>= 8
            }
            length = [0x80 | UInt8(encoded.count)] + encoded
        }
        return [tag] + length + content
    }
}
