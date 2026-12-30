import Foundation

public struct Scope: Codable, Sendable {
    public let signingID: String
    public let digest: Data
    public let uid: UInt32
    public init(signingID: String, digest: Data, uid: UInt32) {
        self.signingID = signingID
        self.digest = digest
        self.uid = uid
    }
    public func allows(_ id: String, _ hash: Data, _ user: UInt32?) -> Bool {
        !id.isEmpty && !hash.isEmpty && id == signingID && hash == digest && uid == user
    }
}
