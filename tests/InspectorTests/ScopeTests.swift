import FlowPolicy
import Foundation
import Testing

@Test func exactScope() {
    let scope = Scope(signingID:"org.example.test",digest:Data([1]),uid:501)
    #expect(scope.allows("org.example.test",Data([1]),501))
    #expect(!scope.allows("org.example.test.helper",Data([1]),501))
    #expect(!scope.allows("org.example.test",Data([2]),501))
    #expect(!scope.allows("org.example.test",Data([1]),502))
    #expect(!scope.allows("org.example.test",Data([1]),nil))
}
