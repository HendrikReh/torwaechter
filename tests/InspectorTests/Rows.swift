import Testing
import Foundation
@testable import Torwaechter

@Test func handleDuplicates() throws {
    let line = #"{"session":"test","host":"example.test","method":"GET","time":1,"status":200,"path":"/","duration_ms":42,"coverage":"inspected"}"#
    let rows = try Row.decode(Data((line + "\n" + line).utf8))
    #expect(rows.count == 2)
    #expect(rows.first?.id != rows.last?.id)
    #expect(rows.first?.host == "example.test")
}
@Test func corruptInput() {
    #expect(throws: (any Error).self) { try Row.decode(Data("invalid\n".utf8)) }
}
