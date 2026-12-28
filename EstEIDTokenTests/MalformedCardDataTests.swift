// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

import CryptoTokenKit
import XCTest

final class MalformedCardDataTests: XCTestCase {
    func testReadFileRejectsInvalidFileSize() {
        let responses = [
            "no FCI": "",
            "truncated FCI": "6204 8002",
            "truncated size record": "6203 800201",
            "no size": "6203 8A0105",
            "empty size": "6202 8000",
            "zero size": "6204 80020000",
            "over 15-bit offset": "6204 80028000",
            "three byte size": "6205 8003000010"
        ]
        for (name, fci) in responses {
            let card = FakeSmartCard([Data(hexString: fci), Data([1])])
            assertThrows(.corruptedData, name) { try card.readFile(file: 0x5007) }
            XCTAssertEqual(card.sent.count, 1, name)
        }
    }

    func testReadFileAcceptsOneByteSize() throws {
        let card = FakeSmartCard([Data(hexString: "6203 800102"), Data([1, 2])])
        XCTAssertEqual(try card.readFile(file: 0x5007), Data([1, 2]))
    }

    func testReadFileRejectsEmptyResponse() {
        let card = FakeSmartCard([Data(hexString: "6204 80020002"), Data([1]), Data()])
        assertThrows(.corruptedData) { try card.readFile(file: 0x5007) }
    }

    func testReadFileRejectsTooLongResponse() {
        let card = FakeSmartCard([Data(hexString: "6204 80020002"), Data([1, 2, 3])])
        assertThrows(.corruptedData) { try card.readFile(file: 0x5007) }
    }

    func testReadFileLimitsCommandCount() {
        let card = FakeSmartCard([Data(hexString: "6204 80020200")] + Array(repeating: Data([1]), count: 0x200))
        assertThrows(.corruptedData) { try card.readFile(file: 0x5007) }
        XCTAssertEqual(card.sent.count, 1 + 256)
    }

    func testReadFileReportsReadError() {
        let card = FakeSmartCard([(0x9000, Data(hexString: "6204 80020002")), (0x6982, Data())])
        assertThrows(.objectNotFound) { try card.readFile(file: 0x5007) }
    }

    func testThalesTriesLeftRejectsMalformedResponse() {
        for response in ["", "A0", "A005 DF2104", "A003 DF2100", "A003 830181", "A107 DF210403FFA503"] {
            assertThrows(.authenticationFailed, response) {
                try thalesSession(FakeSmartCard([Data(hexString: response)])).triesLeft()
            }
        }
    }

    func testIdemiaTriesLeftRejectsMalformedResponse() {
        for response in ["", "70", "7000", "7004 BF810100", "7006 BF810102 A000", "7008 BF810104 A002 9B00", "7009 BF810105 A003 9A0103"] {
            assertThrows(.authenticationFailed, response) {
                try idemiaSession(FakeSmartCard([Data(), Data(hexString: response)])).triesLeft()
            }
        }
    }
}
