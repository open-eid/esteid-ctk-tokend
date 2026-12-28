// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

import CryptoTokenKit
import XCTest

final class CardReadTests: XCTestCase {
    func testReadFileInChunks() throws {
        let content = Data((0..<256).map { UInt8($0) })
        let card = FakeSmartCard([Data(hexString: "6204 80020100"), content.prefix(0xC0), content.suffix(0x40)])
        XCTAssertEqual(try card.readFile(file: 0x3411, le: 0xC0), content)
        XCTAssertEqual(card.sent, ["A40204 3411 0", "B00000 - 192", "B000C0 - 64"])
    }

    func testThalesTriesLeft() throws {
        // Response of a real card: DF21 has four bytes, the first one is tries left
        let card = FakeSmartCard([Data(hexString: "A01D 830181 8C04F0000000 DF210403FFA503 DF2702FFFF DF28010C DF2F0101")])
        XCTAssertEqual(try thalesSession(card).triesLeft(), 3)
        XCTAssertEqual(card.sent, ["CB00FF A003830181 0"])
    }

    func testIdemiaTriesLeft() throws {
        let card = FakeSmartCard([Data(), Data(hexString: "700C BF810108 A006 9A0103 9B0102")])
        XCTAssertEqual(try idemiaSession(card).triesLeft(), 2)
    }
}
