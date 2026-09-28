// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

import CryptoTokenKit
import XCTest

final class SignDataTests: XCTestCase {
    private let digest = Data((0..<64).map { UInt8($0) })

    func testThalesSelectsAlgorithmByDigestLength() throws {
        for (length, algorithm) in [(32, "44"), (48, "54"), (64, "64")] {
            let card = FakeSmartCard([Data(), Data(), Data([1, 2, 3])])
            let (sw, signature) = try thalesSession(card).signData(keyId: 0x01, sign: digest.prefix(length))
            XCTAssertEqual(sw, 0x9000)
            XCTAssertEqual(signature, Data([1, 2, 3]))
            XCTAssertEqual(card.sent, [
                "2241B6 8001\(algorithm)840101 -",
                "2A90A0 90" + String(format: "%02X", length) + digest.prefix(length).hexString + " -",
                "2A9E9A - 0"
            ])
        }
    }

    func testThalesRejectsOtherDigestLengths() {
        for length in [0, 20, 31, 33, 47, 63, 65, 219, 220, 256, 1024] {
            let card = FakeSmartCard([Data(), Data(), Data()])
            assertThrows(.badParameter, "\(length) bytes") {
                try thalesSession(card).signData(keyId: 0x01, sign: Data(count: length))
            }
            XCTAssertEqual(card.sent, [], "\(length) bytes")
        }
    }

    func testThalesReturnsHashCommandStatus() throws {
        let card = FakeSmartCard([(0x9000, Data()), (0x6982, Data())])
        XCTAssertEqual(try thalesSession(card).signData(keyId: 0x01, sign: digest.prefix(48)).0, 0x6982)
        XCTAssertEqual(card.sent.count, 2)
    }

    func testIdemiaTruncatesDigestToKeySize() throws {
        for (length, expected) in [(32, 32), (48, 48), (64, 48)] {
            let card = FakeSmartCard([Data(), Data(), Data(), Data([1, 2, 3])])
            _ = try idemiaSession(card).signData(keyId: 0x81, sign: digest.prefix(length))
            XCTAssertEqual(card.sent.last, "880000 \(digest.prefix(expected).hexString) 0")
        }
    }
}
