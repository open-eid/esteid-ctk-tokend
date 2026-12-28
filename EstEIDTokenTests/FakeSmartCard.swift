// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

import CryptoTokenKit
import XCTest

/// Answers APDUs from a prepared list and records what was sent, so card code runs without a reader.
final class FakeSmartCard: TKSmartCard {
    private var responses: [(sw: UInt16, data: Data)]
    /// Sent commands: INS P1 P2, data and Le, e.g. "A40204 5007 0"
    private(set) var sent: [String] = []

    init(_ responses: [(sw: UInt16, data: Data)]) {
        self.responses = responses
        super.init()
    }

    convenience init(_ responses: [Data]) {
        self.init(responses.map { (0x9000, $0) })
    }

    override func __sendIns(_ ins: UInt8, p1: UInt8, p2: UInt8, data: Data?, le: NSNumber?, sw: UnsafeMutablePointer<UInt16>) throws -> Data {
        sent.append(String(format: "%02X%02X%02X", ins, p1, p2) + " \(data?.hexString ?? "-") \(le?.stringValue ?? "-")")
        guard !responses.isEmpty else {
            throw TKError(.communicationError)
        }
        let response = responses.removeFirst()
        sw.pointee = response.sw
        return response.data
    }
}

final class FakeIdemiaSession: IdemiaTokenSession {
    var card = FakeSmartCard([Data]())
    override var smartCard: TKSmartCard { card }
}

final class FakeThalesSession: ThalesTokenSession {
    var card = FakeSmartCard([Data]())
    override var smartCard: TKSmartCard { card }
}

func fakeToken(_ card: TKSmartCard) -> TKSmartCardToken {
    TKSmartCardToken(smartCard: card, aid: Data([0xA0]), instanceID: "TEST", tokenDriver: TKSmartCardTokenDriver())
}

func idemiaSession(_ card: FakeSmartCard) -> FakeIdemiaSession {
    let session = FakeIdemiaSession(token: fakeToken(card))
    session.card = card
    return session
}

func thalesSession(_ card: FakeSmartCard) -> FakeThalesSession {
    let session = FakeThalesSession(token: fakeToken(card))
    session.card = card
    return session
}

func assertThrows<T>(_ code: TKError.Code, _ message: String = "", file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> T) {
    XCTAssertThrowsError(try body(), message, file: file, line: line) { error in
        XCTAssertEqual((error as? TKError)?.code, code, message, file: file, line: line)
    }
}

extension Data {
    init(hexString: String) {
        let digits = Array(hexString.filter { !$0.isWhitespace })
        self.init(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! })
    }

    var hexString: String { map { String(format: "%02X", $0) }.joined() }
}
