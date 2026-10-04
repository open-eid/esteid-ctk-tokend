// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

import CryptoTokenKit
import UserNotifications
import AppKit
import os

typealias TLV = TKBERTLVRecord

let logger = Logger(subsystem: "ee.ria.EstEIDToken", category: "token")

extension Data {
    var hex: String { map { String(format: "%02X", $0) }.joined() }
}

extension TLV {
    convenience init(tag: UInt64, bytes: [UInt8]) {
        self.init(tag: tag, value: Data(bytes))
    }
    convenience init(tag: UInt64, tlv: TLV) {
        self.init(tag: tag, value: tlv.data)
    }
}

extension TKTokenKeychainItem {
    func setName(_ name: String) {
        if label == nil {
            label = name
        } else {
            label = "\(name) \(label ?? "")"
        }
    }
}

extension TKSmartCard {
    func sendCheck(ins: UInt8, p1: UInt8, p2: UInt8, data: Data? = nil, le: Int? = nil) throws -> Data {
        switch try? send(ins: ins, p1: p1, p2: p2, data: data, le: le) {
        case (0x9000, let data)?: return data
        case (let sw, let result)?:
            logger.error("sendCheck INS \(String(format: "%02X", ins), privacy: .public) failed SW \(String(format: "%04X", sw), privacy: .public)")
            logger.debug("sendCheck response \(result.hex, privacy: .private)")
            throw TKError(.objectNotFound)
        default:
            logger.error("sendCheck INS \(String(format: "%02X", ins), privacy: .public) transmit failed")
            throw TKError(.objectNotFound)
        }
    }

    func send(ins: UInt8, p1: UInt8, p2: UInt8, tlv: TLV, le: Int? = nil) throws -> Data {
        try sendCheck(ins: ins, p1: p1, p2: p2, data: tlv.data, le: le)
    }

    func send(ins: UInt8, p1: UInt8, p2: UInt8, records: [TLV], le: Int? = nil) throws -> Data {
        let data = records.reduce(Data()) { partialResult, record in
            partialResult + record.data
        }
        return try sendCheck(ins: ins, p1: p1, p2: p2, data: data, le: le)
    }

    func selectFile(p1: UInt8, p2: UInt8 = 0x0C, file: Data? = nil, le: Int? = nil) throws -> Data {
        try sendCheck(ins: 0xA4, p1: p1, p2: p2, data: file, le: le)
    }

    func selectFile(p1: UInt8, p2: UInt8 = 0x0C, file: UInt16, le: Int? = nil) throws -> Data {
        try selectFile(p1: p1, p2: p2, file: withUnsafeBytes(of: file.bigEndian) { Data($0) }, le: le)
    }

    func readFile(file: UInt16, le: Int = 0) throws -> Data {
        guard let fci = TLV(from: try selectFile(p1: 0x02, p2: 0x04, file: file, le: 0)),
              let records = TLV.sequenceOfRecords(from: fci.value) else {
            logger.error("readFile failed to parse FCI record")
            throw TKError(.corruptedData)
        }

        var size = 0
        for tlv in records where (tlv.tag == 0x80 || tlv.tag == 0x81) && (1...2).contains(tlv.value.count) {
            size = tlv.value.reduce(0) { $0 << 8 | Int($1) }
        }

        // READ BINARY offset is 15 bits, P1 bit 8 selects a short EF identifier
        if size == 0 || size > 0x7FFF {
            logger.error("readFile missing or invalid size \(size, privacy: .public) in FCI record")
            throw TKError(.corruptedData)
        }

        var data = Data()
        data.reserveCapacity(size)
        do {
            // At most 256 READ BINARY commands: enough for 0x7FFF bytes even at 128-byte responses
            // (OpenSC uses 233, or 192 for 2018 v2)
            for _ in 0..<256 where data.count < size {
                let remaining = size - data.count
                let chunk = try sendCheck(ins: 0xB0, p1: UInt8(data.count >> 8), p2: UInt8(truncatingIfNeeded: data.count), le: min(le, remaining))
                guard !chunk.isEmpty, chunk.count <= remaining else {
                    logger.error("readFile invalid response length \(chunk.count, privacy: .public) remaining \(remaining, privacy: .public)")
                    throw TKError(.corruptedData)
                }
                data.append(chunk)
            }
            guard data.count == size else {
                logger.error("readFile exceeded chunk limit at position \(data.count, privacy: .public)")
                throw TKError(.corruptedData)
            }
            return data
        } catch {
            logger.error("readFile failed at position \(data.count, privacy: .public)")
            throw error
        }
    }
}

// Document number is used as token instance ID: an uppercase letter, an uppercase letter or digit, and seven digits
// https://www.politsei.ee/et/dokumentide-numbrid lists letter prefixes, diplomatic ID uses a digit (e.g. A19000195)
// IDEMIA: ID1 Developer Guide 6.1, 9.1 - file D003, TLV tag 04; 9.2.4 - diplomatic ID example
// Thales: Estonian eID 2025 Developer Guide 5.3.11.1 - file 5007, PD7 format XX9999999
private func documentNumber(from data: Data) throws -> String {
    guard data.count == 9,
          let documentNumber = String(bytes: data, encoding: .ascii),
          documentNumber.range(of: #"^[A-Z][A-Z0-9][0-9]{7}$"#, options: .regularExpression) != nil else {
        logger.error("Invalid document number, length \(data.count, privacy: .public)")
        throw TKError(.corruptedData)
    }
    return documentNumber
}

class Token<T : TokenSession> : TKSmartCardToken, TKTokenDelegate {
    func createSession(_ token: TKToken) throws -> TKTokenSession {
        logger.info("Token createSession")
        return T(token: self)
    }

    func token(_ token: TKToken, terminateSession session: TKTokenSession) {
        logger.info("Token terminateSession")
    }

    init(smartCard: TKSmartCard, aid AID: Data?, instanceID: String, tokenDriver: TKSmartCardTokenDriver, certificateID: UInt16, keyID: UInt8) throws {
        logger.info("Token init certificate \(String(format: "%04X", certificateID), privacy: .public) key \(String(format: "%02X", keyID), privacy: .public)")
        super.init(smartCard: smartCard, aid: AID, instanceID: instanceID, tokenDriver: tokenDriver)

        let certificateData: Data
        do {
            certificateData = try smartCard.readFile(file: certificateID, le: 0xC0)
        } catch {
            logger.error("Token init failed to read certificate")
            throw TKError(.corruptedData)
        }
        guard let certificate = SecCertificateCreateWithData(kCFAllocatorDefault, certificateData as CFData) else {
            logger.error("Token init failed to parse certificate")
            throw TKError(.corruptedData)
        }
        guard let certificateItem = TKTokenKeychainCertificate(certificate: certificate, objectID: certificateID) else {
            logger.error("Token init failed to create certificate item")
            throw TKError(.corruptedData)
        }
        certificateItem.setName("Certificate For Card Authentication")
        guard let keyItem = TKTokenKeychainKey(certificate: certificate, objectID: keyID) else {
            logger.error("Token init failed to create key item")
            throw TKError(.corruptedData)
        }
        keyItem.setName("Key For Card Authentication")
        keyItem.canSign = true
        keyItem.canDecrypt = false
        keyItem.isSuitableForLogin = false
        keyItem.canPerformKeyExchange = false
        keyItem.constraints = [TKTokenOperation.signData.rawValue: EstEIDTokenDriver.ConstraintPIN] as [NSNumber: Any]
        // keyItem.constraints = constraints[@(TKTokenOperationPerformKeyExchange)] = EstEIDConstraintPIN
        keychainContents?.fill(with: [certificateItem, keyItem])
    }
}

class IdemiaToken : Token<IdemiaTokenSession> {
    init(smartCard: TKSmartCard, aid AID: Data?, tokenDriver: TKSmartCardTokenDriver) throws {
        do {
            let data = try smartCard.readFile(file: 0xD003)
            guard let tlv = TLV(from: data), tlv.tag == 0x04 else {
                throw TKError(.corruptedData)
            }
            let instanceID = try documentNumber(from: tlv.value)
            logger.info("IdemiaToken document number \(instanceID, privacy: .public)")
            _ = try smartCard.selectFile(p1: 0x01, file: 0xADF1)
            try super.init(smartCard: smartCard, aid: AID, instanceID: instanceID, tokenDriver: tokenDriver, certificateID: 0x3401, keyID: 0x81)
        } catch {
            logger.error("IdemiaToken failed to read card")
            throw error
        }
    }
}

class ThalesToken : Token<ThalesTokenSession> {
    init(smartCard: TKSmartCard, aid AID: Data?, tokenDriver: TKSmartCardTokenDriver) throws {
        do {
            _ = try smartCard.selectFile(p1: 0x08, file: 0xDFDD)
            let data = try smartCard.readFile(file: 0x5007)
            let instanceID = try documentNumber(from: data)
            logger.info("ThalesToken document number \(instanceID, privacy: .public)")
            _ = try smartCard.selectFile(p1: 0x08, file: 0xADF1)
            try super.init(smartCard: smartCard, aid: AID, instanceID: instanceID, tokenDriver: tokenDriver, certificateID: 0x3411, keyID: 0x01)
        } catch {
            logger.error("ThalesToken failed to read card")
            throw error
        }
    }
}


class EstEIDTokenDriver : TKSmartCardTokenDriver, TKSmartCardTokenDriverDelegate {
    static let ConstraintPIN: String = "PIN"

    func tokenDriver(_ driver: TKSmartCardTokenDriver, createTokenFor smartCard: TKSmartCard, aid AID: Data?) throws -> TKSmartCardToken {
        let info = Bundle(for: EstEIDTokenDriver.self).infoDictionary
        let ver = info?["CFBundleShortVersionString"] ?? 0
        let build = info?["CFBundleVersion"] ?? 0
        logger.info("createToken AID \(AID?.hex ?? "none", privacy: .public) version \(String(describing: ver), privacy: .public).\(String(describing: build), privacy: .public)")
        EstEIDTokenDriver.showNotification(nil)
        if AID?.elementsEqual([0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35]) == true {
            return try ThalesToken(smartCard: smartCard, aid: AID, tokenDriver: self)
        }
        return try IdemiaToken(smartCard: smartCard, aid: AID, tokenDriver: self)
    }

    static func showNotification(_ title: String?, subtitle: String = .init()) {
        let center = UNUserNotificationCenter.current()

        center.getNotificationSettings { settings in
            logger.debug("Notification authorization status \(settings.authorizationStatus.rawValue, privacy: .public)")
            if settings.authorizationStatus == .authorized { return }
            var path = Bundle(for: EstEIDTokenDriver.self).bundleURL
            path.deleteLastPathComponent()
            path.deleteLastPathComponent()
            path.deleteLastPathComponent()
            logger.info("Opening host application to request notification permission")
            NSWorkspace.shared.openApplication(at: path, configuration: NSWorkspace.OpenConfiguration()) { app, error in
                if let error {
                    logger.error("Opening host application failed: \(error.localizedDescription, privacy: .public)")
                }
            }
        }

        guard title != nil else {
            return center.removeAllDeliveredNotifications()
        }
        let ui = UNMutableNotificationContent()
        ui.title = title!
        ui.subtitle = subtitle
        ui.sound = .default
        ui.interruptionLevel = .timeSensitive
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: ui, trigger: nil)
        center.add(request) { error in
            if let error {
                logger.error("Adding notification failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
