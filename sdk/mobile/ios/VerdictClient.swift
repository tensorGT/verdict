import Foundation
import UIKit

public struct VerdictSignals: Codable {
    public let platform: String
    public let persistentId: String
    public let osPlatform: String
    public let hardwareConcurrency: Int
    public let emulatorDetected: Bool
}

public enum VerdictClient {
    public static func collectDeviceSignals() -> VerdictSignals {
        let idfv = UIDevice.current.identifierForVendor?.uuidString ?? ""
        #if targetEnvironment(simulator)
        let isSim = true
        #else
        let isSim = false
        #endif
        return VerdictSignals(
            platform: "ios",
            persistentId: idfv,
            osPlatform: "iOS \(UIDevice.current.systemVersion)",
            hardwareConcurrency: ProcessInfo.processInfo.processorCount,
            emulatorDetected: isSim
        )
    }
}
