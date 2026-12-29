import Foundation
#if canImport(NetworkExtension) && canImport(Network) && canImport(Security)
import Network
import NetworkExtension
import Security

/// Minimal `NEFilterDataProvider` System Extension entry point (`com.ingall.firewall.netext`).
/// Uses macOS `sourceAppAuditToken` + `SecCodeCopyGuestWithAttributes` for process identity
/// (since `sourceAppIdentifier` is unavailable on macOS) and `remoteFlowEndpoint` (`NWEndpoint`).
/// Live activation requires Apple Developer ID signing + `com.apple.developer.networking.networkextension`.
public final class IngallFilterDataProvider: NEFilterDataProvider {
    private let evaluator = PolicyCacheEvaluator()

    public override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { error in
            completionHandler(error)
        }
    }

    public override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    public override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            return .allow()
        }

        let remoteIp = extractRemoteHost(from: socketFlow)
        let isLoopback = remoteIp == "127.0.0.1" || remoteIp == "::1" || remoteIp == "localhost"
        let bundleId = resolveSigningIdentifier(auditTokenData: flow.sourceAppAuditToken)

        let summary = FlowSummary(
            bundleId: bundleId,
            remoteHost: socketFlow.remoteHostname,
            remoteIp: remoteIp,
            isLoopback: isLoopback
        )

        switch evaluator.evaluate(flow: summary) {
        case .allow:
            return .allow()
        case .drop:
            return .drop()
        }
    }

    private func extractRemoteHost(from socketFlow: NEFilterSocketFlow) -> String {
        if #available(macOS 15.0, *) {
            if case let .hostPort(host, _) = socketFlow.remoteFlowEndpoint {
                return host.debugDescription
            }
        }
        return socketFlow.remoteHostname ?? ""
    }

    private func resolveSigningIdentifier(auditTokenData: Data?) -> String? {
        guard let tokenData = auditTokenData else { return nil }
        let attrs: NSDictionary = [kSecGuestAttributeAudit: tokenData]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess,
              let secCode = code
        else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(secCode, [], &staticCode) == errSecSuccess,
              let secStatic = staticCode
        else {
            return nil
        }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(secStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any]
        else {
            return nil
        }
        return dict[kSecCodeInfoIdentifier as String] as? String
    }
}
#endif
