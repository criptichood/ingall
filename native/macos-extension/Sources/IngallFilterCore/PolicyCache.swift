import Foundation

/// Versioned policy snapshot pushed from `ingalld` to the macOS Network Extension.
/// Kept intentionally minimal so the data path has zero heavy dependencies and
/// stays fail-safe if `ingalld` or the desktop UI restarts (ADR-001 / S6).
public struct CachedPolicySnapshot: Codable, Sendable, Equatable {
    public let schemaVersion: String
    public let panicMode: Bool
    public let panicAllowLoopback: Bool
    public let defaultAction: String // "allow" | "block" | "ask"
    public let isolatedBundleIds: Set<String>
    public let blockedDomains: Set<String>
    public let blockedIps: Set<String>

    public init(
        schemaVersion: String = "v1",
        panicMode: Bool = false,
        panicAllowLoopback: Bool = true,
        defaultAction: String = "allow",
        isolatedBundleIds: Set<String> = [],
        blockedDomains: Set<String> = [],
        blockedIps: Set<String> = []
    ) {
        self.schemaVersion = schemaVersion
        self.panicMode = panicMode
        self.panicAllowLoopback = panicAllowLoopback
        self.defaultAction = defaultAction
        self.isolatedBundleIds = isolatedBundleIds
        self.blockedDomains = blockedDomains
        self.blockedIps = blockedIps
    }
}

public enum FilterVerdict: String, Sendable, Equatable {
    case allow
    case drop
}

public struct FlowSummary: Sendable, Equatable {
    public let bundleId: String?
    public let remoteHost: String?
    public let remoteIp: String
    public let isLoopback: Bool

    public init(bundleId: String?, remoteHost: String?, remoteIp: String, isLoopback: Bool) {
        self.bundleId = bundleId
        self.remoteHost = remoteHost
        self.remoteIp = remoteIp
        self.isLoopback = isLoopback
    }
}

/// Deterministic local evaluator used inside `NEFilterDataProvider` callbacks.
public final class PolicyCacheEvaluator: @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: CachedPolicySnapshot

    public init(initial: CachedPolicySnapshot = CachedPolicySnapshot()) {
        self.snapshot = initial
    }

    public func update(snapshot: CachedPolicySnapshot) {
        lock.lock()
        defer { lock.unlock() }
        self.snapshot = snapshot
    }

    public func evaluate(flow: FlowSummary) -> FilterVerdict {
        lock.lock()
        let policy = self.snapshot
        lock.unlock()

        // Stage 1: Panic killswitch
        if policy.panicMode {
            if policy.panicAllowLoopback && flow.isLoopback {
                return .allow
            }
            return .drop
        }

        // Stage 2: App / Bundle isolation
        if let bundle = flow.bundleId, policy.isolatedBundleIds.contains(bundle) {
            return .drop
        }

        // Stage 4/5: IP & Domain blocks
        if policy.blockedIps.contains(flow.remoteIp) {
            return .drop
        }
        if let host = flow.remoteHost?.lowercased(), policy.blockedDomains.contains(host) {
            return .drop
        }

        // Stage 6: Default policy (ask resolves fail-closed to drop when daemon unreachable)
        if policy.defaultAction == "block" || policy.defaultAction == "ask" {
            return .drop
        }
        return .allow
    }
}
