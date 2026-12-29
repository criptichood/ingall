import Foundation
import IngallFilterCore

@main
struct SelfTest {
    static func main() {
        // 1. Panic blocks external, allows loopback
        let panicEval = PolicyCacheEvaluator(
            initial: CachedPolicySnapshot(panicMode: true, panicAllowLoopback: true)
        )
        let ext = FlowSummary(bundleId: "com.apple.curl", remoteHost: "example.com", remoteIp: "93.184.216.34", isLoopback: false)
        let lo = FlowSummary(bundleId: "com.apple.curl", remoteHost: "localhost", remoteIp: "127.0.0.1", isLoopback: true)
        precondition(panicEval.evaluate(flow: ext) == .drop, "panic must drop external")
        precondition(panicEval.evaluate(flow: lo) == .allow, "panic must allow loopback when configured")

        // 2. Bundle isolation drops flow
        let isoEval = PolicyCacheEvaluator(
            initial: CachedPolicySnapshot(isolatedBundleIds: ["com.example.untrusted"])
        )
        let blocked = FlowSummary(bundleId: "com.example.untrusted", remoteHost: "api.example.com", remoteIp: "1.1.1.1", isLoopback: false)
        let allowed = FlowSummary(bundleId: "com.apple.Safari", remoteHost: "api.example.com", remoteIp: "1.1.1.1", isLoopback: false)
        precondition(isoEval.evaluate(flow: blocked) == .drop, "isolated bundle must drop")
        precondition(isoEval.evaluate(flow: allowed) == .allow, "non-isolated bundle must allow")

        // 3. Ask default fails closed when daemon unreachable
        let askEval = PolicyCacheEvaluator(
            initial: CachedPolicySnapshot(defaultAction: "ask")
        )
        let unknown = FlowSummary(bundleId: "com.example.unknown", remoteHost: nil, remoteIp: "8.8.8.8", isLoopback: false)
        precondition(askEval.evaluate(flow: unknown) == .drop, "ask default must fail closed")

        print("IngallFilterCore selftest: 3/3 checks passed")
    }
}
