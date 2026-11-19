import LocalAuthentication
import Foundation

let reason = CommandLine.arguments.dropFirst().joined(separator: " ")
let ctx = LAContext()
var err: NSError?
guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
    print("unavailable: \(err!.localizedDescription)"); exit(3)
}
let sem = DispatchSemaphore(value: 0)
var ok = false
var msg = ""
ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { s, e in
    ok = s; msg = e?.localizedDescription ?? ""; sem.signal()
}
sem.wait()
print(ok ? "approved" : "denied: \(msg)")
exit(ok ? 0 : 1)
