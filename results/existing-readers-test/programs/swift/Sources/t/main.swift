import Foundation
import JWTKit
struct P: JWTPayload { var sub: SubjectClaim; var exp: ExpirationClaim
  func verify(using algorithm: some JWTAlgorithm) async throws { try exp.verifyNotExpired() } }
let fx = ProcessInfo.processInfo.environment["FX"]!
let tok = try String(contentsOfFile: fx + "/token_rs256.txt", encoding: .utf8)
for d in ["a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"] {
  var r = "OK", m = ""
  do {
    let keys = JWTKeyCollection()
    try await keys.add(jwksJSON: try String(contentsOfFile: "\(fx)/\(d).json", encoding: .utf8))
    _ = try await keys.verify(tok, as: P.self)
  } catch { r = "FALLA"; m = String("\(error)".replacingOccurrences(of: "\n", with: " ").prefix(160)) }
  print("Swift|jwt-kit|5.1.0|\(d)|\(r)|\(m)")
}
