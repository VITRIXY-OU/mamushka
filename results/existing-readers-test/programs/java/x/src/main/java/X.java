import java.nio.file.*;
public class X {
  interface F { void run(String doc) throws Exception; }
  static void run(String lib, String ver, F f) throws Exception {
    for (String d : new String[]{"a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"}) {
      String r="OK", m=""; try { f.run(Files.readString(Path.of(System.getenv("FX"), d+".json"))); } catch (Throwable e) { r="FALLA"; m=(e.getClass().getSimpleName()+": "+e.getMessage()).replace("\n"," "); }
      System.out.println("Java|"+lib+"|"+ver+"|"+d+"|"+r+"|"+(m.length()>160?m.substring(0,160):m)); } }
  public static void main(String[] a) throws Exception {
    String tok = Files.readString(Path.of(System.getenv("FX"),"token_rs256.txt"));
    com.google.crypto.tink.jwt.JwtSignatureConfig.register();
    run("tink", "1.24.0", doc -> com.google.crypto.tink.jwt.JwkSetConverter.toPublicKeysetHandle(doc)
      .getPrimitive(com.google.crypto.tink.RegistryConfiguration.get(), com.google.crypto.tink.jwt.JwtPublicKeyVerify.class)
      .verifyAndDecode(tok, com.google.crypto.tink.jwt.JwtValidator.newBuilder().expectTypeHeader("JWT").expectIssuer("https://issuer.test").expectAudience("api").build()));
    run("cxf-rt-rs-security-jose", "4.2.5", doc -> {
      var s = org.apache.cxf.rs.security.jose.jwk.JwkUtils.readJwkSet(doc);
      var c = new org.apache.cxf.rs.security.jose.jws.JwsJwtCompactConsumer(tok);
      var k = s.getKey("rsa-1"); if (k==null) throw new Exception("kid no encontrado");
      if (!c.verifySignatureWith(k)) throw new Exception("firma no verificada"); });
  }
}
