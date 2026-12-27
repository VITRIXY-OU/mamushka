import java.nio.file.*; import java.util.*; import java.net.*;
public class T {
  interface F { void run(String doc, String name) throws Exception; }
  static final String FX = System.getenv("FX");
  static void run(String lib, String ver, F f) throws Exception {
    for (String d : new String[]{"a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"}) {
      String r="OK", m="";
      try { f.run(Files.readString(Path.of(FX, d+".json")), d); } catch (Throwable e) { r="FALLA"; m=(e.getClass().getSimpleName()+": "+e.getMessage()).replace("\n"," "); }
      System.out.println("Java|"+lib+"|"+ver+"|"+d+"|"+r+"|"+(m.length()>160?m.substring(0,160):m));
    }
  }
  public static void main(String[] a) throws Exception {
    String tok = Files.readString(Path.of(FX,"token_rs256.txt"));
    run("keycloak-core", a[0], (doc,d) -> {
      var s = org.keycloak.util.JsonSerialization.readValue(doc, org.keycloak.jose.jwk.JSONWebKeySet.class);
      var in = new org.keycloak.jose.jws.JWSInput(tok);
      for (var k : s.getKeys()) if (k.getKeyId().equals(in.getHeader().getKeyId())) {
        if (org.keycloak.jose.jws.crypto.RSAProvider.verify(in, org.keycloak.jose.jwk.JWKParser.create(k).toPublicKey())) return;
        throw new Exception("firma no verificada"); }
      throw new Exception("kid no encontrado");
    });
  }
}
