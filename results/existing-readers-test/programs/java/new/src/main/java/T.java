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
    run("nimbus-jose-jwt", a[0], (doc,d) -> {
      var p = new com.nimbusds.jwt.proc.DefaultJWTProcessor<com.nimbusds.jose.proc.SecurityContext>();
      p.setJWSKeySelector(new com.nimbusds.jose.proc.JWSVerificationKeySelector<>(com.nimbusds.jose.JWSAlgorithm.RS256,
        new com.nimbusds.jose.jwk.source.ImmutableJWKSet<>(com.nimbusds.jose.jwk.JWKSet.parse(doc))));
      p.process(tok, null);
    });
    run("jose4j", a[1], (doc,d) -> {
      var ks = new org.jose4j.jwk.JsonWebKeySet(doc);
      new org.jose4j.jwt.consumer.JwtConsumerBuilder().setExpectedAudience("api")
        .setVerificationKeyResolver(new org.jose4j.keys.resolvers.JwksVerificationKeyResolver(ks.getJsonWebKeys())).build().process(tok);
    });
    run("jjwt", a[2], (doc,d) -> {
      var set = io.jsonwebtoken.security.Jwks.setParser().build().parse(doc);
      io.jsonwebtoken.Jwts.parser().keyLocator(h -> { for (var k : set.getKeys()) if (k.getId().equals(h.get("kid"))) return k.toKey(); return null; }).build().parseSignedClaims(tok);
    });
    run("auth0 jwks-rsa + java-jwt", a[3], (doc,d) -> {
      var p = new com.auth0.jwk.UrlJwkProvider(new URL("http://127.0.0.1:8899/"+d+".json"));
      var j = com.auth0.jwt.JWT.decode(tok);
      var k = (java.security.interfaces.RSAPublicKey) p.get(j.getKeyId()).getPublicKey();
      com.auth0.jwt.JWT.require(com.auth0.jwt.algorithms.Algorithm.RSA256(k, null)).build().verify(j);
    });
    run("spring-security-oauth2-jose", a[4], (doc,d) ->
      org.springframework.security.oauth2.jwt.NimbusJwtDecoder.withJwkSetUri("http://127.0.0.1:8899/"+d+".json").build().decode(tok));
    run("keycloak-core", a[5], (doc,d) -> {
      var s = org.keycloak.util.JsonSerialization.readValue(doc, org.keycloak.jose.jwk.JSONWebKeySet.class);
      var in = new org.keycloak.jose.jws.JWSInput(tok);
      for (var k : s.getKeys()) if (k.getKeyId().equals(in.getHeader().getKeyId())) {
        if (org.keycloak.jose.jws.crypto.RSAProvider.verify(in, org.keycloak.jose.jwk.JWKParser.create(k).toPublicKey())) return;
        throw new Exception("firma no verificada"); }
      throw new Exception("kid no encontrado");
    });
  }
}
