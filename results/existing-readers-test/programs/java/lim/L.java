import java.net.URL; import java.nio.file.*;
import com.nimbusds.jose.*; import com.nimbusds.jose.jwk.*; import com.nimbusds.jose.jwk.source.*;
public class L { public static void main(String[] a) throws Exception {
  for (String d : new String[]{"c1_aparte_despues","c2_aparte_antes"}) { long n = Files.size(Path.of(System.getenv("FX"), d+".json"));
    try { var s = JWKSourceBuilder.create(new URL("http://127.0.0.1:8899/"+d+".json")).build();
      int k = s.get(new JWKSelector(new JWKMatcher.Builder().keyID("rsa-1").build()), null).size();
      System.out.println("nimbus 10.11.1 lector remoto por defecto|"+n+" bytes|claves encontradas "+k);
    } catch (Exception e) { System.out.println("nimbus 10.11.1 lector remoto por defecto|"+n+" bytes|FALLA "+e.getMessage()); } } } }
