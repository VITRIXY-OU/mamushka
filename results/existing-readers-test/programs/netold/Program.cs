using System.Reflection;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
var fx = Environment.GetEnvironmentVariable("FX");
var tok = File.ReadAllText(fx + "/token_rs256.txt");
string V(Type t) => t.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
void Run(string lib, string ver, Action<string> f) {
  foreach (var d in new[]{"a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"}) {
    string r="OK", m="";
    try { f(File.ReadAllText($"{fx}/{d}.json")); } catch (Exception e) { r="FALLA"; m=e.GetType().Name+": "+e.Message.Replace("\n"," ").Replace("\r",""); }
    Console.WriteLine($".NET|{lib}|{ver}|{d}|{r}|{(m.Length>160?m[..160]:m)}");
  }
}
Run("Microsoft.IdentityModel.Tokens", V(typeof(JsonWebKeySet)), doc => {
  var set = new JsonWebKeySet(doc);
  var res = new JsonWebTokenHandler().ValidateTokenAsync(tok, new TokenValidationParameters{ ValidIssuer="https://issuer.test", ValidAudience="api", IssuerSigningKeys=set.GetSigningKeys() }).GetAwaiter().GetResult();
  if (!res.IsValid) throw res.Exception;
});
Run("jose-jwt", V(typeof(Jose.JwkSet)), doc => {
  var set = Jose.JwkSet.FromJson(doc, new Jose.JsonMapper());
  var h = Jose.JWT.Headers(tok);
  var k = set.FirstOrDefault(x => x.KeyId == (string)h["kid"]) ?? throw new Exception("kid no encontrado");
  Jose.JWT.Decode(tok, k, Jose.JwsAlgorithm.RS256);
});
