use std::fs;
fn run(lib:&str, ver:&str, f:&dyn Fn(&str)->Result<(),String>){
  let fx=std::env::var("FX").unwrap();
  for d in ["a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"]{
    let doc=fs::read_to_string(format!("{fx}/{d}.json")).unwrap();
    let (r,m)=match f(&doc){Ok(_)=>("OK",String::new()),Err(e)=>("FALLA",e.replace('\n'," "))};
    println!("Rust|{lib}|{ver}|{d}|{r}|{}",m.chars().take(160).collect::<String>());
  }}
macro_rules! jw { ($c:ident,$doc:expr,$tok:expr)=>{{
  let s:$c::jwk::JwkSet=serde_json::from_str($doc).map_err(|e|e.to_string())?;
  let h=$c::decode_header($tok).unwrap();
  let k=s.find(&h.kid.unwrap()).ok_or("kid no encontrado")?;
  let mut v=$c::Validation::new($c::Algorithm::RS256); v.set_audience(&["api"]);
  $c::decode::<serde_json::Value>($tok.trim(),&$c::DecodingKey::from_jwk(k).map_err(|e|e.to_string())?,&v).map(|_|()).map_err(|e|e.to_string())
}}}
fn main(){
  let tok=fs::read_to_string(std::env::var("FX").unwrap()+"/token_rs256.txt").unwrap(); let t=tok.as_str();
  run("jsonwebtoken",env!("V_NEW"),&|d|jw!(jnew,d,t));
  run("jsonwebtoken",env!("V_OLD"),&|d|jw!(jold,d,t));
  run("josekit",env!("V_JK"),&|d|{
    let s=josekit::jwk::JwkSet::from_bytes(d.as_bytes()).map_err(|e|e.to_string())?;
    let ks=s.get("rsa-1"); let k=ks.first().ok_or("kid no encontrado")?;
    let v=josekit::jws::RS256.verifier_from_jwk(k).map_err(|e|e.to_string())?;
    josekit::jwt::decode_with_verifier(t,&v).map(|_|()).map_err(|e|e.to_string())});
  run("biscuit",env!("V_BI"),&|d|{
    let s:biscuit::jwk::JWKSet<biscuit::Empty>=serde_json::from_str(d).map_err(|e|e.to_string())?;
    let c=biscuit::JWT::<biscuit::Empty,biscuit::Empty>::new_encoded(t);
    c.decode_with_jwks(&s,None).map(|_|()).map_err(|e|e.to_string())});
}
