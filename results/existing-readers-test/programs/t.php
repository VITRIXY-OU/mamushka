<?php
// uso: php t.php <dir-vendor>
require $argv[1].'/vendor/autoload.php';
error_reporting(E_ERROR);
$fx=getenv('FX'); $tok=file_get_contents("$fx/token_rs256.txt");
function run($lib,$f){global $fx; $v=Composer\InstalledVersions::getPrettyVersion($lib);
 foreach(['a_control','b1_mezcla_primera','b2_mezcla_ultima','c1_aparte_despues','c2_aparte_antes','z_sin_clave'] as $d){
  $r='OK';$m=''; try{$f(file_get_contents("$fx/$d.json"),$d);}catch(Throwable $e){$r='FALLA';$m=get_class($e).': '.$e->getMessage();}
  echo "PHP|$lib|$v|$d|$r|".substr(str_replace("\n",' ',$m),0,160)."\n";}}
run('firebase/php-jwt',function($doc)use($tok){Firebase\JWT\JWT::decode($tok,Firebase\JWT\JWK::parseKeySet(json_decode($doc,true)));});
if(class_exists('Jose\Component\Core\JWKSet')){ $n=Composer\InstalledVersions::isInstalled('web-token/jwt-library')?'web-token/jwt-library':'web-token/jwt-framework';
run($n,function($doc)use($tok){
 $set=Jose\Component\Core\JWKSet::createFromJson($doc);
 $v=new Jose\Component\Signature\JWSVerifier(new Jose\Component\Core\AlgorithmManager([new Jose\Component\Signature\Algorithm\RS256()]));
 $j=(new Jose\Component\Signature\Serializer\CompactSerializer())->unserialize($tok);
 if(!$v->verifyWithKeySet($j,$set,0)) throw new Exception('firma no verificada');});}
if(class_exists('Jumbojett\OpenIDConnectClient')) run('jumbojett/openid-connect-php',function($doc,$d)use($tok){
 $c=new Jumbojett\OpenIDConnectClient('https://issuer.test','api','s');
 $c->providerConfigParam(['jwks_uri'=>"http://127.0.0.1:8899/$d.json"]);
 if(!$c->verifyJWTSignature($tok)) throw new Exception('firma no verificada');});
