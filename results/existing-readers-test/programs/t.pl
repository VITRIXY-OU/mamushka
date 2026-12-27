use Crypt::JWT qw(decode_jwt); use JSON::PP; my $fx=$ENV{FX}; sub sl{local(@ARGV,$/)=@_;<>} my $tok=sl("$fx/token_rs256.txt");
for my $d(qw(a_control b1_mezcla_primera b2_mezcla_ultima c1_aparte_despues c2_aparte_antes z_sin_clave)){
 my $ok=eval{decode_jwt(token=>$tok,kid_keys=>decode_json(sl("$fx/$d.json")),accepted_alg=>'RS256');1}; my $e=$ok?'':$@; $e=~s/\n/ /g;
 print "Perl|Crypt::JWT|$Crypt::JWT::VERSION|$d|".($ok?'OK':'FALLA')."|".substr($e,0,160)."\n";}
