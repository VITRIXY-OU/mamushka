require 'json'
fx=ENV['FX']; TOK=File.read("#{fx}/token_rs256.txt")
def run(lib)
 %w[a_control b1_mezcla_primera b2_mezcla_ultima c1_aparte_despues c2_aparte_antes z_sin_clave].each{|d|
  r='OK';m=''
  begin; yield File.read("#{ENV['FX']}/#{d}.json"); rescue StandardError=>e; r='FALLA'; m="#{e.class}: #{e.message}".tr("\n",' ')[0,160]; end
  puts "Ruby|#{lib}|#{Gem.loaded_specs[lib].version}|#{d}|#{r}|#{m}"}
end
if ARGV[0]=='jwt'
 gem 'jwt',ARGV[1]; require 'jwt'
 run('jwt'){|doc| JWT.decode(TOK,nil,true,algorithms:['RS256'],jwks: JSON.parse(doc,symbolize_names:true))}
else
 gem 'json-jwt',ARGV[1]; require 'json/jwt'
 run('json-jwt'){|doc| JSON::JWT.decode(TOK, JSON::JWK::Set.new(JSON.parse(doc)))}
end
