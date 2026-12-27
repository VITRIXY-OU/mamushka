import {createRequire} from 'module'; import fs from 'fs';
const [,,dir,lib]=process.argv, FX=process.env.FX, rq=createRequire(dir+'/x.js'); const tok=fs.readFileSync(FX+'/token_rs256.txt','utf8');
const ver=JSON.parse(fs.readFileSync(`${dir}/node_modules/${lib}/package.json`)).version;
const imp=async n=>{ try{return rq(n)}catch{ return import(rq.resolve(n)) } };
const F={
 'jose':async(doc,d)=>{const j=await imp('jose');await j.jwtVerify(tok,j.createLocalJWKSet(JSON.parse(doc)));
   await j.jwtVerify(tok,j.createRemoteJWKSet(new URL(`http://127.0.0.1:8899/${d}.json`)))},
 'node-jose':async doc=>{const j=await imp('node-jose');const ks=await j.JWK.asKeyStore(JSON.parse(doc));await j.JWS.createVerify(ks).verify(tok)},
 'jwks-rsa':async(doc,d)=>{const m=await imp('jwks-rsa');const c=(m.default||m)({jwksUri:`http://127.0.0.1:8899/${d}.json`});const k=await c.getSigningKey('rsa-1');rq('jsonwebtoken').verify(tok,k.getPublicKey(),{algorithms:['RS256']})},
 'aws-jwt-verify':async doc=>{const {JwtRsaVerifier}=await imp('aws-jwt-verify');const v=JwtRsaVerifier.create({issuer:'https://issuer.test',audience:'api',jwksUri:'https://issuer.test/jwks.json'});v.cacheJwks(JSON.parse(doc));v.verifySync(tok)},
};
for(const d of ['a_control','b1_mezcla_primera','b2_mezcla_ultima','c1_aparte_despues','c2_aparte_antes','z_sin_clave']){
 let r='OK',m='';try{await F[lib](fs.readFileSync(`${FX}/${d}.json`,'utf8'),d)}catch(e){r='FALLA';m=(e.name+': '+e.message).replace(/\n/g,' ').slice(0,160)}
 console.log(['JavaScript',lib,ver,d,r,m].join('|'))}
process.exit(0)
