#!/bin/bash
# uso: run_all.sh <carpeta-de-documentos> <carpeta-de-salida>. Supone dependencias ya instaladas.
cd "$(dirname "$0")"; export FX=$(realpath $1); mkdir -p $2; O=$(realpath $2); W=$PWD
python3 -I -m http.server 8899 --bind 127.0.0.1 --directory $FX >/dev/null 2>&1 & S=$!; sleep 1
(cd go; go run . >$O/go.txt 2>/dev/null; cd ../goold; go run . >$O/goold.txt 2>/dev/null) & a=$!
(for v in new old; do (cd net$v; dotnet run 2>/dev/null | grep '^.NET|' >$O/net$v.txt); done) & b=$!
(php t.php phpnew >$O/phpnew.txt; php t.php phpold | grep firebase >$O/phpold.txt
 for x in "jwt 3.5.0" "jwt 2.7.0" "json-jwt 1.17.2" "json-jwt 1.16.0"; do ruby t.rb $x; done >$O/ruby.txt
 perl t.pl >$O/perl.txt; escript t.escript >$O/erlang.txt
 for x in nnew nold; do for l in jose node-jose jwks-rsa aws-jwt-verify; do node t.mjs $W/$x $l; done; done >$O/node.txt) & c=$!
(cd java/old; java -cp target/classes:$(cat cp.txt) T 9.8.1 0.7.9 0.12.3 0.20.0 5.8.0 21.0.0 2>/dev/null >$O/java_old.txt
 cd ../new; java -cp target/classes:$(cat cp.txt) T 10.11.1 0.9.6 0.13.0 0.24.3 x x 2>/dev/null | grep -v '|x|' >$O/java_new.txt
 cd ../x; java -cp target/classes:$(cat cp.txt) X 2>/dev/null >$O/java_x.txt
 cd ../spring; java -cp target/classes:$(cat cp.txt) T 7.2.1 2>/dev/null >$O/java_spring.txt
 cd ../kc; for v in 24.0.5 26.4.7 26.8.4; do java -cp target/classes:$(sed "s/26\.4\.7\/keycloak/$v\/keycloak/g;s/-26\.4\.7\.jar/-$v.jar/g" cp.txt) T $v 2>/dev/null; done >$O/java_kc.txt) & d=$!
(cd rust; V_NEW=12.0.0 V_OLD=9.2.0 V_JK=0.11.1 V_BI=0.8.0 cargo run -q 2>/dev/null >$O/rust.txt
 cd ..; for x in pyjwt==2.8.0 pyjwt==2.15.1 jwcrypto==1.5.0 jwcrypto==1.6.4 authlib==1.2.1 authlib==1.10.0 joserfc==0.9.0 joserfc==1.8.0 python-jose==3.3.0 python-jose==3.5.0; do uv run -q --no-project --with $x --with cryptography --with requests python -W ignore t.py ${x%%=*} 2>/dev/null; done >$O/python.txt
 uv run -q --no-project --with cryptojwt python -W ignore t2.py >>$O/python.txt 2>/dev/null) & e=$!
wait $a $b $c $d $e; kill $S
