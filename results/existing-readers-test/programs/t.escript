#!/usr/bin/env escript
main(_)->
 application:ensure_all_started(jose), jose:json_module(jose_json_jiffy), FX=os:getenv("FX"), {ok,Tok}=file:read_file(FX++"/token_rs256.txt"),
 {ok,V}=application:get_key(jose,vsn),
 [begin {ok,Doc}=file:read_file(FX++"/"++D++".json"),
  {R,M}=try S=jose_jwk:from_binary(Doc), {jose_jwk,{_,Ks},_,_}=S,
    case [ok||K<-Ks, element(1,catch jose_jwt:verify_strict(K,[<<"RS256">>],Tok))=:=true] of [ok|_]->{"OK",""}; _->{"FALLA","ninguna clave verifica"} end
   catch C:E->{"FALLA",io_lib:format("~p:~0p",[C,E])} end,
  io:format("Erlang|jose|~s|~s|~s|~s~n",[V,D,R,lists:sublist(lists:flatten(M),160)]) end || D<-["a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"]].
