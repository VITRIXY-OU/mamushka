# JWK anidadas: la clave nueva dentro de la clave vieja

**Fabiana A. Martinez**, VITRIXY OÜ, Tallinn, Estonia · ORCID 0009-0002-3280-5383\
Versión 0.1, diciembre de 2026 · Experimental · Texto: CC BY 4.0

*Traducción de cortesía. El texto de referencia es el inglés.*

## Resumen

Un emisor puede sumar una clave poscuántica a su lista de siempre si la pone adentro de una entrada con forma de clave clásica. Los lectores que ya existen ven un tipo de clave que conocen y siguen funcionando. Los nuevos abren la entrada y usan la clave de adentro.

En nuestras pruebas, las 72 versiones de bibliotecas que corrimos siguieron verificando tokens RS256 con estas listas. Con la clave poscuántica puesta directamente en `keys`, 27 de las 72 dejaron de funcionar.

Es una propuesta experimental, solo para tokens de identidad. Los tokens de acceso quedan afuera por ahora.

## El problema

Un emisor publica sus claves públicas como un JWK Set en su dirección `jwks_uri`. Cuando suma una clave de un tipo que algunos lectores no conocen, esos lectores rechazan la lista entera, con las claves que todavía podían usar. La [RFC 7517, sección 5](https://www.rfc-editor.org/rfc/rfc7517#section-5), recomienda ignorar las claves que no se entienden, pero no lo obliga.

## La idea

Cada entrada funciona como una mamushka. Por fuera tiene forma de clave clásica. Por dentro lleva la clave que hay que usar.

- **Las claves de siempre** llevan adentro una copia completa de ellas mismas. Se recomienda desde el primer día.
- **Cada clave nueva** tiene su propia entrada y su propio `kid`. En las nuevas es obligatorio.
- **Un tipo de clave futuro** va adentro de una entrada igual. La forma de la lista no vuelve a cambiar.

El lector nuevo hace siempre lo mismo: abre la entrada y usa lo que hay adentro. En la vieja encuentra la vieja y en la nueva encuentra la nueva.

```json
{"keys": [
  {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": "…", "e": "AQAB",
   "current": {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": "…", "e": "AQAB"}},
  {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "Suiu…KXVM", "n": "…", "e": "AQAB",
   "current": {"kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": "Suiu…KXVM", "pub": "…"}}
]}
```

`current` es un nombre provisorio. La [RFC 7517, sección 4](https://www.rfc-editor.org/rfc/rfc7517#section-4), obliga a los lectores a ignorar los datos de una clave que no entienden.

## Reglas para el emisor

1. Conserva las claves de siempre con sus `kid`. Se recomienda poner adentro de cada una una copia completa de ella misma.
2. Suma cada clave nueva en su propia entrada, con un `kid` que no se haya usado nunca. El `kid` es el mismo afuera y adentro.
3. Usa como `kid` de una clave nueva su huella [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638). Es el sello: si cambia la clave, cambia el `kid`.
4. Pone afuera de cada clave nueva una clave clásica recién creada, que no firma nunca nada, y descarta su parte privada apenas la crea. No repite una clave clásica que ya esté en la lista.
5. Publica la clave nueva antes de usarla, idealmente con una anticipación de al menos la edad máxima de las copias que guardan los lectores.
6. Firma con la clave nueva solo para los clientes que la pidieron.
7. Nunca cambia una clave por otra con el mismo `kid`. La única excepción es la clave de afuera de una entrada nueva, que no firma.
8. Nunca publica `current` vacío ni en `null`. Usa un solo nivel: la clave de adentro no lleva otra.
9. Nunca publica material privado, ni afuera ni adentro.
10. Antes de publicar, controla que no se repita ningún `kid` ni ninguna clave de afuera.

## Reglas para el lector

**Los lectores que ya existen** no hacen nada. Leen la clave de afuera e ignoran el dato que no conocen.

**Los lectores nuevos:**

1. Buscan la clave por el `kid` y abren solo esa entrada. No interpretan las demás.
2. Si hay una clave adentro, usan esa. Si está dañada o trae otra adentro, rechazan el token; nunca vuelven a la de afuera. Si no hay nada adentro, es una clave de siempre: la usan solo si su algoritmo es uno de los que aceptan.
3. Controlan el sello: el `kid` tiene que ser la huella de la clave de adentro. La única excepción es una clave de siempre que se lleva a sí misma, que conserva su `kid` histórico.
4. Aceptan solo el algoritmo que pidió el cliente, salvo durante el pase.
5. Guardan una copia de la lista con una edad máxima y la controlan en cada uso, así la copia también se renueva después de un rato sin uso. Si venció y no se puede renovar, rechazan.
6. Vuelven a descargar cuando falta el `kid` o no coincide el algoritmo, con una espera mínima entre esas descargas. Si lo que llega no es un JWK Set, conservan la copia anterior mientras siga vigente.
7. Piden la lista solo por HTTPS, también en los desvíos, con un tiempo límite y un tamaño límite.

## El pase, cliente por cliente

Cada cliente decide cuándo se pasa. Los demás no cambian nada.

1. El emisor suma la entrada con la clave nueva.
2. El cliente actualiza todos los programas que comparten el mismo registro de cliente.
3. El cliente verifica un token de ensayo firmado con la clave nueva. Así las fallas del pase aparecen antes de que alguien dependa de ella.
4. El cliente le pide al emisor que firme con el algoritmo nuevo. Para los tokens de identidad ya existe el dato de registro [`id_token_signed_response_alg`](https://openid.net/specs/openid-connect-registration-1_0.html).
5. Durante un plazo acordado, de al menos lo que vive el token más largo ya emitido, el cliente acepta las dos firmas. La vieja vale solo con las claves de siempre, nunca con la de afuera de una entrada nueva.
6. Cuando termina el plazo, el cliente acepta solo el algoritmo nuevo.

**Cambiar una clave nueva por otra.** El emisor suma otra entrada con un `kid` nuevo, empieza a firmar con ella y saca la anterior cuando vencieron los tokens que firmó. Si la clave fue robada, saca la entrada enseguida.

**Retirar una clave clásica.** Una clave de siempre se saca y se reemplaza como hoy. La de afuera de una entrada nueva se puede cambiar sola: quedan el `kid` y la clave de adentro, y los tokens ya emitidos siguen valiendo.

## Qué probamos

Corrimos 72 versiones de 35 proyectos de bibliotecas en 11 lenguajes, verificando firmas RS256 reales.

| Cómo se publica la clave nueva | Versiones que dejan de funcionar |
| --- | --- |
| Directamente en `keys` | 27 de 72 |
| En una sección aparte del mismo documento | 2 de 72 |
| Adentro de una clave clásica (esta propuesta) | 0 de 72 |

La última fila se mantiene con y sin copias en las claves de siempre, y con la entrada nueva primera o última. Las versiones que ya existen rechazan los tokens firmados con la clave nueva, como se espera; por eso el emisor firma con ella solo para los clientes que la pidieron.

Una lista mal armada igual puede causar fallas. Un `null` en `current` rompió 2 versiones, y una clave clásica repetida y puesta primera rompió otras 2. Las reglas 4 y 8 del emisor salen de esos casos.

### Qué suma la copia en las claves de siempre

Escribimos 30 fallas posibles de lectores y emisores antes de correr la prueba, y después miramos cuándo aparece cada una.

| Cuándo aparece la falla | Con la copia completa | Sin nada |
| --- | --- | --- |
| Antes de que exista la primera clave nueva | 14 | 1 |
| El día que se publica la clave nueva, cuando nadie la usa | 4 | 6 |
| El día que un cliente se pasa | 8 | 15 |
| No se vio en la prueba | 4 | 8 |

La copia adelantó 10 fallas a un momento en que ningún cliente depende de la clave nueva. También hace posibles 2 errores que sin ella no existen. La ganancia necesita lectores que abran siempre la entrada: si la abren recién cuando el cliente pide la clave nueva, se adelantan 3 fallas y no 10.

Las 30 fallas las elegimos nosotros, así que 10 de 30 no es una probabilidad. También medimos formas más livianas; los resultados están en `results/ready-copy.csv`.

### Tamaño

| JWK Set | Bytes |
| --- | --- |
| Tres claves clásicas | 1.252 |
| Las mismas, cada una con su copia | 2.524 |
| Cada entrada ML-DSA-65 nueva suma cerca de | 3.170 |

Una biblioteca muy usada trae de fábrica un tope de descarga de 51.200 bytes. Aceptó tres claves clásicas con 15 entradas nuevas y rechazó la lista con 16.

## Consideraciones de seguridad

- **Abrir la entrada no alcanza.** Mientras un cliente acepte también el algoritmo viejo, pasa un token falsificado con una clave vieja. La seguridad se gana cuando deja de aceptarlo, así que el plazo del pase tiene que ser corto y tener fecha de fin.
- **Los clientes que no se pasan siguen con la protección de hoy.** La propuesta los mantiene funcionando; no los protege de un ataque cuántico.
- **La clave de afuera de una entrada nueva no tiene que firmar nunca.** Si se guardara su parte privada y la robaran, los lectores que ya existen aceptarían tokens falsos firmados con ella. Los nuevos no.
- **Una clave robada puede pasar hasta que se renueva la copia.** La edad máxima de la copia es el tope de ese riesgo.
- **El sello no protege una lista tomada.** Quien controla la lista puede publicar otra clave con su propia huella. El sello detecta a un emisor que cambia una clave y se olvida de cambiar el `kid`.
- **Hay que leer clave por clave.** Un lector que interpreta toda la lista de una vez la puede rechazar por un tipo desconocido adentro de otra entrada.

## Qué no probamos

- Una biblioteca existente como lector nuevo. El único lector nuevo es nuestro ejemplo.
- Servidores de identidad completos. Probamos bibliotecas sueltas.
- C, C++ y las últimas versiones de la biblioteca de Swift.
- Una revisión de seguridad independiente.

## Trabajos relacionados

No encontramos una propuesta igual. La búsqueda no cubrió todos los mensajes de las listas, todos los repositorios de código ni las patentes en profundidad.

| Propuesta | Qué hace | Diferencia |
| --- | --- | --- |
| [De Medeiros](https://datatracker.ietf.org/doc/draft-demedeiros-oidc-crypto-agility/) | El cliente pide las claves por algoritmo | Una lista más chica; el servidor responde distinto a cada pedido |
| [Hardt, OSKAN](https://dickhardt.github.io/oskan/main.html) | Publica las claves nuevas en otra dirección | Separa del todo lo viejo y lo nuevo; dos direcciones para mantener |
| [Campbell](https://datatracker.ietf.org/doc/html/draft-campbell-accept-jwks) | El lector avisa que sabe saltear claves desconocidas | La lista conserva su forma; cada pedido lleva el aviso |
| [Sharma](https://datatracker.ietf.org/doc/html/draft-laxsharma-jose-jwk-set-processing-00) | Obliga a saltear las claves que no se pueden usar | Fija la regla para los lectores futuros; los que ya existen funcionan cuando se actualizan |
| [Madden](https://www.mail-archive.com/jose@ietf.org/msg07398.html) | Sugiere un campo `better_keys` al lado de `keys` | Una sección aparte, no una clave anidada |
| [QAuth](https://github.com/qauth-labs/qauth) | Cada clave vieja dice qué firmas nuevas exigir | La más cercana; la clave nueva no viaja adentro |

Dos puntos de la discusión en las listas también valen acá. El programa que ya existe no recibe ninguna señal de que está atrasado; el emisor sabe qué clientes no pidieron la clave nueva y puede avisarles. Y el dato nuevo es permanente a propósito, para no tener que rediseñar la lista con el próximo algoritmo.

## Consideraciones para IANA

Si la idea avanza, el nombre definitivo del dato necesitaría su lugar en el [registro de parámetros de JSON Web Key](https://www.iana.org/assignments/jose/jose.xhtml).

## Preguntas abiertas

1. ¿Qué nombre definitivo lleva el dato?
2. ¿Cómo pide la clave nueva un servicio que recibe tokens de acceso?
3. ¿Qué edad máxima se recomienda para la copia guardada?
4. ¿Cuándo puede el emisor sacar una clave de afuera que nadie usa?
5. ¿Cómo confirma el emisor el pase? La respuesta con los datos del cliente de la [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) es una opción.

## Código y datos

El ejemplo en Go, sus pruebas y los resultados por versión de biblioteca se publican con este texto. El código es un ejemplo, no una biblioteca de producción: solo verifica la firma.

El código, las pruebas y el texto se prepararon con ayuda de IA, bajo la dirección de la autora.
