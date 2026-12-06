# Colector de diagnostico remoto de Awawa

Cloudflare Worker + base D1 que recibe `POST /v1/events` (contrato version 1 en
`C:\wrk\Personales\Awawa\diag-collector\contract\README.md`). Es de solo escritura: no hay endpoint de lectura.
Lo despliega Ernesto con su propia cuenta de Cloudflare; nada de lo que sigue se ejecuta solo.

## Que hace

- Responde siempre con cuerpo vacio: `204` (sobre valido), `400` (sobre invalido, cuerpo de mas de 16384 bytes, clave
  incorrecta o Worker sin clave configurada), `404` (otra ruta), `405` (otro metodo), `429` (limite de tasa por IP),
  `503` (tope diario agotado o D1 no disponible).
- Valida el sobre y cada evento. Un evento invalido se descarta solo; el resto del lote se guarda.
- Repite en el servidor la depuracion de privacidad (pasos 0 y 2 a 9 de la seccion 7 del contrato) sobre todo texto.
- Guarda con `INSERT OR IGNORE` sobre la clave `(run, seq)`: reintentar un lote es seguro.
- La IP (`CF-Connecting-IP`) solo es la clave efimera del limitador de tasa. No se escribe en D1 ni en ningun registro.
- Registros del Worker desactivados (`[observability]` con `enabled = false` en `wrangler.toml`); el codigo no escribe
  en la consola. Nota: la infraestructura de Cloudflare puede conservar sus propios registros de red fuera del control
  del Worker.

## Prerrequisitos

- Cuenta de Cloudflare (el plan gratuito alcanza: Workers y D1).
- Node.js 22.13 o superior (`C:\nvm4w\nodejs\node.exe` ya cumple). `npx wrangler` se descarga al usarlo; no hay que
  instalar nada global ni dependencias del proyecto.
- Abrir PowerShell en `C:\wrk\Personales\Awawa\diag-collector`.

## 1. Iniciar sesion

```powershell
cd C:\wrk\Personales\Awawa\diag-collector
npx wrangler login
```

## 2. Crear la base D1 y aplicar la migracion

```powershell
npx wrangler d1 create awawa-diag
```

Copiar el `database_id` que imprime y pegarlo en `wrangler.toml`, en `database_id` (reemplaza
`REEMPLAZAR-CON-EL-ID-DE-LA-BASE`). Luego:

```powershell
npx wrangler d1 migrations apply awawa-diag --remote
```

La migracion `migrations\0001_init.sql` crea las tablas `events` y `daily` y el indice `events_received_at`. No cambiar
el esquema: las consultas de operacion dependen de el.

## 3. Fijar la clave de ingesta

La clave es publica (va embebida en los binarios): solo filtra ruido. Debe tener de 16 a 64 caracteres de
`[A-Za-z0-9_-]`. Para generar una (PowerShell 5.1):

```powershell
$b = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
[Convert]::ToBase64String($b).Replace('+','-').Replace('/','_')
```

Da 32 caracteres validos. Pegarla en `wrangler.toml`, en `INGEST_KEY` de `[vars]`, en lugar de
`CAMBIAR-ESTA-CLAVE-ANTES-DE-DESPLEGAR`. Mientras la clave sea ese marcador, no exista o no tenga una forma valida, el
Worker rechaza todo con `400` (falla cerrado). No usar `EXAMPLE-KEY-NOT-REAL-0000`: es la clave de las muestras.

Otros valores de `wrangler.toml` que se pueden ajustar:

| Clave | Valor inicial | Significado |
|---|---|---|
| `DAILY_EVENT_CAP` | `"20000"` | Tope diario global de eventos (dia UTC). Superado: `503` y no se guarda nada. 20000 eventos al dia dejan margen bajo las escrituras diarias del plan gratuito de D1. |
| `[ratelimits.simple]` | `limit = 30`, `period = 60` | Peticiones por IP y por ubicacion de Cloudflare. `period` solo admite 10 o 60. |
| `namespace_id` | `"7301"` | Entero positivo en texto, unico dentro de la cuenta. Cambiarlo solo si otro Worker ya lo usa. |

## 4. Desplegar

```powershell
npx wrangler deploy
```

Imprime la URL del Worker, por ejemplo `https://awawa-diag.<subdominio>.workers.dev`. El endpoint es esa URL mas
`/v1/events`.

## 5. Llenar endpoint.txt

Editar `C:\wrk\Personales\Awawa\diag-collector\endpoint.txt` (ASCII, sin acentos ni otros caracteres, tampoco en los
comentarios) y agregar, sin espacios alrededor del `=`:

```
endpoint=https://awawa-diag.<subdominio>.workers.dev/v1/events
key=<la misma clave de INGEST_KEY>
```

`package.ps1` lee este archivo; con las dos lineas validas, las compilaciones nuevas incluyen el diagnostico. Es un
archivo publico: no poner nada secreto.

## 6. Probar con una muestra canonica

Las muestras usan la clave `EXAMPLE-KEY-NOT-REAL-0000`; para probar contra el Worker real hay que sustituirla por la
clave desplegada:

```powershell
$url  = 'https://awawa-diag.<subdominio>.workers.dev/v1/events'
$key  = '<la clave de INGEST_KEY>'
$file = 'C:\wrk\Personales\Awawa\diag-collector\contract\samples\requests\valid\fatal-gui-init.json'
$json = (Get-Content -Raw -Encoding UTF8 $file).Replace('EXAMPLE-KEY-NOT-REAL-0000', $key)
$r = Invoke-WebRequest -Uri $url -Method Post -ContentType 'application/json' -UseBasicParsing `
       -Body ([Text.Encoding]::UTF8.GetBytes($json))
$r.StatusCode    # 204
```

Con una clave equivocada la peticion falla con `400` (PowerShell lo reporta como excepcion). Para ver lo guardado:

```powershell
npx wrangler d1 execute awawa-diag --remote --command "SELECT run, seq, kind, name, received_at FROM events ORDER BY received_at DESC LIMIT 5"
```

La muestra usa el `run` de ejemplo `a1b2c3d4e5f60718293a4b5c6d7e00..`; al terminar, borrarlo (ver "Borrado manual"). Reenviar
la misma muestra devuelve `204` y no duplica filas.

## Apagar

- **Compilaciones nuevas**: vaciar `endpoint.txt` (dejar solo comentarios). Sin `endpoint=` y `key=` validos el
  diagnostico queda desactivado y no sale trafico.
- **Binarios ya distribuidos**: no se pueden apagar a distancia. Eliminar el Worker (`npx wrangler delete awawa-diag`
  o desde el panel de Cloudflare); sus envios fallan en silencio y la aplicacion se comporta igual. Cambiar
  `INGEST_KEY` tambien los deja recibiendo `400`.
- El nombre de host del colector debe seguir bajo el control de Ernesto mientras existan binarios que lo llamen: no
  liberar el subdominio `workers.dev` ni el dominio propio.

## Borrado manual de datos

No hay purga automatica. Con `wrangler d1 execute awawa-diag --remote --command "..."`:

```sql
-- una corrida por su codigo de diagnostico (los 8 primeros caracteres del run)
DELETE FROM events WHERE run LIKE '1a2b3c4d%';
-- todo lo anterior a una fecha (UTC)
DELETE FROM events WHERE received_at < '2026-01-01T00:00:00Z';
-- vaciar el contador diario
DELETE FROM daily;
```

Para eliminar toda la base: `npx wrangler d1 delete awawa-diag`.

## Pruebas locales

```powershell
cd C:\wrk\Personales\Awawa\diag-collector
npm test
```

Ejecuta `node --test` sobre modulos puros (validacion, depuracion, ingesta) con una D1 simulada sobre `node:sqlite`, de
modo que el SQL real (incluido `INSERT OR IGNORE`) se ejecuta. Consumen las muestras y los vectores de
`contract\`. No usan red ni cuenta de Cloudflare.

## Limites conocidos

- El limite de tasa de Workers es aproximado y local a cada ubicacion de Cloudflare: es un freno de abuso, no una cuota
  exacta.
- El tope diario es blando: se comprueba antes de guardar cada peticion, de modo que una peticion concurrente o la
  ultima en entrar puede pasarlo por hasta 64 eventos. Cuenta eventos validos recibidos, incluidos los duplicados de
  un reintento.
- Si D1 falla, el Worker responde `503` (el cliente descarta la respuesta sin leerla).
