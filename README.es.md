<p align="center"><img src="docs/assets/logo.svg" width="96" height="96" alt="Logo de Adversary Memory Lab"></p>

<h1 align="center">Adversary Memory Lab</h1>

<p align="center"><b>Una memoria de experimentos de seguridad que recuerda las condiciones exactas en que una defensa resistió o falló,<br>y evita que un resultado se reutilice fuera de ellas.</b></p>

<p align="center">
  <a href="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/ci.yml"><img src="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/codeql.yml"><img src="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-AGPL--3.0--or--later-blue" alt="Licencia: AGPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.18-3c873a" alt="Node >= 22.18">
  <img src="https://img.shields.io/badge/dependencias%20en%20ejecuci%C3%B3n-0-success" alt="Cero dependencias en ejecución">
</p>

<p align="center"><a href="README.md">Read in English</a></p>

---

Una prueba de seguridad produce un resultado: **prueba superada**. Meses después alguien la reutiliza —en un informe
PCI, en la aprobación de una versión, en un informe a la junta— creyendo que sigue siendo válida. Pero el resultado
perdió su contexto: el WAF se actualizó, cambió el conjunto de reglas, la prueba solo usó HTTP/1.1, el balanceador
ahora confía en cualquier `X-Forwarded-For`, las cargas nunca incluyeron codificación Unicode.

Adversary Memory Lab guarda **las condiciones junto con el resultado** y juzga cada resultado pasado contra el
presente. Construye un mapa de conocimiento por defensa:

> *Esta defensa funcionó en estas condiciones, falló bajo estas otras y todavía no ha sido evaluada ante estos escenarios.*

No es una base de datos de pruebas. Es una **memoria de validez**: te dice cuándo una conclusión se está
reutilizando fuera de las condiciones en las que fue demostrada.

![Informe HTML de Adversary Memory Lab](docs/assets/report.png)

## Qué hace

| | |
| --- | --- |
| **Registra el contexto completo** | Cada experimento guarda la defensa y su versión (un contexto con los hechos del entorno), las condiciones de prueba, los datos de entrada, supuestos comprobables, métricas, evidencia con SHA-256, limitaciones, reproducibilidad y **los cambios que lo invalidarían**. |
| **Juzga cada resultado contra el presente** | `vigente`, `desviado` (algo cambió y nadie dijo si importa), `vencido`, `invalidado` (ocurrió un cambio declarado o un supuesto ya no se cumple), `sin contexto` o `reemplazado`, con una confianza transparente. |
| **Mapea condiciones** | Para cada defensa, cada combinación de condiciones: resistió, falló, contradictorio, resistió antes (ya no vale), nunca evaluado, más la cobertura por pares. |
| **Audita conclusiones** | "El WAF bloquea la inyección SQL" habla de *todas* las codificaciones y protocolos. La auditoría dice exactamente qué combinaciones están demostradas hoy, cuáles nunca lo estuvieron, qué pruebas dejaron de contar y dónde se está reutilizando la conclusión. |
| **Responde antes de reutilizar** | `reuse EXP-031 --env staging` → *no reutilizable: ruleset crs-4.0 → crs-4.1 (cambio invalidante declarado)*, con las condiciones exactas en que se demostró. |
| **Responde antes de cambiar** | `impact --set edge-waf.version=5.1.0` → qué experimentos y conclusiones invalida la actualización y qué repetir después. |
| **Aprende cómo fallan las defensas** | Condiciones de falla, interacciones entre dos condiciones, hechos del entorno en que se concentran las fallas, regresiones y correcciones entre versiones, variables ocultas detrás de resultados contradictorios. |
| **Planifica los próximos experimentos** | Primero las repeticiones que recuperan conclusiones, luego un plan de pruebas por pares orientado hacia las condiciones donde la defensa ya se rompió. |
| **Hace crecer la memoria con seguridad** | `record` escribe un experimento nuevo con el entorno capturado solo; `run` ejecuta *tu* comando de prueba, convierte su código de salida en un resultado y guarda su salida como evidencia con hash. |

## Inicio rápido

```bash
git clone https://github.com/AleReyes77/adversary-memory-lab.git
cd adversary-memory-lab
npm ci && npm run build

node packages/cli/dist/main.js analyze examples/edr-laboratorio.yaml --lang es   # el ejemplo en español
node packages/cli/dist/main.js analyze examples/checkout --lang es               # el ejemplo principal
node packages/cli/dist/main.js analyze examples/checkout --lang es --out informe.html
```

Vincula el comando una vez con `npm link -w packages/cli` para usar `adversary-memory` (o el corto `aml`) en
cualquier carpeta. `adversary-memory init mi-lab --lang es` crea un laboratorio inicial comentado en español.

### Lo que dice el ejemplo

```
3 de 4 conclusiones van más allá de lo demostrado hoy (2 reutilizadas en informes o aprobaciones); 1 contradicha
por fallas vigentes. Solo 4 de 11 experimentos siguen vigentes en “Production” (4 invalidados, 1 vencido,
1 desviado y 1 sin contexto).

EXCEDE LO DEMOSTRADO  “The WAF blocks SQL injection against checkout”  [waf-blocks-sqli]
  ████████░░░░░░░░░░░░ 38% demostrado (3/8) · reutilizada en: PCI DSS 2026 assessment, Q4 board security update
    · Nunca demostrado con encoding=double-url | unicode.
    · Nunca demostrado en conjunto: encoding=url + channel=http2.
    · EXP-2026-031 ya no cuenta: Invalidado: edge-waf.version 4.3.0 → 5.0.0 y edge-waf.config.ruleset
      crs-3.3 → crs-4.0.
```

## Comandos

| Comando | Pregunta que responde |
| --- | --- |
| `analyze <lab>` | Todo: conclusiones, mapa de condiciones, experimentos, aprendizajes, próximos experimentos, hallazgos. |
| `map <lab> [--defense id]` | ¿Dónde resistió, falló o nunca se probó cada defensa, juzgado contra hoy? |
| `audit <lab>` | ¿Cada conclusión está demostrada en las condiciones de las que habla? (sale con 1 si no; puerta de CI) |
| `experiments <lab>` | ¿Qué resultados siguen contando y por qué no los demás? |
| `reuse <lab> <experimento\|conclusión>` | ¿Puedo reutilizar este resultado allá (`--env`, `--set hecho=valor`)? ¿En qué condiciones se demostró? |
| `impact <lab> --set hecho=valor` | ¿Qué invalidaría este cambio? ¿Qué hay que repetir después? |
| `lessons <lab>` | ¿Cómo fallan estas defensas? |
| `next <lab>` | ¿Qué deberíamos probar ahora? |
| `record <lab> --defense … --result …` | Escribir un experimento nuevo con su contexto capturado. |
| `run <lab> --defense … -- <comando>` | Ejecutar mi prueba, registrar el resultado y guardar su salida como evidencia. |
| `init`, `validate`, `explain` | Laboratorio inicial, revisar registros, explicar detectores y reglas de validez. |

Opciones comunes: `--env`, `--set hecho=valor`, `--as-of`, `--lang en|es`, `--format text|md|json|html|sarif`,
`--out`, `--fail-on`, `--plugin`, `--verbose`. Códigos de salida: `0` bien · `1` umbral alcanzado, conclusión no
demostrada o resultado no reutilizable · `2` error de uso o de registros.

## Un registro

```yaml
id: E-05
titulo: Lectura directa de memoria con la versión 8.4.2
defensa: edr-credenciales
fecha: 2026-11-28
amenaza: volcado-de-credenciales
tecnica: T1003.001
condiciones: { variante: lectura-directa, privilegio: admin }   # de lo único que puede dar fe
resultado: fallo
metricas: { intentos: 10, detectados: 2 }
contexto:                                                         # lo que permite juzgarlo después
  edr: { version: "8.4.2", config: { modo: bloqueo, consulta_nube: activa } }
supuestos:
  - { texto: La protección de LSASS está activa, hecho: edr.config.proteccion_lsass, espera: activa }
evidencia:
  - { tipo: informe, ref: informes/e-05.html, sha256: 231a07ac… }
limitaciones: [Una sola estación de prueba]
reproducibilidad: { nivel: script, script: purpura/lsass.ps1, repeticiones: 3, consistente: true }
invalida_si: [edr.version@menor]                                  # lo que haría falsa esta conclusión
```

Un laboratorio es un archivo o una carpeta (un archivo por experimento), con claves en inglés o en español. Formato
completo: [docs/RECORD-FORMAT.md](docs/RECORD-FORMAT.md); reglas detrás de cada número:
[docs/VALIDITY.md](docs/VALIDITY.md); los 32 detectores: [docs/DETECTORS.md](docs/DETECTORS.md); diseño:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## En CI

Guarda el laboratorio junto al código (`security/lab/`). En cada pull request que agregue un experimento o cambie un
hecho del entorno, `audit` falla si una conclusión deja de estar demostrada, y el informe SARIF muestra los
hallazgos junto a los archivos de registro. Una ejecución semanal detecta los resultados que simplemente vencieron.
Mira [examples/ci/adversary-memory.yml](examples/ci/adversary-memory.yml); este repositorio aplica la misma puerta
a [examples/healthy.yaml](examples/healthy.yaml).

## Seguridad

Los registros dicen dónde fallan tus defensas y en qué condiciones: mantén privados los laboratorios reales. Los
registros se tratan como entrada no confiable (HTML y Markdown escapados, informe sin scripts con CSP estricta,
caracteres de control eliminados, lector YAML acotado y sin anclas, enlaces simbólicos ignorados). `run` solo ejecuta
el comando que escribes después de `--`, sin shell. Detalles y modelo de amenazas: [SECURITY.md](SECURITY.md).
Protección legal y de autoría: [docs/legal/PROTECCION.es.md](docs/legal/PROTECCION.es.md).

## Open core y licencia

El motor, la CLI y los 32 detectores son código abierto bajo **AGPL-3.0-or-later**. Los importadores desde
plataformas de simulación de ataques y escáneres, la captura continua del entorno y la memoria de equipo son
plugins premium ([docs/OPEN-CORE.md](docs/OPEN-CORE.md)). Licencias comerciales: [LICENSING.md](LICENSING.md). Las
contribuciones requieren el [CLA](CLA.md) y commits firmados ([CONTRIBUTING.md](CONTRIBUTING.md)).
"Adversary Memory Lab" es una marca ([TRADEMARKS.md](TRADEMARKS.md)).

<p align="center"><i>Un resultado sin sus condiciones es un rumor.</i></p>
