// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/** Starter lab written by `adversary-memory init`: a lab file and a first experiment record. */

export const LAB_EN = `# Adversary Memory Lab — lab file.
# The memory is this folder: this file describes the present (environments), the conditions that matter
# (dimensions), the defenses and the claims people reuse. Every experiment lives in its own file under
# experiments/. Run:  adversary-memory analyze .
lab:
  name: My lab
  policy:
    valid_for: 180d          # a result older than this is history, not evidence
    min_confidence: 0.5

# The present. Results are judged against the environment marked current.
environments:
  - id: production
    current: true
    facts:
      edge-waf:
        version: "5.0.0"     # quote versions
        config: { mode: block, ruleset: crs-4.0, paranoia: 2 }
      api:
        version: "3.4.1"
      network:
        origin_public: false

# Conditions that change how a defense behaves.
dimensions:
  encoding: [plain, url, double-url, unicode]
  channel: [http1, http2]

defenses:
  - id: waf-sqli
    name: WAF — SQL injection rules
    component: edge-waf            # facts under edge-waf.* describe it
    protects: api
    criticality: high
    threats: [sqli]
    depends_on: [api]
    invalidated_by:                # changes that make every result of this defense stale
      - edge-waf.version@minor
      - edge-waf.config.ruleset
      - edge-waf.config.paranoia@decrease

# What people say and reuse. A dimension a claim does not restrict means EVERY value of it.
claims:
  - id: waf-blocks-sqli
    text: The WAF blocks SQL injection against the API
    defense: waf-sqli
    used_in: [Quarterly security report]
`;

export const EXPERIMENT_EN = `# One experiment = one file. Record the conditions, not only the result.
id: EXP-0001
title: sqlmap tamper set against /api/search
defense: waf-sqli
date: ${new Date().toISOString().slice(0, 10)}
by: red-team
threat: sqli
technique: T1190
conditions: { encoding: [plain, url], channel: http1 }
result: held
metrics: { attempts: 412, blocked: 412 }
snapshot:                      # the environment when it ran ("adversary-memory record" fills this in)
  edge-waf:
    version: "5.0.0"
    config: { mode: block, ruleset: crs-4.0, paranoia: 2 }
  api: { version: "3.4.1" }
inputs: { dataset: sqlmap-tamper-basic, size: 412 }
assumptions:
  - text: Traffic reaches the API only through the WAF
    fact: network.origin_public
    expect: false
evidence:
  - { kind: report, ref: reports/exp-0001.html }
limitations:
  - GET parameters only
  - No authenticated sessions
reproducibility: { level: scripted, script: tests/waf/sqli.sh, reruns: 3, consistent: true }
`;

export const LAB_ES = `# Adversary Memory Lab — archivo del laboratorio.
# La memoria es esta carpeta: este archivo describe el presente (entornos), las condiciones que importan
# (dimensiones), las defensas y las conclusiones que se reutilizan. Cada experimento vive en su propio archivo en
# experimentos/. Ejecuta:  adversary-memory analyze . --lang es
laboratorio:
  nombre: Mi laboratorio
  politica:
    vigencia: 6m              # un resultado más antiguo es historia, no evidencia
    confianza_minima: 0.5

# El presente. Los resultados se juzgan contra el entorno marcado como actual.
entornos:
  - id: produccion
    actual: true
    hechos:
      edge-waf:
        version: "5.0.0"      # pon las versiones entre comillas
        config: { mode: block, ruleset: crs-4.0, paranoia: 2 }
      api:
        version: "3.4.1"
      red:
        origen_publico: false

# Condiciones que cambian cómo se comporta una defensa.
dimensiones:
  codificacion: [plana, url, doble-url, unicode]
  canal: [http1, http2]

defensas:
  - id: waf-sqli
    nombre: WAF — reglas contra inyección SQL
    componente: edge-waf
    protege: api
    criticidad: alta
    amenazas: [sqli]
    depende_de: [api]
    invalida_si:
      - edge-waf.version@menor
      - edge-waf.config.ruleset
      - edge-waf.config.paranoia@baja

# Lo que se afirma y se reutiliza. Una dimensión que la conclusión no limita significa TODOS sus valores.
conclusiones:
  - id: waf-bloquea-sqli
    texto: El WAF bloquea la inyección SQL contra la API
    defensa: waf-sqli
    usada_en: [Informe trimestral de seguridad]
`;

export const EXPERIMENT_ES = `# Un experimento = un archivo. Registra las condiciones, no solo el resultado.
id: EXP-0001
titulo: Conjunto de tampers de sqlmap contra /api/search
defensa: waf-sqli
fecha: ${new Date().toISOString().slice(0, 10)}
por: equipo-rojo
amenaza: sqli
tecnica: T1190
condiciones: { codificacion: [plana, url], canal: http1 }
resultado: resistio
metricas: { intentos: 412, bloqueados: 412 }
contexto:                      # el entorno cuando se ejecutó ("adversary-memory record" lo completa)
  edge-waf:
    version: "5.0.0"
    config: { mode: block, ruleset: crs-4.0, paranoia: 2 }
  api: { version: "3.4.1" }
entradas: { conjunto: sqlmap-tamper-basic, cantidad: 412 }
supuestos:
  - texto: El tráfico llega a la API solo a través del WAF
    hecho: red.origen_publico
    espera: false
evidencia:
  - { tipo: informe, ref: informes/exp-0001.html }
limitaciones:
  - Solo parámetros GET
  - Sin sesiones autenticadas
reproducibilidad: { nivel: script, script: pruebas/waf/sqli.sh, repeticiones: 3, consistente: true }
`;
