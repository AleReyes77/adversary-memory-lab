# Detectors

Every finding id is `<detector>:<key>` and can be accepted in the lab with `accepted:` (see [RECORD-FORMAT.md](RECORD-FORMAT.md#accepted-findings)). Severities are raised one step for a critical defense or a claim reused in reports, and lowered one step for a low-criticality defense.

## Context

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="no-snapshot"></a>`no-snapshot` | The experiment recorded no environment facts (versions, configuration, dependencies). | El experimento no registró hechos del entorno (versiones, configuración, dependencias). |
| <a id="no-defense-version"></a>`no-defense-version` | The snapshot does not say which version of the defense was tested. | El contexto no dice qué versión de la defensa se probó. |
| <a id="missing-dependency-facts"></a>`missing-dependency-facts` | The snapshot omits components the defense depends on. | El contexto omite componentes de los que depende la defensa. |
| <a id="no-invalidators"></a>`no-invalidators` | Nobody declared which changes would make the conclusion false. | Nadie declaró qué cambios harían falsa la conclusión. |
| <a id="invalidator-not-captured"></a>`invalidator-not-captured` | An invalidating fact was declared but not recorded in the snapshot. | Se declaró un hecho invalidante pero no se registró en el contexto. |

## Conditions

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="unrecorded-condition"></a>`unrecorded-condition` | A condition that matters for the defense was not recorded. | No se registró una condición que importa para la defensa. |
| <a id="unknown-condition-value"></a>`unknown-condition-value` | A recorded condition value is not one of the declared values of its dimension. | Un valor de condición registrado no es uno de los valores declarados de su dimensión. |
| <a id="no-threat"></a>`no-threat` | The experiment does not say which threat it simulated. | El experimento no dice qué amenaza simuló. |
| <a id="no-inputs"></a>`no-inputs` | The input data of the experiment (payloads, dataset, corpus) is not described. | No se describen los datos de entrada del experimento (cargas, conjunto de datos, corpus). |

## Evidence

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="no-evidence"></a>`no-evidence` | The result has no evidence attached. | El resultado no tiene evidencia adjunta. |
| <a id="evidence-without-hash"></a>`evidence-without-hash` | Evidence is referenced without a hash, so it can change silently. | La evidencia se referencia sin hash, así que puede cambiar sin que nadie lo note. |
| <a id="no-limitations"></a>`no-limitations` | The experiment declares no limitations. | El experimento no declara limitaciones. |
| <a id="no-metrics"></a>`no-metrics` | A decisive result without numbers. | Un resultado decisivo sin números. |

## Reproducibility

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="weak-reproducibility"></a>`weak-reproducibility` | The experiment cannot be repeated the same way. | El experimento no se puede repetir de la misma forma. |
| <a id="flaky-result"></a>`flaky-result` | Reruns of the experiment did not agree. | Las repeticiones del experimento no coincidieron. |
| <a id="single-run"></a>`single-run` | A result about an important defense that ran only once. | Un resultado sobre una defensa importante que se ejecutó una sola vez. |

## Validity

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="invalidated-evidence"></a>`invalidated-evidence` | A declared invalidating change happened after the experiment. | Ocurrió un cambio invalidante declarado después del experimento. |
| <a id="broken-assumption"></a>`broken-assumption` | An assumption of the experiment is false in the environment now. | Un supuesto del experimento es falso ahora en el entorno. |
| <a id="expired-evidence"></a>`expired-evidence` | The experiment is older than its validity window. | El experimento es más antiguo que su vigencia. |
| <a id="undeclared-drift"></a>`undeclared-drift` | The context changed and nobody declared whether the change matters. | El contexto cambió y nadie declaró si el cambio importa. |
| <a id="unchecked-assumption"></a>`unchecked-assumption` | Assumptions written as prose that no fact can check. | Supuestos escritos en prosa que ningún hecho puede comprobar. |

## Claims

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="claim-contradicted"></a>`claim-contradicted` | A current experiment shows the defense failing inside the claim. | Un experimento vigente muestra la defensa fallando dentro de la conclusión. |
| <a id="claim-overreach"></a>`claim-overreach` | The claim speaks about conditions where it was never demonstrated. | La conclusión habla de condiciones donde nunca se demostró. |
| <a id="claim-stale"></a>`claim-stale` | Every demonstration behind the claim is outdated. | Toda demostración detrás de la conclusión está obsoleta. |
| <a id="claim-unsupported"></a>`claim-unsupported` | No current experiment demonstrates the claim. | Ningún experimento vigente demuestra la conclusión. |
| <a id="claim-weak"></a>`claim-weak` | The claim rests on low-confidence evidence. | La conclusión se apoya en evidencia de baja confianza. |

## Coverage

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="open-failure"></a>`open-failure` | The defense fails today under some conditions. | La defensa falla hoy en algunas condiciones. |
| <a id="contradictory-results"></a>`contradictory-results` | Identical recorded conditions gave different results. | Condiciones registradas idénticas dieron resultados distintos. |
| <a id="untested-threat"></a>`untested-threat` | A threat the defense is meant to stop was never tested. | Nunca se probó una amenaza que la defensa debería detener. |
| <a id="low-pairwise-coverage"></a>`low-pairwise-coverage` | Most pairs of condition values were never tested together. | La mayoría de los pares de valores de condiciones nunca se probaron juntos. |

## Learning

| Detector | What it finds | Qué encuentra |
| --- | --- | --- |
| <a id="regression"></a>`regression` | A change turned a defense that held into one that fails. | Un cambio convirtió una defensa que resistía en una que falla. |
| <a id="learned-sensitivity"></a>`learned-sensitivity` | Failures concentrate on a fact nobody declared as invalidating. | Las fallas se concentran en un hecho que nadie declaró como invalidante. |
