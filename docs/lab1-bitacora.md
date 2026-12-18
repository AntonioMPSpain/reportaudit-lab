# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Antonio Martinez Pallares
- **Repositorio:** https://github.com/AntonioMPSpain/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.5 LTS (WSL2 sobre Windows) y Python 3.12.3
- **SonarQube Cloud:** Organization Key `antoniompspain` · Project Key `AntonioMPSpain_reportaudit-lab`

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41–42 | Inyección SQL por concatenación directa de cadenas en la consulta (`o'brien_ltd` provoca `sqlite3.OperationalError: near "brien_ltd": syntax error`) | `request.args.get("cliente")` (`app/servicio.py:41`) → parámetro `nombre_cliente` | `cursor.execute(query)` (`app/reporte_auditoria.py:42`) |
| 2 | `convertir_a_pdf` | 50–51 | Inyección de comandos de sistema operativo al concatenar el nombre del archivo en una orden de shell (vulnerable a `;`, `&`, `\|`) | `request.args.get("archivo")` (`app/servicio.py:53`) → parámetro `nombre_archivo` | `os.system(comando)` (`app/reporte_auditoria.py:51`) |
| 3 | `cargar_configuracion` | 33 | Deserialización YAML insegura: usa `yaml.Loader` completo en lugar de `yaml.safe_load`, lo que permite ejecutar código Python arbitrario desde el YAML | Archivo `app/config.yaml` (`ruta_config` en `app/servicio.py:23`) | `yaml.load(f, Loader=yaml.Loader)` (`app/reporte_auditoria.py:33`) |
| 4 | `hash_password_legacy` | 57 | Algoritmo de hash criptográfico débil (MD5), sin sal aleatoria ni factor de coste/iteraciones | Parámetro `password` (`app/reporte_auditoria.py:55`) | `hashlib.md5(password.encode()).hexdigest()` (`app/reporte_auditoria.py:57`) |
| 5 | Constantes globales y `notificar_cliente` | 21–22 y 62 | Credenciales hardcodeadas en el código fuente (`NOTIFICATION_API_KEY` y `SMTP_PASSWORD`, valores `[REDACTED]`) y exposición parcial de la clave en logs | Código fuente (constantes en líneas 21–22) | Historial público de Git y salida de logs `print(...)` en línea 62 |

**Síntoma observado (Paso C.2):** Al solicitar `http://127.0.0.1:8087/reportes?cliente=o'brien_ltd`, el servicio responde `Internal Server Error` (HTTP 500) y la terminal registra `sqlite3.OperationalError: near "brien_ltd": syntax error`, demostrando que un dato del usuario altera la sintaxis de la orden SQL.

**Impacto en el negocio:**
1. **Inyección SQL (`buscar_reportes_cliente`):** Un atacante puede leer reportes confidenciales de otros clientes, modificar o borrar registros de `reportes.db` y provocar caídas del servicio con nombres legítimos con apóstrofo.
2. **Inyección de comandos (`convertir_a_pdf`):** Un atacante puede ejecutar comandos arbitrarios en el servidor con los permisos del servicio, comprometiendo el sistema completo y robando la base de datos o ficheros internos.
3. **YAML inseguro (`cargar_configuracion`):** Si alguien manipula `config.yaml`, puede lograr ejecución remota de código (RCE) al arrancar ReportAudit.
4. **Hash MD5 sin sal (`hash_password_legacy`):** Si se filtran los hashes de contraseñas legadas de clientes, pueden romperse en segundos mediante fuerza bruta o tablas arcoíris, exponiendo cuentas de clientes.
5. **Secretos en el código y en logs (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`):** Cualquiera con acceso al repositorio o a los logs obtiene acceso al servicio de notificaciones y al servidor SMTP de la empresa, pudiendo suplantar correos corporativos o generar costes abusivos.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ (`reporte_auditoria.py:42`) | ✗ | ✗ *(en Problems; taint en servidor)* | ✓ (`pythonsecurity:S3649`) | ✓ (`py/sql-injection`) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ (`reporte_auditoria.py:51`) | ✗ | ✗ *(en Problems; taint en servidor)* | ✓ (`pythonsecurity:S2076`) | ✓ (`py/command-line-injection`) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ (`reporte_auditoria.py:33`) | ✗ | ✗ | ✗ | ✗ | ✓ (`avoid-pyyaml-load`) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ (`reporte_auditoria.py:57`) | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`py/weak-sensitive-data-hashing`) | ✓ (`insecure-hash-algorithm-md5`, `md5-used-as-password`) | n/a |
| H5 Clave de API escrita en el código | ✓ (`reporte_auditoria.py:21,62`) | ✗ | ✗ | ✗ | ✓ (`py/clear-text-logging-sensitive-data`, L62) | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ (`reporte_auditoria.py:22`) | ✓ (`python:S2068`) | ✓ (`python:S2068`, `secrets:S7552`) | ✓ (`secrets:S7552`, `python:S2068`) | ✗ | ✗ | ✗ |

**Conclusión de la matriz** (Parte K): Ninguna herramienta automatizada detectó los 6 hallazgos por sí sola. SonarQube Cloud y CodeQL destacaron en *taint analysis* entre archivos (H1 y H2), pero ninguno vio la deserialización YAML insegura (H3), que solo detectó Semgrep (además de la auditoría manual). En secretos, SonarQube detectó `SMTP_PASSWORD` (H6), CodeQL detectó el log en claro de `NOTIFICATION_API_KEY` (H5), y Trivy/Semgrep no reconocieron las credenciales al no seguir formatos de proveedores conocidos. Por eso un pipeline profesional aplica **defensa en profundidad** combinando varios motores complementarios junto con revisión humana.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`flask==3.0.0`, `pyyaml==6.0.3`) |
| Componentes Python en el SBOM | 9 (`blinker`, `click`, `colorama`, `flask`, `itsdangerous`, `jinja2`, `markupsafe`, `pyyaml`, `werkzeug`) — 7 son transitivas |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 `github-action` (`actions/checkout@v6`, `SonarSource/sonarqube-scan-action@v7`, `github/codeql-action/init@v4`, `github/codeql-action/analyze@v4`), procedentes de `.github/workflows/cadena-suministro.yml` |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | `CycloneDX` `1.7` (`docs/evidencias/sbom.cyclonedx.json`) |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2024-34069` / `GHSA-2g68-c3qc-8985` | High | 3.0.3 | No: afecta al depurador interactivo; `app/servicio.py:64` fija `debug=False`. | Documentado con VEX + actualizar con Dependabot |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2024-49766` / `GHSA-f9vj-2wh5-fj8j` | Medium | 3.0.6 | No: `safe_join` en Windows; ReportAudit corre en Linux y no sirve ficheros con `safe_join`. | Actualizar con Dependabot (coste bajo) |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2024-49767` / `GHSA-q34m-jh98-gwm2` | Medium | 3.0.6 | No: agotamiento de recursos al parsear formularios `multipart/form-data`; ReportAudit solo recibe `GET`. | Actualizar con Dependabot (coste bajo) |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2025-66221` / `GHSA-hgf8-39gv-g3f2` | Medium | 3.1.4 | No: DoS por nombres de dispositivo de Windows en `safe_join`; no aplica en Linux ni se usa `safe_join`. | Actualizar con Dependabot (coste bajo) |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2026-21860` / `GHSA-87hc-h4r5-73f7` | Medium | 3.1.5 | No: `safe_join` con nombres de dispositivo Windows; no se usa `safe_join`. | Actualizar con Dependabot (coste bajo) |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2026-27199` / `GHSA-29vq-49wr-vm6x` | Medium | 3.1.6 | No: `safe_join` con nombres de dispositivo Windows; no se usa `safe_join`. | Actualizar con Dependabot (coste bajo) |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | `CVE-2026-102598` / `GHSA-g6x2-hccm-hh4m` | Medium | 3.1.9 | No: `safe_join` en rutas de dispositivo Windows; no se usa `safe_join`. | Actualizar con Dependabot (coste bajo) |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | `CVE-2024-22195` / `GHSA-h5c8-rqwp-cp95` | Medium | 3.1.3 | No: filtro `xmlattr` en plantillas; ReportAudit no renderiza plantillas Jinja2 (responde con `jsonify`). | Actualizar con Dependabot (coste bajo) |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | `CVE-2024-34064` / `GHSA-h75v-3vvj-5mfj` | Medium | 3.1.4 | No: inyección en atributos de `xmlattr`; ReportAudit no renderiza plantillas. | Actualizar con Dependabot (coste bajo) |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | `CVE-2024-56201` / `GHSA-gmj6-6f8f-6699` | Medium | 3.1.5 | No: escape del sandbox de Jinja2 por nombre de plantilla; ReportAudit no usa plantillas. | Actualizar con Dependabot (coste bajo) |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | `CVE-2024-56326` / `GHSA-q2x7-8rv6-6q7h` | Medium | 3.1.5 | No: escape del sandbox de Jinja2; ReportAudit no usa plantillas (`app/servicio.py` usa `jsonify`). | Actualizar con Dependabot (coste bajo) |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | `GHSA-cpwx-vrp4-4pq7` | Medium | 3.1.6 | No: vulnerabilidad en motor de plantillas Jinja2; ReportAudit no renderiza plantillas. | Actualizar con Dependabot (coste bajo) |
| `flask` | 3.0.0 | Directa (`# via -r requirements.in`) | `CVE-2026-27205` / `GHSA-68rp-wp8r-4726` | Low | 3.1.3 | No: caché inadecuada de cookies de sesión; ReportAudit no usa sesiones ni `session` de Flask. | Actualizar con Dependabot (coste bajo) |

**Comparación con Dependabot** (Parte I): Aunque `dependabot.yml` está activo en `main` (PR #17), los cuatro interruptores de seguridad están habilitados en *Settings → Advanced Security* y Dependency Graph indexó los 14 paquetes (incluidos `flask 3.0.0`, `werkzeug 3.0.1` y `jinja2 3.1.2`), GitHub no llegó a generar alertas automáticas de `pip` durante la sesión (sí abrió PRs de actualización para `github-actions`). Por ello, siguiendo el Plan B de la guía (pág. 68), se actualizaron las dependencias mediante `pip-compile --upgrade` tras verificar con Grype y Trivy las 13 vulnerabilidades.

**Documento VEX:** [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json) — declara `not_affected` (`vulnerable_code_not_in_execute_path`) para `CVE-2024-34069` (`pkg:pypi/werkzeug@3.0.1`) porque el depurador interactivo está desactivado explícitamente con `debug=False` en `app/servicio.py:64`.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (3 blocking) | 0 (Passed) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 (1 Critical, 3 High) | 0 (4 cerradas como Fixed) |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 (3 Blocker, 2 High, 1 Medium — incl. CSRF en `servicio.py`) | 0 en `app/reporte_auditoria.py` (1 en `app/servicio.py`: CSRF) |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 (1 High, 11 Medium, 1 Low) | 0 (No vulnerabilities found) |
| Alertas abiertas de Dependabot | 0 (no generadas automáticamente; 13 CVEs verificados con Grype/Trivy) | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **Qué vive en Windows, Ubuntu (WSL2) y GitHub, y por qué se trabaja en Ubuntu:** En Windows tengo VS Code (la interfaz), el navegador donde abro GitHub, SonarQube Cloud y `127.0.0.1:8087`, el `.zip` descargado y el Word de capturas. En Ubuntu (WSL2) está el proyecto entero (`~/reportaudit-lab`), el entorno virtual `venv`, Python 3.12, Git, `gh`, `pre-commit` y las herramientas de `tools/` (Syft, Grype y Trivy). En GitHub vive el repositorio público, los Issues, los Pull Requests, la protección de `main`, GitHub Actions, CodeQL y Dependabot. Se trabaja en Ubuntu porque casi todas las herramientas de seguridad y los servidores de GitHub Actions usan Linux, así lo que funciona en mi terminal se comporta igual en el pipeline (y además en `/mnt/c/...` iría mucho más lento y daría problemas de permisos).
2. **Dependencia directa vs. transitiva:** Una dependencia directa es la que el equipo decide instalar y apunta en `requirements.in`, como `flask==3.0.0` (que en `requirements.txt` sale con `# via -r requirements.in`). Una dependencia transitiva es la que viene arrastrada por otra librería sin que nosotros la hayamos pedido; por ejemplo, en mi `sbom.cyclonedx.json` aparecieron 9 paquetes de Python aunque solo pedimos 2: `werkzeug==3.0.1` y `jinja2==3.1.2` venían con `# via flask`, y justo ahí estaban la mayoría de las 13 vulnerabilidades.
3. **Qué son *source* y *sink* (con ejemplo real):** El *source* es el punto donde entra un dato externo que controla el usuario, y el *sink* es el punto peligroso donde ese dato se usa en una operación sensible. En ReportAudit, el parámetro `cliente` entra en `app/servicio.py:41` con `request.args.get("cliente", "")` (*source*), pasa a `buscar_reportes_cliente(cliente)` y acababa concatenado dentro de la consulta SQL que ejecuta `cursor.execute(query)` en `app/reporte_auditoria.py:42` (*sink*).
4. **Por qué `o'brien_ltd` rompía la consulta y demostraba SQL Injection:** En el código original la consulta se montaba pegando texto: `"SELECT * FROM reportes WHERE cliente = '" + nombre_cliente + "'"`. El apóstrofo de `o'brien_ltd` cerraba la comilla antes de tiempo y dejaba `brien_ltd'` suelto como si fuera sintaxis SQL, causando `sqlite3.OperationalError: near "brien_ltd": syntax error`. Eso demuestra que los datos del usuario se estaban mezclando con las órdenes SQL, así que alguien con mala intención podría inyectar sus propios comandos SQL; la solución fue usar una consulta parametrizada con `?`.
5. **Qué aporta Semgrep en `pre-commit` y por qué no basta por sí solo:** El hook de Semgrep actúa en mi propio ordenador justo al hacer `git commit`, antes de que el código salga a GitHub, bloqueando el commit si encuentra fallos (por ejemplo, nos frenó un commit de prueba en `app/reporte_auditoria.py` por el YAML inseguro y el MD5). Sin embargo no basta por sí solo porque solo existe en la copia local de quien haya ejecutado `pre-commit install` y alguien podría saltárselo con `--no-verify`; por eso hace falta también el pipeline obligatorio en la nube (SonarQube Cloud y CodeQL).
6. **Por qué las herramientas no detectaron lo mismo:** No es un fallo de las herramientas, sino que cada motor analiza de una forma distinta y tiene reglas diferentes. En mi matriz se ve muy claro: SonarQube Cloud y CodeQL hicieron *taint analysis* entre archivos y pillaron las inyecciones SQL y de comandos (H1 y H2), pero ninguno vio `yaml.load` (H3), que solo detectó Semgrep. Con los secretos pasó igual: SonarQube vio `SMTP_PASSWORD` (H6), CodeQL detectó el log en claro de `NOTIFICATION_API_KEY` (H5), y Trivy/Semgrep no los vieron porque no siguen formatos de proveedores conocidos. Por eso no se puede depender de una sola herramienta.
7. **Por qué el PR de código no cerró lo de Dependabot ni al revés:** Porque son dos categorías distintas de problemas. Mi PR de auditoría (`PR #20`) arregló vulnerabilidades SAST y secretos en mi propio código (`app/reporte_auditoria.py`), que es lo que revisan CodeQL y SonarQube. En cambio, las vulnerabilidades SCA (Dependabot, Grype y Trivy) estaban en versiones antiguas de librerías de terceros en `requirements.txt` (`flask`, `werkzeug`, `jinja2`), así que solo se cerraron cuando actualizamos `requirements.in` y `requirements.txt` en el `PR #21`.
8. **Diferencia entre borrar un secreto del código y corregir el problema de verdad:** Si solo borras la línea donde estaba `NOTIFICATION_API_KEY` o `SMTP_PASSWORD` y haces un commit nuevo, el valor antiguo sigue guardado para siempre en los commits anteriores del historial de Git (y al ser un repositorio público cualquiera puede verlo con `git log -p`). Corregirlo de verdad implica dos cosas: sacar las credenciales a variables de entorno y **rotar/revocar** las claves antiguas en el proveedor para que dejen de valer.
9. **Qué resuelve un documento VEX frente a simplemente ignorar una alerta:** Si solo silencias una alerta, nadie sabe dentro de unas semanas por qué se descartó ni si sigue aplicando tras cambios en el código. Un VEX deja la decisión documentada, fechada, firmada por un autor y con una justificación verificable. En mi `docs/evidencias/reportaudit.openvex.json` declaré `not_affected` (`vulnerable_code_not_in_execute_path`) para `CVE-2024-34069` en `pkg:pypi/werkzeug@3.0.1`, explicando que afecta al depurador interactivo de Werkzeug y en `app/servicio.py:64` el servicio arranca con `debug=False`. Aun así actualizamos Werkzeug después porque el coste era bajo.
10. **Qué comprueba el instalador de herramientas y qué no puede garantizar (caso Trivy 2026):** El script `scripts/instalar_herramientas.py` descarga una versión fija (no la última), calcula el SHA-256 del archivo descargado y lo compara con el `checksums.txt` oficial; si no coinciden, se detiene y no instala nada, evitando descargas corruptas o modificadas por el camino. Lo que no puede garantizar por sí solo es que la propia publicación oficial no haya sido comprometida por un atacante (como ocurrió con Trivy en marzo de 2026), porque en ese caso el hash publicado también correspondería al archivo malicioso; por eso además se fijan versiones revisadas y en entornos muy estrictos se verifican firmas criptográficas.
11. **Por qué el código actual está limpio para Gitleaks y su historial no, y qué cierra el riesgo:** Porque en la Parte M sacamos `NOTIFICATION_API_KEY` y `SMTP_PASSWORD` de `app/reporte_auditoria.py` y las pasamos a variables de entorno, así que `gitleaks dir app` da 0 hallazgos. Pero Git guarda todos los commits anteriores, y en el commit inicial `63873822` las dos claves siguen existiendo, por eso `gitleaks git .` las sigue encontrando. Borrar la línea no cierra el riesgo porque cualquiera puede leer commits pasados; lo que cierra el riesgo de verdad es **rotar/revocar las credenciales** en sus proveedores para que esos valores antiguos dejen de funcionar.
12. **Por qué no se exigió `pip-audit` desde la Parte G (idea de *ratchet*):** Porque en la Parte G `requirements.txt` todavía tenía las versiones vulnerables de `flask`, `werkzeug` y `jinja2`. Si hubiéramos hecho obligatorio `SCA - pip-audit` en la Parte G, habría fallado en rojo y no habríamos podido fusionar ni el PR de Semgrep, ni el de Dependabot, ni el de correcciones de código. Eso es el *ratchet* (trinquete): primero limpiamos las dependencias en el Paso M.5 y solo cuando la casa está limpia cerramos la puerta en la Parte P para impedir volver atrás.
13. **Diferencia entre una alerta de Dependabot y el check obligatorio `SCA - pip-audit`:** Dependabot vigila el repositorio, te avisa de que hay vulnerabilidades y te propone un PR automático para actualizar, pero no bloquea que alguien fusione otro PR con dependencias vulnerables. En cambio, `SCA - pip-audit` como check obligatorio en la protección de `main` actúa como una puerta dura: si un PR introduce o deja una dependencia vulnerable (como comprobamos en el Draft PR #25 con `werkzeug 3.0.1`), el check se pone en rojo y GitHub impide fusionar.
14. **Por qué un investigador debe usar el canal privado y no un Issue, y papel de `SECURITY.md`:** Si un investigador abre un Issue público en un repositorio público contando cómo explotar un fallo, cualquier atacante lo ve antes de que el equipo haya podido preparar y publicar el parche (divulgación prematura). El canal privado (*Private vulnerability reporting*) permite analizar y corregir el fallo en secreto antes de publicarlo. `SECURITY.md` sirve como guía oficial visible para cualquiera: indica qué versiones tienen soporte y hasta cuándo (5 años para `1.x`, art. 13.8 CRA), el enlace al canal privado, los plazos de respuesta/divulgación (3/10/90 días), la cláusula *safe harbour* y cómo verificar las releases.
15. **Qué demuestra `gh attestation verify` y qué no, y por qué no basta `SHA256SUMS`:** `gh attestation verify` comprueba mediante las firmas de Sigstore que el archivo `reportaudit-1.0.0.tar.gz` fue generado exactamente por el workflow `.github/workflows/publicar-version.yml` en mi repositorio y para la etiqueta `v1.0.0`, y que no ha sido alterado (por eso `alterado.tar.gz` falló con 404). Sin embargo, **no demuestra que el código sea seguro** ni que esté libre de bugs (eso depende de los checks SAST/SCA y revisiones). `SHA256SUMS` por sí solo no basta porque solo detecta descargas corruptas: si un atacante sustituye tanto el `.tar.gz` como el archivo `SHA256SUMS` en un espejo o en la Release, las huellas cuadrarían; en cambio no puede falsificar la firma criptográfica de Sigstore emitida a mi workflow.
16. **Scorecard da un 0 en `Maintained`: ¿es un problema de seguridad? Qué enseña sobre métricas:** No es un problema de seguridad; Scorecard pone un 0 en `Maintained` únicamente porque el repositorio tiene menos de 90 días de vida (se creó esta semana para el laboratorio). Me enseña que una puntuación automática nunca es una certificación ni se debe leer a ciegas: hay que mirar el motivo de cada check y su contexto para saber qué mejorar de verdad (por ejemplo, fijar acciones por hash en `Pinned-Dependencies`) y qué es simplemente una limitación de la métrica.
17. **Comparación del expediente CRA (Parte T) con la respuesta B5 de la Práctica 2:** En la Práctica 2 describimos sobre el papel qué prácticas y herramientas cumplirían cada punto del Anexo I de la CRA; ahora en `docs/cra/expediente-evidencias.md` todas esas evidencias técnicas existen de verdad con enlaces públicos y comandos concretos para que un tercero las verifique sin fiarse de mí (checks en verde, SBOM CycloneDX atestado, VEX, `SECURITY.md`, borrador GHSA, Release `v1.0.0` firmada con Sigstore y Scorecard). Lo que sigue sin existir porque no es parte técnica de este repositorio es la documentación legal/regulatoria: la evaluación formal de riesgos, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 + cierre manual |
| #5 | Remediate the findings of the security audit | PR #20 |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #23 |
| #9 | Make SCA and secret scanning required checks on main | PR #24 + Draft PR #25 (cerrado sin fusionar) + cierre manual |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #26 + borrador `GHSA-9g9j-xxmq-qhcp` + cierre manual |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR #27 + Release `v1.0.0` verificada + cierre manual |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #28 |
| #13 | Build the CRA evidence index | PR #29 (`docs/expediente-evidencias`) |

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 (`no leaks found`) | Ninguno |
| Historial, reglas por defecto | `gitleaks git .` | 1 (`NOTIFICATION_API_KEY`, regla `generic-api-key`) | `63873822` (importación Parte A) |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (`NOTIFICATION_API_KEY` L21 y `SMTP_PASSWORD` L22, regla `reportaudit-hardcoded-credential`) | `63873822` (importación Parte A) |
| Historial, tras `.gitleaksignore` | `gitleaks git . -c .gitleaks.toml` | 0 (`no leaks found`) | Los 2 de `63873822` ya rotados están en baseline |

El código actual está limpio porque en la Parte M quitamos las credenciales de `app/reporte_auditoria.py` y las pasamos a variables de entorno; pero Git guarda todos los commits antiguos, así que el commit inicial `63873822` sigue teniendo esas dos líneas intactas en el historial. Por eso, borrar la línea en el código por sí solo **no** cierra el riesgo: lo que cierra el riesgo de verdad es **rotar/revocar las credenciales** en sus proveedores para que los valores del historial ya no sirvan. Además, añadir los dos fingerprints a `.gitleaksignore` no desactiva la regla: solo marca esos dos hallazgos antiguos ya rotados como conocidos, de forma que cualquier secreto nuevo volvería a hacer fallar a Gitleaks.

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (`test/puerta-sca`) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | Verde (`Passed`) — no se tocó código en `app/` |
| SAST - CodeQL | Sí | Verde (`Passed`) — sin alertas nuevas |
| SCA - pip-audit | Sí | **Rojo (`Failed`)** — detectó `werkzeug 3.0.1` vulnerable y bloqueó el PR |
| Secretos - Gitleaks | Sí | Verde (`Passed`) — sin secretos nuevos en los commits |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub): `antoniompucam`
- Identificador del borrador de aviso (GHSA-…): `GHSA-9g9j-xxmq-qhcp` (estado *Draft*, sin CVE ni publicación)
- Severidad y vector CVSS: `High (8.6)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L`
- CWE: `CWE-89` (SQL Injection)
- Versiones afectadas / versión corregida: `< 1.0.0` / `1.0.0`

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK` y `reportaudit-sbom.cdx.json: OK` (`079b97c3...`) |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo AntonioMPSpain/reportaudit-lab` | `Verification succeeded!` (workflow `.github/workflows/publicar-version.yml`, tag `refs/tags/v1.0.0`) |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo AntonioMPSpain/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | `Verification succeeded!` (SBOM CycloneDX vinculado al paquete `079b97c3...`) |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo AntonioMPSpain/reportaudit-lab` | **Falló** (esperado): la huella cambió a `8eea4a57...` y GitHub devolvió `HTTP 404: Not Found` (sin atestación válida) |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | **7.0 / 10** | Destacan con 10/10 `Security-Policy`, `Token-Permissions`, `Dependency-Update-Tool`, `Vulnerabilities`, `Binary-Artifacts` y `Dangerous-Workflow`; 9/10 en `Code-Review`, `SAST` y `CI-Tests`; 8/10 en `Signed-Releases` |
| `Maintained` | 0 / 10 | El repositorio tiene menos de 90 días de antigüedad porque se creó en esta práctica; no indica que sea inseguro, solo que es reciente |
| `Pinned-Dependencies` | 0 / 10 | Las acciones de GitHub Actions usan etiquetas de versión (`@v6`, `@v4`, etc.) en vez de hashes SHA de commit de 40 caracteres (reto opcional S.3) |
| `License` | 0 / 10 | El repositorio no tiene archivo `LICENSE` al tratarse de un servicio interno de auditoría de prácticas |
| `Fuzzing` | 0 / 10 | El proyecto no tiene integrado un fuzzer automático (como OSS-Fuzz o ClusterFuzzLite) |
| `CII-Best-Practices` | 0 / 10 | No está registrado en el programa de insignias OpenSSF Best Practices *(además `Branch-Protection` aparece sin datos `-1` porque con reglas clásicas Scorecard necesita un token de administrador que no se debe crear)* |

**Interpretación (Punto de control S):** Para elegir una dependencia de código abierto me parece muy útil fijarse en `Vulnerabilities`, `Security-Policy`, `Dependency-Update-Tool` y `Code-Review`, porque muestran si el proyecto mantiene al día sus parches y revisa sus cambios. En cambio, `Maintained` (o `Contributors`) puede ser muy engañoso si se lee sin contexto: a ReportAudit le da un 0 simplemente por haberse creado hace unos días, no porque esté abandonado ni porque tenga fallos de seguridad.

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

**Comparación con la respuesta B5 de la Práctica 2:** En la Práctica 2 relacionamos en teoría los requisitos del Anexo I de la CRA con herramientas como SAST, SCA, SBOM, políticas de divulgación y firmas de artefactos. Ahora todas esas evidencias existen de verdad y son verificables por cualquiera en el repositorio: el pipeline obligatorio con 4 checks, los informes de Grype y Trivy a 0 vulnerabilidades, el VEX, `SECURITY.md` con 5 años de soporte y canal privado, el borrador de aviso `GHSA-9g9j-xxmq-qhcp`, la Release `v1.0.0` con SBOM CycloneDX y atestaciones Sigstore, y Scorecard. Lo que sigue sin existir (y queda fuera de este laboratorio técnico) es la parte formal/legal de cumplimiento: la evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.
