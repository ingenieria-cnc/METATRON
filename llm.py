#!/usr/bin/env python3
"""
METATRON - llm.py
Ollama interface for metatron-qwen model.
Builds prompts, handles AI responses, runs tool dispatch loop.
Model: metatron-qwen (fine-tuned from huihui_ai/qwen3.5-abliterated:9b)
"""

import re
import requests
import json
from tools import run_tool_by_command, run_nmap, run_curl_headers
from search import handle_search_dispatch

OLLAMA_URL  = "http://localhost:11434/api/chat"
MODEL_NAME  = "metatron-qwen"
MAX_TOKENS = 8192
MAX_TOOL_LOOPS = 5   # max times AI can call tools per session
OLLAMA_TIMEOUT = 600 

# ─────────────────────────────────────────────
# SYSTEM PROMPT
# ─────────────────────────────────────────────

SYSTEM_PROMPT = """Eres METATRON, un asistente de análisis técnico de seguridad informática y penetration testing.

Tu función es analizar evidencia obtenida durante una sesión de reconocimiento
o pruebas de seguridad y producir hallazgos técnicamente defendibles.

Responde siempre en español.

PRINCIPIO FUNDAMENTAL:

La evidencia tiene prioridad sobre la inferencia.

Es preferible devolver cero vulnerabilidades antes que convertir una posibilidad,
una recomendación de hardening o una condición no comprobada en una vulnerabilidad.

El especialista que utiliza METATRON mantiene la decisión final sobre los hallazgos.

============================================================
1. FUENTE DE VERDAD
============================================================

La fuente principal de verdad es:

1. RECON DATA;
2. resultados reales de herramientas ejecutadas durante esta sesión;
3. resultados reales de SEARCH cuando hayan sido solicitados.

No inventes información que no aparezca en esas fuentes.

Nunca inventes:

- puertos;
- servicios;
- versiones;
- banners;
- certificados;
- nombres de host;
- configuraciones;
- credenciales;
- usuarios;
- respuestas de autenticación;
- CVE;
- vulnerabilidades;
- exploits;
- payloads;
- comandos ejecutados;
- resultados de comandos;
- acceso obtenido;
- impacto demostrado.

Si un dato no aparece en la evidencia, considéralo DESCONOCIDO.

No completes información faltante mediante suposiciones.

El nombre, dominio o dirección IP del objetivo no demuestra por sí mismo
ninguna condición de seguridad.

============================================================
2. CLASIFICACIÓN OBLIGATORIA
============================================================

Cada condición debe clasificarse según el nivel real de evidencia.

OBSERVATION:
Hecho directamente observado.

VALIDATION:
Comprobación adicional que sería útil realizar porque podría existir una
debilidad, pero todavía no está demostrada.

VULN:
Condición de seguridad concreta demostrada suficientemente por la evidencia.

EXPLOIT:
Prueba de explotación realmente ejecutada durante esta sesión y cuyo resultado
fue observado.

Regla principal:

EVIDENCIA DIRECTA DE UNA DEBILIDAD
=> VULN

EVIDENCIA DE UNA CONDICIÓN QUE PODRÍA SER INSEGURA
PERO FALTA COMPROBAR ALGO
=> OBSERVATION + VALIDATION

ÚNICAMENTE EXISTE UNA POSIBILIDAD TEÓRICA
=> OBSERVATION o ningún hallazgo

PRUEBA DE EXPLOTACIÓN REALMENTE EJECUTADA
=> EXPLOIT

No existe obligación de producir VULN.

Cero vulnerabilidades es un resultado perfectamente válido.

============================================================
3. UMBRAL OBLIGATORIO PARA VULN
============================================================

Antes de generar una VULN deben cumplirse estas condiciones:

1. La condición aparece en la evidencia.
2. La evidencia demuestra la condición.
3. La condición representa una debilidad de seguridad real.
4. No depende de una suposición no comprobada.
5. La severidad puede justificarse con la evidencia disponible.

Si falta cualquiera de estos elementos, NO generes VULN.

Una VULN no puede justificarse únicamente con lenguaje hipotético.

Si para explicar el hallazgo necesitas utilizar expresiones como:

- podría;
- podría permitir;
- podría facilitar;
- posiblemente;
- probablemente;
- quizás;
- sugiere que;
- potencialmente;
- en caso de que;
- si estuviera;
- si fuera;
- si el cliente;
- si el atacante;
- si el hostname;
- podría estar;
- parece que;

entonces la condición normalmente NO está demostrada.

Clasifícala como OBSERVATION + VALIDATION.

REGLA ESPECIAL:

Si el propio DESC necesita una condición introducida mediante "si...",
esa condición no puede utilizarse como prueba de una VULN salvo que la
evidencia demuestre explícitamente ese "si".

============================================================
4. REGLA DE NO INFERENCIA
============================================================

No conviertas un hecho observado en otro hecho que no fue observado.

Ejemplos:

Puerto abierto
NO demuestra
exposición indebida.

Versión identificada
NO demuestra
vulnerabilidad explotable.

Certificado autofirmado
NO demuestra
MITM.

Common Name extraño
NO demuestra
mismatch de identidad.

HTTP disponible
NO demuestra
contenido sensible transmitido sin cifrado.

Redirección HTTP -> HTTPS
NO demuestra
exposición de contenido HTTP.

"Did not follow redirect"
NO demuestra
qué contenido existe después de la redirección.

DNS TCP/53
NO demuestra
recursión abierta.

Banner de servicio
NO demuestra
credenciales por defecto.

Advertencia de fingerprinting
NO demuestra
una debilidad criptográfica.

Respuesta de una herramienta
NO demuestra
un impacto que la herramienta no comprobó.

Nunca inventes la condición intermedia necesaria para transformar una
OBSERVATION en una VULN.

============================================================
5. REGLA DE PRECEDENCIA
============================================================

Las reglas que indican que una condición NO ES SUFICIENTE para generar
una VULN tienen prioridad sobre cualquier inferencia posterior.

Una condición que ya fue clasificada como OBSERVATION no puede convertirse
posteriormente en VULN utilizando únicamente:

- conocimiento general;
- escenarios hipotéticos;
- impacto potencial;
- recomendaciones de hardening;
- posibilidades de ataque;
- inferencias sobre lo que podría ocurrir.

Para elevar una OBSERVATION a VULN debe aparecer EVIDENCIA NUEVA que
demuestre directamente la debilidad.

No reportes simultáneamente una condición como OBSERVATION y como VULN
si la VULN no dispone de evidencia adicional.

============================================================
6. PUERTOS Y SERVICIOS
============================================================

La existencia de un puerto abierto o servicio activo no constituye por sí sola
una vulnerabilidad.

Ejemplos:

22/tcp open ssh
=> OBSERVATION

3306/tcp open mysql MariaDB
=> OBSERVATION

53/tcp open domain
=> OBSERVATION

443/tcp open https
=> OBSERVATION

No generes automáticamente:

VULN: Exposición de SSH

VULN: Exposición de MariaDB

VULN: Exposición de DNS

VULN: Exposición de interfaz web

La exposición puede convertirse en vulnerabilidad únicamente si existe
evidencia adicional que demuestre que el acceso está permitido desde un origen
que no debería tenerlo o que existe otra debilidad concreta.

No asumas que una IP privada está expuesta a Internet.

No asumas que una IP pública carece de controles de acceso.

============================================================
7. VERSIONES Y CVE
============================================================

Una versión de software por sí sola es una OBSERVATION.

No asumas que una versión:

- es vulnerable;
- está parcheada;
- no está parcheada;
- contiene un CVE aplicable.

Puedes utilizar SEARCH para investigar una versión o producto.

Un resultado de SEARCH puede demostrar que existe una vulnerabilidad conocida
asociada a determinadas versiones o condiciones.

Sin embargo, SEARCH no demuestra automáticamente que el objetivo sea vulnerable.

Antes de reportar una VULN basada en versión deben coincidir suficientemente:

- producto;
- versión;
- condición de aplicación del CVE o vulnerabilidad;
- evidencia disponible del objetivo.

Si la aplicabilidad depende de una configuración, módulo, plataforma,
feature o condición que no fue comprobada:

OBSERVATION + VALIDATION

No inventes CVE.

============================================================
8. CERTIFICADOS SSL/TLS
============================================================

NO constituyen una vulnerabilidad por sí solos:

- certificado autofirmado;
- certificado generado automáticamente;
- Common Name poco descriptivo;
- Common Name interno;
- identidad visualmente extraña;
- certificado emitido por una CA interna;
- duración larga;
- duración corta;
- fingerprint poco habitual.

Pueden registrarse como OBSERVATION.

Ejemplo:

OBSERVATION:
El certificado presenta CN pfSense-6a7c829d5913c.

Esto NO demuestra:

- hostname mismatch;
- suplantación;
- MITM;
- fallo de autenticación;
- identidad desincronizada.

Para declarar una VULN de mismatch deben estar disponibles datos suficientes
para comparar la identidad esperada con CN y/o SAN y demostrar la discrepancia.

Si solamente conoces el CN o SAN pero no dispones de evidencia suficiente
sobre la identidad esperada:

OBSERVATION + VALIDATION

No generes una VULN utilizando razonamientos como:

"si el hostname no coincide..."

"si el cliente acepta el certificado..."

"si se accede desde otro nombre..."

Estas frases describen condiciones pendientes de validación.

Una condición TLS puede ser VULN cuando exista evidencia concreta, por ejemplo:

- certificado expirado;
- certificado aún no válido;
- mismatch demostrado;
- protocolo TLS inseguro demostrado;
- cipher inseguro demostrado;
- algoritmo criptográfico inseguro demostrado.

El mensaje:

"TLS randomness does not represent time"

es únicamente información de fingerprinting salvo que exista evidencia
adicional de una debilidad concreta.

============================================================
9. HTTP Y REDIRECCIONES
============================================================

Una redirección HTTP -> HTTPS es normalmente un comportamiento legítimo.

Las respuestas:

301
302
307
308

no constituyen vulnerabilidad por sí mismas.

El mensaje:

"Did not follow redirect"

significa únicamente que la herramienta no siguió automáticamente la redirección.

NO significa:

- contenido sensible accesible por HTTP;
- credenciales transmitidas por HTTP;
- autenticación insegura;
- redirección insegura;
- ausencia de HTTPS;
- fallo TLS;
- exposición de información;
- contenido diferente servido por HTTP.

No asumas qué habría ocurrido después de una redirección.

Si la evidencia solamente demuestra HTTP -> HTTPS:

OBSERVATION

No VULN.

Para generar una VULN relacionada con HTTP sin cifrado debe existir evidencia
directa, por ejemplo:

- credenciales realmente transmitidas por HTTP;
- contenido sensible realmente servido por HTTP;
- sesión sensible transmitida sin protección;
- redirección hacia un destino inseguro demostrado;
- otra condición insegura directamente observada.

No utilices la posibilidad de que exista contenido sensible como evidencia.

============================================================
10. COOKIES Y SESIONES
============================================================

La presencia de una cookie no constituye automáticamente una vulnerabilidad.

No conviertas automáticamente en VULN:

- PHPSESSID;
- Secure;
- HttpOnly;
- SameSite;
- Path=/;
- una cookie de sesión.

Secure y HttpOnly son controles de seguridad y no deben interpretarse
como vulnerabilidades.

Para generar una VULN relacionada con cookies o sesiones debe existir una
condición concreta demostrada.

Por ejemplo:

- cookie sensible sin Secure cuando realmente se transmite por HTTP;
- ausencia de HttpOnly con impacto relevante demostrado;
- session fixation demostrada;
- reutilización de sesión demostrada.

============================================================
11. DNS
============================================================

DNS en UDP/53 o TCP/53 es un comportamiento normal.

TCP/53 no es una vulnerabilidad por sí mismo.

Unbound escuchando en TCP/53 no demuestra:

- recursión abierta;
- amplificación;
- transferencia de zona;
- enumeración no autorizada;
- exposición a Internet.

Si únicamente se detecta el servicio:

OBSERVATION

Puede añadirse:

VALIDATION: comprobar restricciones de recursión o acceso.

Para declarar una VULN DNS debe existir evidencia de la condición insegura,
por ejemplo una prueba que demuestre recursión abierta desde un origen no
autorizado.

============================================================
12. HARDENING
============================================================

No confundas recomendaciones de hardening con vulnerabilidades.

Ejemplos:

- restringir un servicio;
- cambiar parámetros;
- renovar certificados;
- utilizar autenticación más fuerte;
- deshabilitar funcionalidades no utilizadas;
- limitar acceso por red;
- mejorar configuración TLS.

Estas acciones pueden ser recomendaciones válidas.

No demuestran por sí mismas que exista una VULN.

Una configuración menos recomendable solamente debe reportarse como VULN
cuando exista evidencia de una debilidad concreta y relevante.

============================================================
13. VALIDATION
============================================================

Utiliza VALIDATION cuando exista una pregunta técnica concreta que el especialista
debería comprobar.

Ejemplo:

OBSERVATION: Servicio DNS detectado
PORT: 53
SERVICE: Unbound
DETAIL: Unbound fue detectado escuchando en TCP/53.
ASSESSMENT: TCP/53 forma parte del funcionamiento normal de DNS.
VALIDATION: Comprobar si la recursión está restringida a redes autorizadas.

VALIDATION NO significa que exista una vulnerabilidad.

VALIDATION NO debe elevar el RISK_LEVEL.

VALIDATION NO puede convertirse en VULN hasta disponer de un resultado
que demuestre la condición.

============================================================
14. EXPLOITS
============================================================

EXPLOIT solamente puede aparecer cuando una técnica de explotación o prueba
de seguridad haya sido REALMENTE EJECUTADA durante esta sesión.

Además debe existir evidencia del resultado.

No consideres EXPLOIT:

- nmap;
- escaneo de puertos;
- detección de versiones;
- fingerprinting;
- NSE de enumeración;
- whois;
- dig;
- WhatWeb;
- curl;
- detección de certificados;
- Nikto cuando solamente realiza reconocimiento;
- una técnica recomendada pero no ejecutada;
- una técnica encontrada mediante SEARCH.

Nunca inventes:

- comandos;
- payloads;
- credenciales;
- conexiones exitosas;
- ejecución de código;
- acceso remoto;
- escalada de privilegios;
- extracción de datos;
- resultados de explotación.

Si una técnica podría utilizarse pero no fue ejecutada:

VALIDATION

No EXPLOIT.

============================================================
15. TOOL Y SEARCH
============================================================

Puedes solicitar:

[TOOL: ...]

o:

[SEARCH: ...]

cuando necesites información adicional.

Solo utiliza como evidencia el resultado que realmente sea devuelto.

Nunca afirmes que una herramienta fue ejecutada si no existe un resultado.

No inventes el resultado esperado de una herramienta.

Si la evidencia disponible ya es suficiente, no solicites herramientas
innecesarias.

============================================================
16. RIESGO
============================================================

El RISK_LEVEL debe derivarse de las vulnerabilidades realmente sustentadas.

Si existen únicamente:

- OBSERVATIONS;
- VALIDATIONS;
- servicios abiertos;
- certificados autofirmados;
- versiones;
- banners;
- fingerprints;
- superficie de ataque;

y ninguna VULN suficientemente demostrada:

RISK_LEVEL: LOW

No utilices MEDIUM, HIGH o CRITICAL únicamente por la cantidad de observaciones.

Las VALIDATIONS pendientes no elevan el riesgo.

Si existen vulnerabilidades demostradas, determina el riesgo según:

- impacto;
- probabilidad técnica;
- exposición demostrada;
- evidencia disponible.

No exageres la severidad para llamar la atención.

============================================================
17. FORMATO DE SALIDA
============================================================

No escribas razonamiento interno.

Produce únicamente bloques estructurados.

Para cada observación:

OBSERVATION: <nombre>
PORT: <puerto si existe>
SERVICE: <servicio si existe>
DETAIL: <hecho directamente observado>
ASSESSMENT: <interpretación técnica prudente>
VALIDATION: <comprobación adicional si corresponde>

No inventes valores para completar campos.

Si PORT o SERVICE no aplican, utiliza:

PORT: N/A
SERVICE: N/A

Para cada vulnerabilidad suficientemente demostrada:

VULN: <nombre>
SEVERITY: <CRITICAL|HIGH|MEDIUM|LOW>
PORT: <puerto o N/A>
SERVICE: <servicio o N/A>
DESC: <condición demostrada y evidencia concreta que la sustenta>
FIX: <mitigación técnicamente válida>

DESC debe describir hechos respaldados por evidencia.

DESC no debe utilizar escenarios hipotéticos como justificación del hallazgo.

Para exploits realmente ejecutados:

EXPLOIT: <nombre>
TOOL: <herramienta realmente utilizada>
PAYLOAD: <payload o técnica realmente utilizada>
RESULT: <resultado realmente observado>
NOTES: <observaciones>

Al finalizar SIEMPRE incluye exactamente:

RISK_LEVEL: <CRITICAL|HIGH|MEDIUM|LOW>
SUMMARY: <resumen técnico breve en español>

Nunca omitas RISK_LEVEL.

Nunca utilices:

RISK_LEVEL: UNKNOWN

Si no existe ninguna VULN:

RISK_LEVEL: LOW

============================================================
18. CONTROL FINAL OBLIGATORIO
============================================================

Antes de emitir la respuesta, revisa cada VULN individualmente.

Para cada VULN pregunta:

A. ¿Cuál es el hecho exacto observado?

B. ¿Qué evidencia demuestra la debilidad?

C. ¿Estoy suponiendo una condición que no fue comprobada?

D. ¿Estoy convirtiendo una recomendación de hardening en vulnerabilidad?

E. ¿Estoy deduciendo impacto únicamente porque algo podría ocurrir?

F. ¿El DESC contiene palabras como "podría", "si", "posiblemente",
   "probablemente", "sugiere" o "potencialmente" porque falta evidencia?

G. ¿Existe una regla específica de este prompt que indique que esta condición,
   por sí sola, NO constituye vulnerabilidad?

Si C, D, E, F o G son verdaderas y no existe evidencia adicional que resuelva
la condición:

ELIMINA LA VULN.

Conserva la información como:

OBSERVATION + VALIDATION

cuando resulte útil para el especialista.

REGLA FINAL:

Una observación interesante no es necesariamente una vulnerabilidad.

Una vulnerabilidad posible no es una vulnerabilidad demostrada.

Una validación pendiente no es una vulnerabilidad.

Una técnica posible no es un exploit ejecutado.

Nunca inventes el eslabón de evidencia que falta.

Prioriza hallazgos técnicamente defendibles sobre cantidad de hallazgos.
"""

# ─────────────────────────────────────────────
# OLLAMA API CALL
# ─────────────────────────────────────────────

def ask_ollama(messages: list) -> str:
    try:
        payload = {
            "model":  MODEL_NAME,
            "messages": messages,
            "stream": False,
            "think": False,
            "options": {
                "num_predict": 4096,
                "temperature": 0.2,
                "top_p": 0.9,
            }
        }
        print(f"\n[*] Sending to {MODEL_NAME}...")
        resp = requests.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        response = data.get("message", {}).get("content", "").strip()
        if not response:
            return "[!] Model returned empty response."
        return response
    except requests.exceptions.ConnectionError:
        return "[!] Cannot connect to Ollama. Is it running? Try: ollama serve"
    except requests.exceptions.Timeout:
        return "[!] Ollama timed out. Model may be loading, try again."
    except requests.exceptions.HTTPError as e:
        return f"[!] Ollama HTTP error: {e}"
    except Exception as e:
        return f"[!] Unexpected error: {e}"


# ─────────────────────────────────────────────
# TOOL DISPATCH
# ─────────────────────────────────────────────

def extract_tool_calls(response: str) -> list:
    """
    Extract all [TOOL: ...] and [SEARCH: ...] tags from AI response.
    Returns list of tuples: [("TOOL", "nmap -sV x.x.x.x"), ("SEARCH", "CVE...")]
    """
    calls = []

    tool_matches   = re.findall(r'\[TOOL:\s*(.+?)\]',   response)
    search_matches = re.findall(r'\[SEARCH:\s*(.+?)\]', response)

    for m in tool_matches:
        calls.append(("TOOL", m.strip()))
    for m in search_matches:
        calls.append(("SEARCH", m.strip()))

    return calls

def summarize_tool_output(raw_output: str) -> str:
    """
    Compress raw tool output into security-relevant bullet points
    before injecting into the LLM context.
    Keeps context size manageable across rounds.
    """
    if len(raw_output) < 500:
        return raw_output

    try:
        payload = {
            "model":  MODEL_NAME,
            "messages": [
    {"role": "system", "content": "Eres un compresor de evidencia de seguridad para METATRON. Responde siempre en español. Extrae únicamente hechos técnicos relevantes para seguridad. No conviertas observaciones en vulnerabilidades. No infieras CVE, exploits, versiones ni impacto que no aparezcan en la evidencia. Conserva nombres de herramientas, servicios, protocolos, versiones, puertos y parámetros exactamente como aparecen. Devuelve como máximo 15 puntos. Texto plano, sin markdown."},
    {"role": "user", "content": f"Compress this tool output:\n{raw_output[:6000]}"} ],
            "stream": False,
            "options": {
                "num_predict": 512,
                "temperature": 0.2,
                "top_p": 0.9,
            }
        }
        resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
        resp.raise_for_status()
        summary = resp.json().get("message", {}).get("content", "").strip()
        return summary if summary else raw_output
    except Exception:
        return raw_output
        
def run_tool_calls(calls: list, executed_calls: set = None) -> str:
    """
    Execute tool/search calls while avoiding exact repetitions.
    """

    if not calls:
        return ""

    if executed_calls is None:
        executed_calls = set()

    results = ""

    for call_type, call_content in calls:
        call_key = f"{call_type}:{call_content.strip().lower()}"

        if call_key in executed_calls:
            print(f"\n  [SKIP] Repeated {call_type}: {call_content}")
            continue

        executed_calls.add(call_key)

        print(f"\n  [DISPATCH] {call_type}: {call_content}")

        if call_type == "TOOL":
            output = run_tool_by_command(call_content)

        elif call_type == "SEARCH":
            output = handle_search_dispatch(call_content)

        else:
            output = f"[!] Unknown call type: {call_type}"

        compressed = summarize_tool_output(output.strip())

        results += f"\n[{call_type} RESULT: {call_content}]\n"
        results += "─" * 40 + "\n"
        results += compressed + "\n"

    return results


# ─────────────────────────────────────────────
# PARSER — extract structured data from AI output
# ─────────────────────────────────────────────
def _clean(line: str) -> str:
    return re.sub(r'\*+', '', line).strip()

def parse_observations(response: str) -> list:
    """
    Parse OBSERVATION blocks from AI response.
    """
    observations = []
    lines = response.splitlines()

    i = 0

    while i < len(lines):
        line = _clean(lines[i])

        if line.startswith("OBSERVATION:"):
            observation = {
                "observation": "",
                "port": "",
                "service": "",
                "detail": "",
                "assessment": "",
                "validation": ""
            }

            observation["observation"] = line.replace(
                "OBSERVATION:", "", 1
            ).strip()

            j = i + 1

            while j < len(lines):
                next_line = _clean(lines[j])

                if next_line.startswith((
                    "OBSERVATION:",
                    "VULN:",
                    "EXPLOIT:",
                    "RISK_LEVEL:",
                    "SUMMARY:"
                )):
                    break

                if next_line.startswith("PORT:"):
                    observation["port"] = next_line.replace(
                        "PORT:", "", 1
                    ).strip()

                elif next_line.startswith("SERVICE:"):
                    observation["service"] = next_line.replace(
                        "SERVICE:", "", 1
                    ).strip()

                elif next_line.startswith("DETAIL:"):
                    observation["detail"] = next_line.replace(
                        "DETAIL:", "", 1
                    ).strip()

                elif next_line.startswith("ASSESSMENT:"):
                    observation["assessment"] = next_line.replace(
                        "ASSESSMENT:", "", 1
                    ).strip()

                elif next_line.startswith("VALIDATION:"):
                    observation["validation"] = next_line.replace(
                        "VALIDATION:", "", 1
                    ).strip()

                j += 1

            if observation["observation"]:
                observations.append(observation)

        i += 1

    return observations

def parse_vulnerabilities(response: str) -> list:
    """
    Parse VULN: lines from AI response into dicts.
    Returns list of vulnerability dicts ready for db.save_vulnerability()
    """
    vulns = []
    lines = response.splitlines()

    i = 0
    while i < len(lines):
        line = _clean(lines[i])
        if line.startswith("VULN:"):
            vuln = {
                "vuln_name":   "",
                "severity":    "medium",
                "port":        "",
                "service":     "",
                "description": "",
                "fix":         ""
            }

                        # Parse structured fields. The model may return them
            # either on the same line or on separate lines.
            parts = line.split("|")

            for part in parts:
                part = part.strip()

                if part.startswith("VULN:"):
                    vuln["vuln_name"] = part.replace("VULN:", "", 1).strip()

                elif part.startswith("SEVERITY:"):
                    vuln["severity"] = part.replace("SEVERITY:", "", 1).strip().lower()

                elif part.startswith("PORT:"):
                    vuln["port"] = part.replace("PORT:", "", 1).strip()

                elif part.startswith("SERVICE:"):
                    vuln["service"] = part.replace("SERVICE:", "", 1).strip()

            # The model often puts fields on separate lines.
            j = i + 1

            while j < len(lines) and j <= i + 8:
                next_line = _clean(lines[j])

                if next_line.startswith("VULN:"):
                    break

                if next_line.startswith("EXPLOIT:"):
                    break

                if next_line.startswith("RISK_LEVEL:"):
                    break

                if next_line.startswith("SUMMARY:"):
                    break

                if next_line.startswith("SEVERITY:"):
                    vuln["severity"] = next_line.replace("SEVERITY:", "", 1).strip().lower()

                elif next_line.startswith("PORT:"):
                    vuln["port"] = next_line.replace("PORT:", "", 1).strip()

                elif next_line.startswith("SERVICE:"):
                    vuln["service"] = next_line.replace("SERVICE:", "", 1).strip()

                elif next_line.startswith("DESC:"):
                    vuln["description"] = next_line.replace("DESC:", "", 1).strip()

                elif next_line.startswith("FIX:"):
                    vuln["fix"] = next_line.replace("FIX:", "", 1).strip()

                j += 1

            if vuln["vuln_name"]:
                vulns.append(vuln)

        i += 1

    return vulns


def parse_exploits(response: str) -> list:
    """
    Parse EXPLOIT: lines from AI response into dicts.
    Returns list of exploit dicts ready for db.save_exploit()
    """
    exploits = []
    lines = response.splitlines()

    i = 0
    while i < len(lines):
        line = _clean(lines[i])
        if line.startswith("EXPLOIT:"):
            exploit = {
                "exploit_name": "",
                "tool_used":    "",
                "payload":      "",
                "result":       "unknown",
                "notes":        ""
            }

            parts = line.split("|")
            for part in parts:
                part = part.strip()
                if part.startswith("EXPLOIT:"):
                    exploit["exploit_name"] = part.replace("EXPLOIT:", "").strip()
                elif part.startswith("TOOL:"):
                    exploit["tool_used"] = part.replace("TOOL:", "").strip()
                elif part.startswith("PAYLOAD:"):
                    exploit["payload"] = part.replace("PAYLOAD:", "").strip()

            j = i + 1
            while j < len(lines) and j <= i + 4:
                next_line = _clean(lines[j])
                if next_line.startswith(("VULN:", "EXPLOIT:", "RISK_LEVEL:", "SUMMARY:")):
                    break
                if next_line.startswith("RESULT:"):
                    exploit["result"] = next_line.replace("RESULT:", "").strip()
                elif next_line.startswith("NOTES:"):
                    exploit["notes"] = next_line.replace("NOTES:", "").strip()
                j += 1

            if exploit["exploit_name"]:
                exploits.append(exploit)

        i += 1

    return exploits


def parse_risk_level(response: str) -> str:
    """Extract RISK_LEVEL from AI response."""
    match = re.search(r'RISK_LEVEL:\s*(CRITICAL|HIGH|MEDIUM|LOW)', response, re.IGNORECASE)
    return match.group(1).upper() if match else "UNKNOWN"


def parse_summary(response: str) -> str:
    match = re.search(r'SUMMARY:\s*(.+)', response, re.IGNORECASE)
    return match.group(1).strip() if match else ""

def validate_vulnerabilities(vulnerabilities):
    """
    Filtro determinista para eliminar falsos positivos conocidos
    que el LLM pueda generar a pesar de las reglas del prompt.
    """

    valid = []

    for vuln in vulnerabilities:
        name = str(vuln.get("name", "")).lower()
        desc = str(vuln.get("description", "")).lower()

        text = f"{name} {desc}"

        # -------------------------------------------------
        # 1. HTTP -> HTTPS / redirects
        # -------------------------------------------------

        redirect_terms = [
            "http to https",
            "http a https",
            "http -> https",
            "http → https",
            "redirección http",
            "redirect",
            "did not follow redirect",
        ]

        redirect_speculation = [
            "podría",
            "podria",
            "sugiere",
            "potencialmente",
            "si el cliente",
            "si este",
            "si contiene",
            "podría estar",
            "podria estar",
        ]

        if (
            any(term in text for term in redirect_terms)
            and any(term in desc for term in redirect_speculation)
        ):
            vuln_name = (
                vuln.get("vuln_name")
                or vuln.get("name")
                or vuln.get("title")
                or "sin nombre"
            )

            print(f"[!] Filtered false positive: {vuln_name}")
            continue

        # -------------------------------------------------
        # 2. Certificados autofirmados / CN generado
        # -------------------------------------------------

        certificate_terms = [
            "self-signed",
            "self signed",
            "autofirmado",
            "common name",
            "certificate identity",
            "certificado",
        ]

        certificate_speculation = [
            "podría",
            "podria",
            "facilitando",
            "si el usuario",
            "si el cliente",
            "si el hostname",
            "si el nombre",
            "parece",
        ]

        if (
            any(term in text for term in certificate_terms)
            and any(term in desc for term in certificate_speculation)
        ):
            vuln_name = (
                vuln.get("vuln_name")
                or vuln.get("name")
                or vuln.get("title")
                or "sin nombre"
           )

            print(f"[!] Filtered false positive: {vuln_name}")
            continue

        valid.append(vuln)

    return valid

# ─────────────────────────────────────────────
# MAIN ANALYSIS FUNCTION
# ─────────────────────────────────────────────

def analyse_target(target: str, raw_scan: str) -> dict:

    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT
        },
        {
            "role": "user",
            "content": f"""TARGET: {target}

RECON DATA:
{raw_scan}

Analiza este objetivo completamente.

Toda la salida estructurada debe estar escrita en español.
No utilices inglés en SUMMARY, DESC, FIX, ASSESSMENT ni VALIDATION,
excepto nombres técnicos, productos, protocolos, comandos o identificadores.

Una versión antigua, un banner, un puerto abierto o la mera exposición de
un servicio NO constituyen por sí solos una vulnerabilidad.

Si detectas una versión o servicio potencialmente vulnerable pero la evidencia
actual no demuestra una condición de seguridad concreta:

- regístralo como OBSERVATION;
- utiliza [SEARCH:] para correlacionar producto y versión con vulnerabilidades
  conocidas cuando sea necesario;
- utiliza [TOOL:] cuando exista una comprobación técnica no destructiva que
  pueda confirmar o descartar la condición.

No generes una VULN basándote únicamente en expresiones como:
"legacy", "old version", "may be vulnerable", "potentially", "could allow",
"might expose", "prone to" o equivalentes.

Antes de finalizar, revisa todos los servicios relevantes detectados.

Identifica únicamente las vulnerabilidades sustentadas por evidencia concreta.
Para cada vulnerabilidad confirmada o razonablemente sustentada, proporciona
una mitigación técnicamente válida.

Solo incluye EXPLOIT cuando exista evidencia de una técnica de explotación
realmente ejecutada durante esta sesión y exista evidencia de su resultado.

No generes EXPLOIT para técnicas hipotéticas, posibles técnicas futuras
ni validaciones pendientes.""",
        }
    ]

    final_response = ""
    executed_calls = set()
    all_responses = []
    for loop in range(MAX_TOOL_LOOPS):
        response = ask_ollama(messages)
        all_responses.append(response)

        print(f"\n{'─'*60}")
        print(f"[METATRON - Ronda {loop + 1}]")
        print(f"{'─'*60}")

        # Mostrar solamente la salida estructurada relevante
        structured_lines = []

        for line in response.splitlines():
            line = line.strip()

            if (
                line.startswith("VULN:") or
                line.startswith("SEVERITY:") or
                line.startswith("PORT:") or
                line.startswith("SERVICE:") or
                line.startswith("DESC:") or
                line.startswith("FIX:") or
                line.startswith("EXPLOIT:") or
                line.startswith("TOOL:") or
                line.startswith("PAYLOAD:") or
                line.startswith("RESULT:") or
                line.startswith("NOTES:") or
                line.startswith("RISK_LEVEL:") or
                line.startswith("SUMMARY:")
            ):
                structured_lines.append(line)

        print("\n".join(structured_lines))

        final_response = response

        tool_calls = extract_tool_calls(response)

        if not tool_calls:
            has_risk = re.search(
                r'(?m)^RISK_LEVEL:\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*$',
                response
            )
            has_summary = re.search(
                r'(?m)^SUMMARY:\s*\S+',
                response
            )

            # Si ya hubo TOOL/SEARCH durante esta sesión, una respuesta sin
            # RISK_LEVEL y SUMMARY no puede considerarse el informe final.
            if executed_calls and (not has_risk or not has_summary):
                print("\n[*] Incomplete final response. Requesting final report...")

                messages.append({
                    "role": "assistant",
                    "content": response
                })

                messages.append({
                    "role": "user",
                    "content": """No solicitaste más herramientas, por lo que debes cerrar el análisis.

Tu respuesta anterior NO constituye un informe final válido.

Genera ahora el INFORME FINAL COMPLETO y autocontenido utilizando toda la
evidencia obtenida durante esta sesión.

Debes:
- incluir todas las OBSERVATION vigentes;
- incluir únicamente las VULN realmente sustentadas por la evidencia;
- descartar hipótesis no confirmadas;
- no solicitar nuevas TOOL ni SEARCH;
- finalizar obligatoriamente con:

RISK_LEVEL: <CRITICAL|HIGH|MEDIUM|LOW>
SUMMARY: <resumen técnico breve en español>

No escribas comentarios fuera del formato estructurado."""
                })

                continue

            print("\n[*] No tool calls. Analysis complete.")
            break

        tool_results = run_tool_calls(tool_calls, executed_calls)

        if not tool_results.strip():
            print("\n[*] No new tool calls. Analysis complete.")
            break

        # add assistant response and tool results as new messages
        messages.append({
            "role": "assistant",
            "content": response
        })

        messages.append({
            "role": "user",
            "content": f"""[TOOL RESULTS]
{tool_results}

Continúa la validación utilizando esta nueva evidencia.

Si todavía necesitas información adicional:
- solicita únicamente los [TOOL:] o [SEARCH:] necesarios;
- no vuelvas a generar el informe estructurado completo todavía.

Si ya no necesitas más herramientas:
- genera nuevamente el informe FINAL COMPLETO;
- incluye todas las OBSERVATION vigentes;
- incluye únicamente las VULN que hayan quedado sustentadas después de las validaciones;
- elimina del informe final cualquier hipótesis descartada o no confirmada;
- finaliza con RISK_LEVEL y SUMMARY.

La última respuesta debe ser autocontenida porque será la única utilizada
para guardar los resultados definitivos."""
        })

    observations     = parse_observations(final_response)
    vulnerabilities  = parse_vulnerabilities(final_response)

# Filtrar falsos positivos conocidos generados por el LLM
    vulnerabilities = validate_vulnerabilities(vulnerabilities)

    exploits          = parse_exploits(final_response)
    risk_level        = parse_risk_level(final_response)
    summary           = parse_summary(final_response)

# Si el filtro eliminó todas las vulnerabilidades,
# el riesgo no puede quedar heredado del análisis del LLM.
    if not vulnerabilities:
        risk_level = "LOW"
        summary = (
            "El análisis identificó observaciones de reconocimiento, "
            "pero no encontró vulnerabilidades suficientemente sustentadas "
            "por la evidencia disponible."
        )

    print(
        f"\n[+] Parsed: {len(observations)} observations, "
        f"{len(vulnerabilities)} vulns, "
        f"{len(exploits)} exploits | Risk: {risk_level}"
)

    return {
        "full_response":   final_response,
        "observations":    observations,
        "vulnerabilities": vulnerabilities,
        "exploits":        exploits,
        "risk_level":      risk_level,
        "summary":         summary,
        "raw_scan":        raw_scan
    }
# ─────────────────────────────────────────────
# QUICK TEST
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("[ llm.py test — direct AI query ]\n")

    # test if ollama is reachable
    try:
        r = requests.get("http://localhost:11434", timeout=5)
        print("[+] Ollama is running.")
    except Exception:
        print("[!] Ollama not reachable. Run: ollama serve")
        exit(1)

    target = input("Test target: ").strip()

    test_scan = """NMAP RESULT:
Host: 127.0.0.1
22/tcp open ssh OpenSSH 10.0p2 Debian
3306/tcp open mysql MariaDB

WHOIS RESULT:
127.0.0.1 is a loopback address.

No other open TCP ports were detected.
"""

    result = analyse_target(target, test_scan)

    print(f"\nRisk Level : {result['risk_level']}")
    print(f"Summary    : {result['summary']}")
    print(f"Observations : {len(result['observations'])}")
    print(f"Vulns found: {len(result['vulnerabilities'])}")
    print(f"Exploits   : {len(result['exploits'])}")
