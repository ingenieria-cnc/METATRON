# METATRON — Fork CNC  
## Centro Nacional de Ciberseguridad

METATRON es un asistente local para tareas de reconocimiento, análisis y validación de seguridad.

Este repositorio corresponde a un fork del proyecto original **METATRON**, adaptado y extendido en el marco del Laboratorio del Centro Nacional de Ciberseguridad (CNC), con foco en su utilización como herramienta de apoyo para analistas de ciberseguridad.

El objetivo de este fork no es reemplazar el criterio técnico del analista ni automatizar completamente un proceso de pentesting. METATRON busca organizar evidencia, relacionar resultados provenientes de distintas herramientas y orientar la investigación técnica posterior.

> **Los hallazgos generados por METATRON requieren validación del analista antes de considerarse vulnerabilidades confirmadas.**

---

## 1. Objetivo

Las herramientas tradicionales de reconocimiento pueden generar una gran cantidad de información técnica que luego debe ser interpretada y correlacionada manualmente.

METATRON busca asistir en esa tarea mediante la combinación de:

- herramientas tradicionales de reconocimiento;
- un modelo de lenguaje ejecutado localmente;
- persistencia estructurada de resultados;
- una metodología orientada a distinguir evidencia, validaciones pendientes y vulnerabilidades candidatas.

El analista conserva siempre la responsabilidad sobre la interpretación, contextualización y validación final de los resultados.

---

## 2. Alcance

METATRON está orientado a:

- reconocimiento técnico de activos;
- recolección y organización de evidencia;
- identificación de observaciones relevantes;
- propuesta de validaciones adicionales;
- identificación de vulnerabilidades candidatas;
- generación de mitigaciones;
- elaboración de un resumen de riesgo;
- almacenamiento histórico de resultados.

METATRON **no realiza explotación automática de vulnerabilidades** y no debe interpretarse como un sistema autónomo de pentesting.

---

## 3. Modelo de análisis

El procesamiento de resultados se estructura conceptualmente en tres niveles.

### OBSERVATION

Hecho directamente observado mediante una herramienta.

Ejemplos:

- un puerto TCP se encuentra abierto;
- un determinado servicio fue identificado;
- un certificado es autofirmado;
- un servidor responde con una determinada cabecera.

Una observación no implica por sí misma una vulnerabilidad.

### VALIDATION

Condición que requiere una comprobación adicional.

Ejemplos:

- verificar si un servicio DNS permite recursión abierta;
- comprobar si un servicio admite autenticación anónima;
- validar una configuración detectada por una herramienta.

### VULN

Condición que cuenta con evidencia suficiente para ser considerada una vulnerabilidad candidata.

La clasificación realizada por METATRON no reemplaza la validación del analista.

Antes de aceptar un hallazgo se recomienda comprobar:

- qué evidencia concreta lo sustenta;
- si la condición fue realmente verificada;
- si se trata de una vulnerabilidad o de una recomendación de hardening;
- si la severidad asignada es adecuada;
- si existe alguna validación pendiente;
- si puede tratarse de un falso positivo.

---

## 4. Arquitectura

La arquitectura principal se divide en tres componentes.

### `metatron.py`

Orquestador principal.

Responsable de:

- interacción CLI;
- selección de herramientas;
- creación de sesiones;
- coordinación del análisis;
- persistencia de resultados.

### `llm.py`

Motor de análisis.

Responsable de:

- interacción con el modelo de lenguaje;
- procesamiento de evidencia;
- generación de observaciones;
- identificación de validaciones;
- clasificación de vulnerabilidades candidatas;
- control de rondas de análisis;
- prevención de llamadas repetidas a herramientas;
- generación de mitigaciones y resumen final.

### `db.py`

Capa de persistencia.

Responsable de:

- conexión con MariaDB;
- almacenamiento del historial;
- almacenamiento de observaciones;
- almacenamiento de vulnerabilidades;
- almacenamiento de mitigaciones;
- almacenamiento de resúmenes.

---

## 5. Herramientas integradas

Según la selección realizada durante el análisis, METATRON puede utilizar herramientas tradicionales como:

- Nmap
- Nikto
- WhatWeb
- curl
- dig
- WHOIS

Estas herramientas generan la evidencia técnica que posteriormente es analizada y correlacionada.

---

## 6. Inteligencia artificial local

El fork está diseñado para trabajar con un modelo de lenguaje ejecutado localmente mediante Ollama.

Este enfoque permite que:

- la evidencia permanezca dentro de la infraestructura del organismo;
- no sea necesario enviar resultados de análisis a servicios externos de IA;
- el organismo mantenga control sobre el modelo utilizado;
- la infraestructura de ejecución pueda ser auditada y administrada localmente.

El modelo de lenguaje no debe considerarse una fuente autoritativa.

Puede producir:

- falsos positivos;
- interpretaciones incorrectas;
- inferencias incompletas;
- severidades discutibles;
- clasificaciones que requieran revisión.

El criterio final corresponde al analista.

---

## 7. Controles incorporados en este fork

Este fork incorpora modificaciones destinadas a mejorar el comportamiento del modelo y la calidad del análisis.

Entre ellas:

- separación entre observaciones y vulnerabilidades;
- soporte para validaciones adicionales;
- instrucciones orientadas a evidencia;
- reducción de inferencias no sustentadas;
- filtros para determinados falsos positivos recurrentes;
- control de llamadas repetidas a herramientas;
- límite de rondas de análisis;
- generación de salida estructurada;
- generación de resultados en español;
- almacenamiento de observaciones en MariaDB.

El objetivo de estos controles es reducir ruido y mejorar la utilidad del resultado, no eliminar completamente los falsos positivos.

---

## 8. Base de datos

METATRON utiliza MariaDB para almacenar el historial de análisis.

El esquema utilizado por esta versión se incluye en:

```text
metatron_schema.sql
```

La estructura incluye las tablas:

```text
history
observations
vulnerabilities
fixes
exploits_attempted
summary
```

El archivo de esquema permite recrear la estructura de la base sin incluir datos históricos de análisis.

---

## 9. Requisitos

Se recomienda desplegar METATRON en una máquina virtual dedicada.

### Requisitos generales

- Linux basado en Debian;
- Python 3;
- MariaDB;
- Ollama;
- Git;
- conexión de red hacia los activos autorizados;
- recursos suficientes para ejecutar el modelo local.

### Herramientas de reconocimiento

METATRON utiliza:

```text
nmap
whois
whatweb
curl
dig
nikto
```

---

## 10. Instalación

### 10.1 Clonar el repositorio

```bash
git clone https://github.com/ingenieria-cnc/METATRON.git
cd METATRON
```

---

### 10.2 Crear y activar el entorno virtual

```bash
python3 -m venv venv
source venv/bin/activate
```

---

### 10.3 Instalar dependencias de Python

```bash
pip install -r requirements.txt
```

---

### 10.4 Instalar herramientas del sistema

En sistemas Debian, Parrot OS o derivados:

```bash
sudo apt update
sudo apt install -y nmap whois whatweb curl dnsutils nikto mariadb-server
```

Verificar:

```bash
nmap --version
whois --version
whatweb --version
curl --version
dig -v
nikto -Version
```

---

## 11. Configuración de MariaDB

Este procedimiento completa la configuración de la base y del usuario que utiliza METATRON. Crear únicamente la base de datos no es suficiente: la aplicación necesita una cuenta propia con permisos sobre ella.

**Ámbito de ejecución:** todos los comandos de esta sección se ejecutan dentro de la máquina virtual dedicada a METATRON. MariaDB debe estar instalado allí, según la sección 10.4; no es necesario instalarlo en el equipo anfitrión. Los comandos SQL se ejecutan en la consola de MariaDB; los comandos Bash, en la terminal de Linux.

### 11.1 Iniciar y habilitar MariaDB

Iniciar el servicio:

```bash
sudo systemctl start mariadb
```

Habilitar su inicio automático dentro de la VM:

```bash
sudo systemctl enable mariadb
```

Verificar el estado:

```bash
sudo systemctl status mariadb --no-pager
```

El servicio debe indicar `active (running)`. Si no está activo, resolver el error antes de continuar.

---

### 11.2 Definir las credenciales de la aplicación

La función `get_connection()` de `db.py` utiliza los siguientes parámetros en la versión revisada:

```text
Servidor:   localhost
Usuario:    metatron
Contraseña: 123
Base:       metatron
```

La contraseña `123` debe reemplazarse antes de utilizar la aplicación. Definir una contraseña única, aleatoria y almacenarla en el gestor de contraseñas del organismo. Para facilitar su inclusión en SQL y Python sin problemas de escape, puede utilizarse una contraseña de 32 caracteres alfanuméricos.

En los pasos siguientes, sustituir `REEMPLAZAR_POR_TU_CLAVE_ALFANUMERICA` por esa misma contraseña tanto en MariaDB como en `db.py`. El texto de ejemplo no debe utilizarse como contraseña real.

---

### 11.3 Crear la base de datos y el usuario

**Este procedimiento corresponde a una instalación nueva.** Si ya existe una base `metatron` con análisis, no eliminarla ni importar nuevamente el esquema. Revisar su estado y realizar un respaldo antes de cualquier intervención sobre su estructura.

Ingresar como administrador local de MariaDB:

```bash
sudo mariadb
```

Ejecutar en la consola SQL, reemplazando primero la contraseña de ejemplo:

```sql
CREATE DATABASE metatron CHARACTER SET utf8mb4;

CREATE USER 'metatron'@'localhost'
IDENTIFIED BY 'REEMPLAZAR_POR_TU_CLAVE_ALFANUMERICA';

GRANT ALL PRIVILEGES ON metatron.*
TO 'metatron'@'localhost';

SHOW GRANTS FOR 'metatron'@'localhost';

EXIT;
```

La base utiliza `utf8mb4` para almacenar texto Unicode. La cuenta queda restringida al acceso local y recibe permisos sobre `metatron.*`, sin privilegios globales ni capacidad para conceder permisos a otras cuentas. `SHOW GRANTS` debe mostrar la concesión sobre esa base; puede incluir también una línea `USAGE ON *.*`, que no otorga privilegios globales efectivos.

Si `CREATE DATABASE` o `CREATE USER` informa que el objeto ya existe, detener este procedimiento de instalación nueva y revisar la configuración existente; no eliminar objetos para forzar su ejecución. Si los objetos se crearon correctamente y solo falló una instrucción posterior, corregir ese paso sin repetir toda la secuencia.

---

### 11.4 Importar el esquema únicamente en la base nueva

Desde la terminal de Linux, ubicarse en la raíz del repositorio clonado, donde están `db.py` y `metatron_schema.sql`.

> **Advertencia: importación destructiva.** `metatron_schema.sql` contiene instrucciones para eliminar y recrear tablas. Ejecutar la importación siguiente solamente sobre la base nueva y sin datos. No repetirla sobre una base con análisis que deban conservarse. El archivo no es una migración incremental.

Importar:

```bash
sudo mariadb metatron < metatron_schema.sql
```

La importación debe finalizar sin errores. No continuar con la ejecución de METATRON si el esquema no se importó correctamente.

---

### 11.5 Verificar las tablas y el acceso del usuario

Comprobar la estructura como administrador:

```bash
sudo mariadb metatron -e "SHOW TABLES;"
```

Deben aparecer estas seis tablas:

```text
exploits_attempted
fixes
history
observations
summary
vulnerabilities
```

Verificar también el acceso con la cuenta de la aplicación:

```bash
mariadb -h localhost -u metatron -p metatron -e "SHOW TABLES;"
```

Ingresar la contraseña definida en el paso 11.3 cuando se solicite. No escribirla como argumento del comando. La salida debe mostrar las mismas seis tablas. Esta comprobación confirma el acceso del usuario; la prueba de Python del paso 11.7 verifica la conexión utilizada realmente por METATRON.

---

### 11.6 Actualizar la contraseña en `db.py`

Desde la raíz del repositorio:

```bash
nano db.py
```

En la función `get_connection()`, reemplazar:

```python
password="123",
```

por:

```python
password="REEMPLAZAR_POR_TU_CLAVE_ALFANUMERICA",
```

Usar exactamente la contraseña configurada en MariaDB. Conservar los parámetros `host="localhost"`, `user="metatron"` y `database="metatron"`.

Guardar con `Ctrl+O`, confirmar con Enter y salir con `Ctrl+X`.

**Gestión de credenciales:** la implementación actual almacena la contraseña en texto claro dentro de `db.py`. Limitar el acceso a ese archivo a las cuentas que lo necesiten y no incluir la contraseña real en commits, capturas, reportes ni archivos distribuidos. Si se publica una credencial por error, reemplazarla tanto en MariaDB como en la configuración local. El uso de variables de entorno o de un gestor de secretos requiere adaptar el código; no basta con definir una variable mientras `db.py` conserve una contraseña fija.

---

### 11.7 Probar la conexión desde Python

Desde la raíz del repositorio, activar el entorno virtual creado en la sección 10.2:

```bash
source venv/bin/activate
```

Ejecutar sin `sudo`, utilizando las dependencias instaladas en ese entorno:

```bash
python -c "from db import get_connection; c=get_connection(); print('MariaDB OK'); c.close()"
```

Resultado esperado:

```text
MariaDB OK
```

Si falla, revisar según el mensaje:

| Mensaje o condición | Verificación |
| --- | --- |
| `Access denied for user 'metatron'` | Confirmar que la cuenta exista, que tenga permisos sobre `metatron.*` y que la contraseña de `db.py` coincida con la definida en MariaDB. |
| `Unknown database 'metatron'` | Verificar la creación de la base en la misma instancia local a la que se conecta la aplicación. |
| No se puede conectar con el servidor local | Comprobar que MariaDB esté activo dentro de la VM. |
| `No module named 'mysql'` | Activar `venv` y verificar que `pip install -r requirements.txt` haya finalizado correctamente. |
| Faltan tablas | Revisar la salida de la importación; no repetirla sobre una base con datos para intentar resolver el error. |

**Criterio de aceptación:** MariaDB está activo, el usuario `metatron` puede consultar las seis tablas y la prueba con `get_connection()` muestra `MariaDB OK`. Esta prueba verifica la conexión; la persistencia de un análisis completo se valida durante la prueba funcional de METATRON.

---

## 12. Configuración de Ollama y modelo local

METATRON utiliza Ollama para ejecutar el modelo de lenguaje de forma local.

### 12.1 Instalar Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Verificar:

```bash
ollama --version
```

---

### 12.2 Verificar el servicio de Ollama

```bash
systemctl status ollama
```

Si fuera necesario:

```bash
sudo systemctl enable --now ollama
```

También puede verificarse con:

```bash
ollama list
```

---

### 12.3 Descargar el modelo base

El `Modelfile` incluido en esta versión utiliza actualmente:

```text
huihui_ai/qwen3.5-abliterated:9b
```

Descargarlo con:

```bash
ollama pull huihui_ai/qwen3.5-abliterated:9b
```

> **Nota de recursos:** el modelo de 9B requiere una cantidad significativa de memoria RAM. Se recomienda validar previamente que la VM destinada a METATRON cuente con recursos suficientes.

> **Nota de compatibilidad:** esta versión del fork fue validada utilizando el modelo de 9B indicado en el `Modelfile`. El uso de modelos alternativos puede modificar la calidad y comportamiento del análisis y debe considerarse una configuración no validada hasta ser probada.

---

### 12.4 Crear el modelo utilizado por METATRON

Desde el directorio del proyecto:

```bash
ollama create metatron-qwen -f Modelfile
```

Este comando crea el modelo local:

```text
metatron-qwen
```

utilizando los parámetros definidos en:

```text
Modelfile
```

La configuración actual es:

```text
Modelo base: huihui_ai/qwen3.5-abliterated:9b
Contexto:    16384 tokens
Temperature: 0.7
Top-k:       10
Top-p:       0.9
```

---

### 12.5 Verificar el modelo

```bash
ollama list
```

La salida debería incluir:

```text
metatron-qwen
```

---

### 12.6 Prueba opcional del modelo

Puede verificarse que el modelo responda correctamente ejecutando:

```bash
ollama run metatron-qwen
```

Una vez verificado, puede finalizarse la sesión interactiva.

METATRON se comunica con Ollama localmente y no requiere enviar evidencia a servicios externos de inteligencia artificial.

---

## 13. Ejecución

Activar el entorno virtual:

```bash
source venv/bin/activate
```

Ejecutar:

```bash
python3 metatron.py
```

El menú principal permite:

```text
[1] New Scan
[2] View History
[3] Exit
```

Durante un nuevo análisis puede seleccionarse una o más herramientas de reconocimiento.

Ejemplo:

```text
[1] nmap
[2] whois
[3] whatweb
[4] curl headers
[5] dig DNS
[6] nikto
[a] Run all
```

METATRON ejecuta las herramientas seleccionadas, procesa sus resultados mediante el modelo local y almacena la información estructurada en MariaDB.

---

## 14. Flujo de análisis

El flujo general es:

```text
Objetivo autorizado
        ↓
Herramientas de reconocimiento
        ↓
Evidencia técnica
        ↓
Análisis mediante LLM local
        ↓
OBSERVATION
VALIDATION
VULN
        ↓
Revisión del analista
        ↓
Persistencia en MariaDB
```

METATRON puede solicitar comprobaciones adicionales cuando la evidencia inicial no resulta suficiente.

También controla las llamadas repetidas a herramientas para evitar ejecuciones redundantes durante una misma sesión de análisis.

---

## 15. Estructura del proyecto

```text
METATRON/
├── metatron.py
├── llm.py
├── db.py
├── tools.py
├── search.py
├── export.py
├── Modelfile
├── metatron_schema.sql
├── requirements.txt
├── README.md
├── LICENSE
└── screenshots/
```

### Archivos principales

```text
metatron.py
```

Orquestación y CLI.

```text
llm.py
```

Análisis mediante LLM, interpretación de evidencia y control del flujo.

```text
db.py
```

Persistencia en MariaDB.

```text
tools.py
```

Ejecución de herramientas de reconocimiento.

```text
search.py
```

Funciones auxiliares de búsqueda.

```text
export.py
```

Exportación de resultados.

```text
Modelfile
```

Definición del modelo local utilizado por Ollama.

```text
metatron_schema.sql
```

Esquema reproducible de MariaDB.

---

## 16. Modelo de distribución

Este fork se distribuye siguiendo un enfoque basado en tres principios.

### Auditable

El código puede ser revisado y comparado con el proyecto original.

Los organismos receptores pueden identificar exactamente qué modificaciones fueron incorporadas.

### Controlado

Cada organismo despliega METATRON en su propia infraestructura.

El organismo mantiene el control sobre:

- VM;
- red;
- credenciales;
- permisos;
- segmentos autorizados;
- modelo de lenguaje;
- acceso externo.

### Trazable

Se recomienda utilizar releases versionadas.

Cada release debería incluir:

- código fuente;
- número de versión;
- notas de cambios;
- esquema de base de datos;
- documentación;
- hashes SHA-256 de los archivos distribuidos.

Esto permite identificar exactamente qué versión fue probada y desplegada.

---

## 17. Relación con el proyecto original

Este repositorio es un fork de un proyecto open source preexistente.

Proyecto original:

```text
https://github.com/sooryathejas/METATRON
```

Fork CNC:

```text
https://github.com/ingenieria-cnc/METATRON
```

Se recomienda mantener configurado el repositorio original como `upstream`.

Ejemplo:

```bash
git remote add upstream https://github.com/sooryathejas/METATRON.git
```

Verificar:

```bash
git remote -v
```

Configuración esperada:

```text
origin    https://github.com/ingenieria-cnc/METATRON
upstream  https://github.com/sooryathejas/METATRON
```

Esto permite:

- identificar diferencias;
- incorporar selectivamente mejoras del proyecto original;
- evitar actualizaciones automáticas no evaluadas;
- mantener trazabilidad sobre las modificaciones institucionales.

---

## 18. Recomendaciones de despliegue

Para una primera implementación se recomienda:

1. desplegar la herramienta en laboratorio;
2. utilizar activos deliberadamente vulnerables o sistemas de prueba;
3. validar el comportamiento del modelo;
4. evaluar falsos positivos;
5. revisar las herramientas ejecutadas;
6. verificar la persistencia de resultados;
7. limitar inicialmente los segmentos de red accesibles;
8. ampliar progresivamente el alcance.

No se recomienda otorgar acceso irrestricto a múltiples redes desde el primer despliegue.

---

## 19. Uso autorizado

METATRON debe utilizarse únicamente sobre:

- activos propios;
- laboratorios;
- ambientes de prueba;
- redes expresamente autorizadas;
- infraestructura para la cual exista autorización formal de evaluación.

El uso de esta herramienta contra sistemas sin autorización puede violar normas, políticas internas o legislación aplicable.

---

## 20. Limitaciones conocidas

METATRON puede producir resultados incorrectos o incompletos.

Entre las limitaciones conocidas:

- falsos positivos;
- identificación incorrecta de servicios;
- inferencias basadas en información insuficiente;
- clasificación discutible de severidad;
- dependencia de la calidad de salida de herramientas externas;
- ausencia de contexto de negocio;
- dependencia del modelo de lenguaje utilizado.

Un hallazgo generado por METATRON no debe incorporarse automáticamente a un informe técnico sin revisión.

---

## 21. Rol del analista

METATRON debe considerarse un asistente.

La responsabilidad del analista incluye:

- revisar la evidencia;
- confirmar las condiciones detectadas;
- descartar falsos positivos;
- contextualizar el impacto;
- determinar la severidad final;
- realizar validaciones técnicas adicionales cuando corresponda;
- decidir qué hallazgos deben formar parte de un informe.

> **La IA propone y organiza; el analista valida, contextualiza y decide.**

---

## 22. Estado del proyecto

Estado actual:

```text
Beta funcional
```

La versión actual fue diseñada para evaluación controlada y uso asistido por analistas.

Las futuras mejoras deberían surgir principalmente de:

- experiencia real de uso;
- feedback de analistas;
- identificación de falsos positivos recurrentes;
- nuevas necesidades de integración;
- mejoras provenientes del proyecto upstream.

---

## 23. Seguridad y reporte de problemas

Los problemas relacionados con:

- funcionamiento;
- seguridad;
- falsos positivos sistemáticos;
- comportamiento del modelo;
- compatibilidad;
- dependencias;

deberían reportarse mediante los mecanismos definidos en este repositorio.

No incluir en reportes públicos:

- credenciales;
- direcciones internas sensibles;
- evidencia de incidentes reales;
- información clasificada;
- datos personales;
- configuraciones de infraestructura que no deban divulgarse.

---

## 24. Licencia

Este fork mantiene la licencia correspondiente al proyecto original.

Se deben conservar los avisos de copyright y licencia exigidos por dicha licencia.

Consultar:

```text
LICENSE
```

para conocer los términos aplicables.

---

## 25. Principio de diseño

METATRON no busca reemplazar al analista ni automatizar completamente su criterio.

Su propósito es:

> **combinar herramientas tradicionales, inteligencia artificial local y criterio humano para mejorar la capacidad de interpretar evidencia y orientar una investigación técnica.**