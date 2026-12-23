[English](./README.md) | [简体中文](./README_ZH.md) | [日本語](./README_JA.md) | [한국어](./README_KO.md) | [Español](./README_ES.md)

# Caelo

**Detecta credenciales expuestas, reglas de acceso arriesgadas y rutas de IA sin protección antes de publicar.**

```bash
npx caelo .
```

Ejecuta el comando desde la carpeta del proyecto. El punto (`.`) indica la carpeta actual. Para analizar otra carpeta, ejecuta `npx caelo ./my-app`.

Caelo es un CLI de seguridad local y servidor MCP gratuito de Irth Labs. Tiene licencia MIT y requiere Node.js 18 o posterior. Inspecciona archivos mediante reglas fijas, sin subir código fuente ni llamar a un modelo de IA. La primera ejecución con npx puede descargar el paquete desde npm.

![Caelo analizando un proyecto de prueba sintético](./docs/assets/caelo-demo.gif)

## Inicio rápido

El informe oculta los valores de las credenciales detectadas. Para obtener el resultado en JSON, ejecuta `npx caelo . --json`.

### Claude Code

```bash
claude mcp add caelo -- npx -y caelo --mcp
```

### Cursor

Añade esta configuración a `.cursor/mcp.json`.

```json
{"mcpServers":{"caelo":{"command":"npx","args":["-y","caelo","--mcp"]}}}
```

## Comprobaciones y límites

Las comprobaciones predeterminadas incluyen formatos de claves compatibles, archivos de entorno seguidos por Git, tablas de Supabase sin seguridad a nivel de fila y rutas de IA sin límites de solicitudes o tiempos de espera. La cobertura de formatos y contexto es limitada. Revisa los resultados antes de actuar.

Algunas reglas candidatas, como las reglas abiertas de Firebase, están desactivadas por defecto. Se pueden activar con `CAELO_CANDIDATE_RULES`. Consulta las reglas y su estado en el [README en inglés](./README.md#what-it-checks).

En la revisión ciega de 300 proyectos públicos del 10 de diciembre de 2026, se confirmaron 33/40 avisos de tiempo de espera y 13/15 avisos de límites de solicitudes. Las otras reglas tuvieron muestras insuficientes para demostrar su precisión. Las notas de medición están en `lib/candidate-rules.js`.

Los códigos de salida son 0 (sin hallazgos critical), 1 (algún hallazgo critical), 2 (cobertura incompleta o error interno) y 64 (uso incorrecto). Un resultado sin hallazgos no demuestra que la aplicación sea segura. El análisis estático no ejecuta tu aplicación.

## Participa

Si Caelo te resultó útil, puedes [darle una estrella en GitHub](https://github.com/irthlabs/caelo). Usa las plantillas de incidencias para informar de errores, falsos positivos o proponer una regla. Sigue [CONTRIBUTING.md](./CONTRIBUTING.md) y aporta solo datos sintéticos. No incluyas secretos reales ni código de clientes.

[Licencia MIT](./LICENSE).
