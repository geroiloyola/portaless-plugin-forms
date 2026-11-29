# @portaless/plugin-forms

**Bandeja de Formularios oficial para Portaless** (`AGPL-3.0-or-later`), diseñada para ejecutarse en el sandbox aislado de Portaless con capacidades mínimas (`storage:read`, `storage:write`, **sin** `network:fetch`), contrato HTML compatible con CSP `A-07` y firma criptográfica Ed25519 + `did:key`.

## Niveles de confianza (`trustTier`)

| `trustTier` | Emisor | Requisitos de firma | Alcance en Portaless |
|---|---|---|---|
| `official` | Equipo core de Portaless (`OFFICIAL_SIGNING_PUBLIC_KEY.json`) | Firma Ed25519 + `did:key` verificada offline contra la clave pública oficial | Plugins oficiales de primera parte (como `@portaless/plugin-forms`) |
| `certified` | Partners o auditores aprobados | Firma Ed25519 + `did:key` + revisión de capacidades y auditoría de seguridad | Plugins de terceros auditados |
| `verified` | Publicadores con identidad `did:key` verificada | Firma Ed25519 + `did:key` consistente con `manifest.publisher.did` | Plugins de comunidad con autoría verificable |
| `community` | Sin firma oficial ni verificación adicional | Manifiesto válido (`validateManifest`) y aislamiento estricto por capacidades | Plugins comunitarios / experimentales |

## Seguridad y capacidades

- **Capacidades mínimas:** únicamente `storage:read` y `storage:write` (cero `network:fetch`).
- **Validación estricta (`validateSubmission`):** `formId` en `kebab-case`, `name` (1–120), `email` (`<= 254`), `subject` (0–160), `message` (1–5000), `extra` acotado y limpieza de caracteres de control ASCII.
- **Anti-spam sin CAPTCHA (`evaluateSpamSignals`):**
  - Honeypot (`website` / `_hp`) → respuesta silenciosa `202`.
  - Llenado `< 2000ms` → señal `too_fast`.
  - Más de `3` URLs → señal `excessive_links`.
- **XSS y CSV Formula Injection:**
  - `renderSubmissionPreviewHtml` escapa todo contenido HTML sin `<script>`, `<style>` ni `on*=`.
  - `exportSubmissionsToCsv` neutraliza celdas que inicien con `=`, `+`, `-`, `@`, `\t` o `\r` prefijando `'`.
- **RBAC y máquina de estados:**
  - Estados: `unread` | `read` | `archived` | `spam`.
  - `editor` y `admin` moderan; **solo `admin`** puede borrar envíos o exportar CSV.
- **CSP `A-07` (`renderFormContract`):** `0` `<script>`, `0` `on*=`, `0` `<style>` inline y campo honeypot con `aria-hidden="true"` y `tabindex="-1"`.

## Verificación offline de la firma

```bash
npm ci
npm run build
node scripts/verify-signature.mjs
```

El script verifica `OFFICIAL_SIGNING_PUBLIC_KEY.json`, `plugin-signature.json`, `manifest.json` (incluyendo `trustTier` y `publisher.did`), el bundle `dist/plugin-entry.js` y las fuentes `src/*.ts`. Si cambia 1 solo byte o se altera `trustTier`, termina con código de salida distinto de `0`.

## Integración en Portaless

1. Instala o referencia `@portaless/plugin-forms` desde el registro de plugins de Portaless.
2. Verifica la firma offline antes de habilitar el plugin.
3. Concede únicamente `storage:read` y `storage:write` en el Centro de Permisos.
4. Inserta el HTML devuelto por `renderFormContract({ formId, action })` en tus páginas públicas (100 % compatible con CSP `A-07`).
