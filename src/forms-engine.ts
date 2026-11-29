export type SubmissionStatus = "unread" | "read" | "archived" | "spam";
export type FormsRole = "viewer" | "editor" | "admin";
export type FormsAction = "list" | "read" | "moderate" | "delete" | "export_csv";
export type SpamSignal = "honeypot_triggered" | "too_fast" | "excessive_links";

export interface RawSubmissionInput {
  formId: unknown;
  name: unknown;
  email: unknown;
  subject?: unknown;
  message: unknown;
  extra?: unknown;
  website?: unknown;
  _hp?: unknown;
  elapsedMs?: unknown;
  startedAtMs?: unknown;
  submittedAtMs?: unknown;
}

export type ExtraFieldValue = string | number | boolean;

export interface NormalizedSubmission {
  id: string;
  formId: string;
  name: string;
  email: string;
  subject: string;
  message: string;
  extra: Record<string, ExtraFieldValue>;
  status: SubmissionStatus;
  spamSignals: SpamSignal[];
  createdAt: string;
  updatedAt: string;
}

export interface SubmissionValidationResult {
  valid: boolean;
  errors: string[];
  data?: {
    formId: string;
    name: string;
    email: string;
    subject: string;
    message: string;
    extra: Record<string, ExtraFieldValue>;
  };
}

export interface SpamEvaluationResult {
  isSpam: boolean;
  silentAccept: boolean;
  statusCode: 200 | 202;
  signals: SpamSignal[];
  urlCount: number;
}

export interface FormContractOptions {
  formId: string;
  action: string;
  submitLabel?: string;
  includeSubject?: boolean;
  honeypotField?: "_hp" | "website";
  startedAtMs?: number;
}

const KEBAB_CASE_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"']+/gi;

const MAX_FORM_ID_LEN = 64;
const MAX_NAME_LEN = 120;
const MAX_EMAIL_LEN = 254;
const MAX_SUBJECT_LEN = 160;
const MAX_MESSAGE_LEN = 5000;
const MAX_EXTRA_KEYS = 16;
const MAX_EXTRA_KEY_LEN = 64;
const MAX_EXTRA_VALUE_LEN = 500;
const MIN_HUMAN_FILL_MS = 2000;
const MAX_ALLOWED_URLS = 3;

export const ALLOWED_STATUS_TRANSITIONS: Record<SubmissionStatus, readonly SubmissionStatus[]> = {
  unread: ["read", "archived", "spam"],
  read: ["unread", "archived", "spam"],
  archived: ["unread", "read", "spam"],
  spam: ["unread", "read", "archived"],
};

export const RBAC_MATRIX: Record<FormsRole, readonly FormsAction[]> = {
  viewer: ["list", "read"],
  editor: ["list", "read", "moderate"],
  admin: ["list", "read", "moderate", "delete", "export_csv"],
};

export class ForbiddenError extends Error {
  readonly statusCode = 403;
  constructor(message: string) {
    super(message);
    this.name = "ForbiddenError";
  }
}

export class InvalidTransitionError extends Error {
  readonly statusCode = 409;
  constructor(message: string) {
    super(message);
    this.name = "InvalidTransitionError";
  }
}

/**
 * Strips ASCII control characters.
 * When `preserveMultiline` is true, keeps `\n` (0x0A) and `\t` (0x09).
 */
export function stripControlChars(value: string, preserveMultiline = false): string {
  if (preserveMultiline) {
    return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
  }
  return value.replace(/[\u0000-\u001F\u007F]/g, "");
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/\//g, "&#x2F;");
}

export function validateSubmission(input: RawSubmissionInput): SubmissionValidationResult {
  const errors: string[] = [];

  if (!input || typeof input !== "object") {
    return { valid: false, errors: ["El cuerpo del envío debe ser un objeto."] };
  }

  const formId = typeof input.formId === "string" ? stripControlChars(input.formId).trim() : "";
  if (!formId || formId.length > MAX_FORM_ID_LEN || !KEBAB_CASE_RE.test(formId)) {
    errors.push('El campo "formId" debe estar en formato kebab-case (1-64 caracteres).');
  }

  const name = typeof input.name === "string" ? stripControlChars(input.name).trim() : "";
  if (name.length < 1 || name.length > MAX_NAME_LEN) {
    errors.push(`El campo "name" debe tener entre 1 y ${MAX_NAME_LEN} caracteres.`);
  }

  const email = typeof input.email === "string" ? stripControlChars(input.email).trim() : "";
  if (!email || email.length > MAX_EMAIL_LEN || !EMAIL_RE.test(email)) {
    errors.push(`El campo "email" debe ser un correo válido de hasta ${MAX_EMAIL_LEN} caracteres.`);
  }

  let subject = "";
  if (input.subject !== undefined && input.subject !== null) {
    if (typeof input.subject !== "string") {
      errors.push('El campo "subject" debe ser texto.');
    } else {
      subject = stripControlChars(input.subject).trim();
      if (subject.length > MAX_SUBJECT_LEN) {
        errors.push(`El campo "subject" no puede exceder ${MAX_SUBJECT_LEN} caracteres.`);
      }
    }
  }

  const message =
    typeof input.message === "string" ? stripControlChars(input.message, true).trim() : "";
  if (message.length < 1 || message.length > MAX_MESSAGE_LEN) {
    errors.push(`El campo "message" debe tener entre 1 y ${MAX_MESSAGE_LEN} caracteres.`);
  }

  const normalizedExtra: Record<string, ExtraFieldValue> = {};
  if (input.extra !== undefined && input.extra !== null) {
    if (typeof input.extra !== "object" || Array.isArray(input.extra)) {
      errors.push('El campo "extra" debe ser un objeto clave-valor plano.');
    } else {
      const entries = Object.entries(input.extra as Record<string, unknown>);
      if (entries.length > MAX_EXTRA_KEYS) {
        errors.push(`El campo "extra" admite como máximo ${MAX_EXTRA_KEYS} propiedades.`);
      } else {
        for (const [rawKey, rawVal] of entries) {
          const cleanKey = stripControlChars(rawKey).trim();
          if (!cleanKey || cleanKey.length > MAX_EXTRA_KEY_LEN) {
            errors.push(`Clave inválida en "extra": longitud permitida 1-${MAX_EXTRA_KEY_LEN}.`);
            continue;
          }
          if (typeof rawVal === "string") {
            const cleanVal = stripControlChars(rawVal, true).trim();
            if (cleanVal.length > MAX_EXTRA_VALUE_LEN) {
              errors.push(`El valor de "extra.${cleanKey}" excede ${MAX_EXTRA_VALUE_LEN} caracteres.`);
              continue;
            }
            normalizedExtra[cleanKey] = cleanVal;
          } else if (typeof rawVal === "number") {
            if (!Number.isFinite(rawVal)) {
              errors.push(`El valor numérico de "extra.${cleanKey}" debe ser finito.`);
              continue;
            }
            normalizedExtra[cleanKey] = rawVal;
          } else if (typeof rawVal === "boolean") {
            normalizedExtra[cleanKey] = rawVal;
          } else {
            errors.push(`Tipo no permitido en "extra.${cleanKey}" (solo string, number o boolean).`);
          }
        }
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: [],
    data: {
      formId,
      name,
      email,
      subject,
      message,
      extra: normalizedExtra,
    },
  };
}

export function evaluateSpamSignals(input: RawSubmissionInput): SpamEvaluationResult {
  const signals: SpamSignal[] = [];

  const hpWebsite = typeof input.website === "string" ? input.website.trim() : "";
  const hpUnderscore = typeof input._hp === "string" ? input._hp.trim() : "";
  const honeypotTriggered = hpWebsite.length > 0 || hpUnderscore.length > 0;

  if (honeypotTriggered) {
    signals.push("honeypot_triggered");
  }

  let elapsedMs: number | undefined;
  if (typeof input.elapsedMs === "number" && Number.isFinite(input.elapsedMs)) {
    elapsedMs = input.elapsedMs;
  } else if (
    typeof input.startedAtMs === "number" &&
    Number.isFinite(input.startedAtMs)
  ) {
    const submittedAt =
      typeof input.submittedAtMs === "number" && Number.isFinite(input.submittedAtMs)
        ? input.submittedAtMs
        : Date.now();
    elapsedMs = submittedAt - input.startedAtMs;
  }

  if (elapsedMs !== undefined && elapsedMs < MIN_HUMAN_FILL_MS) {
    signals.push("too_fast");
  }

  const combinedText = [
    typeof input.name === "string" ? input.name : "",
    typeof input.subject === "string" ? input.subject : "",
    typeof input.message === "string" ? input.message : "",
  ].join(" ");
  const urls = combinedText.match(URL_RE) ?? [];
  const urlCount = urls.length;

  if (urlCount > MAX_ALLOWED_URLS) {
    signals.push("excessive_links");
  }

  return {
    isSpam: signals.length > 0,
    silentAccept: honeypotTriggered,
    statusCode: honeypotTriggered ? 202 : 200,
    signals,
    urlCount,
  };
}

export function canPerformAction(role: FormsRole, action: FormsAction): boolean {
  const allowed = RBAC_MATRIX[role];
  return Array.isArray(allowed) && allowed.includes(action);
}

export function assertRolePermission(role: FormsRole, action: FormsAction): void {
  if (!canPerformAction(role, action)) {
    throw new ForbiddenError(
      `El rol "${role}" no tiene permiso para ejecutar la acción "${action}".`
    );
  }
}

export function canTransitionStatus(from: SubmissionStatus, to: SubmissionStatus): boolean {
  return ALLOWED_STATUS_TRANSITIONS[from].includes(to);
}

export function transitionSubmissionStatus(
  submission: NormalizedSubmission,
  to: SubmissionStatus,
  actorRole: FormsRole,
  nowIso: string = new Date().toISOString()
): NormalizedSubmission {
  assertRolePermission(actorRole, "moderate");
  if (!canTransitionStatus(submission.status, to)) {
    throw new InvalidTransitionError(
      `Transición de estado no permitida: "${submission.status}" -> "${to}".`
    );
  }
  return {
    ...submission,
    status: to,
    updatedAt: nowIso,
  };
}

export function renderSubmissionPreviewHtml(submission: NormalizedSubmission): string {
  const extraItems = Object.entries(submission.extra)
    .map(
      ([k, v]) =>
        `<li><strong>${escapeHtml(k)}:</strong> <span>${escapeHtml(String(v))}</span></li>`
    )
    .join("");

  const extraSection = extraItems
    ? `<ul class="portaless-submission-extra">${extraItems}</ul>`
    : "";

  return [
    `<article class="portaless-submission-preview" data-submission-id="${escapeHtml(submission.id)}" data-form-id="${escapeHtml(submission.formId)}" data-status="${escapeHtml(submission.status)}">`,
    `  <header class="portaless-submission-header">`,
    `    <h3>${escapeHtml(submission.subject || "(Sin asunto)")}</h3>`,
    `    <p class="portaless-submission-meta">De: <span>${escapeHtml(submission.name)}</span> &lt;<span>${escapeHtml(submission.email)}</span>&gt; · Estado: <span>${escapeHtml(submission.status)}</span></p>`,
    `  </header>`,
    `  <div class="portaless-submission-body">`,
    `    <p>${escapeHtml(submission.message)}</p>`,
    `  </div>`,
    extraSection ? `  ${extraSection}` : "",
    `  <footer class="portaless-submission-footer">`,
    `    <time datetime="${escapeHtml(submission.createdAt)}">${escapeHtml(submission.createdAt)}</time>`,
    `  </footer>`,
    `</article>`,
  ]
    .filter(Boolean)
    .join("\n");
}

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function neutralizeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe = FORMULA_PREFIX_RE.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportSubmissionsToCsv(submissions: readonly NormalizedSubmission[]): string {
  const header = [
    "id",
    "formId",
    "status",
    "name",
    "email",
    "subject",
    "message",
    "createdAt",
    "spamSignals",
  ].join(",");

  const rows = submissions.map((s) =>
    [
      neutralizeCsvCell(s.id),
      neutralizeCsvCell(s.formId),
      neutralizeCsvCell(s.status),
      neutralizeCsvCell(s.name),
      neutralizeCsvCell(s.email),
      neutralizeCsvCell(s.subject),
      neutralizeCsvCell(s.message),
      neutralizeCsvCell(s.createdAt),
      neutralizeCsvCell(s.spamSignals.join(";")),
    ].join(",")
  );

  return [header, ...rows].join("\n");
}

/**
 * Generates an HTML form contract strictly compatible with Portaless CSP A-07:
 * - 0 <script> tags
 * - 0 inline on*= event handlers
 * - 0 inline <style> tags or style= attributes
 * - Honeypot field with aria-hidden="true" and tabindex="-1"
 */
export function renderFormContract(options: FormContractOptions): string {
  const formId = stripControlChars(options.formId).trim();
  if (!formId || !KEBAB_CASE_RE.test(formId)) {
    throw new Error('renderFormContract requiere un "formId" válido en kebab-case.');
  }
  const action = stripControlChars(options.action).trim();
  if (!action || /^\s*javascript:/i.test(action)) {
    throw new Error('renderFormContract requiere un "action" seguro.');
  }

  const submitLabel = escapeHtml(options.submitLabel?.trim() || "Enviar");
  const includeSubject = options.includeSubject ?? true;
  const honeypotField = options.honeypotField === "website" ? "website" : "_hp";
  const startedAtMs =
    typeof options.startedAtMs === "number" && Number.isFinite(options.startedAtMs)
      ? Math.floor(options.startedAtMs)
      : Date.now();

  const subjectBlock = includeSubject
    ? [
        `  <div class="portaless-form-field">`,
        `    <label for="${escapeHtml(formId)}-subject">Asunto</label>`,
        `    <input id="${escapeHtml(formId)}-subject" name="subject" type="text" maxlength="${MAX_SUBJECT_LEN}">`,
        `  </div>`,
      ].join("\n")
    : "";

  return [
    `<form class="portaless-form" method="POST" action="${escapeHtml(action)}" data-portaless-form="${escapeHtml(formId)}">`,
    `  <input type="hidden" name="formId" value="${escapeHtml(formId)}">`,
    `  <input type="hidden" name="startedAtMs" value="${escapeHtml(String(startedAtMs))}">`,
    `  <div class="portaless-hp-field" aria-hidden="true">`,
    `    <label for="${escapeHtml(formId)}-${honeypotField}">No completar este campo</label>`,
    `    <input id="${escapeHtml(formId)}-${honeypotField}" name="${honeypotField}" type="text" value="" tabindex="-1" autocomplete="off" aria-hidden="true">`,
    `  </div>`,
    `  <div class="portaless-form-field">`,
    `    <label for="${escapeHtml(formId)}-name">Nombre</label>`,
    `    <input id="${escapeHtml(formId)}-name" name="name" type="text" required maxlength="${MAX_NAME_LEN}">`,
    `  </div>`,
    `  <div class="portaless-form-field">`,
    `    <label for="${escapeHtml(formId)}-email">Correo electrónico</label>`,
    `    <input id="${escapeHtml(formId)}-email" name="email" type="email" required maxlength="${MAX_EMAIL_LEN}">`,
    `  </div>`,
    subjectBlock,
    `  <div class="portaless-form-field">`,
    `    <label for="${escapeHtml(formId)}-message">Mensaje</label>`,
    `    <textarea id="${escapeHtml(formId)}-message" name="message" required maxlength="${MAX_MESSAGE_LEN}"></textarea>`,
    `  </div>`,
    `  <button class="portaless-form-submit" type="submit">${submitLabel}</button>`,
    `</form>`,
  ]
    .filter(Boolean)
    .join("\n");
}
