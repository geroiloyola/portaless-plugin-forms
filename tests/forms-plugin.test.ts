import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ForbiddenError,
  InvalidTransitionError,
  assertRolePermission,
  canPerformAction,
  canTransitionStatus,
  evaluateSpamSignals,
  exportSubmissionsToCsv,
  handlePluginAction,
  neutralizeCsvCell,
  renderFormContract,
  renderSubmissionPreviewHtml,
  transitionSubmissionStatus,
  validateSubmission,
  type NormalizedSubmission,
} from "../src/plugin-entry.js";
// @ts-expect-error ESM JS verification helper
import { verifyPluginSignature } from "../scripts/verify-signature.mjs";

const ROOT_DIR = path.resolve(import.meta.dirname, "..");

function makeMemoryStorage(initial: unknown[] = []) {
  const store = new Map<string, unknown>([["forms:submissions:v1", initial]]);
  return {
    async read(key: string) {
      return store.get(key);
    },
    async write(key: string, value: unknown) {
      store.set(key, value);
    },
  };
}

function makeSubmission(overrides: Partial<NormalizedSubmission> = {}): NormalizedSubmission {
  return {
    id: "sub-1",
    formId: "contact-us",
    name: "Ada Lovelace",
    email: "ada@example.com",
    subject: "Consulta",
    message: "Hola equipo de Portaless.",
    extra: {},
    status: "unread",
    spamSignals: [],
    createdAt: "2026-11-28T12:00:00.000Z",
    updatedAt: "2026-11-28T12:00:00.000Z",
    ...overrides,
  };
}

describe("manifest.json alignment", () => {
  it("cumple con el esquema de Portaless, trustTier official y capacidades mínimas", () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "manifest.json"), "utf8"));
    expect(manifest.name).toBe("@portaless/plugin-forms");
    expect(manifest.entry).toBe("dist/plugin-entry.js");
    expect(manifest.runtime).toBe("javascript");
    expect(manifest.trustTier).toBe("official");
    expect(manifest.publisher?.did).toMatch(/^did:key:z[1-9A-HJ-NP-Za-km-z]+$/);

    const capIds = manifest.requestedCapabilities.map((c: { id: string }) => c.id);
    expect(capIds).toEqual(["storage:read", "storage:write"]);
    expect(capIds).not.toContain("network:fetch");
    for (const cap of manifest.requestedCapabilities) {
      expect(typeof cap.reason).toBe("string");
      expect(cap.reason.trim().length).toBeGreaterThanOrEqual(8);
    }
  });
});

describe("validateSubmission", () => {
  it("acepta un envío válido y limpia caracteres de control", () => {
    const res = validateSubmission({
      formId: "contact-form",
      name: "  Grace\u0000 Hopper\u0007 ",
      email: "grace@example.com",
      subject: "Hola\u001B mundo",
      message: "Primera línea\nSegunda\tcolumna\u0000",
      extra: { company: "Navy\u0008", priority: 1, newsletter: true },
    });
    expect(res.valid).toBe(true);
    expect(res.data).toEqual({
      formId: "contact-form",
      name: "Grace Hopper",
      email: "grace@example.com",
      subject: "Hola mundo",
      message: "Primera línea\nSegunda\tcolumna",
      extra: { company: "Navy", priority: 1, newsletter: true },
    });
  });

  it("rechaza formId no kebab-case, límites excedidos y extra no acotado", () => {
    const tooManyExtras: Record<string, string> = {};
    for (let i = 0; i < 17; i++) tooManyExtras[`k${i}`] = "v";

    const res = validateSubmission({
      formId: "Contact_Form",
      name: "",
      email: `${"a".repeat(250)}@b.com`,
      subject: "s".repeat(161),
      message: "m".repeat(5001),
      extra: tooManyExtras,
    });
    expect(res.valid).toBe(false);
    expect(res.errors.length).toBeGreaterThanOrEqual(5);
  });
});

describe("evaluateSpamSignals", () => {
  it("devuelve 202 silencioso cuando se activa honeypot website o _hp", () => {
    const res1 = evaluateSpamSignals({
      formId: "contact-us",
      name: "Bot",
      email: "bot@example.com",
      message: "Buy now",
      website: "https://spam.example",
      elapsedMs: 5000,
    });
    expect(res1.isSpam).toBe(true);
    expect(res1.silentAccept).toBe(true);
    expect(res1.statusCode).toBe(202);
    expect(res1.signals).toContain("honeypot_triggered");

    const res2 = evaluateSpamSignals({
      formId: "contact-us",
      name: "Bot",
      email: "bot@example.com",
      message: "Buy now",
      _hp: "filled",
      elapsedMs: 5000,
    });
    expect(res2.statusCode).toBe(202);
    expect(res2.silentAccept).toBe(true);
  });

  it("detecta too_fast (< 2000ms) y excessive_links (> 3 URLs)", () => {
    const res = evaluateSpamSignals({
      formId: "contact-us",
      name: "Fast Spammer",
      email: "fast@example.com",
      message:
        "Mira https://a.com https://b.com https://c.com y https://d.com ahora!",
      elapsedMs: 1200,
    });
    expect(res.isSpam).toBe(true);
    expect(res.silentAccept).toBe(false);
    expect(res.signals).toEqual(["too_fast", "excessive_links"]);
    expect(res.urlCount).toBe(4);
  });
});

describe("Seguridad XSS y CSV Formula Injection", () => {
  it("renderSubmissionPreviewHtml escapa payloads XSS sin scripts ni handlers", () => {
    const html = renderSubmissionPreviewHtml(
      makeSubmission({
        name: '<script>alert("xss")</script>',
        subject: '<img src=x onerror="alert(1)">',
        message: 'Hola <svg onload="evil()">',
        extra: { note: "<style>body{display:none}</style>" },
      })
    );
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<style/i);
    expect(html).not.toMatch(/<[^>]*\son\w+\s*=/i);
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  });

  it("exportSubmissionsToCsv neutraliza prefijos peligrosos =, +, -, @, \\t, \\r", () => {
    expect(neutralizeCsvCell("=CMD('calc')")).toBe("'=CMD('calc')");
    expect(neutralizeCsvCell("+1+1")).toBe("'+1+1");
    expect(neutralizeCsvCell("-2+3")).toBe("'-2+3");
    expect(neutralizeCsvCell("@SUM(1,2)")).toBe("\"'@SUM(1,2)\"");
    expect(neutralizeCsvCell("\t=1")).toBe("'\t=1");
    expect(neutralizeCsvCell("\r=1")).toBe("\"'\\r=1\"".replace("\\r", "\r"));

    const csv = exportSubmissionsToCsv([
      makeSubmission({
        name: "=HYPERLINK(\"http://evil\",\"click\")",
        subject: "+1234",
        message: "@evil",
      }),
    ]);
    expect(csv).toContain("\"'=HYPERLINK");
    expect(csv).toContain("'+1234");
    expect(csv).toContain("'@evil");
  });
});

describe("Máquina de estados y matriz RBAC", () => {
  it("permite transiciones válidas y rechaza transiciones redundantes", () => {
    expect(canTransitionStatus("unread", "read")).toBe(true);
    expect(canTransitionStatus("unread", "unread")).toBe(false);

    const sub = makeSubmission({ status: "unread" });
    const updated = transitionSubmissionStatus(sub, "read", "editor", "2026-11-28T13:00:00.000Z");
    expect(updated.status).toBe("read");

    expect(() => transitionSubmissionStatus(updated, "read", "editor")).toThrow(
      InvalidTransitionError
    );
  });

  it("editor y admin moderan; solo admin borra o exporta CSV", () => {
    expect(canPerformAction("viewer", "moderate")).toBe(false);
    expect(canPerformAction("editor", "moderate")).toBe(true);
    expect(canPerformAction("editor", "delete")).toBe(false);
    expect(canPerformAction("editor", "export_csv")).toBe(false);
    expect(canPerformAction("admin", "delete")).toBe(true);
    expect(canPerformAction("admin", "export_csv")).toBe(true);

    expect(() => assertRolePermission("editor", "delete")).toThrow(ForbiddenError);
    expect(() => assertRolePermission("editor", "export_csv")).toThrow(ForbiddenError);
  });
});

describe("renderFormContract compatible con CSP A-07", () => {
  it("genera HTML sin <script>, sin on*=, sin <style> y con honeypot accesible", () => {
    const html = renderFormContract({
      formId: "contact-us",
      action: "/api/forms/submit",
      startedAtMs: 1700000000000,
    });
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<style/i);
    expect(html).not.toMatch(/\son\w+\s*=/i);
    expect(html).not.toMatch(/\sstyle\s*=/i);
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('tabindex="-1"');
    expect(html).toContain('data-portaless-form="contact-us"');
  });
});

describe("handlePluginAction", () => {
  it("ejecuta flujo completo respetando capacidades y RBAC", async () => {
    const storage = makeMemoryStorage();
    const ctx = {
      grantedCapabilities: new Set(["storage:read", "storage:write"]),
      storage,
      now: () => new Date("2026-11-28T15:00:00.000Z"),
      generateId: () => "sub-fixed-1",
    };

    const hpRes = (await handlePluginAction(
      {
        action: "submitForm",
        input: {
          formId: "contact-us",
          name: "Bot",
          email: "bot@example.com",
          message: "spam",
          _hp: "bot-value",
        },
      },
      ctx
    )) as { statusCode: number; silent: boolean };
    expect(hpRes.statusCode).toBe(202);
    expect(hpRes.silent).toBe(true);

    const okRes = (await handlePluginAction(
      {
        action: "submitForm",
        input: {
          formId: "contact-us",
          name: "Alan Turing",
          email: "alan@example.com",
          subject: "Hola",
          message: "Mensaje legítimo",
          elapsedMs: 5000,
        },
      },
      ctx
    )) as { statusCode: number; submission: NormalizedSubmission };
    expect(okRes.statusCode).toBe(201);
    expect(okRes.submission.id).toBe("sub-fixed-1");

    await expect(
      handlePluginAction({ action: "exportCsv", role: "editor" }, ctx)
    ).rejects.toThrow(ForbiddenError);

    const csvRes = (await handlePluginAction(
      { action: "exportCsv", role: "admin" },
      ctx
    )) as { statusCode: number; csv: string };
    expect(csvRes.statusCode).toBe(200);
    expect(csvRes.csv).toContain("Alan Turing");
  });
});

describe("Verificación criptográfica offline e higiene del repositorio", () => {
  it("verifica la firma oficial Ed25519 + did:key y falla si cambia 1 byte o trustTier", () => {
    const ok = verifyPluginSignature(ROOT_DIR);
    expect(ok.valid).toBe(true);
    expect(ok.trustTier).toBe("official");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "portaless-sig-test-"));
    try {
      for (const rel of [
        "OFFICIAL_SIGNING_PUBLIC_KEY.json",
        "plugin-signature.json",
        "manifest.json",
      ]) {
        fs.copyFileSync(path.join(ROOT_DIR, rel), path.join(tmpDir, rel));
      }
      fs.mkdirSync(path.join(tmpDir, "dist"), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, "src"), { recursive: true });
      fs.copyFileSync(
        path.join(ROOT_DIR, "dist/plugin-entry.js"),
        path.join(tmpDir, "dist/plugin-entry.js")
      );
      fs.copyFileSync(
        path.join(ROOT_DIR, "src/forms-engine.ts"),
        path.join(tmpDir, "src/forms-engine.ts")
      );
      fs.copyFileSync(
        path.join(ROOT_DIR, "src/plugin-entry.ts"),
        path.join(tmpDir, "src/plugin-entry.ts")
      );

      expect(verifyPluginSignature(tmpDir).valid).toBe(true);

      // Alterar trustTier en manifest.json debe fallar
      const tamperedManifest = JSON.parse(
        fs.readFileSync(path.join(tmpDir, "manifest.json"), "utf8")
      );
      tamperedManifest.trustTier = "community";
      fs.writeFileSync(
        path.join(tmpDir, "manifest.json"),
        JSON.stringify(tamperedManifest, null, 2)
      );
      expect(() => verifyPluginSignature(tmpDir)).toThrow();

      // Restaurar manifest y alterar 1 byte del bundle debe fallar
      fs.copyFileSync(path.join(ROOT_DIR, "manifest.json"), path.join(tmpDir, "manifest.json"));
      const bundlePath = path.join(tmpDir, "dist/plugin-entry.js");
      fs.appendFileSync(bundlePath, " ");
      expect(() => verifyPluginSignature(tmpDir)).toThrow();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("garantiza 0 archivos .key/.pem ni cadenas PRIVATE KEY dentro del repositorio", () => {
    const violations: string[] = [];
    function walk(dir: string) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === ".git" || entry.name === "node_modules" || entry.name === "dist") {
          continue;
        }
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
        } else {
          if (entry.name.endsWith(".key") || entry.name.endsWith(".pem")) {
            violations.push(`Archivo de clave prohibido: ${fullPath}`);
          }
          if (!fullPath.endsWith("forms-plugin.test.ts") && !fullPath.endsWith("ci.yml")) {
            const content = fs.readFileSync(fullPath, "utf8");
            if (content.includes("PRIVATE KEY")) {
              violations.push(`Cadena PRIVATE KEY encontrada en: ${fullPath}`);
            }
          }
        }
      }
    }
    walk(ROOT_DIR);
    expect(violations).toEqual([]);
  });
});
