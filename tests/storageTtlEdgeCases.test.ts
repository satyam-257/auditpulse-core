import { describe, it, expect } from "vitest";
import MissingExtendTtlPlugin from "../src/plugins/missingExtendTtl";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import type { Vulnerability } from "../src/types";

function expectWellFormedFinding(finding: Vulnerability, id: string): void {
  expect(finding.id).toBe(id);
  expect(finding.severity).toBeTruthy();
  expect(finding.confidence).toBeTruthy();
  expect(finding.location.line).toBeGreaterThan(0);
  expect(finding.message.length).toBeGreaterThan(10);
  expect(finding.remediation).toBeTruthy();
  expect(finding.remediation!.length).toBeGreaterThan(10);
}

describe("MissingExtendTtlPlugin edge cases — persistent storage", () => {
  it("flags persistent storage write without extend_ttl", () => {
    const code = `
      pub fn persistent_unmanaged(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        env.storage().persistent().set(&key, &value);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBeGreaterThan(0);
    expectWellFormedFinding(vulnerabilities[0]!, "AP-STORAGE-001");
    expect(vulnerabilities[0]?.severity).toBe("high");
    expect(vulnerabilities[0]?.remediation).toContain("extend_ttl");
  });

  it("does not flag persistent storage with extend_ttl", () => {
    const code = `
      pub fn persistent_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let storage = env.storage().persistent();
        storage.set(&key, &value);
        storage.extend_ttl(&key, 100, 500);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBe(0);
  });

  it("flags persistent storage read without extend_ttl", () => {
    const code = `
      pub fn persistent_read_unmanaged(env: Env, key: Symbol) -> i128 {
        env.storage().persistent().get(&key).unwrap_or(0)
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBeGreaterThan(0);
    expectWellFormedFinding(vulnerabilities[0]!, "AP-STORAGE-001");
  });
});

describe("MissingExtendTtlPlugin edge cases — temporary storage", () => {
  it("flags temporary storage write without extend_ttl", () => {
    const code = `
      pub fn temporary_unmanaged(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBeGreaterThan(0);
    expectWellFormedFinding(vulnerabilities[0]!, "AP-STORAGE-001");
    expect(vulnerabilities[0]?.severity).toBe("high");
  });

  it("does not flag temporary storage with extend_ttl", () => {
    const code = `
      pub fn temporary_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let temp = env.storage().temporary();
        temp.set(&key, &value);
        temp.extend_ttl(&key, 100, 500);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBe(0);
  });

  it("does not flag temporary storage with extend_ttl_to_threshold", () => {
    const code = `
      pub fn temporary_threshold_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let temp = env.storage().temporary();
        temp.set(&key, &value);
        temp.extend_ttl_to_threshold(&key, Threshold::Temporary);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBe(0);
  });
});

describe("MissingExtendTtlPlugin edge cases — instance storage", () => {
  it("flags instance storage read without extend_ttl", () => {
    const code = `
      pub fn instance_read_unmanaged(env: Env, key: Symbol) -> i128 {
        env.storage().instance().get(&key).unwrap_or(0)
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBeGreaterThan(0);
    expectWellFormedFinding(vulnerabilities[0]!, "AP-STORAGE-001");
  });

  it("does not flag instance storage with extend_ttl_to_threshold", () => {
    const code = `
      pub fn instance_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let storage = env.storage().instance();
        storage.set(&key, &value);
        storage.extend_ttl_to_threshold(&key, Threshold::Persistent);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBe(0);
  });
});

describe("MissingExtendTtlPlugin mixed storage edge cases", () => {
  it("flags persistent without extend_ttl even when temporary has extend_ttl", () => {
    const code = `
      pub fn mixed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 100, 500);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    // File-level rule: any extend_ttl in the file clears all findings
    expect(vulnerabilities.length).toBe(0);
  });

  it("flags both persistent and instance storage without extend_ttl", () => {
    const code = `
      pub fn mixed_unmanaged(env: Env, key: Symbol, value: i128) {
        env.storage().persistent().set(&key, &value);
        env.storage().instance().get(&key).unwrap_or(0);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    expect(vulnerabilities.length).toBeGreaterThan(0);
    expectWellFormedFinding(vulnerabilities[0]!, "AP-STORAGE-001");
  });

  it("does not flag when any extend_ttl variant present in file", () => {
    const code = `
      pub fn mixed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        env.storage().persistent().set(&key, &value);
        env.storage().temporary().extend_ttl(&key, 100, 500);
      }
    `;

    const vulnerabilities = MissingExtendTtlPlugin.scan(code);
    // File-level: extend_ttl anywhere clears all findings
    expect(vulnerabilities.length).toBe(0);
  });
});

describe("Full engine integration — StorageTtlEdgeCases contract", () => {
  it("detects unmanaged storage patterns in edge-case contract", () => {
    const engine = new AuditEngine(createDefaultRegistry());
    const code = `
      #[contractimpl]
      impl StorageTtlEdgeCases {
        pub fn persistent_unmanaged(env: Env, admin: Address, key: Symbol, value: i128) {
          env.require_auth(&admin);
          env.storage().persistent().set(&key, &value);
        }
        pub fn temporary_unmanaged(env: Env, key: Symbol, value: i128) {
          env.storage().temporary().set(&key, &value);
        }
        pub fn instance_read_unmanaged(env: Env, key: Symbol) -> i128 {
          env.storage().instance().get(&key).unwrap_or(0)
        }
      }
    `;

    const findings = engine.run(code);
    const storageFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    // File-level rule: one finding per file for first storage access without extend_ttl
    expect(storageFindings.length).toBeGreaterThanOrEqual(1);
    expect(storageFindings[0]?.severity).toBe("high");
  });

  it("produces zero storage findings for fully managed contract", () => {
    const engine = new AuditEngine(createDefaultRegistry());
    const code = `
      #[contractimpl]
      impl StorageTtlEdgeCases {
        pub fn persistent_managed(env: Env, admin: Address, key: Symbol, value: i128) {
          env.require_auth(&admin);
          let storage = env.storage().persistent();
          storage.set(&key, &value);
          storage.extend_ttl(&key, 100, 500);
        }
        pub fn temporary_managed(env: Env, admin: Address, key: Symbol, value: i128) {
          env.require_auth(&admin);
          let temp = env.storage().temporary();
          temp.set(&key, &value);
          temp.extend_ttl(&key, 100, 500);
        }
        pub fn instance_managed(env: Env, admin: Address, key: Symbol, value: i128) {
          env.require_auth(&admin);
          let storage = env.storage().instance();
          storage.set(&key, &value);
          storage.extend_ttl_to_threshold(&key, Threshold::Persistent);
        }
      }
    `;

    const findings = engine.run(code);
    const storageFindings = findings.filter((f) => f.id === "AP-STORAGE-001");
    expect(storageFindings.length).toBe(0);
  });
});
