import { useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  FileSpreadsheet,
  Lock,
  Receipt,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Users,
} from "lucide-react";
import {
  HALO_BILLING_PRESETS,
  reconcileHaloBilling,
} from "../core/billing";
import type {
  HaloBillingClientConfig,
  HaloPermissionState,
} from "../core/types";

interface PermissionMeta {
  key: keyof HaloPermissionState;
  label: string;
  section: string;
  note?: string;
}

const HALO_PERMISSION_META: PermissionMeta[] = [
  { key: "clientsReadOnly", label: "Clients: Read Only", section: "Agent" },
  { key: "usersReadOnly", label: "Users: Read Only", section: "Agent" },
  { key: "allowAllClients", label: "Allow use of all Clients: Yes", section: "Agent" },
  { key: "itemsReadModify", label: "Items: Read & Modify", section: "Agent" },
  {
    key: "billingDetailsReadModify",
    label: "Billing Details: Read & Modify",
    section: "Agent",
  },
  {
    key: "invoicesReadCreateModify",
    label: "Invoices: Read, Create & Modify",
    section: "Agent",
  },
  {
    key: "contractsReadModify",
    label: "Client Contracts: Read & Modify",
    section: "Agent",
  },
  {
    key: "canViewItemPrices",
    label: "Can View Item Prices: Yes",
    section: "Billing",
  },
  {
    key: "canViewItemCosts",
    label: "Can View Item Costs: Yes",
    section: "Billing",
    note: "Required for MSPilot read-back verification",
  },
  {
    key: "appBillingScopes",
    label: "API App Scopes (customers/contracts/items/invoices)",
    section: "OAuth",
  },
];

function cloneConfig(preset: HaloBillingClientConfig): HaloBillingClientConfig {
  return {
    ...preset,
    permissions: { ...preset.permissions },
    devices: preset.devices.map((d) => ({ ...d })),
  };
}

function formatUsd(amount: number): string {
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(amount);
}

function formatTokens(count: number): string {
  if (count >= 1_000_000) {
    return `${(count / 1_000_000).toFixed(2)}M`;
  }
  if (count >= 1_000) {
    return `${(count / 1_000).toFixed(0)}k`;
  }
  return String(count);
}

export function HaloBillingTab() {
  const [selectedPresetId, setSelectedPresetId] = useState<string>(
    HALO_BILLING_PRESETS[0].clientId
  );
  const [config, setConfig] = useState<HaloBillingClientConfig>(() =>
    cloneConfig(HALO_BILLING_PRESETS[0])
  );
  const [showCsvPreview, setShowCsvPreview] = useState<boolean>(false);

  const result = useMemo(() => reconcileHaloBilling(config), [config]);

  const isFirstBillingMonth = config.invoiceMonth === config.firstBillingMonth;
  const expectedPowerKey = `${config.clientId}:${result.priorUsagePeriod}`;
  const isAlreadyInvoiced = config.previouslyInvoicedPowerKey === expectedPowerKey;

  // Compute per-user active standard device counts so the table highlights multi-device deduplication
  const standardActiveDeviceCountByUser = useMemo(() => {
    const map = new Map<string, number>();
    for (const d of config.devices) {
      if (
        d.seatType === "standard" &&
        d.seatStatus === "active" &&
        d.deviceStatus === "active"
      ) {
        map.set(d.userId, (map.get(d.userId) ?? 0) + 1);
      }
    }
    return map;
  }, [config.devices]);

  const cappedUserNames = useMemo(
    () => new Set(result.userCapsTriggered.map((u) => u.userName)),
    [result.userCapsTriggered]
  );

  function selectPreset(preset: HaloBillingClientConfig) {
    setSelectedPresetId(preset.clientId);
    setConfig(cloneConfig(preset));
  }

  function togglePermission(key: keyof HaloPermissionState) {
    setConfig((prev) => ({
      ...prev,
      permissions: {
        ...prev.permissions,
        [key]: !prev.permissions[key],
      },
    }));
  }

  function setAllPermissions(value: boolean) {
    setConfig((prev) => ({
      ...prev,
      permissions: {
        clientsReadOnly: value,
        usersReadOnly: value,
        allowAllClients: value,
        itemsReadModify: value,
        billingDetailsReadModify: value,
        invoicesReadCreateModify: value,
        contractsReadModify: value,
        canViewItemPrices: value,
        canViewItemCosts: value,
        appBillingScopes: value,
      },
    }));
  }

  function handleDownloadCsv() {
    const blob = new Blob([result.csvStatement], {
      type: "text/csv;charset=utf-8;",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `mspilot-usage-${config.clientId}-${result.priorUsagePeriod}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  const grantedCount = HALO_PERMISSION_META.filter(
    (m) => config.permissions[m.key]
  ).length;

  return (
    <div className="stack-lg">
      <div className="section-header">
        <div>
          <h2 className="section-title">HaloPSA Billing &amp; Seat Reconciler</h2>
          <p className="section-subtitle">
            Reconciles per-user multi-device Standard seat deduplication, Power arrears billing after the 48-hour month-end settlement window, hard $400/user &amp; client spend caps, idempotent Sync Now deduplication, and all 10 HaloPSA OAuth/Agent permissions.
          </p>
        </div>
        <div className="pill-strip">
          <span className="badge badge-mono badge-neutral">
            Invoice Date: {result.invoiceDate}
          </span>
          <span className="badge badge-mono badge-neutral">
            Arrears Period: {result.priorUsagePeriod}
          </span>
        </div>
      </div>

      {/* Preset Selector */}
      <div className="pill-strip" role="group" aria-label="Client billing presets">
        {HALO_BILLING_PRESETS.map((preset) => {
          const active = preset.clientId === selectedPresetId;
          return (
            <button
              key={preset.clientId}
              type="button"
              className={`scenario-pill ${active ? "active" : ""}`}
              onClick={() => selectPreset(preset)}
            >
              <span>{preset.clientName}</span>
              <span className="scenario-pill-tag">
                {preset.region.toUpperCase()} · {preset.devices.length} dev
              </span>
            </button>
          );
        })}
      </div>

      <div className="grid-split-billing">
        {/* LEFT COLUMN: Controls, Permissions, Seat/Device Table */}
        <div className="stack-lg">
          {/* Interactive Controls */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <Sliders size={15} />
                  Billing Policy &amp; Settlement Controls
                </h3>
                <p className="card-subtitle">
                  Mutate seat pricing, markups, spend caps, settlement timing, and currency live.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  const orig = HALO_BILLING_PRESETS.find(
                    (p) => p.clientId === selectedPresetId
                  );
                  if (orig) setConfig(cloneConfig(orig));
                }}
              >
                <RefreshCw size={13} />
                Reset Preset
              </button>
            </div>
            <div className="card-body stack-md">
              <div className="grid-3">
                <div className="field">
                  <label className="field-label" htmlFor="std-seat-price">
                    <span>Standard Seat ($)</span>
                    <span className="mono tabular" style={{ color: "var(--text-primary)" }}>
                      ${config.standardSeatPriceUsd}
                    </span>
                  </label>
                  <input
                    id="std-seat-price"
                    type="number"
                    min={0}
                    max={250}
                    step={1}
                    className="input mono tabular"
                    value={config.standardSeatPriceUsd}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        standardSeatPriceUsd: Math.max(0, Number(e.target.value) || 0),
                      }))
                    }
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="power-markup">
                    <span>Power Markup (%)</span>
                    <span className="mono tabular" style={{ color: "var(--accent-coral)" }}>
                      {config.powerMarkupPct}%
                    </span>
                  </label>
                  <input
                    id="power-markup"
                    type="range"
                    min={0}
                    max={100}
                    step={5}
                    className="range-input"
                    value={config.powerMarkupPct}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        powerMarkupPct: Number(e.target.value),
                      }))
                    }
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="per-user-cap">
                    <span>Per-User Power Cap</span>
                    <span className="mono tabular" style={{ color: "var(--text-primary)" }}>
                      ${config.perUserPowerCapUsd} / $400
                    </span>
                  </label>
                  <input
                    id="per-user-cap"
                    type="range"
                    min={0}
                    max={400}
                    step={25}
                    className="range-input"
                    value={Math.min(400, config.perUserPowerCapUsd)}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        perUserPowerCapUsd: Number(e.target.value),
                      }))
                    }
                  />
                </div>
              </div>

              <div className="grid-3">
                <div className="field">
                  <label className="field-label" htmlFor="client-cap">
                    <span>Client Power Cap ($)</span>
                    <span className="mono" style={{ fontSize: "10px" }}>
                      {config.clientPowerCapUsd === null ? "Uncapped" : `$${config.clientPowerCapUsd}`}
                    </span>
                  </label>
                  <input
                    id="client-cap"
                    type="number"
                    min={0}
                    max={1000000}
                    step={50}
                    placeholder="Uncapped"
                    className="input mono tabular"
                    value={config.clientPowerCapUsd ?? ""}
                    onChange={(e) => {
                      const val = e.target.value.trim();
                      setConfig((prev) => ({
                        ...prev,
                        clientPowerCapUsd: val === "" ? null : Math.max(0, Number(val) || 0),
                      }));
                    }}
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="settlement-hours">
                    <span>Hours Since Month-End</span>
                    <span
                      className="mono tabular"
                      style={{
                        color: result.settlementReady ? "var(--emerald)" : "var(--amber)",
                      }}
                    >
                      {config.hoursSinceMonthEnd}h {result.settlementReady ? "≥ 48h OK" : "< 48h HOLD"}
                    </span>
                  </label>
                  <input
                    id="settlement-hours"
                    type="range"
                    min={0}
                    max={72}
                    step={2}
                    className="range-input"
                    value={config.hoursSinceMonthEnd}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        hoursSinceMonthEnd: Number(e.target.value),
                      }))
                    }
                  />
                </div>

                <div className="field">
                  <label className="field-label" htmlFor="halo-currency">
                    <span>HaloPSA Currency</span>
                    <span
                      className="mono"
                      style={{
                        color: config.currency === "USD" ? "var(--emerald)" : "var(--rose)",
                      }}
                    >
                      {config.currency === "USD" ? "Supported" : "USD Required"}
                    </span>
                  </label>
                  <select
                    id="halo-currency"
                    className="select mono"
                    value={config.currency}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        currency: e.target.value as "USD" | "CAD",
                      }))
                    }
                  >
                    <option value="USD">USD — US Dollar (Supported)</option>
                    <option value="CAD">CAD — Canadian Dollar (Blocked)</option>
                  </select>
                </div>
              </div>

              {/* Behavioral Toggle Chips */}
              <div className="pill-strip" style={{ paddingTop: "4px" }}>
                <button
                  type="button"
                  className={`toggle-chip ${isFirstBillingMonth ? "on-amber" : ""}`}
                  onClick={() =>
                    setConfig((prev) => ({
                      ...prev,
                      firstBillingMonth:
                        prev.firstBillingMonth === prev.invoiceMonth
                          ? "2026-09"
                          : prev.invoiceMonth,
                    }))
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>First Billing Month (Defer Power)</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${isAlreadyInvoiced ? "on-emerald" : ""}`}
                  onClick={() =>
                    setConfig((prev) => ({
                      ...prev,
                      previouslyInvoicedPowerKey: isAlreadyInvoiced
                        ? null
                        : expectedPowerKey,
                    }))
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Simulate Already Invoiced (Idempotent Sync Now)</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${config.standardBillingMode === "included" ? "on" : ""}`}
                  onClick={() =>
                    setConfig((prev) => ({
                      ...prev,
                      standardBillingMode:
                        prev.standardBillingMode === "bill_customer"
                          ? "included"
                          : "bill_customer",
                    }))
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Standard Included in Agreement</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${config.powerBillingMode === "included" ? "on" : ""}`}
                  onClick={() =>
                    setConfig((prev) => ({
                      ...prev,
                      powerBillingMode:
                        prev.powerBillingMode === "bill_customer"
                          ? "included"
                          : "bill_customer",
                    }))
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Power Included in Agreement</span>
                </button>

                <button
                  type="button"
                  className={`toggle-chip ${config.syncPaused ? "on-rose" : ""}`}
                  onClick={() =>
                    setConfig((prev) => ({ ...prev, syncPaused: !prev.syncPaused }))
                  }
                >
                  <span className="switch-track">
                    <span className="switch-thumb" />
                  </span>
                  <span>Pause Halo Sync</span>
                </button>
              </div>
            </div>
          </div>

          {/* 10-Checkbox HaloPSA Permission Preflight Matrix */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  {result.permissionFailures.length === 0 ? (
                    <ShieldCheck size={15} color="var(--emerald)" />
                  ) : (
                    <ShieldAlert size={15} color="var(--rose)" />
                  )}
                  HaloPSA Permission Preflight Matrix ({grantedCount}/10)
                </h3>
                <p className="card-subtitle">
                  Toggle individual Halo Agent roles, Billing Permissions, and OAuth scopes — including the easy-to-miss &ldquo;Can View Item Costs&rdquo; read-back check.
                </p>
              </div>
              <div className="pill-strip">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setAllPermissions(true)}
                >
                  Grant All 10
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-rose-outline"
                  onClick={() =>
                    setConfig((prev) => ({
                      ...prev,
                      permissions: { ...prev.permissions, canViewItemCosts: false },
                    }))
                  }
                >
                  Revoke Cost Read-Back
                </button>
              </div>
            </div>
            <div className="card-body">
              <div className="perm-grid">
                {HALO_PERMISSION_META.map((perm) => {
                  const checked = config.permissions[perm.key];
                  return (
                    <button
                      key={perm.key}
                      type="button"
                      className={`perm-item ${checked ? "checked" : "missing"}`}
                      onClick={() => togglePermission(perm.key)}
                      aria-pressed={checked}
                    >
                      <span className="perm-checkbox">
                        {checked ? <Check size={11} strokeWidth={3} /> : "!"}
                      </span>
                      <span style={{ flex: 1, minWidth: 0 }}>
                        <span
                          style={{
                            display: "block",
                            color: checked ? "var(--text-primary)" : "#fecaca",
                            fontWeight: 500,
                          }}
                        >
                          {perm.label}
                        </span>
                        {perm.note && (
                          <span
                            style={{
                              display: "block",
                              fontSize: "10.5px",
                              color: checked ? "var(--text-muted)" : "var(--rose)",
                            }}
                          >
                            {perm.note}
                          </span>
                        )}
                      </span>
                      <span className="badge badge-mono badge-neutral" style={{ fontSize: "10px" }}>
                        {perm.section}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Live Seat & Device Reconciliation Table */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <Users size={15} />
                  Live Seat &amp; Device Deduplication Ledger
                </h3>
                <p className="card-subtitle">
                  Standard seats deduplicate per user across multiple active devices; suspended users or 0-active-device seats are excluded automatically.
                </p>
              </div>
              <div className="pill-strip">
                <span className="badge badge-emerald tabular">
                  {result.activeStandardSeats} Billable Std
                </span>
                <span className="badge badge-sky tabular">
                  {result.deduplicatedDevices} Deduped Dev
                </span>
                <span className="badge badge-neutral tabular">
                  {result.excludedSeats} Excluded
                </span>
                <span className="badge badge-coral tabular">
                  {result.activePowerSeats} Active Power
                </span>
              </div>
            </div>

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>User &amp; Device</th>
                    <th>Tier</th>
                    <th>Seat / Device Status</th>
                    <th>Billing Treatment</th>
                    <th style={{ textAlign: "right" }}>Prior Usage ({result.priorUsagePeriod})</th>
                    <th style={{ textAlign: "right" }}>Tokens / Reqs</th>
                  </tr>
                </thead>
                <tbody>
                  {config.devices.map((dev) => {
                    const isExcluded =
                      dev.seatStatus !== "active" || dev.deviceStatus !== "active";
                    const activeStdCount =
                      standardActiveDeviceCountByUser.get(dev.userId) ?? 0;
                    const isMultiDeviceDedup =
                      dev.seatType === "standard" &&
                      !isExcluded &&
                      activeStdCount > 1;
                    const isUserCapped =
                      dev.seatType === "power" && cappedUserNames.has(dev.userName);

                    return (
                      <tr
                        key={dev.deviceId}
                        className={isExcluded ? "row-muted" : undefined}
                      >
                        <td>
                          <div style={{ fontWeight: 500 }}>{dev.userName}</div>
                          <div className="mono" style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                            {dev.hostname} · {dev.model}
                          </div>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              dev.seatType === "power" ? "badge-coral" : "badge-neutral"
                            }`}
                          >
                            {dev.seatType === "power" ? "Power" : "Standard"}
                          </span>
                        </td>
                        <td>
                          <div className="entity-chip-list">
                            <span
                              className={`badge ${
                                dev.seatStatus === "active"
                                  ? "badge-emerald"
                                  : "badge-rose"
                              }`}
                            >
                              seat:{dev.seatStatus}
                            </span>
                            <span
                              className={`badge ${
                                dev.deviceStatus === "active"
                                  ? "badge-neutral"
                                  : "badge-amber"
                              }`}
                            >
                              dev:{dev.deviceStatus}
                            </span>
                          </div>
                        </td>
                        <td>
                          {isExcluded ? (
                            <span className="badge badge-rose">
                              Excluded ($0)
                            </span>
                          ) : isMultiDeviceDedup ? (
                            <span className="badge badge-sky">
                              {activeStdCount} active devices → 1 seat
                            </span>
                          ) : isUserCapped ? (
                            <span className="badge badge-amber">
                              Capped at ${Math.min(400, config.perUserPowerCapUsd)}/user
                            </span>
                          ) : dev.seatType === "power" ? (
                            <span className="badge badge-emerald">
                              Billed in arrears
                            </span>
                          ) : (
                            <span className="badge badge-emerald">1 billable seat</span>
                          )}
                        </td>
                        <td className="mono tabular" style={{ textAlign: "right" }}>
                          {dev.seatType === "power" ? (
                            <div>
                              <span
                                style={{
                                  color: isUserCapped ? "var(--amber)" : "var(--text-primary)",
                                  fontWeight: 600,
                                }}
                              >
                                {formatUsd(dev.priorMonthUsageUsd)}
                              </span>
                              <div style={{ fontSize: "10.5px", color: "var(--text-muted)" }}>
                                curr: {formatUsd(dev.currentMonthUsageUsd)}
                              </div>
                            </div>
                          ) : (
                            <span style={{ color: "var(--text-muted)" }}>—</span>
                          )}
                        </td>
                        <td className="mono tabular" style={{ textAlign: "right", fontSize: "11.5px" }}>
                          <div>{dev.requests.toLocaleString()} req</div>
                          <div style={{ color: "var(--text-muted)", fontSize: "10.5px" }}>
                            {formatTokens(dev.inputTokens)} in / {formatTokens(dev.outputTokens)} out
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: Next Invoice Estimate Card & CSV Statement */}
        <div className="stack-lg">
          <div className="invoice-box">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <Receipt size={16} color="var(--accent-coral)" />
                  Next HaloPSA Invoice Estimate
                </h3>
                <p className="card-subtitle">
                  {config.clientName} · Scheduled {result.invoiceDate} (5th of month)
                </p>
              </div>
              {result.readyToSync ? (
                <span className="badge badge-emerald">
                  <CheckCircle2 size={12} />
                  READY TO SYNC
                </span>
              ) : (
                <span className="badge badge-rose">
                  <Lock size={12} />
                  SYNC BLOCKED
                </span>
              )}
            </div>

            <div className="card-body stack-md">
              {/* Settlement & Idempotency Status Chips */}
              <div className="entity-chip-list">
                <span
                  className={`badge ${
                    result.settlementReady ? "badge-emerald" : "badge-amber"
                  }`}
                >
                  <Clock size={11} />
                  {result.settlementReady
                    ? `48h Settlement Cleared (${config.hoursSinceMonthEnd}h)`
                    : `Holding for 48h Settlement (${config.hoursSinceMonthEnd}h)`}
                </span>
                {result.idempotentDuplicatePrevented && (
                  <span className="badge badge-sky">
                    Idempotent Duplicate Prevented
                  </span>
                )}
                {result.clientCapTriggered && (
                  <span className="badge badge-amber">Client Cap Triggered</span>
                )}
              </div>

              {/* Line Items */}
              <div>
                {result.lines.map((line) => (
                  <div key={line.product} className="invoice-line">
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontWeight: 600, fontSize: "13.5px" }}>
                        {line.product}
                      </div>
                      <div style={{ fontSize: "12px", color: "var(--text-secondary)", marginTop: "2px" }}>
                        {line.description}
                      </div>
                      <div className="mono" style={{ fontSize: "11px", color: "var(--text-muted)", marginTop: "4px" }}>
                        Qty {line.quantity} × {formatUsd(line.unitPriceUsd)}
                      </div>
                      {line.skippedReason && (
                        <div style={{ marginTop: "6px" }}>
                          <span className="badge badge-amber">{line.skippedReason}</span>
                        </div>
                      )}
                    </div>
                    <div
                      className="mono tabular"
                      style={{
                        fontSize: "15px",
                        fontWeight: 600,
                        color:
                          line.totalUsd > 0
                            ? "var(--text-primary)"
                            : "var(--text-muted)",
                      }}
                    >
                      {formatUsd(line.totalUsd)}
                    </div>
                  </div>
                ))}
              </div>

              {/* Power Cap & Margin Math */}
              <div
                className="code-well"
                style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: "7px" }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                  }}
                >
                  <span>Raw Power Usage ({result.priorUsagePeriod})</span>
                  <span className="mono tabular">{formatUsd(result.rawPowerUsageUsd)}</span>
                </div>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                  }}
                >
                  <span>After User ($400 max) &amp; Client Caps</span>
                  <span className="mono tabular" style={{ color: "var(--amber)" }}>
                    {formatUsd(result.cappedPowerUsageUsd)}
                  </span>
                </div>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                  }}
                >
                  <span>Marked-Up Power Charge (+{config.powerMarkupPct}%)</span>
                  <span className="mono tabular">{formatUsd(result.markedUpPowerChargeUsd)}</span>
                </div>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: "12px",
                    color: "var(--emerald)",
                    paddingTop: "6px",
                    borderTop: "1px solid var(--border-hairline)",
                    fontWeight: 600,
                  }}
                >
                  <span>Estimated MSP Gross Margin</span>
                  <span className="mono tabular">{formatUsd(result.mspGrossMarginUsd)}</span>
                </div>
              </div>

              {/* Permission Failures */}
              {result.permissionFailures.length > 0 && (
                <div className="callout callout-rose">
                  <ShieldAlert size={16} />
                  <div style={{ flex: 1 }}>
                    <strong style={{ display: "block", marginBottom: "4px" }}>
                      Preflight Failed ({result.permissionFailures.length})
                    </strong>
                    <ul style={{ margin: 0, paddingLeft: "16px" }}>
                      {result.permissionFailures.map((err) => (
                        <li key={err}>{err}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              {/* Warnings */}
              {result.warnings.length > 0 && (
                <div className="callout callout-amber">
                  <AlertTriangle size={16} />
                  <div style={{ flex: 1 }}>
                    <strong style={{ display: "block", marginBottom: "4px" }}>
                      Billing Guardrails ({result.warnings.length})
                    </strong>
                    <ul style={{ margin: 0, paddingLeft: "16px" }}>
                      {result.warnings.map((w) => (
                        <li key={w}>{w}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              {/* Triggered User Caps Summary */}
              {result.userCapsTriggered.length > 0 && (
                <div className="callout callout-sky">
                  <AlertTriangle size={15} />
                  <div>
                    <strong>Per-User Cap Triggered:</strong>{" "}
                    {result.userCapsTriggered
                      .map(
                        (u) =>
                          `${u.userName} (${formatUsd(u.rawUsd)} → ${formatUsd(u.capUsd)})`
                      )
                      .join(", ")}
                  </div>
                </div>
              )}
            </div>

            <div className="invoice-total-row">
              <div>
                <div className="stat-label">Total HaloPSA Invoice ({config.currency})</div>
                <div style={{ fontSize: "11.5px", color: "var(--text-secondary)" }}>
                  Standard {formatUsd(result.standardChargeUsd)} + Power{" "}
                  {formatUsd(result.markedUpPowerChargeUsd)}
                </div>
              </div>
              <div
                className="mono tabular"
                style={{ fontSize: "26px", fontWeight: 600, color: "var(--text-primary)" }}
              >
                {formatUsd(result.totalInvoiceUsd)}
              </div>
            </div>
          </div>

          {/* CSV Usage Statement Card */}
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  <FileSpreadsheet size={15} />
                  CSV Usage Statement
                </h3>
                <p className="card-subtitle">
                  Exact 13-column breakdown matching MSPilot HaloPSA Power billing export.
                </p>
              </div>
            </div>
            <div className="card-body stack-sm">
              <div className="pill-strip">
                <button
                  type="button"
                  className="btn btn-coral"
                  onClick={handleDownloadCsv}
                >
                  <Download size={14} />
                  Download CSV Usage Statement
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setShowCsvPreview((prev) => !prev)}
                >
                  {showCsvPreview ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  {showCsvPreview ? "Hide CSV Preview" : "Expand CSV Preview"}
                </button>
              </div>

              {showCsvPreview && (
                <div className="code-well" style={{ marginTop: "6px" }}>
                  <div className="code-well-header">
                    <span>
                      mspilot-usage-{config.clientId}-{result.priorUsagePeriod}.csv
                    </span>
                    <span>{result.csvStatement.split("\n").length} lines</span>
                  </div>
                  <pre>{result.csvStatement}</pre>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
