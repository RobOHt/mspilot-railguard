import type {
  DeviceSeatRecord,
  HaloBillingClientConfig,
  HaloBillingReconciliation,
  HaloInvoiceLine,
} from "./types";

const MAX_PER_USER_POWER_CAP_USD = 400;
const MAX_CLIENT_POWER_CAP_USD = 1_000_000;
const SETTLEMENT_WINDOW_HOURS = 48;

const CSV_HEADER =
  "usage_period,region,client_name,user_name,device_hostname,model,requests,input_tokens,output_tokens,recorded_usage_usd,capped_usage_usd,markup_pct,customer_charge_usd";

function round2(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.sign(value) * (Math.round((Math.abs(value) + Number.EPSILON) * 100) / 100);
}

function computePriorUsagePeriod(invoiceMonth: string): string {
  const match = /^(\d{4})-(\d{2})$/.exec(invoiceMonth.trim());
  if (!match) {
    return invoiceMonth;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  if (month <= 1) {
    return `${year - 1}-12`;
  }
  return `${year}-${String(month - 1).padStart(2, "0")}`;
}

function csvEscape(value: string | number): string {
  const raw = String(value);
  if (/[",\r\n]/.test(raw)) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

function checkPermissionPreflight(config: HaloBillingClientConfig): string[] {
  const failures: string[] = [];
  const p = config.permissions;

  if (!p.clientsReadOnly) {
    failures.push("Clients Access Level: Read Only");
  }
  if (!p.usersReadOnly) {
    failures.push("Users Access Level: Read Only");
  }
  if (!p.allowAllClients) {
    failures.push("Allow use of all Clients: Yes");
  }
  if (!p.itemsReadModify) {
    failures.push("Items Access Level: Read and Modify");
  }
  if (!p.billingDetailsReadModify) {
    failures.push("Billing Details Access Level: Read and Modify");
  }
  if (!p.invoicesReadCreateModify) {
    failures.push("Invoices Access Level: Read, Create and Modify");
  }
  if (!p.contractsReadModify) {
    failures.push("Client Contracts Access Level: Read and Modify");
  }
  if (!p.canViewItemPrices) {
    failures.push("Billing Permissions -> Can View Item Prices: Yes");
  }
  if (!p.canViewItemCosts) {
    failures.push(
      "Billing Permissions -> Can View Item Costs: Yes — MSPilot reads back costs to verify saved charges"
    );
  }
  if (!p.appBillingScopes) {
    failures.push(
      "Halo API App scopes: read:customers, read/edit:contracts, read/edit:items, read/edit:invoices"
    );
  }
  if (config.currency !== "USD") {
    failures.push("HaloPSA billing sync requires USD currency configured in Halo");
  }

  return failures;
}

export function reconcileHaloBilling(
  config: HaloBillingClientConfig
): HaloBillingReconciliation {
  const permissionFailures = checkPermissionPreflight(config);
  const warnings: string[] = [];

  const invoiceDate = `${config.invoiceMonth}-05`;
  const priorUsagePeriod = computePriorUsagePeriod(config.invoiceMonth);
  const settlementReady = config.hoursSinceMonthEnd >= SETTLEMENT_WINDOW_HOURS;

  if (!settlementReady) {
    warnings.push(
      "Power usage settles for 48 hours after month-end before the 5th-of-month invoice sync."
    );
  }
  if (config.syncPaused) {
    warnings.push(
      "HaloPSA billing sync is paused for this client; invoice lines are preview-only until resumed."
    );
  }
  if (!config.mspilotCreatesInvoices) {
    warnings.push(
      "MSPilot invoice creation is disabled; HaloPSA recurring invoice schedule must already exist."
    );
  }
  if (config.perUserPowerCapUsd > MAX_PER_USER_POWER_CAP_USD) {
    warnings.push(
      `Configured per-user Power cap ($${config.perUserPowerCapUsd}) exceeds MSPilot's $400/billing cycle hard maximum; clamped to $400.`
    );
  }
  if (
    config.clientPowerCapUsd !== null &&
    config.clientPowerCapUsd > MAX_CLIENT_POWER_CAP_USD
  ) {
    warnings.push(
      `Configured client Power cap ($${config.clientPowerCapUsd}) exceeds MSPilot's $1,000,000 hard maximum; clamped to $1,000,000.`
    );
  }

  // Group Standard devices by userId for strict per-user seat deduplication.
  const standardByUser = new Map<string, DeviceSeatRecord[]>();
  const powerByUser = new Map<string, DeviceSeatRecord[]>();

  for (const device of config.devices) {
    if (device.seatType === "standard") {
      const list = standardByUser.get(device.userId) ?? [];
      list.push(device);
      standardByUser.set(device.userId, list);
    } else {
      const list = powerByUser.get(device.userId) ?? [];
      list.push(device);
      powerByUser.set(device.userId, list);
    }
  }

  let activeStandardSeats = 0;
  let deduplicatedDevices = 0;
  let excludedSeats = 0;

  for (const userDevices of standardByUser.values()) {
    const hasSuspended = userDevices.some((d) => d.seatStatus === "suspended");
    const activeDevices = userDevices.filter(
      (d) => d.seatStatus === "active" && d.deviceStatus === "active"
    );

    if (!hasSuspended && activeDevices.length >= 1) {
      activeStandardSeats += 1;
      if (activeDevices.length > 1) {
        deduplicatedDevices += activeDevices.length - 1;
      }
    } else {
      excludedSeats += 1;
    }
  }

  // Power seats & hard spend caps ($400 per-user max, $1,000,000 client max).
  const effectivePerUserCap = Math.min(
    MAX_PER_USER_POWER_CAP_USD,
    Math.max(0, config.perUserPowerCapUsd)
  );

  let activePowerSeats = 0;
  let rawPowerUsageSum = 0;
  let userCappedSum = 0;
  const userCapsTriggered: Array<{
    userName: string;
    rawUsd: number;
    capUsd: number;
  }> = [];
  const userCapFactorByUserId = new Map<string, number>();

  for (const [userId, userDevices] of powerByUser.entries()) {
    const hasSuspended = userDevices.some((d) => d.seatStatus === "suspended");
    const activeDevices = userDevices.filter(
      (d) => d.seatStatus === "active" && d.deviceStatus === "active"
    );

    if (!hasSuspended && activeDevices.length >= 1) {
      activePowerSeats += 1;
    } else if (!standardByUser.has(userId)) {
      excludedSeats += 1;
    }

    const userRawUsd = round2(
      userDevices.reduce((acc, d) => acc + Math.max(0, d.priorMonthUsageUsd), 0)
    );
    rawPowerUsageSum += userRawUsd;

    let userCappedUsd = userRawUsd;
    if (userRawUsd > effectivePerUserCap) {
      userCappedUsd = round2(effectivePerUserCap);
      userCapsTriggered.push({
        userName: userDevices[0]?.userName ?? userId,
        rawUsd: userRawUsd,
        capUsd: effectivePerUserCap,
      });
    }

    userCappedSum += userCappedUsd;
    userCapFactorByUserId.set(
      userId,
      userRawUsd > 0 ? userCappedUsd / userRawUsd : 0
    );
  }

  const rawPowerUsageUsd = round2(rawPowerUsageSum);
  const roundedUserCappedSum = round2(userCappedSum);

  let cappedPowerUsageUsd = roundedUserCappedSum;
  let clientCapTriggered = false;

  if (config.clientPowerCapUsd !== null) {
    const effectiveClientCap = Math.min(
      MAX_CLIENT_POWER_CAP_USD,
      Math.max(0, config.clientPowerCapUsd)
    );
    if (roundedUserCappedSum > effectiveClientCap) {
      cappedPowerUsageUsd = round2(effectiveClientCap);
      clientCapTriggered = true;
    }
  } else if (roundedUserCappedSum > MAX_CLIENT_POWER_CAP_USD) {
    cappedPowerUsageUsd = MAX_CLIENT_POWER_CAP_USD;
    clientCapTriggered = true;
  }

  const clientCapFactor =
    roundedUserCappedSum > 0 ? cappedPowerUsageUsd / roundedUserCappedSum : 0;

  // First billing month & idempotency rules for Power arrears billing.
  const isFirstBillingMonth = config.invoiceMonth === config.firstBillingMonth;
  const expectedPowerKey = `${config.clientId}:${priorUsagePeriod}`;
  const idempotentDuplicatePrevented =
    !isFirstBillingMonth && config.previouslyInvoicedPowerKey === expectedPowerKey;

  let markedUpPowerChargeUsd = 0;
  let powerSkippedReason: string | undefined;
  let powerDescription = `Power usage for ${priorUsagePeriod} (${activePowerSeats} active Power seats, ${config.powerMarkupPct}% markup)`;

  if (isFirstBillingMonth) {
    markedUpPowerChargeUsd = 0;
    powerSkippedReason =
      "First billing month: Standard seats only; Power usage bills in arrears next month";
    powerDescription = `Power usage deferred from first billing month (${config.invoiceMonth}) to next month's invoice`;
    warnings.push(powerSkippedReason);
  } else if (idempotentDuplicatePrevented) {
    markedUpPowerChargeUsd = 0;
    powerSkippedReason = `Already invoiced for ${priorUsagePeriod} (idempotent Sync now skipped duplicate Power line)`;
    powerDescription = `Power usage for ${priorUsagePeriod} already synced (duplicate line prevented)`;
    warnings.push(powerSkippedReason);
  } else if (config.powerBillingMode === "included") {
    markedUpPowerChargeUsd = 0;
    powerSkippedReason = "Power usage included in MSP agreement (no pass-through charge)";
    powerDescription = `Power usage for ${priorUsagePeriod} included in agreement ($${cappedPowerUsageUsd.toFixed(2)} cost basis)`;
  } else {
    markedUpPowerChargeUsd = round2(
      cappedPowerUsageUsd * (1 + config.powerMarkupPct / 100)
    );
  }

  // Standard seats line & invoice totals.
  const standardChargeUsd =
    config.standardBillingMode === "included"
      ? 0
      : round2(activeStandardSeats * config.standardSeatPriceUsd);

  const totalInvoiceUsd = round2(standardChargeUsd + markedUpPowerChargeUsd);

  // Power wholesale cost applies on this invoice when Power is billed (or absorbed as included).
  const powerCostBasisOnInvoice =
    isFirstBillingMonth || idempotentDuplicatePrevented ? 0 : cappedPowerUsageUsd;
  const mspGrossMarginUsd = round2(
    markedUpPowerChargeUsd - powerCostBasisOnInvoice + standardChargeUsd
  );

  const standardLine: HaloInvoiceLine = {
    product: "MSPilot Standard Seats",
    quantity: activeStandardSeats,
    unitPriceUsd:
      config.standardBillingMode === "included"
        ? 0
        : round2(config.standardSeatPriceUsd),
    totalUsd: standardChargeUsd,
    description:
      config.standardBillingMode === "included"
        ? `Standard seats for ${config.invoiceMonth} included in MSP agreement (${activeStandardSeats} active deduplicated users)`
        : `Recurring Standard seats for ${config.invoiceMonth} (${activeStandardSeats} active deduplicated users)`,
    ...(config.standardBillingMode === "included"
      ? { skippedReason: "Standard seats included in MSP agreement" }
      : {}),
  };

  const powerLine: HaloInvoiceLine = {
    product: "MSPilot Power Usage",
    quantity: 1,
    unitPriceUsd: markedUpPowerChargeUsd,
    totalUsd: markedUpPowerChargeUsd,
    description: powerDescription,
    ...(powerSkippedReason ? { skippedReason: powerSkippedReason } : {}),
  };

  // Build CSV Usage Statement matching halo-psa.md column spec verbatim.
  const powerDevicesWithUsage = config.devices.filter(
    (d) => d.seatType === "power" && d.priorMonthUsageUsd > 0
  );

  const csvRows: string[] = [CSV_HEADER];

  if (powerDevicesWithUsage.length === 0) {
    csvRows.push(
      [
        priorUsagePeriod,
        config.region.toUpperCase(),
        config.clientName,
        "ALL_USERS",
        "SUMMARY",
        "none",
        0,
        0,
        0,
        "0.00",
        "0.00",
        config.powerMarkupPct,
        "0.00",
      ]
        .map(csvEscape)
        .join(",")
    );
  } else {
    for (const device of powerDevicesWithUsage) {
      const userFactor = userCapFactorByUserId.get(device.userId) ?? 1;
      const recordedUsd = round2(device.priorMonthUsageUsd);
      const deviceCappedUsd = round2(recordedUsd * userFactor * clientCapFactor);
      const deviceCustomerChargeUsd =
        isFirstBillingMonth ||
        idempotentDuplicatePrevented ||
        config.powerBillingMode === "included"
          ? 0
          : round2(deviceCappedUsd * (1 + config.powerMarkupPct / 100));

      csvRows.push(
        [
          priorUsagePeriod,
          config.region.toUpperCase(),
          config.clientName,
          device.userName,
          device.hostname,
          device.model,
          device.requests,
          device.inputTokens,
          device.outputTokens,
          recordedUsd.toFixed(2),
          deviceCappedUsd.toFixed(2),
          config.powerMarkupPct,
          deviceCustomerChargeUsd.toFixed(2),
        ]
          .map(csvEscape)
          .join(",")
      );
    }
  }

  const readyToSync =
    permissionFailures.length === 0 && !config.syncPaused && settlementReady;

  return {
    readyToSync,
    invoiceDate,
    priorUsagePeriod,
    settlementReady,
    activeStandardSeats,
    deduplicatedDevices,
    excludedSeats,
    activePowerSeats,
    rawPowerUsageUsd,
    cappedPowerUsageUsd,
    userCapsTriggered,
    clientCapTriggered,
    markedUpPowerChargeUsd,
    standardChargeUsd,
    totalInvoiceUsd,
    mspGrossMarginUsd,
    idempotentDuplicatePrevented,
    permissionFailures,
    warnings,
    lines: [standardLine, powerLine],
    csvStatement: csvRows.join("\n"),
  };
}

export const HALO_BILLING_PRESETS: HaloBillingClientConfig[] = [
  {
    clientId: "cli_northwind_dental",
    clientName: "Northwind Dental (Canada)",
    region: "ca",
    currency: "USD",
    firstBillingMonth: "2026-09",
    invoiceMonth: "2026-12",
    hoursSinceMonthEnd: 72,
    standardSeatPriceUsd: 29,
    standardBillingMode: "bill_customer",
    powerBillingMode: "bill_customer",
    powerMarkupPct: 25,
    perUserPowerCapUsd: 400,
    clientPowerCapUsd: 2500,
    mspilotCreatesInvoices: true,
    syncPaused: false,
    previouslyInvoicedPowerKey: null,
    permissions: {
      clientsReadOnly: true,
      usersReadOnly: true,
      allowAllClients: true,
      itemsReadModify: true,
      billingDetailsReadModify: true,
      invoicesReadCreateModify: true,
      contractsReadModify: true,
      canViewItemPrices: true,
      canViewItemCosts: true,
      appBillingScopes: true,
    },
    devices: [
      {
        deviceId: "dev_nw_01",
        hostname: "NW-DESK-01",
        userId: "usr_sarah",
        userName: "Sarah Chen",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 210,
        inputTokens: 980000,
        outputTokens: 310000,
      },
      {
        deviceId: "dev_nw_02",
        hostname: "NW-LAP-02",
        userId: "usr_sarah",
        userName: "Sarah Chen",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 145,
        inputTokens: 640000,
        outputTokens: 205000,
      },
      {
        deviceId: "dev_nw_03",
        hostname: "NW-DESK-03",
        userId: "usr_marcus",
        userName: "Marcus Patel",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "gpt-5.2",
        requests: 190,
        inputTokens: 820000,
        outputTokens: 270000,
      },
      {
        deviceId: "dev_nw_04",
        hostname: "NW-LAP-04",
        userId: "usr_elena",
        userName: "Elena Gomez",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 132,
        inputTokens: 590000,
        outputTokens: 185000,
      },
      {
        deviceId: "dev_nw_05",
        hostname: "NW-DESK-05",
        userId: "usr_liam",
        userName: "Liam Brooks (Suspended)",
        seatType: "standard",
        seatStatus: "suspended",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 0,
        inputTokens: 0,
        outputTokens: 0,
      },
      {
        deviceId: "dev_nw_06",
        hostname: "NW-LAP-06",
        userId: "usr_priya",
        userName: "Priya Nair (Pending)",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "pending_approval",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 0,
        inputTokens: 0,
        outputTokens: 0,
      },
      {
        deviceId: "dev_nw_07",
        hostname: "NW-MBP-01",
        userId: "usr_hannah",
        userName: "Dr. Hannah Cho",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 462,
        currentMonthUsageUsd: 118.4,
        model: "claude-opus-4-6",
        requests: 1840,
        inputTokens: 14200000,
        outputTokens: 3150000,
      },
      {
        deviceId: "dev_nw_08",
        hostname: "NW-DEV-02",
        userId: "usr_david",
        userName: "David Kim",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 148,
        currentMonthUsageUsd: 64.2,
        model: "claude-sonnet-4-6",
        requests: 910,
        inputTokens: 6850000,
        outputTokens: 1640000,
      },
      {
        deviceId: "dev_nw_09",
        hostname: "NW-DEV-03",
        userId: "usr_claire",
        userName: "Claire Bouchard",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 92,
        currentMonthUsageUsd: 41.5,
        model: "gpt-5.2",
        requests: 620,
        inputTokens: 4300000,
        outputTokens: 1120000,
      },
    ],
  },
  {
    clientId: "cli_harbor_accounting",
    clientName: "Harbor Accounting (First Billing Month)",
    region: "us",
    currency: "USD",
    firstBillingMonth: "2026-12",
    invoiceMonth: "2026-12",
    hoursSinceMonthEnd: 60,
    standardSeatPriceUsd: 35,
    standardBillingMode: "bill_customer",
    powerBillingMode: "bill_customer",
    powerMarkupPct: 20,
    perUserPowerCapUsd: 400,
    clientPowerCapUsd: 1500,
    mspilotCreatesInvoices: true,
    syncPaused: false,
    previouslyInvoicedPowerKey: null,
    permissions: {
      clientsReadOnly: true,
      usersReadOnly: true,
      allowAllClients: true,
      itemsReadModify: true,
      billingDetailsReadModify: true,
      invoicesReadCreateModify: true,
      contractsReadModify: true,
      canViewItemPrices: true,
      canViewItemCosts: true,
      appBillingScopes: true,
    },
    devices: [
      {
        deviceId: "dev_ha_01",
        hostname: "HA-CPA-01",
        userId: "usr_nora",
        userName: "Nora Alvarez",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 120,
        inputTokens: 540000,
        outputTokens: 190000,
      },
      {
        deviceId: "dev_ha_02",
        hostname: "HA-CPA-02",
        userId: "usr_nora",
        userName: "Nora Alvarez",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 88,
        inputTokens: 380000,
        outputTokens: 125000,
      },
      {
        deviceId: "dev_ha_03",
        hostname: "HA-TAX-03",
        userId: "usr_kevin",
        userName: "Kevin Wright",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "gpt-5.2",
        requests: 95,
        inputTokens: 410000,
        outputTokens: 140000,
      },
      {
        deviceId: "dev_ha_04",
        hostname: "HA-AUD-04",
        userId: "usr_maya",
        userName: "Maya Lin",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 112,
        inputTokens: 495000,
        outputTokens: 165000,
      },
      {
        deviceId: "dev_ha_05",
        hostname: "HA-PARTNER-01",
        userId: "usr_owen",
        userName: "Owen Bennett",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 86.5,
        model: "claude-opus-4-6",
        requests: 410,
        inputTokens: 3200000,
        outputTokens: 780000,
      },
      {
        deviceId: "dev_ha_06",
        hostname: "HA-PARTNER-02",
        userId: "usr_rachel",
        userName: "Rachel Sterling",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 54.25,
        model: "claude-sonnet-4-6",
        requests: 295,
        inputTokens: 2150000,
        outputTokens: 520000,
      },
    ],
  },
  {
    clientId: "cli_apex_logistics",
    clientName: "Apex Logistics (Permission & Duplicate Sync Trap)",
    region: "us",
    currency: "USD",
    firstBillingMonth: "2026-08",
    invoiceMonth: "2026-12",
    hoursSinceMonthEnd: 36,
    standardSeatPriceUsd: 32,
    standardBillingMode: "bill_customer",
    powerBillingMode: "bill_customer",
    powerMarkupPct: 30,
    perUserPowerCapUsd: 300,
    clientPowerCapUsd: 1000,
    mspilotCreatesInvoices: true,
    syncPaused: false,
    previouslyInvoicedPowerKey: "cli_apex_logistics:2026-11",
    permissions: {
      clientsReadOnly: true,
      usersReadOnly: true,
      allowAllClients: true,
      itemsReadModify: true,
      billingDetailsReadModify: true,
      invoicesReadCreateModify: true,
      contractsReadModify: true,
      canViewItemPrices: true,
      canViewItemCosts: false,
      appBillingScopes: false,
    },
    devices: [
      {
        deviceId: "dev_apx_01",
        hostname: "APX-OPS-01",
        userId: "usr_derek",
        userName: "Derek Morales",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "gpt-5.2",
        requests: 160,
        inputTokens: 710000,
        outputTokens: 220000,
      },
      {
        deviceId: "dev_apx_02",
        hostname: "APX-OPS-02",
        userId: "usr_tanya",
        userName: "Tanya Ross",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "claude-sonnet-4-6",
        requests: 140,
        inputTokens: 615000,
        outputTokens: 195000,
      },
      {
        deviceId: "dev_apx_03",
        hostname: "APX-DISP-03",
        userId: "usr_victor",
        userName: "Victor Okafor (Disabled)",
        seatType: "standard",
        seatStatus: "active",
        deviceStatus: "disabled",
        priorMonthUsageUsd: 0,
        currentMonthUsageUsd: 0,
        model: "gpt-5.2",
        requests: 0,
        inputTokens: 0,
        outputTokens: 0,
      },
      {
        deviceId: "dev_apx_04",
        hostname: "APX-ENG-01",
        userId: "usr_grace",
        userName: "Grace Liu",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 165,
        currentMonthUsageUsd: 48.2,
        model: "claude-opus-4-6",
        requests: 740,
        inputTokens: 5400000,
        outputTokens: 1290000,
      },
      {
        deviceId: "dev_apx_05",
        hostname: "APX-ENG-02",
        userId: "usr_sam",
        userName: "Samir Haddad",
        seatType: "power",
        seatStatus: "active",
        deviceStatus: "active",
        priorMonthUsageUsd: 110,
        currentMonthUsageUsd: 33.7,
        model: "claude-sonnet-4-6",
        requests: 515,
        inputTokens: 3820000,
        outputTokens: 940000,
      },
    ],
  },
];
