/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Paymos Labs
 *
 * Canonical Paymos domain catalog:
 * - 4 stablecoins (USDT, USDC, USD1, DAI; 2 invoice decimals) strictly separate
 *   from gold-backed XAUT (6 invoice decimals)
 * - 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks
 *   (NEAR and SUI are deposit-only)
 * - 45 ISO 4217 fiat invoicing currencies (4 zero-decimal, 2 three-decimal, 39 two-decimal)
 * - 9 canonical InvoiceStatus values
 * - 18 canonical Paymos webhook event types
 * - Canonical HTTP status -> Paymos error categories
 */

#include "paymos_internal.h"

#include <string.h>

static const char *const k_stablecoins[4] = {
    "USDT",
    "USDC",
    "USD1",
    "DAI"
};

static const char *const k_gold_backed[1] = {
    "XAUT"
};

static const char *const k_deposit_networks[13] = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA"
};

static const char *const k_withdrawal_networks[11] = {
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA"
};

typedef struct {
    const char *code;
    int minor_units;
} paymos_fiat_entry_t;

static const paymos_fiat_entry_t k_fiat_currencies[45] = {
    /* 0 decimals (4) */
    { "JPY", 0 },
    { "KRW", 0 },
    { "VND", 0 },
    { "CLP", 0 },
    /* 3 decimals (2) */
    { "BHD", 3 },
    { "KWD", 3 },
    /* 2 decimals (39) */
    { "USD", 2 },
    { "EUR", 2 },
    { "GBP", 2 },
    { "CHF", 2 },
    { "CAD", 2 },
    { "AUD", 2 },
    { "NZD", 2 },
    { "PLN", 2 },
    { "CZK", 2 },
    { "DKK", 2 },
    { "SEK", 2 },
    { "NOK", 2 },
    { "HUF", 2 },
    { "RUB", 2 },
    { "UAH", 2 },
    { "GEL", 2 },
    { "CNY", 2 },
    { "HKD", 2 },
    { "INR", 2 },
    { "IDR", 2 },
    { "MYR", 2 },
    { "PHP", 2 },
    { "THB", 2 },
    { "PKR", 2 },
    { "SGD", 2 },
    { "BRL", 2 },
    { "MXN", 2 },
    { "ARS", 2 },
    { "TRY", 2 },
    { "AED", 2 },
    { "ILS", 2 },
    { "NGN", 2 },
    { "ZAR", 2 },
    { "BDT", 2 },
    { "BMD", 2 },
    { "LKR", 2 },
    { "MMK", 2 },
    { "SAR", 2 },
    { "TWD", 2 }
};

static const char *const k_invoice_statuses[9] = {
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled"
};

/* 18 canonical Paymos webhook event types: 9 invoice + 3 payment_channel + 6 withdrawal */
static const char *const k_webhook_events[18] = {
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound"
};

int paymos_is_stablecoin(const char *currency)
{
    size_t i;
    if (currency == NULL) {
        return 0;
    }
    for (i = 0U; i < 4U; ++i) {
        if (strcmp(currency, k_stablecoins[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int paymos_is_gold_backed_asset(const char *currency)
{
    if (currency == NULL) {
        return 0;
    }
    return strcmp(currency, k_gold_backed[0]) == 0;
}

int paymos_is_crypto_asset(const char *currency)
{
    return paymos_is_stablecoin(currency) || paymos_is_gold_backed_asset(currency);
}

paymos_asset_kind_t paymos_asset_kind(const char *currency)
{
    if (paymos_is_stablecoin(currency)) {
        return PAYMOS_ASSET_STABLECOIN;
    }
    if (paymos_is_gold_backed_asset(currency)) {
        return PAYMOS_ASSET_GOLD_BACKED;
    }
    if (paymos_is_fiat_currency(currency)) {
        return PAYMOS_ASSET_FIAT;
    }
    return PAYMOS_ASSET_UNKNOWN;
}

int paymos_asset_decimals(const char *currency)
{
    if (paymos_is_stablecoin(currency)) {
        return 2;
    }
    if (paymos_is_gold_backed_asset(currency)) {
        return 6;
    }
    return -1;
}

int paymos_is_deposit_network(const char *network)
{
    size_t i;
    if (network == NULL) {
        return 0;
    }
    for (i = 0U; i < 13U; ++i) {
        if (strcmp(network, k_deposit_networks[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int paymos_is_withdrawal_network(const char *network)
{
    size_t i;
    if (network == NULL) {
        return 0;
    }
    for (i = 0U; i < 11U; ++i) {
        if (strcmp(network, k_withdrawal_networks[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int paymos_is_payment_channel_network(const char *network)
{
    return paymos_is_withdrawal_network(network);
}

int paymos_is_deposit_only_network(const char *network)
{
    if (network == NULL) {
        return 0;
    }
    return (strcmp(network, "NEAR") == 0) || (strcmp(network, "SUI") == 0);
}

int paymos_fiat_minor_units(const char *currency)
{
    size_t i;
    if (currency == NULL) {
        return -1;
    }
    for (i = 0U; i < 45U; ++i) {
        if (strcmp(currency, k_fiat_currencies[i].code) == 0) {
            return k_fiat_currencies[i].minor_units;
        }
    }
    return -1;
}

int paymos_is_fiat_currency(const char *currency)
{
    return paymos_fiat_minor_units(currency) >= 0;
}

int paymos_currency_decimals(const char *currency)
{
    int dec = paymos_asset_decimals(currency);
    if (dec >= 0) {
        return dec;
    }
    return paymos_fiat_minor_units(currency);
}

int paymos_is_supported_currency(const char *currency)
{
    return paymos_currency_decimals(currency) >= 0;
}

int paymos_parse_invoice_status(const char *wire, paymos_invoice_status_t *out_status)
{
    size_t i;
    if (wire == NULL) {
        return 0;
    }
    for (i = 0U; i < 9U; ++i) {
        if (strcmp(wire, k_invoice_statuses[i]) == 0) {
            if (out_status != NULL) {
                *out_status = (paymos_invoice_status_t)i;
            }
            return 1;
        }
    }
    return 0;
}

const char *paymos_invoice_status_to_str(paymos_invoice_status_t status)
{
    if ((int)status < 0 || (int)status >= 9) {
        return "";
    }
    return k_invoice_statuses[(int)status];
}

int paymos_is_invoice_status(const char *wire)
{
    return paymos_parse_invoice_status(wire, NULL);
}

int paymos_is_final_invoice_status(paymos_invoice_status_t status)
{
    switch (status) {
        case PAYMOS_INVOICE_PAID:
        case PAYMOS_INVOICE_PAID_OVER:
        case PAYMOS_INVOICE_UNDERPAID:
        case PAYMOS_INVOICE_EXPIRED:
        case PAYMOS_INVOICE_CANCELLED:
            return 1;
        default:
            return 0;
    }
}

int paymos_is_paid_invoice_status(paymos_invoice_status_t status)
{
    return (status == PAYMOS_INVOICE_PAID || status == PAYMOS_INVOICE_PAID_OVER) ? 1 : 0;
}

int paymos_is_webhook_event(const char *event_type)
{
    size_t i;
    if (event_type == NULL) {
        return 0;
    }
    for (i = 0U; i < 18U; ++i) {
        if (strcmp(event_type, k_webhook_events[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

size_t paymos_webhook_event_count(void)
{
    return 18U;
}

const char *paymos_webhook_event_at(size_t index)
{
    if (index >= 18U) {
        return NULL;
    }
    return k_webhook_events[index];
}

const char *paymos_http_error_category(int http_status)
{
    switch (http_status) {
        case 400: return "validation";
        case 401: return "authentication";
        case 403: return "permission";
        case 404: return "not_found";
        case 409: return "conflict";
        case 410: return "gone";
        case 429: return "rate_limit";
        case 500: return "server";
        case 503: return "unavailable";
        default:  return NULL;
    }
}

const char *paymos_http_status_title(int http_status)
{
    switch (http_status) {
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 410: return "Gone";
        case 413: return "Payload Too Large";
        case 415: return "Unsupported Media Type";
        case 422: return "Unprocessable Content";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "Paymos API Error";
    }
}

size_t paymos_stablecoin_count(void) { return 4U; }
const char *paymos_stablecoin_at(size_t index) { return (index < 4U) ? k_stablecoins[index] : NULL; }

size_t paymos_gold_backed_count(void) { return 1U; }
const char *paymos_gold_backed_at(size_t index) { return (index < 1U) ? k_gold_backed[index] : NULL; }

size_t paymos_deposit_network_count(void) { return 13U; }
const char *paymos_deposit_network_at(size_t index) { return (index < 13U) ? k_deposit_networks[index] : NULL; }

size_t paymos_withdrawal_network_count(void) { return 11U; }
const char *paymos_withdrawal_network_at(size_t index) { return (index < 11U) ? k_withdrawal_networks[index] : NULL; }

size_t paymos_fiat_currency_count(void) { return 45U; }
const char *paymos_fiat_currency_at(size_t index) { return (index < 45U) ? k_fiat_currencies[index].code : NULL; }
