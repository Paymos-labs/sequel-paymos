# Changelog

All notable changes to `sequel-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this gem adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- `Sequel::Plugins::PaymosInvoiceState` (`plugin :paymos_invoice_state`): enforces exact 9 Paymos wire `InvoiceStatus` values, monotonic terminal-state transitions on both instance saves/updates and dataset bulk updates (`DatasetMethods#update`), immutable `is_test` (sandbox/live isolation), immutable financial/payment columns once terminal, Hosted Checkout URL allowlist validation, decimal amount validation, and `lock_version` optimistic locking compatibility.
- `Sequel::Plugins::PaymosPaymentChannel` (`plugin :paymos_payment_channel`): enforces the exact 11 withdrawal/Payment Channel networks (rejecting deposit-only `NEAR` and `SUI`), strict separation between the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp) and gold-backed `XAUT` (6dp), immutable `is_test`, and monotonic confirmed-deposit protection on both instance and dataset bulk updates.
- `SequelPaymos::WebhookStore` and `SequelPaymos::Migration`: transactional Sequel-backed webhook deduplication store with unique `event_id` constraints, 128-bit random `owner_token` leases, savepoint isolation, and ownership-verified rollback, plus migration helpers creating `paymos_webhook_events`, `paymos_invoices`, and `paymos_payment_channels` with SQL `CHECK` constraints and indexes.
- `SequelPaymos::Catalog`, `SequelPaymos::Signer`, `SequelPaymos::WebhookVerifier`, `SequelPaymos::ProblemDetails`, and `SequelPaymos::Redactor` conforming to all 20/20 `contract.json` vectors.
