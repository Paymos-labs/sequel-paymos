# sequel-paymos

Production-grade **Sequel 5** model plugins and transactional webhook persistence gem for [Paymos](https://paymos.io) on **Ruby 3.2+**.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding. Merchants accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places)** across **13 mainnet deposit networks** and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** or the 5 supported crypto settlement assets. Standard incoming processing is **1.0%** (down to **0.3%** on request for high-volume merchants), with **0% Paymos withdrawal commission** (disclosed network fee only).

`sequel-paymos` has a **single runtime dependency** (`sequel >= 5.70, < 6.0`) and relies exclusively on the Ruby standard library (`openssl`, `digest`, `securerandom`, `json`, `uri`, `time`).

## Features

- **`Sequel::Plugins::PaymosInvoiceState`** (`plugin :paymos_invoice_state`):
  - Enforces the exact 9 Paymos wire `InvoiceStatus` values (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`).
  - Blocks monotonic terminal-state regressions (out of `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) and open-phase regressions on **both** `save`/`update` (including `save(validate: false)`) **and** dataset bulk updates (`DatasetMethods#update`).
  - Enforces immutable `is_test` once persisted (preventing sandbox-to-live promotion).
  - Enforces immutable financial and payment columns (`amount_decimal`, `currency`, `payment_url`, `external_order_id`, `project_id`, `invoice_id`) once an invoice reaches a terminal status.
  - Validates Hosted Checkout URLs against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` and decimal-string amounts against exact currency minor units (`0`, `2`, `3`, or `6` dp).
  - Compatible with Sequel's built-in `plugin :optimistic_locking, lock_column: :lock_version`.
- **`Sequel::Plugins::PaymosPaymentChannel`** (`plugin :paymos_payment_channel`):
  - Strictly enforces the **11 withdrawal / Payment Channel networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA`), rejecting deposit-only `NEAR` and `SUI` on both model saves and dataset bulk updates.
  - Enforces strict separation between the **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2dp) and **gold-backed `XAUT`** (6dp).
  - Prevents confirmed deposits (`confirmed`) from regressing to `confirming` or `reorged` on both instance updates and dataset bulk updates.
- **`SequelPaymos::WebhookStore` & `SequelPaymos::Migration`**:
  - Transactional Sequel-backed webhook deduplication store using unique `event_id` constraints, 128-bit random `owner_token` leases (`acquire_lease`, `mark_processed`, `mark_failed`, `release_lease`), and nested savepoint isolation so handler errors or rollbacks never corrupt an outer caller transaction.
  - Ready-to-use `SequelPaymos::Migration.create_tables(db)` / `.drop_tables(db)` / `.sequel_migration` helpers creating `paymos_webhook_events`, `paymos_invoices`, and `paymos_payment_channels` with SQL `CHECK` constraints and indexes.
- **Canonical Paymos Security Primitives**:
  - `SequelPaymos::Signer`: Canonical Merchant API v1 HMAC-SHA256 request signing on `https://api.paymos.io` (with opt-in strict boolean loopback HTTP for local tests), RFC 3986 encode-before-sort query canonicalization, and 6-pass percent-decoded path/role/environment enforcement.
  - `SequelPaymos::WebhookVerifier`: Branchless non-short-circuiting constant-time `OpenSSL.fixed_length_secure_compare` verification across primary and rotated `whsec_*` secrets, fail-closed uniform `401` with zero secret-presence oracle, strict HTTP framing (`405` -> `413` -> `415` -> `400` -> `401`), and a hand-written strict RFC 8259 JSON parser.
  - `SequelPaymos::ProblemDetails`: Strict RFC 9457 `application/problem+json; charset=utf-8` envelopes with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
  - `SequelPaymos::Redactor`: Guaranteed `O(N)` fail-closed secret redaction and ANSI/ECMA-48 control-character scrubbing.

## Installation

Add to your `Gemfile`:

```ruby
gem "sequel-paymos", "~> 1.0"
```

Or install directly:

```bash
gem install sequel-paymos
```

## Quick Start

### 1. Create Tables with `SequelPaymos::Migration`

```ruby
require "sequel"
require "sequel_paymos"

DB = Sequel.sqlite # or Sequel.postgres(ENV.fetch("DATABASE_URL"))
SequelPaymos::Migration.create_tables(DB)
```

Or drop directly into a Sequel migration file:

```ruby
SequelPaymos::Migration.sequel_migration
```

### 2. Protect Invoice & Payment Channel Models with Sequel 5 Plugins

```ruby
class PaymosInvoice < Sequel::Model(DB[:paymos_invoices])
  plugin :optimistic_locking, lock_column: :lock_version
  plugin :paymos_invoice_state
end

class PaymosPaymentChannel < Sequel::Model(DB[:paymos_payment_channels])
  plugin :paymos_payment_channel
end

invoice = PaymosInvoice.create(
  invoice_id: "inv_orders_live_1",
  external_order_id: "order-1042",
  status: "awaiting_payment",
  amount_decimal: "49.95",
  currency: "USD",
  payment_url: "https://checkout.paymos.io/invoice/inv_orders_live_1",
  is_test: false
)

invoice.update(status: "paid")
invoice.terminal? # => true
invoice.settled?  # => true

# Blocked on both instance updates AND dataset bulk updates:
# PaymosInvoice.where(invoice_id: "inv_orders_live_1").update(status: "awaiting_payment")
# => raises SequelPaymos::InvalidStateTransitionError
#
# PaymosInvoice.where(invoice_id: "inv_orders_live_1").update(is_test: true)
# => raises SequelPaymos::ImmutableAttributeError

channel = PaymosPaymentChannel.create(
  channel_id: "pch_101",
  project_id: "prj_1",
  external_id: "cust_42",
  network: "TON",
  asset: "USDT",
  address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
  deposit_status: "confirming",
  is_test: false
)

channel.stablecoin?      # => true (USDT/USDC/USD1/DAI; 2dp)
channel.gold_backed?     # => false (XAUT; 6dp)
channel.update(deposit_status: "confirmed")

# Deposit-only networks (NEAR, SUI) are strictly rejected for Payment Channels,
# and confirmed deposits can never regress to confirming or reorged.
```

### 3. Transactional Webhook Verification & Deduplication

```ruby
store = SequelPaymos::WebhookStore.new(DB)

result = store.process_verified_webhook(
  method: "POST",
  headers: request_headers,
  raw_body: raw_request_body,
  secret: ENV.fetch("PAYMOS_WEBHOOK_SECRET"),
  previous_secret: ENV["PAYMOS_WEBHOOK_SECRET_PREVIOUS"]
) do |event, db|
  # Executes inside a nested savepoint.
  # Raising an exception or returning false rolls back handler DB writes
  # and releases the 128-bit lease cleanly without corrupting outer transactions.
  if event.event_type == "invoice.paid"
    invoice = PaymosInvoice[event.data["invoice_id"]]
    invoice&.update(status: "paid", last_event_id: event.event_id)
  end
  true
end
```

### 4. Canonical Merchant API v1 HMAC-SHA256 Signing

```ruby
signed = SequelPaymos::Signer.sign_request(
  api_key: ENV.fetch("PAYMOS_API_KEY"),       # pk_live_* / pk_test_* or rk_live_* / rk_test_*
  api_secret: ENV.fetch("PAYMOS_API_SECRET"), # sk_live_* / sk_test_* or rs_live_* / rs_test_*
  timestamp: Time.now.to_i,
  method: "POST",
  path: "/v1/invoices",
  body: '{"amount":"10.00"}'
)

signed.headers
# => {
#      "Authorization" => "HMAC-SHA256 pk_...:<base64>",
#      "X-Request-Timestamp" => "1700000000"
#    }
```

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## Development & Testing

```bash
bundle install
bundle exec rake test
gem build sequel-paymos.gemspec
```

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
