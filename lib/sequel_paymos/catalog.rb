# frozen_string_literal: true

require "uri"

module SequelPaymos
  # Canonical Paymos domain catalogs, lifecycle transition rules, decimal-amount
  # validation, and Hosted Checkout URL allowlist.
  #
  # Paymos (https://paymos.io) is a custodial crypto payment processor with
  # unified double-entry merchant balances per asset. It accepts 4 stablecoins
  # (USDT, USDC, USD1, DAI; 2 invoice decimal places) and gold-backed XAUT
  # (6 invoice decimal places, strictly separate from stablecoins) across
  # 13 mainnet deposit networks and 11 withdrawal / Payment Channel networks
  # (NEAR and SUI are deposit-only), with invoicing in 45 ISO 4217 fiat
  # currencies or the 5 supported crypto assets.
  module Catalog
    CANONICAL_API_BASE_URL = "https://api.paymos.io"
    API_HOST = "api.paymos.io"
    DASHBOARD_URL = "https://app.paymos.io"
    CHECKOUT_HOST = "checkout.paymos.io"
    SHORT_CHECKOUT_HOST = "pay.paymos.io"
    CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
    PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

    HOMEPAGE_URL = "https://paymos.io"
    DOCS_OVERVIEW_URL = "https://paymos.io/docs/overview"
    DOCS_WEBHOOKS_URL = "https://paymos.io/docs/webhooks"
    DOCS_WEBHOOK_VERIFY_URL = "https://paymos.io/docs/webhooks/verify"
    DOCS_SUPPORTED_CURRENCIES_URL = "https://paymos.io/docs/supported-currencies"
    DOCS_TESTING_URL = "https://paymos.io/docs/testing"
    DOCS_ERROR_CODES_URL = "https://paymos.io/docs/errors/codes"

    AUTHORIZATION_HEADER = "Authorization"
    AUTHORIZATION_SCHEME = "HMAC-SHA256"
    AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
    REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
    WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

    MAX_URL_LENGTH = 2048
    MAX_UNIX_TIMESTAMP = 999_999_999_999
    MAX_PERCENT_DECODE_PASSES = 6

    # Exact 9 canonical Paymos wire InvoiceStatus values.
    INVOICE_STATUSES = %w[
      awaiting_client
      awaiting_payment
      confirming
      underpaid_waiting
      paid
      paid_over
      underpaid
      expired
      cancelled
    ].freeze

    OPEN_INVOICE_STATUSES = %w[
      awaiting_client
      awaiting_payment
      confirming
      underpaid_waiting
    ].freeze

    TERMINAL_INVOICE_STATUSES = %w[
      paid
      paid_over
      underpaid
      expired
      cancelled
    ].freeze

    SETTLED_INVOICE_STATUSES = %w[
      paid
      paid_over
    ].freeze

    FAILED_INVOICE_STATUSES = %w[
      underpaid
      expired
      cancelled
    ].freeze

    INVOICE_STATUS_RANKS = {
      "awaiting_client" => 0,
      "awaiting_payment" => 1,
      "confirming" => 2,
      "underpaid_waiting" => 2,
      "paid" => 3,
      "paid_over" => 3,
      "underpaid" => 3,
      "expired" => 3,
      "cancelled" => 3
    }.freeze

    # Exact 3 Payment Channel deposit lifecycle statuses.
    DEPOSIT_STATUSES = %w[
      confirming
      confirmed
      reorged
    ].freeze

    TERMINAL_DEPOSIT_STATUSES = %w[
      confirmed
      reorged
    ].freeze

    # Exact closed set of 18 canonical Paymos webhook event types:
    # 9 invoice events + 3 payment channel deposit events + 6 withdrawal events.
    WEBHOOK_EVENT_TYPES = %w[
      invoice.awaiting_payment
      invoice.confirming
      invoice.paid
      invoice.paid_over
      invoice.underpaid_waiting
      invoice.underpaid
      invoice.expired
      invoice.cancelled
      invoice.paid_late
      payment_channel.deposit.confirming
      payment_channel.deposit.confirmed
      payment_channel.deposit.reorged
      withdrawal.created
      withdrawal.processing
      withdrawal.completed
      withdrawal.failed
      withdrawal.cancelled
      withdrawal.completion_rewound
    ].freeze

    INVOICE_EVENT_STATUS_MAP = {
      "invoice.awaiting_payment" => "awaiting_payment",
      "invoice.confirming" => "confirming",
      "invoice.paid" => "paid",
      "invoice.paid_over" => "paid_over",
      "invoice.underpaid_waiting" => "underpaid_waiting",
      "invoice.underpaid" => "underpaid",
      "invoice.expired" => "expired",
      "invoice.cancelled" => "cancelled"
    }.freeze

    # 4 supported stablecoins (2 invoice decimal places).
    STABLECOINS = %w[USDT USDC USD1 DAI].freeze

    # 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
    GOLD_BACKED_ASSETS = %w[XAUT].freeze

    CRYPTO_CURRENCIES = (STABLECOINS + GOLD_BACKED_ASSETS).freeze

    CRYPTO_INVOICE_DECIMALS = {
      "USDT" => 2,
      "USDC" => 2,
      "USD1" => 2,
      "DAI" => 2,
      "XAUT" => 6
    }.freeze

    SupportedAsset = Struct.new(:symbol, :category, :invoice_decimals, :description, keyword_init: true)
    SupportedNetwork = Struct.new(
      :code,
      :display_name,
      :address_group,
      :deposits_enabled,
      :withdrawals_enabled,
      :payment_channels_enabled,
      keyword_init: true
    )

    SUPPORTED_ASSETS = [
      SupportedAsset.new(symbol: "USDT", category: :stablecoin, invoice_decimals: 2, description: "Tether USD stablecoin").freeze,
      SupportedAsset.new(symbol: "USDC", category: :stablecoin, invoice_decimals: 2, description: "USD Coin stablecoin").freeze,
      SupportedAsset.new(symbol: "USD1", category: :stablecoin, invoice_decimals: 2, description: "USD1 stablecoin").freeze,
      SupportedAsset.new(symbol: "DAI",  category: :stablecoin, invoice_decimals: 2, description: "DAI stablecoin").freeze,
      SupportedAsset.new(symbol: "XAUT", category: :gold_backed, invoice_decimals: 6, description: "Tether Gold (gold-backed asset)").freeze
    ].freeze

    # 13 mainnet deposit networks.
    DEPOSIT_NETWORKS = %w[
      TRC20 ERC20 BEP20 POLYGON ARBITRUM OPTIMISM BASE TON AVAX SOL NEAR SUI PLASMA
    ].freeze

    # 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
    WITHDRAWAL_NETWORKS = %w[
      TRC20 ERC20 BEP20 POLYGON ARBITRUM OPTIMISM BASE TON AVAX SOL PLASMA
    ].freeze

    PAYMENT_CHANNEL_NETWORKS = WITHDRAWAL_NETWORKS

    DEPOSIT_ONLY_NETWORKS = %w[NEAR SUI].freeze

    SUPPORTED_NETWORKS = [
      SupportedNetwork.new(code: "TRC20",    display_name: "Tron",            address_group: "Tron",   deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "ERC20",    display_name: "Ethereum",        address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "BEP20",    display_name: "BNB Smart Chain", address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "POLYGON",  display_name: "Polygon",         address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "ARBITRUM", display_name: "Arbitrum",        address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "OPTIMISM", display_name: "Optimism",        address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "BASE",     display_name: "Base",            address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "TON",      display_name: "TON",             address_group: "TON",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "AVAX",     display_name: "Avalanche",       address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "SOL",      display_name: "Solana",          address_group: "Solana", deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze,
      SupportedNetwork.new(code: "NEAR",     display_name: "NEAR",            address_group: "NEAR",   deposits_enabled: true, withdrawals_enabled: false, payment_channels_enabled: false).freeze,
      SupportedNetwork.new(code: "SUI",      display_name: "Sui",             address_group: "Sui",    deposits_enabled: true, withdrawals_enabled: false, payment_channels_enabled: false).freeze,
      SupportedNetwork.new(code: "PLASMA",   display_name: "Plasma",          address_group: "EVM",    deposits_enabled: true, withdrawals_enabled: true,  payment_channels_enabled: true).freeze
    ].freeze

    NETWORK_TO_WIRE_CODE = {
      "TRON" => "TRC20",
      "TRC20" => "TRC20",
      "ETH" => "ERC20",
      "ETHEREUM" => "ERC20",
      "ERC20" => "ERC20",
      "BSC" => "BEP20",
      "BEP20" => "BEP20",
      "POLYGON" => "POLYGON",
      "ARBITRUM" => "ARBITRUM",
      "OPTIMISM" => "OPTIMISM",
      "BASE" => "BASE",
      "TON" => "TON",
      "AVALANCHE" => "AVAX",
      "AVAX" => "AVAX",
      "SOLANA" => "SOL",
      "SOL" => "SOL",
      "NEAR" => "NEAR",
      "SUI" => "SUI",
      "PLASMA" => "PLASMA"
    }.freeze

    # Exact 45 ISO 4217 fiat invoicing currencies mapped to minor-unit precision:
    # 4 zero-decimal (JPY, KRW, VND, CLP), 2 three-decimal (BHD, KWD), 39 two-decimal.
    FIAT_MINOR_UNITS = {
      # Zero-decimal (4)
      "JPY" => 0, "KRW" => 0, "VND" => 0, "CLP" => 0,
      # Three-decimal (2)
      "BHD" => 3, "KWD" => 3,
      # Two-decimal (39)
      "USD" => 2, "EUR" => 2, "GBP" => 2, "CHF" => 2, "CAD" => 2,
      "AUD" => 2, "NZD" => 2, "PLN" => 2, "CZK" => 2, "DKK" => 2,
      "SEK" => 2, "NOK" => 2, "HUF" => 2, "RUB" => 2, "UAH" => 2,
      "GEL" => 2, "CNY" => 2, "HKD" => 2, "INR" => 2, "IDR" => 2,
      "MYR" => 2, "PHP" => 2, "THB" => 2, "PKR" => 2, "SGD" => 2,
      "BRL" => 2, "MXN" => 2, "ARS" => 2, "TRY" => 2, "AED" => 2,
      "ILS" => 2, "NGN" => 2, "ZAR" => 2, "BDT" => 2, "BMD" => 2,
      "LKR" => 2, "MMK" => 2, "SAR" => 2, "TWD" => 2
    }.freeze

    FIAT_CURRENCIES = FIAT_MINOR_UNITS.keys.freeze
    ALL_INVOICE_CURRENCIES = (CRYPTO_CURRENCIES + FIAT_CURRENCIES).freeze

    INVOICE_STATUS_SET = INVOICE_STATUSES.each_with_object({}) { |s, h| h[s] = true }.freeze
    TERMINAL_INVOICE_STATUS_SET = TERMINAL_INVOICE_STATUSES.each_with_object({}) { |s, h| h[s] = true }.freeze
    SETTLED_INVOICE_STATUS_SET = SETTLED_INVOICE_STATUSES.each_with_object({}) { |s, h| h[s] = true }.freeze
    DEPOSIT_STATUS_SET = DEPOSIT_STATUSES.each_with_object({}) { |s, h| h[s] = true }.freeze
    WEBHOOK_EVENT_TYPE_SET = WEBHOOK_EVENT_TYPES.each_with_object({}) { |s, h| h[s] = true }.freeze
    STABLECOIN_SET = STABLECOINS.each_with_object({}) { |s, h| h[s] = true }.freeze
    GOLD_BACKED_SET = GOLD_BACKED_ASSETS.each_with_object({}) { |s, h| h[s] = true }.freeze
    WITHDRAWAL_NETWORK_SET = WITHDRAWAL_NETWORKS.each_with_object({}) { |s, h| h[s] = true }.freeze
    DEPOSIT_ONLY_NETWORK_SET = DEPOSIT_ONLY_NETWORKS.each_with_object({}) { |s, h| h[s] = true }.freeze

    RESOURCE_ID_RE = /\A[A-Za-z0-9_-]{1,128}\z/
    DECIMAL_AMOUNT_RE = /\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\z/
    CHECKOUT_FORBIDDEN_CHARS = '\\?#%@;{}|^<>"\'`'

    module_function

    # --- Invoice status helpers ---

    def invoice_status?(status)
      status.is_a?(String) && INVOICE_STATUS_SET.key?(status)
    end

    def terminal_invoice_status?(status)
      status.is_a?(String) && TERMINAL_INVOICE_STATUS_SET.key?(status)
    end

    def settled_invoice_status?(status)
      status.is_a?(String) && SETTLED_INVOICE_STATUS_SET.key?(status)
    end

    def invoice_status_category(status)
      case status
      when "awaiting_client", "awaiting_payment", "confirming", "underpaid_waiting"
        :open
      when "paid", "paid_over"
        :settled
      when "underpaid", "expired", "cancelled"
        :failed
      else
        :unknown
      end
    end

    def invoice_status_rank(status)
      return -1 unless status.is_a?(String)

      INVOICE_STATUS_RANKS.fetch(status, -1)
    end

    # Enforces monotonic invoice lifecycle transitions:
    # - Identical valid states are allowed (idempotent redelivery).
    # - Terminal states (paid, paid_over, underpaid, expired, cancelled) NEVER
    #   transition to another state.
    # - Open states NEVER regress to an earlier phase rank.
    def can_transition_invoice_status?(from_status, to_status)
      from_rank = invoice_status_rank(from_status)
      to_rank = invoice_status_rank(to_status)
      return false if from_rank < 0 || to_rank < 0
      return true if from_status == to_status
      return false if terminal_invoice_status?(from_status)

      to_rank >= from_rank
    end

    # --- Payment Channel deposit status helpers ---

    def deposit_status?(status)
      status.is_a?(String) && DEPOSIT_STATUS_SET.key?(status)
    end

    # Strictly prevents confirmed deposits from regressing to confirming/reorged
    # (or nil), and prevents reorged deposits from regressing to confirming/confirmed.
    def can_transition_deposit_status?(from_status, to_status)
      if from_status.nil?
        return to_status.nil? || deposit_status?(to_status)
      end

      return false unless deposit_status?(from_status) && deposit_status?(to_status)
      return true if from_status == to_status
      return false if from_status == "confirmed" || from_status == "reorged"

      to_status == "confirmed" || to_status == "reorged"
    end

    # --- Webhook event catalog ---

    def webhook_event_type?(event_type)
      event_type.is_a?(String) && WEBHOOK_EVENT_TYPE_SET.key?(event_type)
    end

    # --- Asset & currency helpers ---

    def normalize_code(code)
      return nil unless code.is_a?(String)
      return nil if Redactor.contains_control_char?(code) || Redactor.contains_lone_surrogate?(code)

      code.strip.upcase
    end

    def stablecoin?(code)
      norm = normalize_code(code)
      !norm.nil? && STABLECOIN_SET.key?(norm)
    end

    def gold_backed_asset?(code)
      norm = normalize_code(code)
      !norm.nil? && GOLD_BACKED_SET.key?(norm)
    end

    def crypto_currency?(code)
      norm = normalize_code(code)
      !norm.nil? && CRYPTO_INVOICE_DECIMALS.key?(norm)
    end

    def crypto_invoice_decimals(code)
      norm = normalize_code(code)
      return nil if norm.nil?

      CRYPTO_INVOICE_DECIMALS[norm]
    end

    def fiat_currency?(code)
      norm = normalize_code(code)
      !norm.nil? && FIAT_MINOR_UNITS.key?(norm)
    end

    def fiat_minor_units(code)
      norm = normalize_code(code)
      return nil if norm.nil?

      FIAT_MINOR_UNITS[norm]
    end

    def supported_currency?(code)
      crypto_currency?(code) || fiat_currency?(code)
    end

    # Strict exact uppercase canonical Paymos currency code check (no whitespace,
    # no lowercase coercion) used for persisted database columns.
    def canonical_currency?(code)
      code.is_a?(String) && (CRYPTO_INVOICE_DECIMALS.key?(code) || FIAT_MINOR_UNITS.key?(code))
    end

    def currency_minor_units(code)
      crypto_invoice_decimals(code) || fiat_minor_units(code)
    end

    def asset_kind(code)
      return :stablecoin if stablecoin?(code)
      return :gold_backed if gold_backed_asset?(code)
      return :fiat if fiat_currency?(code)

      :unknown
    end

    # --- Network helpers ---

    def to_wire_network(network)
      norm = normalize_code(network)
      wire = norm ? NETWORK_TO_WIRE_CODE[norm] : nil
      if wire.nil?
        raise ValidationError, "Unsupported Paymos network: #{Redactor.sanitize_for_display(network.to_s)}"
      end

      wire
    end

    def deposit_network?(network)
      norm = normalize_code(network)
      !norm.nil? && NETWORK_TO_WIRE_CODE.key?(norm)
    end

    def withdrawal_network?(network)
      norm = normalize_code(network)
      wire = norm ? NETWORK_TO_WIRE_CODE[norm] : nil
      !wire.nil? && WITHDRAWAL_NETWORK_SET.key?(wire)
    end

    def payment_channel_network?(network)
      withdrawal_network?(network)
    end

    def deposit_only_network?(network)
      norm = normalize_code(network)
      wire = norm ? NETWORK_TO_WIRE_CODE[norm] : nil
      !wire.nil? && DEPOSIT_ONLY_NETWORK_SET.key?(wire)
    end

    # --- Resource ID, decimal amount & Hosted Checkout URL allowlist ---

    def validate_resource_id(id, label: "invoice ID")
      unless id.is_a?(String) && RESOURCE_ID_RE.match?(id)
        raise ValidationError, "#{label} must be 1..128 ASCII [A-Za-z0-9_-] characters."
      end
      if Redactor.contains_anchored_secret_prefix?(id) || Redactor.redact_secrets(id) != id
        raise ValidationError, "#{label} must not contain Paymos credential prefixes."
      end

      id
    end

    def validate_invoice_id(id)
      validate_resource_id(id, label: "invoice ID")
    end

    def build_checkout_url(invoice_id, short: false)
      clean_id = validate_invoice_id(invoice_id)
      short ? "#{PAY_INVOICE_PREFIX}#{clean_id}" : "#{CHECKOUT_INVOICE_PREFIX}#{clean_id}"
    end

    # Strictly validates a Paymos Hosted Checkout URL against:
    # - https://checkout.paymos.io/invoice/{id}
    # - https://pay.paymos.io/i/{id}
    #
    # Preserves English-word IDs such as inv_orders_live_1, orders_live_1,
    # task_live_1 while rejecting bare 3-char pk_/rk_/sk_/rs_/whsec_/wgt_ prefixes.
    def validate_checkout_url(raw, expected_invoice_id: nil)
      unless raw.is_a?(String) && !raw.empty? && raw.bytesize <= MAX_URL_LENGTH
        raise ValidationError,
              "Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}."
      end
      if !Redactor.printable_ascii_only?(raw) || Redactor.contains_control_char?(raw)
        raise ValidationError, "Checkout URL must contain printable ASCII without whitespace or control characters."
      end
      if raw.count(CHECKOUT_FORBIDDEN_CHARS) > 0
        raise ValidationError, "Checkout URL contains disallowed characters."
      end

      if raw.start_with?(CHECKOUT_INVOICE_PREFIX)
        host = CHECKOUT_HOST
        id = raw.delete_prefix(CHECKOUT_INVOICE_PREFIX)
      elsif raw.start_with?(PAY_INVOICE_PREFIX)
        host = SHORT_CHECKOUT_HOST
        id = raw.delete_prefix(PAY_INVOICE_PREFIX)
      else
        raise ValidationError,
              "Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}."
      end

      validate_invoice_id(id)
      if !expected_invoice_id.nil? && id != expected_invoice_id
        raise ValidationError, "Checkout URL invoice ID does not match expected invoice ID."
      end

      begin
        parsed = URI.parse(raw)
      rescue URI::InvalidURIError
        raise ValidationError, "Checkout URL failed structural verification."
      end

      if parsed.scheme != "https" || parsed.host != host || parsed.port != 443 ||
         !parsed.userinfo.nil? || !parsed.query.nil? || !parsed.fragment.nil?
        raise ValidationError, "Checkout URL failed structural verification."
      end

      raw
    end

    def valid_checkout_url?(raw, expected_invoice_id: nil)
      validate_checkout_url(raw, expected_invoice_id: expected_invoice_id)
      true
    rescue ValidationError
      false
    end

    def validate_decimal_amount(amount, currency)
      unless amount.is_a?(String) && !amount.empty? && amount.bytesize <= 64
        raise ValidationError, "Amount must be a non-empty canonical decimal string (never Float)."
      end
      unless DECIMAL_AMOUNT_RE.match?(amount)
        raise ValidationError, "Amount must be a canonical non-negative decimal string."
      end

      minor_units = currency_minor_units(currency)
      raise ValidationError, "Unsupported Paymos currency." if minor_units.nil?

      int_part, frac_part = amount.split(".", 2)
      if !frac_part.nil? && frac_part.length > minor_units
        raise ValidationError,
              "Amount decimal precision exceeds #{minor_units} minor units for #{normalize_code(currency)}."
      end
      if int_part.to_i == 0 && (frac_part.nil? || frac_part.to_i == 0)
        raise ValidationError, "Amount must be strictly greater than zero."
      end

      amount
    end
  end
end
