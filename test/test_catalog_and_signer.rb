# frozen_string_literal: true

require_relative "test_helper"

class TestCatalogAndSigner < Minitest::Test
  def test_assets_strict_separation_stablecoins_vs_gold_backed_xaut
    assert_equal %w[USDT USDC USD1 DAI], SequelPaymos::Catalog::STABLECOINS
    assert_equal %w[XAUT], SequelPaymos::Catalog::GOLD_BACKED_ASSETS
    assert_equal 5, SequelPaymos::Catalog::CRYPTO_CURRENCIES.length

    %w[USDT USDC USD1 DAI].each do |sym|
      assert SequelPaymos::Catalog.stablecoin?(sym)
      refute SequelPaymos::Catalog.gold_backed_asset?(sym)
      assert_equal 2, SequelPaymos::Catalog.crypto_invoice_decimals(sym)
      assert_equal :stablecoin, SequelPaymos::Catalog.asset_kind(sym)
    end

    refute SequelPaymos::Catalog.stablecoin?("XAUT")
    assert SequelPaymos::Catalog.gold_backed_asset?("XAUT")
    assert_equal 6, SequelPaymos::Catalog.crypto_invoice_decimals("XAUT")
    assert_equal :gold_backed, SequelPaymos::Catalog.asset_kind("XAUT")
  end

  def test_networks_13_deposit_vs_11_withdrawal_and_payment_channels
    assert_equal 13, SequelPaymos::Catalog::DEPOSIT_NETWORKS.length
    assert_equal 11, SequelPaymos::Catalog::WITHDRAWAL_NETWORKS.length
    assert_equal 11, SequelPaymos::Catalog::PAYMENT_CHANNEL_NETWORKS.length
    assert_equal %w[NEAR SUI], SequelPaymos::Catalog::DEPOSIT_ONLY_NETWORKS

    SequelPaymos::Catalog::WITHDRAWAL_NETWORKS.each do |net|
      assert SequelPaymos::Catalog.deposit_network?(net)
      assert SequelPaymos::Catalog.withdrawal_network?(net)
      assert SequelPaymos::Catalog.payment_channel_network?(net)
      refute SequelPaymos::Catalog.deposit_only_network?(net)
    end

    %w[NEAR SUI].each do |net|
      assert SequelPaymos::Catalog.deposit_network?(net)
      refute SequelPaymos::Catalog.withdrawal_network?(net)
      refute SequelPaymos::Catalog.payment_channel_network?(net)
      assert SequelPaymos::Catalog.deposit_only_network?(net)
    end

    assert_equal "TRC20", SequelPaymos::Catalog.to_wire_network("tron")
    assert_equal "ERC20", SequelPaymos::Catalog.to_wire_network("ethereum")
    assert_equal "BEP20", SequelPaymos::Catalog.to_wire_network("bsc")
    assert_equal "AVAX", SequelPaymos::Catalog.to_wire_network("avalanche")
    assert_equal "SOL", SequelPaymos::Catalog.to_wire_network("solana")
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.to_wire_network("BTC") }
  end

  def test_45_fiat_currencies_and_exact_minor_units
    assert_equal 45, SequelPaymos::Catalog::FIAT_CURRENCIES.length
    assert_equal 50, SequelPaymos::Catalog::ALL_INVOICE_CURRENCIES.length

    zero_dp = SequelPaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 0 }.keys.sort
    three_dp = SequelPaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 3 }.keys.sort
    two_dp = SequelPaymos::Catalog::FIAT_MINOR_UNITS.select { |_, d| d == 2 }.keys

    assert_equal %w[CLP JPY KRW VND], zero_dp
    assert_equal %w[BHD KWD], three_dp
    assert_equal 39, two_dp.length

    assert_equal "1000", SequelPaymos::Catalog.validate_decimal_amount("1000", "JPY")
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.validate_decimal_amount("1000.5", "JPY") }
    assert_equal "10.125", SequelPaymos::Catalog.validate_decimal_amount("10.125", "KWD")
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.validate_decimal_amount("10.1255", "KWD") }
    assert_equal "0.123456", SequelPaymos::Catalog.validate_decimal_amount("0.123456", "XAUT")
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.validate_decimal_amount("0.1234567", "XAUT") }
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.validate_decimal_amount(10.5, "USD") }
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Catalog.validate_decimal_amount("0.00", "USD") }
  end

  def test_9_invoice_statuses_18_webhook_events_and_monotonic_rules
    assert_equal 9, SequelPaymos::Catalog::INVOICE_STATUSES.length
    assert_equal 5, SequelPaymos::Catalog::TERMINAL_INVOICE_STATUSES.length
    assert_equal 18, SequelPaymos::Catalog::WEBHOOK_EVENT_TYPES.length

    # Terminal statuses never transition to any other status
    SequelPaymos::Catalog::TERMINAL_INVOICE_STATUSES.each do |term|
      SequelPaymos::Catalog::INVOICE_STATUSES.each do |target|
        expected = (term == target)
        assert_equal expected, SequelPaymos::Catalog.can_transition_invoice_status?(term, target),
                     "#{term} -> #{target}"
      end
    end

    # Forward open progression allowed, backward open regression rejected
    assert SequelPaymos::Catalog.can_transition_invoice_status?("awaiting_client", "awaiting_payment")
    assert SequelPaymos::Catalog.can_transition_invoice_status?("awaiting_payment", "confirming")
    assert SequelPaymos::Catalog.can_transition_invoice_status?("confirming", "underpaid_waiting")
    assert SequelPaymos::Catalog.can_transition_invoice_status?("underpaid_waiting", "confirming")
    assert SequelPaymos::Catalog.can_transition_invoice_status?("confirming", "paid")
    refute SequelPaymos::Catalog.can_transition_invoice_status?("awaiting_payment", "awaiting_client")
    refute SequelPaymos::Catalog.can_transition_invoice_status?("confirming", "awaiting_payment")
    refute SequelPaymos::Catalog.can_transition_invoice_status?("unknown", "paid")
  end

  def test_hosted_checkout_url_allowlist_and_english_word_ids
    %w[inv_orders_live_1 orders_live_1 task_live_1 inv_desk_live_1 inv_work_test_1].each do |good_id|
      url1 = SequelPaymos::Catalog.build_checkout_url(good_id)
      url2 = SequelPaymos::Catalog.build_checkout_url(good_id, short: true)
      assert_equal "https://checkout.paymos.io/invoice/#{good_id}", url1
      assert_equal "https://pay.paymos.io/i/#{good_id}", url2
      assert SequelPaymos::Catalog.valid_checkout_url?(url1, expected_invoice_id: good_id)
      assert SequelPaymos::Catalog.valid_checkout_url?(url2, expected_invoice_id: good_id)
    end

    # Reject bare 3-char credential prefixes and credential-bearing IDs
    %w[pk_ rk_ sk_ rs_ whsec_ wgt_ inv-pk_ inv_sk_test_99].each do |bad_id|
      refute SequelPaymos::Catalog.valid_checkout_url?("https://checkout.paymos.io/invoice/#{bad_id}"),
             "must reject #{bad_id}"
      refute SequelPaymos::Catalog.valid_checkout_url?("https://pay.paymos.io/i/#{bad_id}"),
             "must reject #{bad_id}"
    end

    # Reject wrong hosts, schemes, ports, query, fragment, userinfo, traversal
    [
      "http://checkout.paymos.io/invoice/inv_1",
      "https://" + "paymos.io/i/inv_1",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://checkout.paymos.io/invoice/inv_1?foo=bar",
      "https://checkout.paymos.io/invoice/inv_1#frag",
      "https://user@checkout.paymos.io/invoice/inv_1",
      "https://CHECKOUT.PAYMOS.IO/invoice/inv_1",
      "https://evil.example/invoice/inv_1",
      "https://checkout.paymos.io/invoice/../inv_1"
    ].each do |bad_url|
      refute SequelPaymos::Catalog.valid_checkout_url?(bad_url), "must reject #{bad_url}"
    end
  end

  def test_signer_api_base_url_and_strict_loopback_validation
    assert_equal "https://api.paymos.io", SequelPaymos::Signer.validate_api_base_url("https://api.paymos.io")
    assert_equal "https://api.paymos.io", SequelPaymos::Signer.validate_api_base_url("https://api.paymos.io/")

    # Loopback rejected unless allow_loopback_http is strictly boolean true
    assert_raises(SequelPaymos::ValidationError) do
      SequelPaymos::Signer.validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http: false)
    end
    ["true", 1, :true, nil].each do |non_bool|
      assert_raises(SequelPaymos::ValidationError) do
        SequelPaymos::Signer.validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http: non_bool)
      end
    end

    assert_equal "http://localhost:4567",
                 SequelPaymos::Signer.validate_api_base_url("http://localhost:4567", allow_loopback_http: true)
    assert_equal "http://127.0.0.1:8080",
                 SequelPaymos::Signer.validate_api_base_url("http://127.0.0.1:8080/", allow_loopback_http: true)
    assert_equal "http://[::1]:9000",
                 SequelPaymos::Signer.validate_api_base_url("http://[::1]:9000", allow_loopback_http: true)

    # Reject octal, hex, int, shorthand IPv4, IPv4-mapped IPv6, userinfo, bad ports, non-root paths
    [
      "http://0177.0.0.1:8080",
      "http://127.00.0.1:8080",
      "http://0x7f000001:8080",
      "http://2130706433:8080",
      "http://127.1:8080",
      "http://[::ffff:127.0.0.1]:8080",
      "http://[0:0:0:0:0:0:0:1]:8080",
      "http://user:pass@127.0.0.1:8080",
      "http://127.0.0.1:0",
      "http://127.0.0.1:70000",
      "http://127.0.0.1:8080/v1",
      "https://api.paymos.io:443",
      "https://api.paymos.io./",
      "https://api.paymos.io/v1",
      "https://evil.example"
    ].each do |bad|
      assert_raises(SequelPaymos::ValidationError, "must reject #{bad}") do
        SequelPaymos::Signer.validate_api_base_url(bad, allow_loopback_http: true)
      end
    end
  end

  def test_signer_route_role_env_and_6_pass_percent_decoding_guards
    # /v1/sandbox/balances requires rk_test_* (rejects pk_test_* and rk_live_*)
    ok = SequelPaymos::Signer.sign_request(
      api_key: "rk_test_payout1",
      api_secret: "rs_test_secret1",
      timestamp: 1_700_000_000,
      method: "GET",
      path: "/v1/sandbox/balances"
    )
    assert_includes ok.authorization, "HMAC-SHA256 rk_test_payout1:"
    refute_includes ok.inspect, ok.signature
    assert_includes ok.inspect, "[REDACTED]"

    # Wrong role on /v1/sandbox/balances
    assert_raises(SequelPaymos::SigningError) do
      SequelPaymos::Signer.sign_request(
        api_key: "pk_test_pay1",
        api_secret: "sk_test_sec1",
        timestamp: 1_700_000_000,
        method: "GET",
        path: "/v1/sandbox/balances"
      )
    end

    # Live key on /v1/sandbox/balances
    assert_raises(SequelPaymos::SigningError) do
      SequelPaymos::Signer.sign_request(
        api_key: "rk_live_pay1",
        api_secret: "rs_live_sec1",
        timestamp: 1_700_000_000,
        method: "GET",
        path: "/v1/sandbox/balances"
      )
    end

    # Reject /v1/time* and /v1/sandbox/time* (raw and multi-pass percent-encoded)
    [
      "/v1/time",
      "/v1/time/extra",
      "/v1/sandbox/time",
      "/v1/%74ime",
      "/v1/%2574ime",
      "/v1/%252525252574ime",
      "/v1/sandbox/%2574ime"
    ].each do |time_path|
      assert_raises(SequelPaymos::SigningError, "must reject #{time_path}") do
        SequelPaymos::Signer.sign_request(
          api_key: "pk_test_k1",
          api_secret: "sk_test_s1",
          timestamp: 1_700_000_000,
          method: "GET",
          path: time_path
        )
      end
    end

    # Reject ';', '//', '..', over-nested (>6) percent encoding, wgt_*, live/test mismatch,
    # rs_* paired with pk_*, and foreign anchored prefixes incl. bare 3-char
    [
      "/v1/invoices;jsessionid=1",
      "/v1//invoices",
      "/v1/invoices/../balances",
      "/v1/invoices/%2e%2e/balances",
      "/v1/invoices/%2525252525252578",
      "/v1/invoices/pk_",
      "/v1/invoices/sk_",
      "/v1/invoices/rk_",
      "/v1/invoices/rs_",
      "/v1/invoices/whsec_",
      "/v1/invoices/wgt_"
    ].each do |bad_path|
      assert_raises(SequelPaymos::SigningError, "must reject #{bad_path}") do
        SequelPaymos::Signer.sign_request(
          api_key: "pk_test_k1",
          api_secret: "sk_test_s1",
          timestamp: 1_700_000_000,
          method: "GET",
          path: bad_path
        )
      end
    end

    # Widget key rejected
    assert_raises(SequelPaymos::SigningError) do
      SequelPaymos::Signer.sign_request(
        api_key: "wgt_public1",
        api_secret: "sk_test_s1",
        timestamp: 1_700_000_000,
        method: "GET",
        path: "/v1/invoices"
      )
    end

    # Live/test mismatch rejected
    assert_raises(SequelPaymos::SigningError) do
      SequelPaymos::Signer.sign_request(
        api_key: "pk_live_k1",
        api_secret: "sk_test_s1",
        timestamp: 1_700_000_000,
        method: "GET",
        path: "/v1/invoices"
      )
    end

    # rs_* paired with pk_* rejected
    assert_raises(SequelPaymos::SigningError) do
      SequelPaymos::Signer.sign_request(
        api_key: "pk_test_k1",
        api_secret: "rs_test_s1",
        timestamp: 1_700_000_000,
        method: "GET",
        path: "/v1/invoices"
      )
    end
    # [M-7] Embedded credentials / auth schemes in query components are rejected
    ["prefix_sk_test_leak99_suffix", "Bear" + "er myTokenValue99", "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"].each do |bad_q|
      assert_raises(SequelPaymos::SigningError, "must reject query value #{bad_q.inspect}") do
        SequelPaymos::Signer.canonical_query({ "note" => bad_q })
      end
    end

    # [L-4] Array query entries must be exact 2-element [key, value] tuples
    assert_raises(SequelPaymos::SigningError) { SequelPaymos::Signer.canonical_query([%w[a 1 extra]]) }
    assert_raises(SequelPaymos::SigningError) { SequelPaymos::Signer.canonical_query([["only_key"]]) }
    assert_raises(SequelPaymos::SigningError) { SequelPaymos::Signer.canonical_query(["not_an_array"]) }
    assert_equal "?a=1&b=2", SequelPaymos::Signer.canonical_query([%w[b 2], %w[a 1]])
  end
end
