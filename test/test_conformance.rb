# frozen_string_literal: true

require_relative "test_helper"

class TestConformance < Minitest::Test
  include SequelPaymosTestHelper

  def test_contract_json_exact_sha256
    actual = Digest::SHA256.hexdigest(File.binread(FIXTURE_CONTRACT_PATH).gsub("\r\n", "\n"))
    assert_equal EXPECTED_CONTRACT_SHA256, actual
  end

  def test_post_signing_vector
    v = load_contract.fetch("vectors").fetch("post_signing")
    signed = SequelPaymos::Signer.sign_request(
      api_key: v["api_key"],
      api_secret: v["api_secret"],
      timestamp: v["timestamp"].to_i,
      method: v["method"],
      path: v["path"],
      query: v["query"],
      body: v["body"]
    )

    assert_equal v["body_sha256"], signed.body_sha256
    assert_equal "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", signed.signature
    assert_equal v["signature"], signed.signature
    assert_equal v["authorization"], signed.authorization
    assert_equal v["authorization"], signed.headers["Authorization"]
    assert_equal v["timestamp"], signed.headers["X-Request-Timestamp"]
  end

  def test_post_empty_body_signing_vector
    v = load_contract.fetch("vectors").fetch("post_empty_body_signing")
    signed = SequelPaymos::Signer.sign_request(
      api_key: v["api_key"],
      api_secret: v["api_secret"],
      timestamp: v["timestamp"].to_i,
      method: v["method"],
      path: v["path"],
      query: v["query"],
      body: v["body"]
    )

    assert_equal "", signed.body_sha256
    assert_equal "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", signed.signature
    assert_equal v["signature"], signed.signature
    assert_equal v["authorization"], signed.authorization
  end

  def test_get_query_signing_vector
    v = load_contract.fetch("vectors").fetch("get_query_signing")
    signed = SequelPaymos::Signer.sign_request(
      api_key: v["api_key"],
      api_secret: v["api_secret"],
      timestamp: v["timestamp"].to_i,
      method: v["method"],
      path: v["path"],
      query: v["query"],
      body: v["body"]
    )

    assert_equal "", signed.body_sha256
    assert_equal "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", signed.signature
    assert_equal v["signature"], signed.signature

    # Verify RFC 3986 encode-before-sort from unsorted Hash produces exact same signature
    from_hash = SequelPaymos::Signer.sign_request(
      api_key: v["api_key"],
      api_secret: v["api_secret"],
      timestamp: v["timestamp"].to_i,
      method: v["method"],
      path: v["path"],
      query: { "status" => %w[paid_over paid], "project_id" => "prj/a", "limit" => "50" },
      body: ""
    )
    assert_equal v["signature"], from_hash.signature
  end

  def test_primary_webhook_vector
    v = load_contract.fetch("vectors").fetch("webhook")
    assert_equal "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", v["signature"]

    computed = SequelPaymos::WebhookVerifier.sign_payload(
      secret: v["secret"],
      timestamp: v["timestamp"],
      raw_body: v["raw_body"]
    )
    assert_equal v["signature"], computed

    res = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: v["raw_body"],
      header: v["header"],
      secret: v["secret"],
      max_age_seconds: v["tolerance_seconds"],
      max_future_skew_seconds: v["tolerance_seconds"],
      now_unix: v["now"]
    )
    assert res.valid?
    assert_equal 1, res.matched_index
    assert_equal :primary, res.matched_secret
    assert_equal 2, res.signature_count

    ev = SequelPaymos::WebhookVerifier.construct_event(
      raw_body: v["raw_body"],
      header: v["header"],
      secret: v["secret"],
      now_unix: v["now"],
      require_known_event_type: true
    )
    assert_equal "evt_123", ev.event_id
    assert_equal "invoice.paid", ev.event_type
    assert_equal 1, ev.version
    assert_equal 1_700_000_000, ev.occurred_at
    assert_equal "inv_123", ev.data["invoice_id"]
  end

  def test_all_ton_webhook_vectors
    ton = load_contract.fetch("vectors").fetch("ton_webhooks")
    secret = ton["secret"]
    now = ton["now"]
    vectors = ton["vectors"]
    assert_equal 16, vectors.length

    vectors.each do |vec|
      ev = SequelPaymos::WebhookVerifier.construct_event(
        raw_body: vec["raw_body"],
        header: vec["header"],
        secret: secret,
        now_unix: now,
        require_known_event_type: true
      )
      assert_equal vec["event_id"], ev.event_id, "vector #{vec['name']}"
      assert_equal vec["event_type"], ev.event_type, "vector #{vec['name']}"
      assert_equal vec["version"], ev.version, "vector #{vec['name']}"

      vec["expect"].each do |exp|
        actual = exp["path"].reduce(ev.data) { |acc, key| acc.fetch(key) }
        assert_equal exp["value"], actual, "vector #{vec['name']} path #{exp['path'].join('.')}"
      end
    end
  end

  def test_problem_details_vectors
    pd = load_contract.fetch("vectors").fetch("problem_details")

    flat_json = JSON.generate(pd["flat"])
    flat = SequelPaymos::ProblemDetails.parse_json(flat_json)
    assert_equal "about:blank", flat.type
    assert_equal "Conflict", flat.title
    assert_equal 409, flat.status
    assert_equal "conflict", flat.code
    assert_equal "client_request_id", flat.field

    multi_json = JSON.generate(pd["multi"])
    multi = SequelPaymos::ProblemDetails.parse_json(multi_json)
    assert_equal "about:blank", multi.type
    assert_equal 400, multi.status
    assert_equal "validation_failed", multi.code
    assert_equal 1, multi.errors.length
    first_err = multi.errors.first
    assert_equal "field_required", first_err.code
    assert_equal "address", first_err.field
    assert_equal "Required.", first_err.message
  end

  def test_invoice_product_vectors
    inv_vectors = load_contract.fetch("vectors").fetch("invoices")
    %w[create_single_product create_multi_product legacy_without_products null_products].each do |name|
      resp = inv_vectors.fetch(name).fetch("response")
      assert SequelPaymos::Catalog.invoice_status?(resp["status"]), "#{name} status"
      assert_equal resp["payment_url"],
                   SequelPaymos::Catalog.validate_checkout_url(resp["payment_url"], expected_invoice_id: resp["invoice_id"])
      assert_equal resp["order"]["amount"],
                   SequelPaymos::Catalog.validate_decimal_amount(resp["order"]["amount"], resp["order"]["currency"])
    end
  end
end
