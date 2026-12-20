# frozen_string_literal: true

require_relative "test_helper"

class TestWebhookAndProblemDetails < Minitest::Test
  def sample_body(overrides = {})
    payload = {
      "event_id" => "evt_seq_1",
      "event_type" => "invoice.paid",
      "version" => 1,
      "occurred_at" => 1_700_000_000,
      "data" => { "invoice_id" => "inv_orders_live_1", "status" => "paid", "note" => nil }
    }.merge(overrides)
    JSON.generate(payload)
  end

  def test_dummy_key_has_no_whsec_prefix
    key = SequelPaymos::WebhookVerifier::DUMMY_WEBHOOK_HMAC_KEY
    assert_equal "paymos-sequel-constant-work-pad0", key
    refute key.downcase.start_with?("whsec_")
  end

  def test_dual_secret_rotation_and_fail_closed_zero_oracle
    primary = "whsec_primary_key_alpha"
    previous = "whsec_previous_key_beta"
    body = sample_body
    ts = 1_700_000_000

    hdr_prev = SequelPaymos::WebhookVerifier.build_signature_header(
      secret: previous, timestamp: ts, raw_body: body
    )
    res_prev = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: hdr_prev, secret: primary, previous_secret: previous, now_unix: ts
    )
    assert res_prev.valid?
    assert_equal :previous, res_prev.matched_secret

    # Fail closed whenever primary secret is nil/empty/invalid EVEN IF previous_secret matches!
    [nil, "", "whsec_", "invalid_secret", "pk_test_not_webhook"].each do |bad_primary|
      res = SequelPaymos::WebhookVerifier.verify_signature_detailed(
        raw_body: body,
        header: hdr_prev,
        secret: bad_primary,
        previous_secret: previous,
        now_unix: ts
      )
      refute res.valid?, "must fail closed when primary is #{bad_primary.inspect}"
      assert_equal :signature_mismatch, res.reason
    end

    # Even signing with DUMMY_WEBHOOK_HMAC_KEY must never authenticate when secret is nil
    dummy_sig = OpenSSL::HMAC.hexdigest("SHA256", SequelPaymos::WebhookVerifier::DUMMY_WEBHOOK_HMAC_KEY, "#{ts}.#{body}")
    res_dummy = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: "t=#{ts},v1=#{dummy_sig}", secret: nil, now_unix: ts
    )
    refute res_dummy.valid?
    assert_equal :signature_mismatch, res_dummy.reason
    # [M-2] Non-String previous_secret (e.g. Integer 12345) must fail closed even when primary is valid
    hdr_primary = SequelPaymos::WebhookVerifier.build_signature_header(
      secret: primary, timestamp: ts, raw_body: body
    )
    res_bad_prev = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body,
      header: hdr_primary,
      secret: primary,
      previous_secret: 12_345,
      now_unix: ts
    )
    refute res_bad_prev.valid?
    assert_equal :signature_mismatch, res_bad_prev.reason
  end

  def test_tolerance_bounds_including_zero
    secret = "whsec_zero_tol_test"
    body = sample_body
    ts = 1_700_000_000
    hdr = SequelPaymos::WebhookVerifier.build_signature_header(secret: secret, timestamp: ts, raw_body: body)

    # Tolerance 0 allows exact timestamp match
    assert SequelPaymos::WebhookVerifier.verify_signature(
      raw_body: body, header: hdr, secret: secret,
      max_age_seconds: 0, max_future_skew_seconds: 0, now_unix: ts
    )
    # 1 second past fails with tolerance 0
    res_past = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: hdr, secret: secret,
      max_age_seconds: 0, max_future_skew_seconds: 0, now_unix: ts + 1
    )
    refute res_past.valid?
    assert_equal :timestamp_expired, res_past.reason

    # 1 second in future fails with tolerance 0
    res_future = SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: hdr, secret: secret,
      max_age_seconds: 0, max_future_skew_seconds: 0, now_unix: ts - 1
    )
    refute res_future.valid?
    assert_equal :timestamp_in_future, res_future.reason

    # Boundary 86400 allowed, -1 and 86401 rejected
    assert SequelPaymos::WebhookVerifier.verify_signature(
      raw_body: body, header: hdr, secret: secret,
      max_age_seconds: 86_400, max_future_skew_seconds: 86_400, now_unix: ts + 86_400
    )
    assert_equal :invalid_tolerance, SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: hdr, secret: secret, max_age_seconds: -1, now_unix: ts
    ).reason
    assert_equal :invalid_tolerance, SequelPaymos::WebhookVerifier.verify_signature_detailed(
      raw_body: body, header: hdr, secret: secret, max_age_seconds: 86_401, now_unix: ts
    ).reason
  end

  def test_strict_http_framing_priority_405_413_415_400_401
    secret = "whsec_framing_secret"
    body = sample_body
    ts = 1_700_000_000
    sig = SequelPaymos::WebhookVerifier.build_signature_header(secret: secret, timestamp: ts, raw_body: body)
    base_headers = { "Content-Type" => "application/json", "X-Webhook-Signature" => sig }

    # [M-2] Invalid max_payload_bytes raises ConfigurationError instead of silent fallback
    [0, -1, 1_048_577, "1024"].each do |bad_cap|
      assert_raises(SequelPaymos::ConfigurationError) do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST", headers: base_headers, raw_body: body, max_payload_bytes: bad_cap
        )
      end
    end

    # 405 + Allow: POST for non-POST
    err = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "GET", headers: base_headers, raw_body: body
      )
    end
    assert_equal 405, err.status
    assert_equal "POST", err.extra_headers["Allow"]

    # 405 for method override headers
    %w[X-HTTP-Method-Override X-Method-Override X-HTTP-Method].each do |ov_hdr|
      e = assert_raises(SequelPaymos::WebhookFramingError) do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST", headers: base_headers.merge(ov_hdr => "PUT"), raw_body: body
        )
      end
      assert_equal 405, e.status
      assert_equal "POST", e.extra_headers["Allow"]
    end

    # [H-3] 405 for _method query param (incl. leading '?', &, ;, multi-pass, and invalid UTF-8 bytes)
    [
      "_method=DELETE",
      "?_method=DELETE",
      "?a=1&_method=PUT",
      "a=1;_method=PATCH",
      "%5fmethod=PUT",
      "%255fmethod=PUT",
      "%252525252525255fmethod=PUT",
      "\xFF&_method=PUT".b
    ].each do |qs|
      e = assert_raises(SequelPaymos::WebhookFramingError, "must 405 on #{qs.inspect}") do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST", headers: base_headers, raw_body: body, query_string: qs
        )
      end
      assert_equal 405, e.status
      assert_equal "POST", e.extra_headers["Allow"]
    end

    # 413 1 MiB enforced BEFORE 415 Content-Encoding (including huge Content-Length > 18 digits)
    big_body = "a" * (1_048_576 + 1)
    e413 = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: base_headers.merge("Content-Encoding" => "gzip"),
        raw_body: big_body
      )
    end
    assert_equal 413, e413.status

    e413_huge_cl = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: base_headers.merge("Content-Length" => "999999999999999999999999", "Content-Encoding" => "gzip"),
        raw_body: body
      )
    end
    assert_equal 413, e413_huge_cl.status

    # 415 Content-Encoding: only absent or single "identity" allowed
    ["gzip", "br", "identity, identity", "", "gzip, identity"].each do |bad_ce|
      e415 = assert_raises(SequelPaymos::WebhookFramingError) do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST",
          headers: base_headers.merge("Content-Encoding" => bad_ce),
          raw_body: body
        )
      end
      assert_equal 415, e415.status
    end
    # Single "identity" + valid Content-Type succeeds
    ["application/json", "application/json; charset=utf-8", 'application/json; charset="UTF-8"'].each do |good_ct|
      _, extracted = SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: { "Content-Encoding" => "identity", "Content-Type" => good_ct, "X-Webhook-Signature" => sig },
        raw_body: body
      )
      assert_equal sig, extracted
    end

    # 400 CL+TE conflict, invalid TE, invalid/mismatched CL (checked BEFORE 415 Content-Type)
    e_clte = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: { "Content-Length" => body.bytesize.to_s, "Transfer-Encoding" => "chunked", "X-Webhook-Signature" => sig },
        raw_body: body
      )
    end
    assert_equal 400, e_clte.status

    e_te = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: base_headers.merge("Transfer-Encoding" => "gzip, chunked"),
        raw_body: body
      )
    end
    assert_equal 400, e_te.status

    e_cl = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: base_headers.merge("Content-Length" => (body.bytesize + 1).to_s),
        raw_body: body
      )
    end
    assert_equal 400, e_cl.status

    # 400 forbidden signature header aliases (dynamically constructed)
    vendor = "paymos"
    [
      "X-#{vendor.capitalize}-Signature",
      "X-#{vendor.capitalize}-Webhook",
      "X-#{vendor.capitalize}-Webhook-Signature",
      "#{vendor.capitalize}-Webhook-Signature",
      "#{vendor.capitalize}-Signature",
      "Webhook-Signature"
    ].each do |alias_hdr|
      e_alias = assert_raises(SequelPaymos::WebhookFramingError, "must 400 on #{alias_hdr}") do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST",
          headers: base_headers.merge(alias_hdr => sig),
          raw_body: body
        )
      end
      assert_equal 400, e_alias.status
      assert_equal "forbidden_header_alias", e_alias.code
    end

    # 400 duplicate X-Webhook-Signature (multi-header AND comma-joined O(N))
    e_dup1 = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: [["Content-Type", "application/json"], ["X-Webhook-Signature", sig], ["x-webhook-signature", sig]],
        raw_body: body
      )
    end
    assert_equal 400, e_dup1.status
    assert_equal "duplicate_signature_header", e_dup1.code

    e_dup2 = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: base_headers.merge("X-Webhook-Signature" => "#{sig},#{sig}"),
        raw_body: body
      )
    end
    assert_equal 400, e_dup2.status
    assert_equal "duplicate_signature_header", e_dup2.code

    # [H-3] 415 Content-Type enforced AFTER 400 framing and BEFORE 401 missing signature
    e_missing_ct = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(method: "POST", headers: {}, raw_body: body)
    end
    assert_equal 415, e_missing_ct.status

    [
      "",
      "text/plain",
      "application/xml",
      "application/json; charset=iso-8859-1",
      "application/json; charset=utf-8; extra=1",
      "application/json;"
    ].each do |bad_ct|
      e_ct = assert_raises(SequelPaymos::WebhookFramingError, "must 415 on Content-Type #{bad_ct.inspect}") do
        SequelPaymos::WebhookVerifier.validate_http_request(
          method: "POST",
          headers: { "Content-Type" => bad_ct, "X-Webhook-Signature" => sig },
          raw_body: body
        )
      end
      assert_equal 415, e_ct.status
    end

    e_dup_ct = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: [["Content-Type", "application/json"], ["content-type", "application/json"], ["X-Webhook-Signature", sig]],
        raw_body: body
      )
    end
    assert_equal 415, e_dup_ct.status

    # 401 missing X-Webhook-Signature (with valid Content-Type)
    e_missing = assert_raises(SequelPaymos::WebhookFramingError) do
      SequelPaymos::WebhookVerifier.validate_http_request(
        method: "POST",
        headers: { "Content-Type" => "application/json" },
        raw_body: body
      )
    end
    assert_equal 401, e_missing.status
  end

  def test_strict_rfc8259_json_parser_and_null_preservation
    # Preserves JSON null inside data
    ev = SequelPaymos::WebhookVerifier.parse_webhook_event(sample_body)
    assert ev.data.key?("note")
    assert_nil ev.data["note"]

    # Reject duplicate keys (literal AND \uXXXX-encoded)
    dup_literal = '{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    dup_escaped = '{"event_id":"evt_1","\\u0065vent_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    [dup_literal, dup_escaped].each do |raw|
      err = assert_raises(SequelPaymos::WebhookPayloadError) { SequelPaymos::WebhookVerifier.parse_webhook_event(raw) }
      assert_equal :duplicate_key, err.reason
    end

    # Reject nesting depth > 32
    deep = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":' +
           ('{"a":' * 33) + "1" + ("}" * 33) + "}"
    assert_raises(SequelPaymos::WebhookPayloadError) { SequelPaymos::WebhookVerifier.parse_webhook_event(deep) }

    # Reject numeric tokens > 64 chars, exponent DoS, and IEEE 754 float overflow ([M-1])
    long_num = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":' + ("9" * 65) + "}}"
    exp_dos = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":1e999999999}}'
    exp_309 = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":1e309}}'
    float_inf_1 = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":9e308}}'
    float_inf_2 = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":1.8e308}}'
    [long_num, exp_dos, exp_309, float_inf_1, float_inf_2].each do |raw|
      assert_raises(SequelPaymos::WebhookPayloadError, "must reject #{raw}") do
        SequelPaymos::WebhookVerifier.parse_webhook_event(raw)
      end
    end

    # Reject lone UTF-16 surrogates
    lone_hi = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":"\\uD800"}}'
    lone_lo = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":"\\uDC00"}}'
    [lone_hi, lone_lo].each do |raw|
      assert_raises(SequelPaymos::WebhookPayloadError) { SequelPaymos::WebhookVerifier.parse_webhook_event(raw) }
    end

    # Reject whitespace, controls, U+2028/U+2029, Unicode Cf (ZWSP / Bidi), and > 256 bytes in event_id / event_type
    [
      "evt 1",
      "evt\t1",
      "evt\u20281",
      "evt\u20291",
      "evt\u200B1",
      "evt\u202E1",
      "e" * 257
    ].each do |bad_id|
      raw = sample_body("event_id" => bad_id)
      assert_raises(SequelPaymos::WebhookPayloadError, "must reject event_id #{bad_id.inspect}") do
        SequelPaymos::WebhookVerifier.parse_webhook_event(raw)
      end
    end

    # Reject occurred_at out of bounds or float
    [0, -5, 1_000_000_000_000, 1_700_000_000.5].each do |bad_occ|
      raw = sample_body("occurred_at" => bad_occ)
      assert_raises(SequelPaymos::WebhookPayloadError) { SequelPaymos::WebhookVerifier.parse_webhook_event(raw) }
    end
  end

  def test_problem_details_headers_sanitization_and_type_allowlist
    p = SequelPaymos::ProblemDetails.new(
      status: 401,
      code: "invalid_signature",
      title: "Unauthorized",
      detail: "Failed with sk_test_leak123\r\nX-Injected: 1",
      type: "javascript:alert(1)"
    )
    assert_equal "https://paymos.io/docs/errors/codes#invalid_signature", p.type
    refute_includes p.detail, "sk_test_leak123"
    assert_includes p.detail, "[REDACTED]"
    refute_includes p.inspect, "sk_test_leak123"

    status, headers, body_parts = p.to_rack_response({ "Allow" => "POST" })
    assert_equal 401, status
    assert_equal "application/problem+json; charset=utf-8", headers["Content-Type"]
    assert_equal "nosniff", headers["X-Content-Type-Options"]
    assert_equal "no-store", headers["Cache-Control"]
    assert_equal "POST", headers["Allow"]
    parsed = JSON.parse(body_parts.first)
    assert_equal "invalid_signature", parsed["code"]

    # [H-7] Case-collision header smuggling blocked on reserved security headers & deduplicated
    hdrs = p.headers({
      "content-type" => "text/html",
      "x-content-type-options" => "sniff",
      "cache-control" => "public",
      "X-Trace-Id" => "abc",
      "x-trace-id" => "def"
    })
    assert_equal "application/problem+json; charset=utf-8", hdrs["Content-Type"]
    assert_equal "nosniff", hdrs["X-Content-Type-Options"]
    assert_equal "no-store", hdrs["Cache-Control"]
    refute hdrs.key?("content-type")
    refute hdrs.key?("x-content-type-options")
    refute hdrs.key?("cache-control")
    assert_equal 1, hdrs.keys.count { |k| k.downcase == "x-trace-id" }

    # [M-8] Port 0 in https:// type URI rejected
    refute SequelPaymos::ProblemDetails.valid_https_type_uri?("https://paymos.io:0/docs/errors/codes")
    p_port0 = SequelPaymos::ProblemDetails.new(
      status: 400, code: "bad_port", title: "Bad Request", detail: "Invalid",
      type: "https://paymos.io:0/docs/errors/codes"
    )
    assert_equal "https://paymos.io/docs/errors/codes#bad_port", p_port0.type

    # Oversized ProblemDetails JSON fails closed
    assert_raises(SequelPaymos::ValidationError) do
      SequelPaymos::ProblemDetails.parse_json("{" + (" " * 70_000) + "}")
    end
  end
end
