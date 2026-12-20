# frozen_string_literal: true

require_relative "lib/sequel_paymos/version"

Gem::Specification.new do |spec|
  spec.name = "sequel-paymos"
  spec.version = SequelPaymos::VERSION
  spec.authors = ["Alex Volkov", "Paymos Labs"]
  spec.email = ["alex@paymos.io", "support@paymos.io"]

  spec.summary = "Sequel 5 model plugins and transactional webhook persistence for Paymos"
  spec.description = "Genuine Sequel 5 model plugins (:paymos_invoice_state and :paymos_payment_channel), " \
                     "transactional webhook event deduplication with 128-bit leases and savepoint isolation, " \
                     "canonical Paymos API v1 HMAC-SHA256 signing, constant-time X-Webhook-Signature " \
                     "verification, strict RFC 8259 JSON parsing, RFC 9457 ProblemDetails, and linear-time " \
                     "secret redaction for Ruby 3.2+."
  spec.homepage = "https://paymos.io/docs/webhooks/verify"
  spec.licenses = ["MIT"]
  spec.required_ruby_version = ">= 3.2.0"

  spec.files = Dir.chdir(__dir__) do
    Dir[
      "lib/**/*.rb",
      "README.md",
      "CHANGELOG.md",
      "LICENSE",
      "SECURITY.md"
    ].sort
  end
  spec.require_paths = ["lib"]

  spec.add_dependency "sequel", ">= 5.70", "< 6.0"

  spec.metadata = {
    "homepage_uri" => "https://paymos.io/docs/webhooks/verify",
    "documentation_uri" => "https://paymos.io/docs/overview",
    "source_code_uri" => "https://github.com/Paymos-labs/sequel-paymos",
    "changelog_uri" => "https://github.com/Paymos-labs/sequel-paymos/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/Paymos-labs/sequel-paymos/issues",
    "rubygems_mfa_required" => "true"
  }
end
