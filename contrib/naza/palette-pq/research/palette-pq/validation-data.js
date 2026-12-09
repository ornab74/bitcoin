window.PALETTE_VALIDATION = {
  "generatedAt": "2026-12-09T04:18:44.291Z",
  "suite": "QRS-Palette-Booklet-v1/ML-KEM-1024/HKDF-SHA-512/AES-256-GCM/ML-DSA-87+SLH-DSA-SHA2-256s",
  "status": "experimental-local-demonstration",
  "runtime": "v24.22.3",
  "data": "synthetic-only; keys discarded; no network or command execution",
  "tests": {
    "kind": "demo assertions, not the complete test suite",
    "acceptedRoundTrips": 3,
    "rejectedCases": 8,
    "distinctRecipientKeys": 3,
    "replayRejectedAfterReopen": true,
    "plaintextAndPaletteAbsentFromWire": true
  },
  "demo": {
    "palette": "cyan",
    "ciphertextBytes": 80724,
    "recordCount": 1,
    "paddedBytes": 4096,
    "sealMs": 2645.22,
    "openMs": 26.62,
    "signatures": {
      "mlDsaBytes": 4627,
      "slhDsaBytes": 29792
    },
    "recordBytes": 4096,
    "measurements": [
      {
        "palette": "cyan",
        "ciphertextBytes": 80724,
        "recordCount": 1,
        "paddedBytes": 4096,
        "sealMs": 2645.22,
        "openMs": 26.62,
        "signatures": {
          "mlDsaBytes": 4627,
          "slhDsaBytes": 29792
        }
      },
      {
        "palette": "amber",
        "ciphertextBytes": 88951,
        "recordCount": 2,
        "paddedBytes": 8192,
        "sealMs": 2967.39,
        "openMs": 19.61,
        "signatures": {
          "mlDsaBytes": 4627,
          "slhDsaBytes": 29792
        }
      },
      {
        "palette": "violet",
        "ciphertextBytes": 138313,
        "recordCount": 8,
        "paddedBytes": 32768,
        "sealMs": 2684.32,
        "openMs": 26.56,
        "signatures": {
          "mlDsaBytes": 4627,
          "slhDsaBytes": 29792
        }
      }
    ]
  },
  "limitations": [
    "Single local run; timings are not comparative or production benchmarks.",
    "Independent keys share one demo process; this does not demonstrate separate hardware custody.",
    "Ledger state rollback, endpoint compromise, timing traffic analysis and forward secrecy are not solved.",
    "The complete protocol has not received independent cryptographic review."
  ]
};
