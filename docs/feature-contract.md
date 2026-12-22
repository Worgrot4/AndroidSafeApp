# Versioned feature contract

The authoritative artifact is
[`feature-contract-1.0.0.json`](../src/androidsafe/contracts/feature-contract-1.0.0.json).
It ships inside the Python package. `androidsafe.feature_schema.CONTRACT` loads and
validates that artifact; names, category lists and schema identity are derived
from it rather than maintained as independent copies.

This task specifies extraction semantics and validates already extracted numbers.
It does not implement an APK/manifest/DEX parser or run APK code. Future extraction
must follow the [isolation requirements](isolation.md).

## Composition and exact definitions

There are exactly 30 features, with zero-based contiguous indexes:

| Index | Category | Stable feature names |
| --- | --- | --- |
| 0–19 | `permission` | `permission_read_sms`, `permission_send_sms`, `permission_receive_sms`, `permission_read_contacts`, `permission_write_contacts`, `permission_read_call_log`, `permission_write_call_log`, `permission_call_phone`, `permission_record_audio`, `permission_camera`, `permission_access_fine_location`, `permission_access_coarse_location`, `permission_read_phone_state`, `permission_internet`, `permission_access_network_state`, `permission_write_external_storage`, `permission_read_external_storage`, `permission_request_install_packages`, `permission_system_alert_window`, `permission_receive_boot_completed` |
| 20–24 | `suspicious_api` | `api_reflection_count`, `api_dynamic_loading_count`, `api_crypto_count`, `api_native_call_count`, `obfuscated_string_count` |
| 25–28 | `manifest` | `manifest_activity_count`, `manifest_service_count`, `manifest_receiver_count`, `manifest_provider_count` |
| 29 | `native_library` | `has_native_library` |

Each JSON definition contains `name`, `index`, `category`, `data_type`, `semantics`,
`minimum`, `maximum`, `default`, `default_behavior`, `extraction_meaning`, and
`missing_value_policy`. The top-level `extraction_scope` specifies the source
universe and aggregation rules shared by all definitions. Both the scope and
every definition are covered by the fingerprint.

The JSON is the complete normative definition. The following explains the most
important choices:

- Permission flags record exact requested Android permission declarations from
  direct `uses-permission`/`uses-permission-sdk-23` children. Duplicate declarations
  do not increase a flag. Device SDK, runtime grants and `maxSdkVersion` do not
  change the declaration signal.
- API counts measure static invocation sites in scoped root multidex entries,
  including unreachable and bundled third-party code. Each definition enumerates
  exact declaring descriptors/methods; no inheritance or call-target inference is
  implied. Counts do not estimate runtime frequency. Native load counts use four
  explicitly specified `System`/`Runtime` method signatures.
- `obfuscated_string_count` has the exact full-match long-hex heuristic defined
  in the JSON. It counts distinct decoded DEX string-pool values with at least
  16 hex-encoded bytes, deduplicated by exact value across scoped DEX files. It
  can include ordinary hashes/constants. It is not a claim of actual obfuscation.
- Manifest counts count direct component elements under the one application
  node, including repeated names. Activity aliases, nested lookalikes and runtime
  registrations are excluded.
- The native flag requires an entry in the exact `lib/<abi>/<filename>.so` layout
  with ELF magic. It does not assert a valid/supported ELF or actual execution.

These are deliberate AndroidSafe measurement choices. Android syntax and bytecode
terminology follow the official [manifest overview](https://developer.android.com/guide/topics/manifest/manifest-intro),
[DEX format](https://source.android.com/docs/core/runtime/dex-format),
[Dalvik instruction reference](https://source.android.com/docs/core/runtime/dalvik-bytecode),
and [native-library packaging reference](https://developer.android.com/ndk/guides/abis#native-code-in-app-packages).
The contract does not derive malware labels or effectiveness claims from those
references or from the presence of an API/permission.

## Values, defaults and failure policy

The wire type is a JSON integer. Python adapters accept `numbers.Integral` values
and normalize them to built-in integers; booleans are explicitly excluded. Floats
(including `1.0`), strings, null, NaN, infinity, Decimal, Fraction and containers
are rejected. Flags are exactly 0 or 1. Counts are integers in
`[0, 2147483647]`; overflows fail rather than clip. This bounded range is exactly
representable when converted to binary64 floats for model input.

Zero means confirmed absence following complete successful inspection of the
required source. A verified resource-only APK with no scoped DEX can produce
zero DEX-derived counts. Missing/unreadable/unsupported/truncated data, parser
errors, timeouts, unavailable tools, and partial analysis must reject the whole
vector. The metadata default is not permission to fill a missing dictionary key.
There is no implicit imputation, normalization or coercion.

`FeatureValidationError.code` identifies the rejection rule. Error messages name
only trusted contract features or report aggregate unknown/missing-key counts;
they do not echo arbitrary extracted values. `SchemaCompatibilityError` is a
specialized validation error for version/fingerprint mismatches.

## Using the contract and model compatibility

Named mappings may arrive in any insertion order. Ordered arrays must carry the
exact ordered feature-name array; validation never silently sorts a positional
vector. A naked list of 30 numbers cannot prove its order or provenance. Passing
a wrong number under the correct name is also undetectable without trustworthy
extraction; the fingerprint is a compatibility identifier, not authentication.

```python
from pathlib import Path

from androidsafe import (
    CONTRACT,
    ExtractedVector,
    FeatureContract,
    SchemaIdentity,
    validate_model_compatibility,
)

# A successful future extractor supplies every named feature.
# Public numeric dictionaries in tests are synthetic examples, not training data.
sanitized_values = {definition.name: 0 for definition in CONTRACT.features}
vector = ExtractedVector.from_mapping(sanitized_values)

# Save identity alongside a trained model at training time.
model_schema_json = CONTRACT.identity.to_json()
expected = SchemaIdentity.from_json(model_schema_json)
model_input = validate_model_compatibility(expected, vector)
assert len(model_input) == 30

# Canonical serialization is deterministic and round-trippable.
assert FeatureContract.from_json(CONTRACT.to_json()) == CONTRACT
assert ExtractedVector.from_json(vector.to_json()) == vector

# When loading actual private files, keep them in the private storage tree.
# vector = ExtractedVector.load(Path(".private/androidsafe/results/<sha256>.json"))
# model_contract = FeatureContract.load(Path(".private/androidsafe/results/contract.json"))
```

At inference, load the schema identity saved with the model, load the selected
trusted contract, validate the extracted vector, then call
`validate_model_compatibility(expected, vector, contract)`. It verifies model vs.
contract version **and** fingerprint, vector vs. contract identity, exact feature
order, length, types and ranges before returning a float tuple. All identities
must match exactly, including patch versions. There is no fallback to matching
feature counts or SemVer major versions and no automatic migration.

`ExtractedVector.from_mapping`, `from_json` and `load` produce validated vectors.
For low-level manually constructed dataclass instances, call `validate` before
use; `to_json` and the model adapter always validate again. The legacy
`validate_feature_vector` API remains available for named mappings and still
returns floats in the original order; new persistence/inference code should use
`ExtractedVector`, which carries version, fingerprint, names and integer values.
Models from before contract formalization with no saved fingerprint require an
explicit migration/retraining decision; a matching old version string is not
enough to assume compatible meanings.

JSON readers allow at most 1 MiB, require UTF-8, reject duplicate object keys,
missing/extra fields and nonstandard NaN/Infinity tokens, and verify the contract
fingerprint. File loaders read at most that limit plus one byte. An extracted
vector cannot supply a replacement feature contract to override model expectations.

## Canonical hash and release policy

The initial semantic schema version is `1.0.0`. Only release versions of the form
`X.Y.Z` are accepted, with no leading zeros or prerelease/build suffixes. The
separate `contract_format_version = 1` versions the JSON envelope, not the feature
semantics.

The SHA-256 fingerprint is computed over the UTF-8/ASCII bytes of the entire
contract object **without** its computed `schema_fingerprint` field. Canonical
JSON uses sorted object keys, preserved array order, `ensure_ascii=True`, compact
`,`/`:` separators and no NaN. JSON whitespace, object-key order and platform line
endings do not affect the hash. Array order, all definition fields, scope and
schema version do affect it. This is the specified AndroidSafe encoding; it is
not a claim of RFC 8785 canonicalization.

Changing any feature's **name, position, type, valid range, default, missing-value
policy or extraction meaning requires an intentional schema version change**.
Changing the shared scope or counting/deduplication rules is also a semantic
change. Once published, a versioned JSON contract is immutable:

1. Publish a new versioned contract artifact; preserve old artifacts.
2. Use a major version for incompatible measurement/vector changes. Use minor
   or patch versions only for reviewed compatible additions to metadata or
   corrections that do not change measured values. Any changed artifact still
   has a new version and fingerprint, and requires explicit model acceptance.
3. Document the migration, dataset re-extraction and retraining impact. Do not
   just edit model metadata to bypass the compatibility gate.
4. Add new golden fixtures and a new independent published fingerprint pin.
   Never regenerate the `1.0.0` fixture/hash to make an unversioned change pass.

## Synthetic golden fixtures and verification

[`golden-1.0.0.json`](../tests/fixtures/feature_contract/golden-1.0.0.json) contains
one benign-style and one suspicious-style hand-authored numeric example. Each is
explicitly `synthetic: true` with `label: null`, and has both a complete named
mapping and an expected ordered serialized vector. They describe shapes of data,
not actual APKs, real benign/malware labels, families or experimental outcomes.
They must never be used to claim model quality or validate a labeled APK pilot.

Invalid cases are machine-readable mutations of the named `base_example`:
`remove_feature`, `set_feature`, `set_special_float`, `swap_names`,
`remove_value`, `append_value`, and `set_vector_field`. Each case records its
expected rejection code. NaN/infinities are represented as symbolic test recipes
so the fixtures themselves remain standard JSON. The test runner materializes
those values in memory only. Fixtures cover missing/extra features, bad types,
negative/overflow counts, nonbinary flags, nonfinite values, wrong order/length,
and mismatched schema version/fingerprint.

Tests independently pin all 30 names/indexes and the published SHA-256, verify
canonical hashing and cross-process determinism, preserve original validation
tests, check JSON/file round trips, reject malformed contracts, and demonstrate
exact model compatibility checks and an intentionally versioned alternative.

```powershell
python -m ruff check .
python -m pytest
```
