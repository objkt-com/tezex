# Changelog for Tezex

## Unreleased

- [rpc]: `forge_and_sign_operation/2` tags a tz4 signature with `ff 03`, as the protocol requires
- [fee]: count the 2-byte tag of a tz4 signature
- [forge]: `unforge_address/2` tells a key hash from an address by its length
- [BREAKING]: requires Elixir 1.20 and OTP 29 with OpenSSL 3.5 or above
- [crypto]: support tz5 (ML-DSA-44) addresses, keys and signatures, including encrypted `mdesk` keys
- [forge]: handle tz5 addresses and `mdpk` public keys
- [michelson]: accept tz5 key hashes and addresses, `mdpk` keys and `mdsig` signatures
- [rpc]: `forge_and_sign_operation/2` tags a tz5 signature with `ff 04`
- [fee]: count a tagged 2420-byte signature for a tz5 source, and a 212 default gas limit for its reveal
- [tezos_x]: add `Tezex.TezosX.evm_alias/1` and `tezos_alias/1`, the alias of an address in the other Tezos X runtime
- [tezos_x]: add `Tezex.TezosX.origin_of/2`, which looks up the native address of an alias through an EVM node
- [crypto]: add `Tezex.Crypto.Keccak.hash256/1`

## v6.0.0

- [BREAKING][rpc]: `prepare_operation/4` raises `FunctionClauseError` on an empty transactions list
- [BREAKING][rpc]: `prepare_operation/4` sets a default fee on the first content; the source's balance must cover it during simulation
- [BREAKING][rpc]: `fill_operation_fee/3` puts the whole fee on the first content
- [BREAKING][rpc]: `fill_operation_fee/3` no longer adds reserves to the caller's `:gas_limit` and `:storage_limit`
- [rpc]: `send_operation/5` returns `{:error, :no_transactions}` when transactions list is empty
- [rpc]: `prepare_operation/4` and `send_operation/5` no longer raise on a reveal
- [rpc]: `fill_operation_fee/3` no longer sets a gas limit too low for a reveal or a delegation
- [rpc]: `fill_operation_fee/3` computes the fee from the new limits, not the simulated ones
- [fee]: add `default_fee/2` and `extra_size/1`
- [fee]: count a 96-byte signature for a tz4 source
- [crypto]: `extract_pubkey/1` and `decode_signature/1` verify the checksum and reject trailing bytes
- [crypto]: `extract_pubkey/1` rejects secp256k1 and p256 keys that don't start with 02 or 03
- [crypto]: `check_signature/4` returns `{:error, :invalid_signature}` for a signature with a bad checksum
- [crypto]: `verify_signature/3` returns `false` instead of raising on input that doesn't decode
- [crypto]: add `Base58Check.decode_check/1`
- [crypto]: add `validate_originated_address/1`
- [crypto]: `validate_address/1` and `validate_originated_address/1` return `{:error, :invalid_length}` for any string that isn't 36 bytes long
- [forge]: `forge_public_key/2` raises on a key with a bad checksum
- [forge]: handle tz4 (`BLpk`) public keys
- [rpc]: add `entrypoints/2` and `entrypoint/3`, cached in ETS
- [rpc]: `entrypoint/3` returns `{:error, {:no_such_entrypoint, name}}` when the entrypoint doesn't exist
- [rpc]: `entrypoints/2` and `entrypoint/3` return `{:error, {:invalid_address, address}}` for an invalid address
- [rpc]: `entrypoint/3` returns `{:error, {:invalid_entrypoint, name}}` for an invalid name
- [michelson]: add `Tezex.Michelson`: `encode/2` and `encode!/2` build contract call parameters from Elixir terms, `schema/1` shows the term a type expects

## v5.0.0

- [BREAKING][forge_operation]: error returns changed from `{:error, String.t()}` to `{:error, {:missing_keys, [String.t()]}}` (affects `validate_required_keys/3`, `operation/1`, `operation_group/1` and all per-operation builders)
- [BREAKING][fee]: `calculate_fee/3` error shape changed accordingly (propagated from `forge_operation`)
- [BREAKING][rpc]: unified all error returns to `{:error, {reason, detail}}` — transport errors are wrapped (`:transport`, `:http_status`, `:decode`); preapply returns `{:preapply_failed, errors}` / `{:unexpected_response, body}`; `fill_operation_fee/3` now returns `{:ok, operation} | {:error, _}` (previously crashed on fee errors); `get_counter_for_account/2` now returns `{:ok, integer()} | {:error, _}`; `get_balance/2` returns `{:error, {:invalid_balance, _}}` instead of raising on a non-integer body; `get_block_at_offset/2` returns `{:error, _}` instead of raising on a transport error, and now short-circuits to the head block for `offset <= 0`
- [BREAKING][crypto/bls]: drop `is_` prefix from predicates (`is_zero?` → `zero?`, `is_one?` → `one?`, `is_infinity?` → `infinity?`) across `Fq`, `Fr`, `Fq2`, `Fq12`, `FqP`, `G1`, `G2`
- [BREAKING][crypto/bls]: `Fq12.inv/1` and `FqP.inv/1` now return `{:ok, t} | {:error, :not_invertible}`
- [BREAKING][crypto/bls]: `Fr.from_bytes/1` rejects out-of-range scalars with `:out_of_range` instead of silently reducing
- [zarith]: raise `ArgumentError` on malformed/truncated hex input
- [forge_operation]: fix `endorsement/1`, `endorsement_with_slot/1`, `failing_noop/1` (were passing the kind string to `forge_tag` and raising `ArgumentError`)
- [crypto/private_key]: `from_encoded_key!/2` preserves the underlying error instead of masking everything as `invalid_base58`
- [crypto/math]: `mod_inverse/2` handles negative input
- [crypto/bls]: validate scalars in `Fr.from_bytes/1`, fix `Fq.sqrt/1` zero case, handle negative input in `Fq.from_integer/1`, use `from_integer` reduction in `BLS.from_seed/1`
- [crypto/ecdsa]: fix `k` upper-bound check in signature generation (was comparing integer to binary, always false)
- [crypto/nacl]: fix `crypto_secretbox_open/3` typespec to include `:invalid_nonce_length` and `:invalid_key_length`
- [crypto/bls]: pre-compute Miller loop bits in pairing for faster verification

## v4.0.0

- [BREAKING]: `Tezex.Rpc.get_counter_for_account/2` now returns a tuple
- [rpc]: prevent crash when counter result is not an integer

## v3.2.0

- [crypto] add a pure Elixir [BLS12-381](https://hexdocs.pm/tezex/Tezex.Crypto.BLS.html) implementation
- [crypto] implement signing with encrypted p256 key
- [crypto] implement tz4 (BLS12-381) support

## v3.1.0

- [rpc]: adapt constants to Rio protocol update

## v3.0.1

- [rpc]: prevent crash when preapply result is not a list

## v3.0.0

- [BREAKING]: `Tezex.Fee.calculate_fee/2` now returns a tuple
- [BREAKING]: `Tezex.Rpc.forge_and_sign_operation/2` now returns a tuple
- Refactor `Tezex.Fee`, `Tezex.ForgeOperation` and `Tezex.Rpc` to return tuples instead of crashing on assertions

## v2.0.0

- [BREAKING]: `Tezex.Micheline` now only takes care of `PACK`ing and `UNPACK`ing, forging and unforging is now in `Tezex.Forge`
- [BREAKING]: `Tezex.Micheline.Zarith` is replaced with `Tezex.Zarith`
- [crypto] add a pure Elixir [HMAC-DRBG](https://hexdocs.pm/tezex/Tezex.Crypto.HMACDRBG.html) implementation
- [crypto] implement message/operations [signing](https://hexdocs.pm/tezex/Tezex.Crypto.html#sign_message/2)
- [crypto] implement [validate_address/1](https://hexdocs.pm/tezex/Tezex.Crypto.html#validate_address/1) to validate implicit account addresses
- implement: 
  - (un)forging [micheline](https://hexdocs.pm/tezex/Tezex.Forge.html), [operations/operation groups](https://hexdocs.pm/tezex/Tezex.ForgeOperation.html)
  - [calculating gas/storage/fees](https://hexdocs.pm/tezex/Tezex.Fee.html)
  - [sending transactions to Tezos RPC nodes](https://hexdocs.pm/tezex/Tezex.Rpc.html)

## v1.2.0

- [micheline]: add `decode_optimized_address/1` to decode the optimized Micheline representation of an address value

## v1.1.0

- [crypto]: add `encode_pubkey/2` to generate public key from raw hex pubkey

## v1.0.0

- [crypto]: remove dependency on NIF libsecp256k1
- [crypto]: remove dependency on NIF enacl (libsodium)
- [crypto]: make `Tezex.Crypto.check_signature/4` return a tuple instead of a boolean

## v0.1.0

- initial release
