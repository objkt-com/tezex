defmodule Tezex.Crypto.PrivateKeyTest do
  use ExUnit.Case, async: true

  alias Tezex.Crypto.PrivateKey

  test "string conversion" do
    private_key1 = PrivateKey.generate()

    string = PrivateKey.to_string(private_key1)

    {:ok, private_key2} = PrivateKey.from_string(string)

    assert private_key1.secret == private_key2.secret
    assert private_key1.curve == private_key2.curve
  end

  describe "from_encoded_key/2 error reporting" do
    test "returns :invalid_checksum for keys with corrupted checksum, not :invalid_base58" do
      pk = PrivateKey.generate(nil, :secp256k1)
      valid_spsk = Tezex.Crypto.Base58Check.encode(pk.secret, <<17, 162, 224, 201>>)

      assert {:ok, _} = PrivateKey.from_encoded_key(valid_spsk)

      # Flip a base58 char in the checksum suffix to corrupt the checksum
      # without breaking base58 decodability.
      last = String.last(valid_spsk)
      replacement = if last == "1", do: "2", else: "1"
      corrupted = String.slice(valid_spsk, 0..-2//1) <> replacement

      assert {:error, :invalid_checksum} = PrivateKey.from_encoded_key(corrupted)
    end

    test "an ML-DSA-44 key is no %PrivateKey{}" do
      mdsk = Tezex.Mldsa44Fixture.secret_key()

      assert {:error, :mldsa44_not_supported} = PrivateKey.from_encoded_key(mdsk)
    end
  end

  describe "secret_from_encoded_key/2" do
    test "decodes an mdsk key to its 3872 bytes" do
      assert {:ok, <<_::binary-size(3872)>>} =
               PrivateKey.secret_from_encoded_key(Tezex.Mldsa44Fixture.secret_key())
    end

    test "decrypts an mdesk key, and needs its passphrase" do
      mdesk = Tezex.Mldsa44Fixture.octez_encrypted_secret_key()
      passphrase = Tezex.Mldsa44Fixture.octez_passphrase()

      assert {:ok, <<_::binary-size(3872)>>} =
               PrivateKey.secret_from_encoded_key(mdesk, passphrase)

      assert {:error, :passphrase_required} = PrivateKey.secret_from_encoded_key(mdesk)
    end
  end
end
