// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <cstdint>  // uint8_t
#include <string_view>

#include <openssl/types.h>

#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Encoding of a key in a file or a message.
  //
  enum class key_format: std::uint8_t
  {
    pem, // Text, the base64 of the DER between BEGIN and END lines.
    der  // Binary ASN.1 (DER).
  };

  // Asymmetric key of a type such as RSA or Ed25519. The key is a key pair,
  // which has the private key, unless it only has the public key.
  //
  // A key comes from generation, from its encoding in a file or a message,
  // or from its raw bytes, and its type comes from the providers loaded into
  // OpenSSL's default library context. The key never changes once created
  // and so can be shared between threads. Copying it is cheap since OpenSSL
  // counts the references to a key and we only add one.
  //
  // Data that turns out not to be a valid key is reported with invalid_data.
  // We are strict here, the same as with other data, so a public key where
  // a private key is expected is invalid, and so is anything but whitespace
  // after the key.
  //
  // Note that the only operations on a moved-from key are destruction and
  // assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT pkey
  {
  public:
    // Generate a key pair of the type, such as "ED25519" or "X25519", with
    // the type's default parameters. Throw error if no loaded provider
    // implements the type or if the type has no default parameters (EC,
    // for example, needs the curve, see generate_ec()).
    //
    static pkey
    generate (const char* type);

    // Generate an elliptic curve key pair on the named curve, such as
    // "P-256". Throw error if no loaded provider implements the curve.
    //
    static pkey
    generate_ec (const char* curve);

    // Generate an RSA key pair with a modulus of the specified number of
    // bits, which should be at least 2048 for the key to offer the security
    // that is expected today (about 112 bits).
    //
    static pkey
    generate_rsa (std::size_t bits);

    // Load a key pair from its PEM or DER encoding. The encoding has the
    // PKCS#8 structure (PrivateKeyInfo, as save_private() writes it) unless
    // it has the type's traditional one, such as "RSA PRIVATE KEY" in PEM.
    // Throw invalid_data if the data is not such a key, if anything but
    // whitespace follows the key, or if the key is encrypted (see below).
    //
    static pkey
    load_private (std::string_view data);

    // As above, but decrypt the key with the passphrase if it is encrypted
    // (EncryptedPrivateKeyInfo). Throw invalid_data if the passphrase is
    // wrong.
    //
    static pkey
    load_private (std::string_view data, std::string_view passphrase);

    // Load a public key from its PEM or DER encoding, which is the X.509
    // structure (SubjectPublicKeyInfo, as save_public() writes it). Throw
    // invalid_data if the data is not such a key or if anything but
    // whitespace follows the key.
    //
    static pkey
    load_public (std::string_view data);

    // Make a public key of the type, such as "X25519" or "EC", from its raw
    // bytes, which for an elliptic curve key are the encoded point on the
    // named curve (SEC 1, 2.3.3). Throw invalid_data if the bytes are not a
    // valid public key, for example, if the point is not on the curve.
    //
    static pkey
    from_raw_public (const char* type,
                     std::string_view,
                     const char* curve = nullptr);

    // Make an RSA public key from its modulus and public exponent, which are
    // big-endian unsigned integers (as RFC 8017's I2OSP encodes them, see
    // 4.1) that may start with zero bytes. Throw invalid_data if OpenSSL's
    // public key check rejects the key, which it does, for example, for an
    // even modulus.
    //
    // Note that the check is fairly lax and accepts small exponents, such as
    // 3, and even an exponent that is greater than the modulus.
    //
    static pkey
    from_rsa_public (std::string_view modulus, std::string_view exponent);

    // Make a key pair of the type from the raw bytes of its private key. Only
    // the types whose private key is a byte string support this, such as
    // X25519 and Ed25519. Throw invalid_data if the bytes are not a valid
    // private key.
    //
    static pkey
    from_raw_private (const char* type, std::string_view);

    // Return the PKCS#8 encoding of the key pair (PrivateKeyInfo).
    //
    std::string
    save_private (key_format = key_format::pem) const;

    // As above, but encrypt the key with the passphrase, using AES-256-CBC
    // with the key derived from the passphrase with PBKDF2, the scheme that
    // PKCS#5 calls PBES2 (EncryptedPrivateKeyInfo).
    //
    std::string
    save_private (key_format, std::string_view passphrase) const;

    // Return the X.509 encoding of the public key (SubjectPublicKeyInfo).
    //
    std::string
    save_public (key_format = key_format::pem) const;

    // Return the raw bytes of the public key, which for an elliptic curve
    // key are the encoded point in the uncompressed form. Throw error if the
    // type has no raw public key, such as RSA.
    //
    std::string
    raw_public () const;

    // Return the raw bytes of the private key. Throw error if the type has
    // no raw private key (see from_raw_private() for details).
    //
    std::string
    raw_private () const;

    // Return the key type as the provider names it, for example, "RSA" or
    // "ED25519".
    //
    const char*
    type_name () const noexcept;

    // Return true if the key is of the type, which may be any of the type's
    // names, for example, "Ed25519" for "ED25519".
    //
    bool
    is_a (const char* type) const noexcept;

    // Return the key size in bits, which for RSA is the modulus size and for
    // an elliptic curve key the size of the curve's order.
    //
    std::size_t
    bits () const noexcept;

    // Return the security strength of the key in bits, which is the work
    // that breaking it takes, for example, 128 for P-256 and 112 for 2048-bit
    // RSA.
    //
    std::size_t
    security_bits () const noexcept;

    // Return true if this is a key pair and false if only the public key.
    //
    bool
    has_private () const noexcept {return private_;}

    EVP_PKEY*
    native_handle () const noexcept {return pkey_;}

    pkey (const pkey&);
    pkey (pkey&&) noexcept;
    pkey& operator= (const pkey&);
    pkey& operator= (pkey&&) noexcept;

    ~pkey ();

  private:
    pkey (EVP_PKEY* k, bool p) noexcept: pkey_ (k), private_ (p) {}

    // Decode the key with the selection, which says whether we want a key
    // pair or a public key.
    //
    static pkey
    load (std::string_view data,
          const std::string_view* passphrase,
          int selection);

    // Encode the key with the selection, which is as above.
    //
    std::string
    save (key_format,
          const std::string_view* passphrase,
          int selection) const;

  private:
    EVP_PKEY* pkey_;
    bool      private_;
  };
}
