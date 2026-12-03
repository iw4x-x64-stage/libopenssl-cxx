// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <cstdint>  // uint8_t
#include <string_view>

#include <openssl/types.h>

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>

#include <libopenssl-cxx/export.hxx>

// Digital signatures.
//
// Most key types (RSA, EC) sign the digest of the data, which takes a
// digest algorithm. Without one, they use their default, which is
// SHA2-256 for both. The types that sign the data itself (Ed25519, Ed448)
// take none.
//
// A signature that doesn't match is not an error, since verification exists
// to tell a valid signature from an invalid one. So the verify functions
// return false for it, including for a signature that is not even
// well-formed. A key that cannot sign or verify, such as an X25519
// key, makes them throw error, however.
//
namespace openssl
{
  // Padding of an RSA signature. The PKCS#1 v1.5 padding is deterministic
  // and supported everywhere, while PSS (RFC 8017, 8.1) is randomized and
  // has a proof of security, which makes it the one to prefer if the other
  // side supports it. Our PSS uses MGF1 with the signature's digest and a
  // salt of the digest's size, which is what TLS 1.3 requires as well.
  //
  enum class rsa_padding: std::uint8_t
  {
    pkcs1,
    pss
  };

  // Sign the whole data with the key pair and return the signature, using
  // the key type's default digest, if any.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  sign (const pkey&, std::string_view data);

  // As above, but with the digest and, for an RSA key, the padding.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  sign (const pkey&,
        const digest_algorithm&,
        std::string_view data,
        rsa_padding = rsa_padding::pkcs1);

  // Return true if the signature of the whole data matches the key, using
  // the key type's default digest, if any.
  //
  LIBOPENSSL_CXX_SYMEXPORT bool
  verify (const pkey&, std::string_view data, std::string_view signature);

  // As above, but with the digest and, for an RSA key, the padding.
  //
  LIBOPENSSL_CXX_SYMEXPORT bool
  verify (const pkey&,
          const digest_algorithm&,
          std::string_view data,
          std::string_view signature,
          rsa_padding = rsa_padding::pkcs1);

  // Incremental signing of data in parts, which only the key types that
  // sign a digest support (see above).
  //
  // Note that the only operations on a moved-from object are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT signer
  {
  public:
    // Start signing with the key pair, the digest and, for an RSA key, the
    // padding.
    //
    signer (const pkey&,
            const digest_algorithm&,
            rsa_padding = rsa_padding::pkcs1);

    // Append the next part of the data.
    //
    void
    append (std::string_view);

    // Finish signing and return the signature. After this the only
    // operations on the object are destruction and assignment.
    //
    std::string
    finish ();

    EVP_MD_CTX*
    native_handle () const noexcept {return ctx_;}

    signer (signer&&) noexcept;
    signer& operator= (signer&&) noexcept;

    signer (const signer&) = delete;
    signer& operator= (const signer&) = delete;

    ~signer ();

  private:
    EVP_MD_CTX* ctx_;
    bool        finished_;
  };

  // Incremental verification of data in parts (see signer for details).
  //
  class LIBOPENSSL_CXX_SYMEXPORT verifier
  {
  public:
    verifier (const pkey&,
              const digest_algorithm&,
              rsa_padding = rsa_padding::pkcs1);

    void
    append (std::string_view);

    // Finish verifying and return true if the signature matches. After this
    // the only operations on the object are destruction and assignment.
    //
    bool
    finish (std::string_view signature);

    EVP_MD_CTX*
    native_handle () const noexcept {return ctx_;}

    verifier (verifier&&) noexcept;
    verifier& operator= (verifier&&) noexcept;

    verifier (const verifier&) = delete;
    verifier& operator= (const verifier&) = delete;

    ~verifier ();

  private:
    EVP_MD_CTX* ctx_;
    bool        finished_;
  };

  // ECDSA signature formats.
  //
  // OpenSSL encodes an ECDSA signature, which is the pair of integers r and
  // s, as an ASN.1 sequence in DER (RFC 3279, 2.2.3). Other formats, such as
  // JSON Web Signature (RFC 7518, 3.4) and WebAuthn, use the raw form from
  // IEEE P1363 instead, which is r followed by s, each a big-endian number
  // of the size of the curve's order (32 bytes for P-256).
  //

  // Return the raw form of the DER signature with r and s of n bytes each.
  // Throw invalid_data if the signature is not valid DER or if r or s takes
  // more than n bytes.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  ecdsa_raw_signature (std::string_view der, std::size_t n);

  // Return the DER form of the raw signature. Throw invalid_data if the
  // signature is empty or its size is odd.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  ecdsa_der_signature (std::string_view raw);
}
