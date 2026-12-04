// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <cstdint>  // uint8_t
#include <string_view>

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>

#include <libopenssl-cxx/export.hxx>

// Public-key encryption.
//
// Data encrypted with the public key can only be decrypted with the key
// pair. Of the key types that OpenSSL implements we support RSA, which
// encrypts little data at a time (see max_encrypted_size()). So it normally
// encrypts a random key, with which a symmetric cipher then encrypts the
// data itself (see cipher.hxx).
//
namespace openssl
{
  // Padding of RSA encryption.
  //
  // OAEP (RFC 8017, 7.1) is randomized and comes with a security proof,
  // which makes it the padding to use unless the other side requires
  // something else. It hashes the label, which we leave empty, and masks
  // the data with MGF1, which hashes as well. When a function below takes
  // no digest, we use SHA-1 for both, which are the parameters that RFC 8017
  // implies when a protocol names none (see A.2.1).
  //
  // PKCS#1 v1.5 (RFC 8017, 7.2) is the older padding. Someone who can tell
  // whether its decryption fails can decrypt any data encrypted for the key
  // (Bleichenbacher's attack), so only use it where the other side requires
  // it (see decrypt() for what OpenSSL does about the attack).
  //
  enum class rsa_encryption_padding: std::uint8_t
  {
    oaep,
    pkcs1
  };

  // Return the largest data size that the RSA key encrypts with the padding.
  // With k being the key size in bytes, this is k - 42 for OAEP with SHA-1
  // and k - 11 for PKCS#1 v1.5.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  max_encrypted_size (const pkey&,
                      rsa_encryption_padding = rsa_encryption_padding::oaep);

  // As above but for OAEP with the digest, which is k - 2 * h - 2, where h is
  // the digest size.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  max_encrypted_size (const pkey&, const digest_algorithm&);

  // Encrypt the data with the RSA key, which only needs the public key, and
  // return the result, which is as long as the key. Throw
  // std::invalid_argument if the data is larger than max_encrypted_size().
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  encrypt (const pkey&,
           std::string_view data,
           rsa_encryption_padding = rsa_encryption_padding::oaep);

  // As above but with OAEP and the digest for both the label and MGF1.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  encrypt (const pkey&, const digest_algorithm&, std::string_view data);

  // Decrypt the result of encrypt() with the RSA key pair and return the
  // data. Throw invalid_data if the result is not as long as the key. Throw
  // it as well if the padding is invalid. Normally this means that the
  // result was encrypted for another key, and with OAEP it also happens with
  // another digest. Someone may also have changed the result.
  //
  // Note that starting with 3.2 OpenSSL doesn't report invalid PKCS#1 v1.5
  // padding, which is exactly what Bleichenbacher's attack needs to know.
  // The decryption returns deterministic pseudo-random data in this case
  // (implicit rejection, see EVP_PKEY_decrypt(3) for details), so a protocol
  // that uses this padding has to recognize wrong data itself, for example,
  // by its size.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  decrypt (const pkey&,
           std::string_view data,
           rsa_encryption_padding = rsa_encryption_padding::oaep);

  // As above but with OAEP and the digest for both the label and MGF1.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  decrypt (const pkey&, const digest_algorithm&, std::string_view data);
}
