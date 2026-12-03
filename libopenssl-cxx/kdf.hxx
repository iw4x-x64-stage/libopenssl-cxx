// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <cstdint>  // uint32_t, uint64_t
#include <string_view>

#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>

#include <libopenssl-cxx/export.hxx>

// Key derivation functions.
//
// A key derivation function turns secret input into keys of the size and
// number that a protocol needs. Which one to use depends on the input. A
// secret that is hard to guess but not uniformly random, such as a key
// agreement's shared secret, only needs HKDF. A password, which can be
// guessed, needs a function that makes each guess expensive, such as scrypt
// or PBKDF2, so that trying many of them takes too long.
//
// Each function fetches its algorithm from the providers loaded into
// OpenSSL's default library context, with the digest's property query if
// it takes a digest, and throws error if OpenSSL fails.
//
namespace openssl
{
  // Derive n bytes with HKDF (RFC 5869) from the key with the salt and the
  // info, both of which may be empty. The salt makes the derived bytes
  // independent of other uses of the same key, and the info tells apart
  // the keys derived for different purposes from one secret.
  //
  // The digest must not be an extendable-output function and n must be in
  // the range from 1 to 255 times the digest size.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  hkdf (const digest_algorithm&,
        std::string_view key,
        std::string_view salt,
        std::string_view info,
        std::size_t n);

  // Derive n bytes with PBKDF2 (RFC 8018, 5.2) from the password with the
  // salt, iterating HMAC with the digest the specified number of times.
  //
  // The salt should be random and at least 16 bytes long, and the number
  // of iterations should be as high as the caller can afford to spend on
  // each derivation (hundreds of thousands with SHA2-256 is common).
  // Both must be stored along with what is derived, since checking a
  // password means deriving the same bytes again. The digest must not be
  // an extendable-output function, and the number of iterations and n must
  // not be 0.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  pbkdf2 (const digest_algorithm&,
          std::string_view password,
          std::string_view salt,
          std::uint64_t iterations,
          std::size_t n);

  // Derive n bytes with scrypt (RFC 7914) from the password with the salt
  // and the cost parameters, which are stored along with what is derived
  // (see pbkdf2() for details).
  //
  // The cost (N in the RFC) must be a power of 2 greater than 1 and sets
  // both the time and the memory that a derivation takes, the latter being
  // about 128 * N * r bytes with the block size (r). The parallelization
  // (p) multiplies the time. The block size and the parallelization must
  // not be 0, and neither must n.
  //
  // Throw error if the derivation needs more memory than OpenSSL's limit,
  // which is 1025 MiB.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  scrypt (std::string_view password,
          std::string_view salt,
          std::uint64_t cost,
          std::uint32_t block_size,
          std::uint32_t parallelization,
          std::size_t n);
}
