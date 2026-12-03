// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <span>
#include <string>
#include <cstddef> // size_t

#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Fill the buffer with random bytes from OpenSSL's public random generator,
  // which is cryptographically secure and seeds itself from the operating
  // system. Throw error if the generator fails, which normally means that it
  // could not be seeded.
  //
  // The public generator is for random values that others get to see, such
  // as nonces and salts. For secrets, such as keys, use the private one (see
  // below).
  //
  LIBOPENSSL_CXX_SYMEXPORT void
  random_bytes (std::span<char>);

  // As above, but return n random bytes.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  random_bytes (std::size_t n);

  // Fill the buffer with random bytes from OpenSSL's private random
  // generator. Throw error if the generator fails.
  //
  // OpenSSL keeps the private generator apart from the public one, so that
  // the secrets stay secret even if someone learns the public one's state.
  //
  LIBOPENSSL_CXX_SYMEXPORT void
  private_random_bytes (std::span<char>);

  // As above, but return n random bytes.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  private_random_bytes (std::size_t n);
}
