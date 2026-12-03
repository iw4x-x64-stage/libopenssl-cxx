// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <span>
#include <string_view>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Return true if the two byte strings are equal, taking the same time
  // whatever their contents.
  //
  // This is how a value that someone sent, such as a message authentication
  // code, must be compared with the expected one, which they must not learn.
  // A comparison that stops at the first difference takes longer the more
  // bytes match, which lets an attacker who can measure it find the
  // expected value one byte at a time.
  //
  // Note that the sizes are compared as usual, since they are normally not
  // secret.
  //
  LIBOPENSSL_CXX_SYMEXPORT bool
  constant_time_equal (std::string_view, std::string_view) noexcept;

  // Overwrite the buffer with zeros, in a way that the compiler cannot
  // optimize away, which it may do with an ordinary write to memory that is
  // never read again. This is for wiping secrets, such as keys, from memory
  // once they are no longer needed.
  //
  LIBOPENSSL_CXX_SYMEXPORT void
  cleanse (std::span<char>) noexcept;
}
