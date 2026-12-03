// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Key agreement (Diffie-Hellman).
  //
  // Return the secret that our key pair and the peer's public key agree on,
  // which the peer computes from its key pair and our public key. The keys
  // must be of the same type, such as X25519 or EC (ECDH), and for EC also
  // on the same curve.
  //
  // The secret is not a key: its bytes are not uniformly random, so pass it
  // through a key derivation function, such as hkdf(), before using it as a
  // key.
  //
  // The peer's key usually comes from the other side, so we check it and
  // throw invalid_data if it is not a valid key for the agreement, for
  // example, if it is on another curve or is one of the X25519 keys that
  // make the secret zero, which an attacker would send to force a known
  // secret.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  shared_secret (const pkey& ours, const pkey& peer);
}
