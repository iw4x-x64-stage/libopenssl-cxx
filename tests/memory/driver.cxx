// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <span>
#include <print>
#include <string>
#include <algorithm>   // ranges::all_of()
#include <string_view>

#include <libopenssl-cxx/memory.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

// Usage: argv[0] equal <x> <y>
//        argv[0] cleanse <x>
//
// equal
//
//   Print whether the two strings are equal.
//
// cleanse
//
//   Wipe a copy of the string and print how many bytes were wiped, checking
//   that they are all zero.
//
int
main (int argc, char* argv[])
{
  assert (argc >= 2);

  const string_view m (argv[1]);

  if (m == "equal")
  {
    assert (argc == 4);
    println ("{}", constant_time_equal (argv[2], argv[3]));
  }
  else
  {
    assert (m == "cleanse" && argc == 3);

    string s (argv[2]);
    cleanse (s);

    assert (ranges::all_of (s, [] (char c) {return c == '\0';}));
    println ("{}", s.size ());
  }
}
