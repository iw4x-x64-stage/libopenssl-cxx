# libopenssl-cxx - OpenSSL cryptography for IW4x projects.

The `libopenssl-cxx` library is a C++ interface to the cryptography of
OpenSSL's `libcrypto`. It holds each OpenSSL object in a C++ object that
frees it, fetches the algorithms by name from the OpenSSL providers, and
reports every OpenSSL failure as a C++ exception, leaving the thread's error
queue empty.

## Usage

To start using `libopenssl-cxx` in your project, add the following `depends`
value to your `manifest`, adjusting the version constraint as appropriate:

```
depends: libopenssl-cxx ^0.1.0
```

Then import the library in your `buildfile`:

```
import libs = libopenssl-cxx%lib{openssl-cxx}
```

## Development

The development setup for `libopenssl-cxx` uses the standard `bdep`-based
workflow. On Linux we build natively with GCC and also cross-compile for
Windows with MinGW-w64 GCC, running the tests under Wine with `WINEPATH`
pointing to the directory that contains the MinGW runtime DLLs
(`/usr/x86_64-w64-mingw32/sys-root/mingw/bin` on Fedora). For example:

```
git clone https://github.com/iw4x-x64-stage/libopenssl-cxx.git
cd libopenssl-cxx

bdep init -C @gcc cc config.cxx=g++
bdep init -C @mingw cc config.cxx=x86_64-w64-mingw32-g++ \
  config.test.runner="env WINEPATH=/usr/x86_64-w64-mingw32/sys-root/mingw/bin wine"
bdep update -a
bdep test -a
```

OpenSSL itself comes from the `libcrypto` package on cppget.org, which is
built from source. To use the system's OpenSSL instead, which must be 3.0 or
later, configure it as a system package by adding `?sys:libcrypto` to the
`bdep init` command line. For example:

```
bdep init -C @gcc cc config.cxx=g++ -- '?sys:libcrypto'
```

On Windows we build with MSVC from the x64 Native Tools Command Prompt or the
matching PowerShell, which builds 64-bit binaries. For example:

```
git clone https://github.com/iw4x-x64-stage/libopenssl-cxx.git
cd libopenssl-cxx

bdep init -C -@msvc cc config.cxx=cl
bdep update
bdep test
```

## Contributing

See [CONTRIBUTING](.github/CONTRIBUTING.md).

## License

`libopenssl-cxx` is licensed under the GNU General Public License, version 3,
subject to the additional permissions described in version 1.1 of the IW4x
Linking Exception.

See [LICENSE](LICENSE.md), [LICENSE-EXCEPTION](LICENSE-EXCEPTION.md), and
[AUTHORS](AUTHORS).
