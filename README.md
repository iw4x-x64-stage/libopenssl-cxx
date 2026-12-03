# libopenssl-cxx - OpenSSL for IW4x projects.

The `libopenssl-cxx` project is a C++ interface to OpenSSL.

The repository holds two packages:

* [`libopenssl-cxx`](libopenssl-cxx/README.md): the cryptography and TLS
  library.
* [`libopenssl-cxx-asio`](libopenssl-cxx-asio/README.md): the TLS streams on
  Boost.Asio.

Documentation: https://iw4x.io/projects/libopenssl-cxx/doc/

## Usage

See the package `README.md` files listed above.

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

OpenSSL itself comes from the `libcrypto` and `libssl` packages on
cppget.org, which are built from source. To use the system's OpenSSL
instead, which must be 3.0 or later, configure them as system packages by
adding `?sys:libcrypto` and `?sys:libssl` to the `bdep init` command line.
For example:

```
bdep init -C @gcc cc config.cxx=g++ -- '?sys:libcrypto' '?sys:libssl'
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
