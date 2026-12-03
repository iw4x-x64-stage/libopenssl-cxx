# libopenssl-cxx - A C++ library

The `libopenssl-cxx` C++ library provides <SUMMARY-OF-FUNCTIONALITY>.


## Usage

To start using `libopenssl-cxx` in your project, add the following `depends`
value to your `manifest`, adjusting the version constraint as appropriate:

```
depends: libopenssl-cxx ^<VERSION>
```

Then import the library in your `buildfile`:

```
import libs = libopenssl-cxx%lib{<TARGET>}
```


## Importable targets

This package provides the following importable targets:

```
lib{<TARGET>}
```

<DESCRIPTION-OF-IMPORTABLE-TARGETS>


## Configuration variables

This package provides the following configuration variables:

```
[bool] config.libopenssl_cxx.<VARIABLE> ?= false
```

<DESCRIPTION-OF-CONFIG-VARIABLES>
