# Specifications

The formats lmice reads and writes, each a folder with a version:

- [`component-contract/v1`](component-contract/v1/README.md): the component
  file (`components/NAME.toml`) that describes a product lmice sets up, and the
  envelope its answers come in.
- [`application-manifest/v1`](application-manifest/v1/README.md) and
  [`application-adapter/v1`](application-adapter/v1/README.md): an application
  lmice manages but does not own, and the adapter program that drives it.
- [`release/v1`](release/v1/README.md): the manifests written next to a
  Debian package repository and an installer image.

The live reference for the command line is `lmice guide` and
`lmice help COMMAND`, not a file here.

The specifications and their examples are free software under the same
licence as the rest of lmice, the GNU Affero General Public License, version 3
only ([LICENSE](../LICENSE)).
