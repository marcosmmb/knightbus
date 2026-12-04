# Pinned dependency license texts

Some crates omit their workspace-level license texts from the crates.io archive.
`index.json` maps the exact crate name/version to the original upstream commit,
URL and SHA-256 of its license files. The release inventory verifies these hashes
before including the texts. No runtime source or forwarding implementation is
copied here.

Selectors declares MPL-2.0 but its repository has no full license text. Its entry
uses the SPDX license-list's unmodified MPL-2.0 text at the recorded commit. The
release includes the checksum-verified published selectors crate as corresponding
source, preserving its source copyright/license notices. Other Cargo dependencies
with MPL licensing likewise include their exact source archives.

Update entries only after checking the package's `.cargo_vcs_info.json`, declared
license, upstream licensing, and source archive. Never substitute a similarly named
package's license or accept an unpinned download during packaging.
