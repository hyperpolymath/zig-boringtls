;; SPDX-License-Identifier: MPL-2.0
;; SPDX-FileCopyrightText: 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
;;
;; manifest.scm — the Guix development shell for zig-boringtls.
;;
;;   guix time-machine -C channels.scm -- shell -m manifest.scm   # the pinned Guix
;;
;; Minted by provision-set from the languages detected here (idris2, zig).
;; idris2 0.7.0 comes from the estate channel that channels.scm pins
;; (hyperpolymath/guix-channel, module (estate packages idris)); Guix itself does
;; not package it, so this manifest resolves only under `guix time-machine -C
;; channels.scm` (PROVISIONING-STANDARD, "Estate channel").
;; Canon: metadatastician/standards 3-practice/provisioning/PROVISIONING-STANDARD.adoc
(specifications->manifest
 (list "git" "bash" "coreutils" "nss-certs" "just" "mise"
       "shellcheck" "idris2" "chez-scheme" "gmp" "gcc-toolchain" "zig"))
