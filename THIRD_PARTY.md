# Licensing and third-party notices

## Project license

`zyphe-relay` (`src` and `packages/relay`) is licensed under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). See [`LICENSE`](./LICENSE).

Commercial licenses are available for use that is not compatible with the AGPL. Contact <sales@zyphe.com> for more information.

Copyright (c) 2026 Zyphe Labs. All rights reserved.

## Third-party notices

### OpenFHE (BSD 2-Clause License)

The pure-Rust BGVrns proxy re-encryption engine in `src` (`FIXEDMANUAL` + `NOISE_FLOODING_HRA` + `BV` digit decomposition) is derived in part from OpenFHE (<https://github.com/openfheorg/openfhe-development>). Its number-theoretic transforms, prime selection, discrete Gaussian sampling, parameter generation, and its key generation, encryption, re-encryption and decryption routines follow the OpenFHE implementation.

Those portions remain subject to the OpenFHE license below. The OpenFHE source files they derive from carry these copyright notices:

```text
Copyright (c) 2022, OpenFHE
Copyright (c) 2014-2022, NJIT, Duality Technologies Inc. and other contributors
Copyright (c) 2014-2023, NJIT, Duality Technologies Inc. and other contributors
Copyright (c) 2014-2024, NJIT, Duality Technologies Inc. and other contributors
```

OpenFHE license text:

```text
BSD 2-Clause License

Copyright (c) 2022, OpenFHE

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
