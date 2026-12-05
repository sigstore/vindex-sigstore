// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package limit defines the per-leaf output limit shared by the hashedrekord
// v0.0.2 and identity v0.0.1 MapFns.
//
// The VIndex guest SDK writes the keys of a whole bundle of up to 256 leaves
// to one 4 MiB buffer, and VIndex halts for good if a bundle overflows it. A
// leaf whose keys would take more than MaxLeafOutputSize bytes of that buffer
// emits no keys, so no bundle can overflow it.
package limit

const (
	// KeyOverhead is the number of bytes the SDK writes ahead of each key: the
	// key's length as a uint32. See emitKey in the SDK:
	// https://github.com/transparency-dev/incubator/blob/a800525bc447fcca5fc2fecf4c6ff2a9fc513aa1/vindex/mapfn/sdk/sdk.go#L63-L73
	KeyOverhead = 4

	// MaxLeafOutputSize is the most bytes of the output buffer that the keys
	// of one leaf may take. The size of a leaf's keys is the sum of
	// KeyOverhead + len(key) over every key the leaf emits, counting a
	// repeated key each time.
	//
	// 256 leaves of this size, plus the 4 + 4*256 byte bundle header, fit the
	// 4 MiB buffer: (4*1024*1024 - 4 - 4*256) / 256 = 16379.
	MaxLeafOutputSize = 16379
)
