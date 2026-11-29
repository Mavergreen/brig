// Package pins carries products.tsv, the releases brig setup builds the
// prepared image from, inside the brig binary.
package pins

import _ "embed"

// Products is products.tsv.
//
//go:embed products.tsv
var Products []byte
